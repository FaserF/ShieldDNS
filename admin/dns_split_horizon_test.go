package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestSplitHorizonLocalRecordsPrecedence(t *testing.T) {
	cfg := &Config{
		ClusterRole:         "replica",
		ClusterInstanceType: "hybrid",
		ClusterNodeName:     "HA-Hybrid-LAN",
		LocalRecords: []LocalRecord{
			{
				ID:            "lan-stream",
				Domain:        "stream-ha.tailnet.fabiseitz.de",
				Type:          "A",
				Value:         "192.168.1.2",
				ClientSubnets: []string{"192.168.1.0/24"},
				NodeScope:     []string{"HA-Hybrid-LAN", "slave"},
			},
			{
				ID:            "tailnet-stream",
				Domain:        "stream-ha.tailnet.fabiseitz.de",
				Type:          "A",
				Value:         "100.64.0.2",
				ClientSubnets: []string{"100.64.0.0/10"},
			},
			{
				ID:        "master-only",
				Domain:    "master-only.fabiseitz.de",
				Type:      "A",
				Value:     "100.64.0.1",
				NodeScope: []string{"master"},
			},
		},
	}

	snap := compilePolicySnapshot(cfg, time.Now())
	policySnapshotPtr.Store(snap)
	defer policySnapshotPtr.Store(nil)

	query := func(domain, clientIP string) string {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(domain), dns.TypeA)
		resp, dec := EvaluateDNSQuery(req, clientIP)
		if resp == nil || dec.Action != "local" || len(resp.Answer) == 0 {
			return ""
		}
		if a, ok := resp.Answer[0].(*dns.A); ok {
			return a.A.String()
		}
		return ""
	}

	if got := query("stream-ha.tailnet.fabiseitz.de", "192.168.1.55"); got != "192.168.1.2" {
		t.Fatalf("expected LAN split-horizon 192.168.1.2, got %q", got)
	}
	if got := query("stream-ha.tailnet.fabiseitz.de", "100.64.0.4"); got != "100.64.0.2" {
		t.Fatalf("expected Tailnet split-horizon 100.64.0.2, got %q", got)
	}
	if got := query("stream-ha.tailnet.fabiseitz.de", "94.31.75.52"); got != "" {
		t.Fatalf("expected external client to fall through, got %q", got)
	}
	if got := query("master-only.fabiseitz.de", "192.168.1.55"); got != "" {
		t.Fatalf("expected master-only record to be ignored on replica, got %q", got)
	}
}

func TestClusterExportFiltersPublicLocalRecordsAndSyncsToSlave(t *testing.T) {
	testMode = true
	origConfig := config.Clone()
	defer func() {
		configLock.Lock()
		config = *origConfig
		configLock.Unlock()
		ReloadPolicySnapshot()
	}()

	configLock.Lock()
	config.ClusterRole = "primary"
	config.LocalRecords = []LocalRecord{
		{ID: "priv-1", Domain: "stream-ha.tailnet.fabiseitz.de", Type: "A", Value: "192.168.1.2", ClientSubnets: []string{"192.168.1.0/24"}, NodeScope: []string{"HA-Hybrid-LAN"}},
		{ID: "pub-1", Domain: "public.fabiseitz.de", Type: "A", Value: "89.168.74.120"},
	}
	configLock.Unlock()

	pubExp := buildClusterConfigExport("public", "https://master.local", false)
	if len(pubExp.LocalRecords) != 1 || pubExp.LocalRecords[0].ID != "pub-1" {
		t.Fatalf("expected public replica export to strip private local record, got %+v", pubExp.LocalRecords)
	}

	hybExp := buildClusterConfigExport("hybrid", "https://master.local", false)
	if len(hybExp.LocalRecords) != 2 {
		t.Fatalf("expected hybrid replica export to preserve both local records, got %+v", hybExp.LocalRecords)
	}

	configLock.Lock()
	config.ClusterNodeName = "HA-Hybrid-LAN"
	config.ClusterInstanceType = "hybrid"
	config.LocalRecords = nil
	configLock.Unlock()

	if err := applyClusterExport(hybExp, "https://master.local", "tok", "hybrid", false); err != nil {
		t.Fatalf("applyClusterExport failed: %v", err)
	}

	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn("stream-ha.tailnet.fabiseitz.de"), dns.TypeA)
	resp, dec := EvaluateDNSQuery(req, "192.168.1.42")
	if resp == nil || dec.Action != "local" || len(resp.Answer) == 0 || resp.Answer[0].(*dns.A).A.String() != "192.168.1.2" {
		t.Fatalf("expected synced slave to answer split-horizon LAN query with 192.168.1.2, got resp=%v dec=%+v", resp, dec)
	}
}

func TestHandleLocalRecordsReplicaGuardAndValidation(t *testing.T) {
	origConfig := config.Clone()
	defer func() {
		configLock.Lock()
		config = *origConfig
		configLock.Unlock()
	}()

	configLock.Lock()
	config.ClusterRole = "replica"
	configLock.Unlock()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/local-records", bytes.NewBufferString(`{"domain":"a.lan","type":"A","value":"192.168.1.2"}`))
	handleLocalRecords(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on replica POST, got %d", rec.Code)
	}

	configLock.Lock()
	config.ClusterRole = "primary"
	configLock.Unlock()

	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "/api/local-records", bytes.NewBufferString(`{"domain":"a.lan","type":"A","value":"192.168.1.2","client_subnets":["not-a-cidr"]}`))
	handleLocalRecords(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid client_subnets, got %d", recBad.Code)
	}
}
