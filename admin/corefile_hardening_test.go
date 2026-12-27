package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildLANViewExpr(t *testing.T) {
	t.Setenv("LAN_EXTRA_CIDRS", "2001:db8:abcd::/48, invalid-cidr, 2001:db8:abcd::/48")
	expr := buildLANViewExpr([]string{"198.51.100.0/24", "192.168.0.0/16"})

	for _, want := range []string{
		"incidr(client_ip(), '192.168.0.0/16')",
		"incidr(client_ip(), '10.0.0.0/8')",
		"incidr(client_ip(), '172.16.0.0/12')",
		"incidr(client_ip(), 'fc00::/7')",
		"incidr(client_ip(), 'fe80::/10')",
		"incidr(client_ip(), '198.51.100.0/24')",
		"incidr(client_ip(), '2001:db8:abcd::/48')",
	} {
		if !strings.Contains(expr, want) {
			t.Errorf("expected LAN view expr to contain %q, got %s", want, expr)
		}
	}
	if strings.Contains(expr, "invalid-cidr") {
		t.Errorf("expected invalid CIDR to be ignored, got %s", expr)
	}
	if strings.Count(expr, "2001:db8:abcd::/48") != 1 {
		t.Errorf("expected duplicate extra CIDR to be deduplicated, got %s", expr)
	}
	if strings.Count(expr, "192.168.0.0/16") != 1 {
		t.Errorf("expected default CIDR not to be duplicated, got %s", expr)
	}
}

func TestCorefileGeoACLSnippetAndDoTSeparation(t *testing.T) {
	tmpDir := t.TempDir()
	tmpCorefile := filepath.Join(tmpDir, "Corefile")
	certFile := filepath.Join(tmpDir, "cert.pem")
	keyFile := filepath.Join(tmpDir, "key.pem")
	if err := os.WriteFile(certFile, []byte("cert"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte("key"), 0644); err != nil {
		t.Fatal(err)
	}

	oldPath := CorefilePath
	CorefilePath = tmpCorefile
	defer func() { CorefilePath = oldPath }()

	t.Setenv("DNS_PORT", "10053")
	t.Setenv("DOT_PORT", "10853")
	t.Setenv("INTERNAL_DOH_PORT", "15553")
	t.Setenv("CERT_FILE", certFile)
	t.Setenv("KEY_FILE", keyFile)

	configLock.Lock()
	oldCfg := config.Clone()
	config.Upstreams = []string{"1.1.1.1"}
	config.UpstreamDoT = []string{"dns.google"}
	config.PreferEncrypted = true
	config.BlockedClients = []string{"203.0.113.9"}
	config.LANExtraCIDRs = []string{"2001:db8:1234::/62"}
	config.ClusterPeerOffloadEnabled = false
	configLock.Unlock()
	defer func() {
		configLock.Lock()
		config = *oldCfg
		configLock.Unlock()
	}()

	healthLock.Lock()
	oldDNS, oldDoT := healthyUpstreams, healthyDoT
	healthyUpstreams = []string{"1.1.1.1"}
	healthyDoT = []string{"dns.google"}
	healthLock.Unlock()
	defer func() {
		healthLock.Lock()
		healthyUpstreams, healthyDoT = oldDNS, oldDoT
		healthLock.Unlock()
	}()

	updateCorefile()
	raw, err := os.ReadFile(tmpCorefile)
	if err != nil {
		t.Fatalf("failed reading Corefile: %v", err)
	}
	content := string(raw)

	if strings.Count(content, "(geo_acl) {") != 1 {
		t.Errorf("expected exactly 1 (geo_acl) snippet definition, got %d\n%s", strings.Count(content, "(geo_acl) {"), content)
	}
	if strings.Count(content, "import geo_acl") != 4 {
		t.Errorf("expected 4 import geo_acl usages, got %d\n%s", strings.Count(content, "import geo_acl"), content)
	}
	if !strings.Contains(content, "incidr(client_ip(), '2001:db8:1234::/62')") {
		t.Errorf("expected LANExtraCIDRs in view lan:\n%s", content)
	}
	for _, line := range strings.Split(content, "\n") {
		if strings.Contains(line, "forward . tls://") && strings.Contains(line, "1.1.1.1:53") {
			t.Errorf("expected DoT and plain DNS not to be mixed in the same forward line: %s", line)
		}
	}
}

func TestCheckLocalCoreDNSHealth(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	orig := coreDNSHealthURL
	defer func() { coreDNSHealthURL = orig }()

	coreDNSHealthURL = okSrv.URL
	if !checkLocalCoreDNSHealth(context.Background()) {
		t.Error("expected healthy CoreDNS health endpoint to return true")
	}

	coreDNSHealthURL = failSrv.URL
	if checkLocalCoreDNSHealth(context.Background()) {
		t.Error("expected 503 CoreDNS health endpoint to return false")
	}
}
