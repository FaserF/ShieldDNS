package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateAuditURLBlocksPrivateAndNonHTTP(t *testing.T) {
	blocked := []string{
		"file:///etc/passwd",
		"http://127.0.0.1:8080/",
		"http://localhost/admin",
		"http://10.0.0.1/",
		"http://192.168.1.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.10.1/",
	}
	for _, raw := range blocked {
		if _, err := validateAuditURL(raw, false); err == nil {
			t.Errorf("expected SSRF block for %q, got nil", raw)
		}
	}

	if _, err := validateAuditURL("https://example.com/page", false); err != nil {
		t.Errorf("expected public URL to be allowed, got: %v", err)
	}
}

func TestAuditAdPageExtractsPopunderRedirectAndFirstParty(t *testing.T) {
	var redirectServer *httptest.Server
	redirectServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect/" {
			w.Header().Set("Location", "https://ad.twinrdengine.com/adraw?zone=123")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectServer.Close()

	pageServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		html := `<!doctype html><html><head>
			<script src="/static/js/ppndr.232.js"></script>
			<script src="https://cdn.riverhit.com/sdk/outstream/?zid=12264"></script>
		</head><body>
			<script>
				var popunder_link = '` + redirectServer.URL + `/redirect/?spot_id=53';
				// ExoLoader NeverBlock marker
			</script>
			<iframe src="https://a.adtng.com/get/10015458"></iframe>
		</body></html>`
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(html))
	}))
	defer pageServer.Close()

	res, err := auditAdPageWithOptions(context.Background(), pageServer.URL, adAuditOptions{
		FollowRedirects:    true,
		allowPrivateTarget: true,
	})
	if err != nil {
		t.Fatalf("auditAdPageWithOptions failed: %v", err)
	}

	if res.HTTPStatus != http.StatusOK {
		t.Errorf("expected status 200, got %d", res.HTTPStatus)
	}
	if len(res.FirstPartyScripts) == 0 {
		t.Errorf("expected first-party ppndr script to be detected")
	}
	if len(res.RedirectChains) == 0 {
		t.Fatalf("expected redirect chain to be traced")
	}
	if !strings.Contains(res.RedirectChains[0].FinalURL, "ad.twinrdengine.com") {
		t.Errorf("expected final redirect URL to contain ad.twinrdengine.com, got %q", res.RedirectChains[0].FinalURL)
	}

	foundUpstream := false
	for _, f := range append(res.LeakedDomains, res.BlockedDomains...) {
		if f.Domain == "ad.twinrdengine.com" {
			foundUpstream = true
			break
		}
	}
	if !foundUpstream {
		t.Errorf("expected ad.twinrdengine.com to appear in domain findings")
	}

	foundRiverhit := false
	for _, f := range append(res.LeakedDomains, res.BlockedDomains...) {
		if f.Domain == "cdn.riverhit.com" {
			foundRiverhit = true
			break
		}
	}
	if !foundRiverhit {
		t.Errorf("expected cdn.riverhit.com to appear in domain findings")
	}
}

func TestRegistrableRoot(t *testing.T) {
	cases := map[string]string{
		"t.qigenu.my":            "qigenu.my",
		"ad.twinrdengine.com":    "twinrdengine.com",
		"sub.host.example.co.uk": "example.co.uk",
		"example.com":            "example.com",
	}
	for in, want := range cases {
		if got := registrableRoot(in); got != want {
			t.Errorf("registrableRoot(%q) = %q, want %q", in, got, want)
		}
	}
}
