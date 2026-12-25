package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	adAuditMaxBodyBytes    = 2 << 20 // 2 MiB
	adAuditMaxRedirects    = 3
	adAuditMaxProbeTargets = 10
	adAuditHTTPTimeout     = 10 * time.Second
	adAuditUserAgent       = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
)

// AdAuditDomainFinding summarizes the ShieldDNS status for a single domain found on a page.
type AdAuditDomainFinding struct {
	Domain         string   `json:"domain"`
	RootDomain     string   `json:"root_domain"`
	Status         string   `json:"status"` // "blocked", "allowed", "unknown"
	MatchedSources []string `json:"matched_sources,omitempty"`
	WinningRule    string   `json:"winning_rule,omitempty"`
	Category       string   `json:"category"` // "script", "iframe", "redirect", "popunder", "reference"
}

// AdAuditRedirectChain captures HTTP redirects from a disposable front domain to an upstream target.
type AdAuditRedirectChain struct {
	StartURL string   `json:"start_url"`
	Hops     []string `json:"hops"`
	FinalURL string   `json:"final_url,omitempty"`
	Domains  []string `json:"domains"`
	Error    string   `json:"error,omitempty"`
}

// AdAuditFirstPartyFinding describes a first-party anti-adblock or popunder loader script.
type AdAuditFirstPartyFinding struct {
	ScriptPath string `json:"script_path"`
	Signature  string `json:"signature"`
	Note       string `json:"note"`
}

// AdAuditResult is the structured output of AuditAdPage.
type AdAuditResult struct {
	TargetURL         string                     `json:"target_url"`
	TargetHost        string                     `json:"target_host"`
	HTTPStatus        int                        `json:"http_status"`
	BlockedDomains    []AdAuditDomainFinding     `json:"blocked_domains"`
	LeakedDomains     []AdAuditDomainFinding     `json:"leaked_domains"`
	RedirectChains    []AdAuditRedirectChain     `json:"redirect_chains,omitempty"`
	FirstPartyScripts []AdAuditFirstPartyFinding `json:"first_party_scripts,omitempty"`
	SuggestedRules    []string                   `json:"suggested_rules,omitempty"`
}

type adAuditOptions struct {
	FollowRedirects    bool
	allowPrivateTarget bool // used exclusively by unit tests with httptest.Server
}

var (
	reScriptSrc     = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	reIframeSrc     = regexp.MustCompile(`(?i)<iframe[^>]+src=["']([^"']+)["']`)
	reAbsURL        = regexp.MustCompile(`(?i)https?://([a-z0-9.-]+\.[a-z]{2,})(/[^\s"'<>)]*)?`)
	reProtoRelURL   = regexp.MustCompile(`(?i)(?:src|href)=["']//([a-z0-9.-]+\.[a-z]{2,})(/[^"']*)?["']`)
	rePopunderAssign = regexp.MustCompile(`(?i)(?:popunder_link|play_popunder_link|popup_link|vastUrls|tsPrerollSettings|popunder)["']?\s*[:=]\s*(?:\[\s*\{[^}]*["']?url["']?\s*:\s*|\{\s*["']?url["']?\s*:\s*)?["']((?:https?:)?//[^"']+)["']`)
	reRedirectParam  = regexp.MustCompile(`(?i)(/redirect/|/api/v1/direct/|/do2/|/sdk/v1/ad\.js|spot_id=|zone_id=|zid=|adzone=)`)
	reFirstPartyAd  = regexp.MustCompile(`(?i)(neverblock|exoloader|ppndr\.|fuckadblock|detectadblock|ad-?shield)`)
	tailnetPrefix   = netip.MustParsePrefix("100.64.0.0/10")
)

func isBlockedAuditIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if addr, ok := netip.AddrFromSlice(ip.To4()); ok {
		if tailnetPrefix.Contains(addr) {
			return true
		}
	} else if addr, ok := netip.AddrFromSlice(ip); ok {
		if tailnetPrefix.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func validateAuditURL(rawURL string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (only http/https allowed)", u.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return nil, errors.New("missing hostname in URL")
	}
	if !allowPrivate {
		if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return nil, fmt.Errorf("blocked private hostname: %s", host)
		}
		if ip := net.ParseIP(host); ip != nil && isBlockedAuditIP(ip) {
			return nil, fmt.Errorf("blocked non-public IP address: %s", host)
		}
	}
	return u, nil
}

func newAdAuditHTTPClient(allowPrivate bool, followRedirects bool) *http.Client {
	dialer := &net.Dialer{Timeout: adAuditHTTPTimeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if !allowPrivate && isBlockedAuditIP(ip) {
					return nil, fmt.Errorf("refusing connection to non-public IP %s (%s)", ip.String(), host)
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %s", host)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: adAuditHTTPTimeout,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   adAuditHTTPTimeout,
	}
	if !followRedirects {
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
			if len(via) >= adAuditMaxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}
	return client
}

func registrableRoot(domain string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	parts := strings.Split(d, ".")
	if len(parts) <= 2 {
		return d
	}
	// Preserve common two-label public suffixes.
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	switch lastTwo {
	case "co.uk", "org.uk", "com.au", "co.jp", "co.nz", "com.br":
		if len(parts) >= 3 {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return lastTwo
}

func normalizeCandidateURL(base *url.URL, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "//") {
		raw = base.Scheme + ":" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if !u.IsAbs() {
		u = base.ResolveReference(u)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	return u.String()
}

func domainCategoryPriority(cat string) int {
	switch cat {
	case "popunder":
		return 5
	case "redirect":
		return 4
	case "script":
		return 3
	case "iframe":
		return 2
	default:
		return 1
	}
}

func recordDomain(cats map[string]string, rawDomain, cat string) {
	d := NormalizeDomain(rawDomain)
	if d == "" || !strings.Contains(d, ".") {
		return
	}
	if prev, ok := cats[d]; !ok || domainCategoryPriority(cat) > domainCategoryPriority(prev) {
		cats[d] = cat
	}
}

// AuditAdPage fetches a target webpage safely, extracts ad/popunder/redirect domains
// and first-party anti-adblock scripts, optionally resolves redirect chains, and
// evaluates each domain against the active ShieldDNS filtering pipeline.
func AuditAdPage(ctx context.Context, rawURL string, followRedirects bool) (*AdAuditResult, error) {
	return auditAdPageWithOptions(ctx, rawURL, adAuditOptions{FollowRedirects: followRedirects})
}

func auditAdPageWithOptions(ctx context.Context, rawURL string, opts adAuditOptions) (*AdAuditResult, error) {
	targetURL, err := validateAuditURL(rawURL, opts.allowPrivateTarget)
	if err != nil {
		return nil, err
	}

	pageClient := newAdAuditHTTPClient(opts.allowPrivateTarget, true)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", adAuditUserAgent)

	resp, err := pageClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch target URL: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, adAuditMaxBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}
	body := string(bodyBytes)

	result := &AdAuditResult{
		TargetURL:      targetURL.String(),
		TargetHost:     strings.ToLower(targetURL.Hostname()),
		HTTPStatus:     resp.StatusCode,
		BlockedDomains: make([]AdAuditDomainFinding, 0),
		LeakedDomains:  make([]AdAuditDomainFinding, 0),
	}

	domainCats := make(map[string]string)
	probeTargets := make([]string, 0)
	probeSeen := make(map[string]bool)
	addProbe := func(u string) {
		if u == "" || probeSeen[u] || len(probeTargets) >= adAuditMaxProbeTargets {
			return
		}
		probeSeen[u] = true
		probeTargets = append(probeTargets, u)
	}

	firstPartySeen := make(map[string]bool)
	addFirstParty := func(path, sig string) {
		key := path + "|" + sig
		if firstPartySeen[key] {
			return
		}
		firstPartySeen[key] = true
		result.FirstPartyScripts = append(result.FirstPartyScripts, AdAuditFirstPartyFinding{
			ScriptPath: path,
			Signature:  sig,
			Note:       "First-party anti-adblock/popunder script cannot be removed by DNS alone; use a browser content blocker (e.g. uBlock Origin) and block upstream ad targets via ShieldDNS.",
		})
	}

	for _, m := range rePopunderAssign.FindAllStringSubmatch(body, -1) {
		full := normalizeCandidateURL(targetURL, m[1])
		if parsed, pErr := url.Parse(full); pErr == nil {
			recordDomain(domainCats, parsed.Hostname(), "popunder")
			addProbe(full)
		}
	}

	for _, m := range reScriptSrc.FindAllStringSubmatch(body, -1) {
		rawSrc := m[1]
		full := normalizeCandidateURL(targetURL, rawSrc)
		if full == "" {
			continue
		}
		parsed, pErr := url.Parse(full)
		if pErr != nil {
			continue
		}
		host := strings.ToLower(parsed.Hostname())
		if reFirstPartyAd.MatchString(rawSrc) || (registrableRoot(host) == registrableRoot(result.TargetHost) && strings.Contains(strings.ToLower(parsed.Path), "ppndr")) {
			addFirstParty(rawSrc, reFirstPartyAd.FindString(strings.ToLower(rawSrc)))
		}
		if host != result.TargetHost {
			cat := "script"
			if reRedirectParam.MatchString(full) {
				cat = "redirect"
				addProbe(full)
			}
			recordDomain(domainCats, host, cat)
		}
	}

	for _, m := range reIframeSrc.FindAllStringSubmatch(body, -1) {
		full := normalizeCandidateURL(targetURL, m[1])
		if parsed, pErr := url.Parse(full); pErr == nil && !strings.EqualFold(parsed.Hostname(), result.TargetHost) {
			recordDomain(domainCats, parsed.Hostname(), "iframe")
		}
	}

	for _, m := range reProtoRelURL.FindAllStringSubmatch(body, -1) {
		recordDomain(domainCats, m[1], "reference")
	}

	for _, m := range reAbsURL.FindAllStringSubmatch(body, -1) {
		full := m[0]
		cat := "reference"
		if reRedirectParam.MatchString(full) {
			cat = "redirect"
			addProbe(full)
		}
		recordDomain(domainCats, m[1], cat)
	}

	if opts.FollowRedirects && len(probeTargets) > 0 {
		redirClient := newAdAuditHTTPClient(opts.allowPrivateTarget, false)
		for _, target := range probeTargets {
			chain := traceAdRedirectChain(ctx, redirClient, target, opts.allowPrivateTarget)
			if len(chain.Hops) > 1 || chain.Error != "" {
				result.RedirectChains = append(result.RedirectChains, chain)
			}
			for _, d := range chain.Domains {
				recordDomain(domainCats, d, "redirect")
			}
		}
	}

	if sig := reFirstPartyAd.FindString(body); sig != "" && len(result.FirstPartyScripts) == 0 {
		addFirstParty("(inline)", strings.ToLower(sig))
	}

	// Evaluate every discovered domain against ShieldDNS filtering pipeline.
	domains := make([]string, 0, len(domainCats))
	for d := range domainCats {
		domains = append(domains, d)
	}
	sort.Strings(domains)

	suggestedSet := make(map[string]bool)
	targetRoot := registrableRoot(result.TargetHost)

	for _, d := range domains {
		root := registrableRoot(d)
		finding := AdAuditDomainFinding{
			Domain:     d,
			RootDomain: root,
			Status:     "unknown",
			Category:   domainCats[d],
		}
		if exp, eErr := ExplainResolution(d, "", "A", false); eErr == nil && exp != nil {
			finding.Status = exp.Outcome
			finding.MatchedSources = exp.MatchedSources
			finding.WinningRule = exp.WinningRule
		}
		if finding.Status == "blocked" {
			result.BlockedDomains = append(result.BlockedDomains, finding)
		} else {
			result.LeakedDomains = append(result.LeakedDomains, finding)
			if root != targetRoot && (finding.Category == "popunder" || finding.Category == "redirect") {
				rule := "||" + root + "^$important"
				if !suggestedSet[rule] {
					suggestedSet[rule] = true
					result.SuggestedRules = append(result.SuggestedRules, rule)
				}
			}
		}
	}
	sort.Strings(result.SuggestedRules)
	return result, nil
}

func traceAdRedirectChain(ctx context.Context, client *http.Client, startURL string, allowPrivate bool) AdAuditRedirectChain {
	chain := AdAuditRedirectChain{
		StartURL: startURL,
		Hops:     []string{startURL},
	}
	seenDomains := make(map[string]bool)
	current := startURL

	for hop := 0; hop < adAuditMaxRedirects; hop++ {
		parsed, err := validateAuditURL(current, allowPrivate)
		if err != nil {
			chain.Error = err.Error()
			break
		}
		d := NormalizeDomain(parsed.Hostname())
		if d != "" && !seenDomains[d] {
			seenDomains[d] = true
			chain.Domains = append(chain.Domains, d)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
		if err != nil {
			chain.Error = err.Error()
			break
		}
		req.Header.Set("User-Agent", adAuditUserAgent)

		resp, err := client.Do(req)
		if err != nil {
			chain.Error = err.Error()
			break
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		loc := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode >= 400 || loc == "" {
			chain.FinalURL = current
			break
		}
		next := normalizeCandidateURL(parsed, loc)
		if next == "" {
			chain.FinalURL = current
			break
		}
		chain.Hops = append(chain.Hops, next)
		current = next
		chain.FinalURL = next
		if nextParsed, pErr := url.Parse(next); pErr == nil {
			nd := NormalizeDomain(nextParsed.Hostname())
			if nd != "" && !seenDomains[nd] {
				seenDomains[nd] = true
				chain.Domains = append(chain.Domains, nd)
			}
		}
	}
	return chain
}
