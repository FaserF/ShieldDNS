package main

import (
	"log/slog"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// PolicyDecision describes the outcome of evaluating a DNS query against ShieldDNS policy.
type PolicyDecision struct {
	Action       string // "allow", "block", "local", "safesearch", "cname_block", "forward"
	Reason       string
	GroupID      string
	GroupName    string
	ScheduleID   string
	ScheduleName string
	Upstream     string
	FilterAAAA   bool
	Status       string
}

type compiledGroup struct {
	raw             ClientGroup
	ips             map[string]struct{}
	cidrs           []*net.IPNet
	macs            map[string]struct{}
	blockedExact    map[string]struct{}
	allowedExact    map[string]struct{}
	blockedServices map[string]struct{}
}

type compiledRegexRule struct {
	pattern     string
	re          *regexp.Regexp
	isAllowlist bool
	groupID     string
	clientIP    string
	expiresAt   *time.Time
}

type compiledQuickRule struct {
	domain      string
	isWildcard  bool
	isAllowlist bool
	groupID     string
	clientIP    string
	expiresAt   *time.Time
}

type compiledLocalRecord struct {
	raw        LocalRecord
	domain     string
	isWildcard bool
	clientNets []*net.IPNet
}

type compiledSplitMapping struct {
	raw        SplitMapping
	domain     string
	isWildcard bool
	parsedIP   net.IP
	isIPv6     bool
}

// PolicySnapshot is an immutable, lock-free compiled view of Config for query evaluation.
type PolicySnapshot struct {
	groups                  []compiledGroup
	activeSchedules         map[string]ScheduleRule // scheduleID -> active rule
	localRecords            []compiledLocalRecord
	splitMappings           []compiledSplitMapping
	clusterRole             string
	clusterInstanceType     string
	autoPTR                 map[string]string // arpa name -> fqdn
	regexRules              []compiledRegexRule
	quickRules              []compiledQuickRule
	clientBlock             map[string]map[string]struct{} // clientIP -> domains
	clientAllow             map[string]map[string]struct{} // clientIP -> domains
	clientUpstreams         map[string]string              // clientIP/CIDR -> upstream
	blockedClients          map[string]struct{}            // clientIP -> blocked
	cnameCloaking           bool
	filteringEnabled        bool
	filterAAAA              bool
	filterAAAADomains       []string
	blockPageIP             string
	globalSafeSearch        bool
	globalYTMode            string
	localPTRUpstreamsCount  int
	engineAddr              string
	compiledAt              time.Time
	smartBlockEngine        bool
	policyProxyFastMappings bool
	negativeCacheTTL        uint32
	exactMappings           map[string]compiledMappingTarget
	wildcardMappings        []compiledWildcardMapping
	hasSchedules            bool
}

var (
	policySnapshotPtr      atomic.Pointer[PolicySnapshot]
	policyProxyOnce        sync.Once
	policyProxyPort        = "5354"
	policyProxyLANPort     = "15355"
	policyProxyTailnetPort = "15356"
	policyUDPClient        = &dns.Client{Timeout: 4 * time.Second}
	policyTCPClient        = &dns.Client{Net: "tcp", Timeout: 4 * time.Second}
	tailnetV4Net           *net.IPNet
	tailnetV6Net           *net.IPNet
)

func init() {
	_, tailnetV4Net, _ = net.ParseCIDR("100.64.0.0/10")
	_, tailnetV6Net, _ = net.ParseCIDR("fd7a:115c:a1e0::/48")
}

// StartPolicyProxy starts the local DNS Policy Proxy (UDP + TCP) and schedule ticker.
func StartPolicyProxy() {
	policyProxyOnce.Do(func() {
		ReloadPolicySnapshot()

		// Refresh schedule active states every 15s only when schedules exist
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-appCtx.Done():
					return
				case <-ticker.C:
					if cur := policySnapshotPtr.Load(); cur != nil && !cur.hasSchedules {
						continue
					}
					ReloadPolicySnapshot()
				}
			}
		}()

		listeners := []struct {
			port      string
			defaultIP string
			scope     string
		}{
			{port: policyProxyPort, defaultIP: "", scope: "default"},
			{port: policyProxyLANPort, defaultIP: "192.168.0.1", scope: "lan"},
			{port: policyProxyTailnetPort, defaultIP: "100.64.0.10", scope: "tailnet"},
		}
		if p := os.Getenv("INTERNAL_POLICY_PORT"); p != "" {
			listeners[0].port = p
		}
		if p := os.Getenv("INTERNAL_POLICY_LAN_PORT"); p != "" {
			listeners[1].port = p
		}
		if p := os.Getenv("INTERNAL_POLICY_TAILNET_PORT"); p != "" {
			listeners[2].port = p
		}

		for _, l := range listeners {
			addr := "127.0.0.1:" + l.port
			handler := makePolicyDNSHandler(l.defaultIP)
			for _, netType := range []string{"udp", "tcp"} {
				srv := &dns.Server{
					Addr:    addr,
					Net:     netType,
					Handler: handler,
				}
				go func(nt, a, sc string, s *dns.Server) {
					slog.Info("DNS Policy Proxy listening", "net", nt, "addr", a, "scope", sc)
					if err := s.ListenAndServe(); err != nil {
						slog.Error("DNS Policy Proxy stopped", "net", nt, "addr", a, "error", err)
					}
				}(netType, addr, l.scope, srv)
			}
		}
	})
}

func handlePolicyDNSRequest(w dns.ResponseWriter, r *dns.Msg) {
	makePolicyDNSHandler("")(w, r)
}

func makePolicyDNSHandler(defaultClientIP string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		clientIP := extractRemoteIP(w.RemoteAddr())
		// Check ECS option if forwarded from local CoreDNS
		if clientIP == "127.0.0.1" || clientIP == "::1" {
			if ecsIP := extractECSClientIP(r); ecsIP != "" {
				clientIP = ecsIP
			} else if defaultClientIP != "" {
				clientIP = defaultClientIP
			}
		}

		handlePolicyDNSWithClientIP(w, r, clientIP)
	}
}

func handlePolicyDNSWithClientIP(w dns.ResponseWriter, r *dns.Msg, clientIP string) {

	if len(r.Question) > 0 {
		q := r.Question[0]
		qName := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		if drop, refuse := CheckPublicQueryFlood(clientIP, qName, q.Qtype); drop || refuse {
			if refuse {
				refused := new(dns.Msg)
				refused.SetRcode(r, dns.RcodeRefused)
				refused.RecursionAvailable = false
				refused.Compress = true
				_ = w.WriteMsg(refused)
			}
			return
		}
	}

	snap := policySnapshotPtr.Load()
	if snap != nil && len(snap.blockedClients) > 0 {
		if _, blocked := snap.blockedClients[clientIP]; blocked {
			refused := new(dns.Msg)
			refused.SetRcode(r, dns.RcodeRefused)
			refused.RecursionAvailable = r.RecursionDesired
			refused.Compress = true
			_ = w.WriteMsg(refused)
			RecordFlowAndSLO("", "client_blocked", "local", "REFUSED", 0.05)
			return
		}
	}

	if directResp, dec := EvaluateDNSQuery(r, clientIP); directResp != nil {
		directResp.Compress = true
		_ = w.WriteMsg(directResp)
		if len(r.Question) > 0 {
			RecordFlowAndSLO(dec.GroupID, dec.Action, "local", dns.RcodeToString[directResp.Rcode], 0.1)
		}
		return
	}

	upstream := "127.0.0.1:" + getInternalEnginePort()
	if snap != nil {
		if grp := snap.matchGroup(clientIP); grp != nil && len(grp.raw.Upstreams) > 0 {
			upstream = grp.raw.Upstreams[0]
			if !strings.Contains(upstream, ":") {
				upstream += ":53"
			}
		} else if up, ok := snap.clientUpstreams[clientIP]; ok && up != "" {
			upstream = up
			if !strings.Contains(upstream, ":") {
				upstream += ":53"
			}
		}
	}

	start := time.Now()
	isTCP := (w.RemoteAddr() != nil && w.RemoteAddr().Network() == "tcp")
	c := policyUDPClient
	if isTCP {
		c = policyTCPClient
	}
	resp, _, err := c.Exchange(r, upstream)
	if err == nil && resp != nil && resp.Truncated && !isTCP {
		resp, _, err = policyTCPClient.Exchange(r, upstream)
	}
	durMs := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil || resp == nil {
		fail := new(dns.Msg)
		fail.SetRcode(r, dns.RcodeServerFailure)
		fail.RecursionAvailable = r.RecursionDesired
		fail.Compress = true
		_ = w.WriteMsg(fail)
		RecordFlowAndSLO("", "error", upstream, "SERVFAIL", durMs)
		return
	}

	// CNAME Cloaking inspection on upstream answer
	if cloakedTarget, blocked := InspectUpstreamCNAMEs(resp, clientIP); blocked {
		slog.Debug("CNAME cloaking blocked", "target", cloakedTarget, "client", clientIP)
		blockedMsg := buildBlockedReply(r, "")
		if snap != nil {
			blockedMsg = buildBlockedReply(r, snap.blockPageIP)
		}
		blockedMsg.Compress = true
		_ = w.WriteMsg(blockedMsg)
		RecordFlowAndSLO("", "cname_block", upstream, "NOERROR", durMs)
		return
	}

	resp.Compress = true
	_ = w.WriteMsg(resp)
	RecordFlowAndSLO("", "forward", upstream, dns.RcodeToString[resp.Rcode], durMs)
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func extractECSClientIP(r *dns.Msg) string {
	if r == nil {
		return ""
	}
	opt := r.IsEdns0()
	if opt == nil {
		return ""
	}
	for _, o := range opt.Option {
		if subnet, ok := o.(*dns.EDNS0_SUBNET); ok && subnet.Address != nil {
			return subnet.Address.String()
		}
	}
	return ""
}
