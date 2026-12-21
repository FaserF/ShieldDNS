package main

import (
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"
)

func getActivePeerOffloadAddr() string {
	peerOffloadMu.RLock()
	defer peerOffloadMu.RUnlock()
	return activePeerOffloadAddr
}

func setPrimaryPeerStatus(shedding bool, dnsTarget string) {
	peerOffloadMu.Lock()
	primarySheddingActive = shedding
	if dnsTarget != "" {
		primaryDNSTarget = dnsTarget
	}
	peerOffloadMu.Unlock()
}

// resolvePeerDNSTarget extracts a host:53 target from a URL or host[:port] string.
func resolvePeerDNSTarget(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return net.JoinHostPort(u.Hostname(), "53")
		}
		return ""
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return raw
	}
	return net.JoinHostPort(raw, "53")
}

// selectPeerOffloadCandidate returns a healthy, non-shedding peer DNS target when the local node
// is in emergency RAM shedding, preventing forwarding loops by never offloading to a shedding peer.
func selectPeerOffloadCandidate(cfg *Config, primShedding bool, primDNS string) string {
	if cfg == nil || !cfg.ClusterPeerOffloadEnabled {
		return ""
	}
	hasSuspended := cfg.EmergencySheddingActive
	if !hasSuspended {
		for _, l := range cfg.Lists {
			if l.EmergencySuspended {
				hasSuspended = true
				break
			}
		}
	}
	if !hasSuspended {
		return ""
	}
	if cfg.ClusterRole == "replica" {
		if primShedding {
			return ""
		}
		if cfg.ClusterPeerDNSTarget != "" {
			return resolvePeerDNSTarget(cfg.ClusterPeerDNSTarget)
		}
		if primDNS != "" {
			return resolvePeerDNSTarget(primDNS)
		}
		return resolvePeerDNSTarget(cfg.ClusterPrimaryURL)
	}
	if cfg.ClusterRole == "primary" {
		if cfg.ClusterPeerDNSTarget != "" {
			return resolvePeerDNSTarget(cfg.ClusterPeerDNSTarget)
		}
		now := time.Now().UTC()
		for _, rep := range cfg.ClusterReplicas {
			if rep.EmergencyShedding {
				continue
			}
			if !rep.LastSeen.IsZero() && now.Sub(rep.LastSeen) > 15*time.Minute {
				continue
			}
			if rep.DNSTarget != "" {
				return resolvePeerDNSTarget(rep.DNSTarget)
			}
			if t := resolvePeerDNSTarget(rep.URL); t != "" {
				return t
			}
		}
	}
	return ""
}

// evaluatePeerOffload checks whether this node should offload DNS queries to a healthy cluster peer
// and updates CoreDNS Corefile if the active offload target changes.
func evaluatePeerOffload() {
	configLock.RLock()
	cfg := config.Clone()
	configLock.RUnlock()

	peerOffloadMu.RLock()
	primShed := primarySheddingActive
	primDNS := primaryDNSTarget
	peerOffloadMu.RUnlock()

	candidate := selectPeerOffloadCandidate(cfg, primShed, primDNS)
	resolvedTarget := ""

	peerOffloadMu.RLock()
	hadPrev := activePeerOffloadAddr != ""
	peerOffloadMu.RUnlock()

	if candidate != "" && !testMode {
		host, port, err := net.SplitHostPort(candidate)
		if err == nil {
			conn, dialErr := net.DialTimeout("tcp", candidate, 2*time.Second)
			if dialErr == nil {
				_ = conn.Close()
				ip := resolveHost(host)
				resolvedTarget = net.JoinHostPort(ip, port)
			} else if hadPrev {
				// Only log when transitioning from reachable to unreachable to prevent log spam every 15s
				slog.Warn("Cluster peer DNS target unreachable for offload; falling back to normal upstreams",
					"target", candidate, "error", dialErr)
			}
		}
	} else if candidate != "" && testMode {
		resolvedTarget = candidate
	}

	peerOffloadMu.Lock()
	prev := activePeerOffloadAddr
	activePeerOffloadAddr = resolvedTarget
	peerOffloadMu.Unlock()

	if prev != resolvedTarget {
		if resolvedTarget != "" {
			slog.Info("Cluster peer offload activated: Forwarding unblocked DNS queries to healthy peer while local node is in emergency RAM shedding",
				"peer", resolvedTarget, "role", cfg.ClusterRole)
		} else if prev != "" {
			slog.Info("Cluster peer offload deactivated; resuming normal upstreams", "previous_peer", prev)
		}
		if !testMode {
			updateCorefile()
		}
	}
}
