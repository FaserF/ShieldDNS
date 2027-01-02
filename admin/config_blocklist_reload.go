package main

import (
	"context"

	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"time"
)

func applyCurrentRules(attribution map[string][]string, allowAttr map[string][]string, allowSet map[string]struct{}, importantSet map[string]struct{}, customAllowedSet map[string]struct{}, mappings map[string]string, blockIP string, restartCore bool) {
	if importantSet == nil {
		importantSet = make(map[string]struct{})
	}
	if customAllowedSet == nil {
		customAllowedSet = make(map[string]struct{})
	}

	// Defense-in-depth: Never allow trusted infrastructure domains to remain in blocked attribution
	for ad := range attribution {
		if isTrustedInfrastructureDomain(ad) {
			delete(attribution, ad)
		}
	}

	// Remove allowlisted domains (and their subdomains) from attribution in O(N) time
	for ad := range attribution {
		if _, isImp := importantSet[ad]; isImp {
			if _, inCustom := customAllowedSet[ad]; !inCustom {
				continue
			}
		}

		if _, ok := allowSet[ad]; ok {
			delete(attribution, ad)
			continue
		}

		isWWW := strings.HasPrefix(ad, "www.")
		rest := ad
		firstStep := true
		for {
			dot := strings.IndexByte(rest, '.')
			if dot < 0 || dot+1 >= len(rest) {
				break
			}
			parentDomain := rest[dot+1:]
			if _, inCustom := customAllowedSet[parentDomain]; inCustom {
				delete(attribution, ad)
				break
			}
			if _, inCustomWild := customAllowedSet["*."+parentDomain]; inCustomWild {
				delete(attribution, ad)
				break
			}
			if firstStep && isWWW {
				if _, inAllow := allowSet[parentDomain]; inAllow {
					delete(attribution, ad)
					break
				}
			}
			firstStep = false
			rest = parentDomain
		}
	}

	for allowed := range allowSet {
		rest := strings.TrimPrefix(allowed, "*.")
		for {
			dot := strings.IndexByte(rest, '.')
			if dot < 0 || dot+1 >= len(rest) {
				break
			}
			parent := rest[dot+1:]
			parentWildcard := "*." + parent
			if _, isImp := importantSet[parentWildcard]; isImp {
				if _, inCustom := customAllowedSet[allowed]; !inCustom {
					rest = parent
					continue
				}
			}
			delete(attribution, parentWildcard)
			rest = parent
		}
	}

	attribution["shielddns-maleware.test"] = []string{"ShieldDNS Built-in Test Domain"}

	blockAttributionLock.Lock()
	blockAttribution = attribution
	slog.Info("Blocklist attribution updated", "total_blocked_domains", len(blockAttribution))
	blockAttributionLock.Unlock()

	importantAttributionLock.Lock()
	importantAttribution = importantSet
	importantAttributionLock.Unlock()

	allowAttributionLock.Lock()
	allowAttribution = allowAttr
	allowAttributionLock.Unlock()

	if blockIP == "" {
		blockIP = "0.0.0.0"
	}
	isIPv4 := false
	if parsed := net.ParseIP(blockIP); parsed != nil && parsed.To4() != nil {
		isIPv4 = true
	}

	os.MkdirAll(filepath.Dir(CombinedHostsPath), 0755)
	if err := writeCombinedHostsStreaming(CombinedHostsPath, mappings, attribution, blockIP, isIPv4); err != nil {
		slog.Error("Failed to stream CombinedHostsPath", "error", err)
	}
	if BlocklistPath != "" && BlocklistPath != CombinedHostsPath {
		if err := symlinkOrCopyAtomic(CombinedHostsPath, BlocklistPath); err != nil {
			slog.Error("Failed to link CombinedHostsPath to BlocklistPath", "error", err)
		}
	}

	if AllowlistPath != "" {
		if err := writeAllowlistStreaming(AllowlistPath, allowSet); err != nil {
			slog.Error("Failed to stream AllowlistPath", "error", err)
		}
	}

	writeMappingsFile(mappings)

	slog.Info("Rules updated", "host_file", CombinedHostsPath, "count", len(attribution))
	if restartCore {
		restartCoreDNS()
	}

	debug.FreeOSMemory()
}

func reloadRulesFast() {
	configLock.RLock()
	cfg := config.Clone()
	configLock.RUnlock()

	reloadRulesFastNoLock(cfg)
}

func reloadRulesFastNoLock(cfg *Config) {
	if cfg == nil {
		return
	}
	smartEngine := cfg.SmartBlockEngineEnabled && os.Getenv("DISABLE_POLICY_PROXY") != "true"

	blockAttributionLock.RLock()
	if blockAttribution == nil || (smartEngine && len(blockAttribution) == 0 && activeBlockEngine.Load() != nil) {
		blockAttributionLock.RUnlock()
		if smartEngine && activeBlockEngine.Load() != nil {
			go func(c *Config) {
				if !runBlocklistUpdate(c, true, true) {
					updateBlocklist(c, true)
				}
			}(cfg)
		} else {
			go updateBlocklist(cfg, true)
		}
		return
	}

	suspendedListNames := make(map[string]struct{})
	for _, l := range cfg.Lists {
		if l.EmergencySuspended {
			suspendedListNames[l.Name] = struct{}{}
		}
	}

	newAttribution := make(map[string][]string)
	for d, lists := range blockAttribution {
		var filtered []string
		for _, l := range lists {
			if _, isSuspended := suspendedListNames[l]; isSuspended {
				continue
			}
			if l != "Custom Blocklist" && l != "ShieldDNS Built-in Test Domain" && !strings.HasPrefix(l, "Blocked Service: ") {
				filtered = append(filtered, l)
			}
		}
		if len(filtered) > 0 {
			newAttribution[d] = filtered
		}
	}
	blockAttributionLock.RUnlock()

	allowDomains := make(map[string]struct{})
	newAllowAttribution := make(map[string][]string)
	customAllowedSet := make(map[string]struct{})

	for _, d := range cfg.CustomBlocked {
		newAttribution[d] = append(newAttribution[d], "Custom Blocklist")
		if !smartEngine && !strings.HasPrefix(d, "*.") {
			wildcard := "*." + d
			newAttribution[wildcard] = append(newAttribution[wildcard], "Custom Blocklist")
		}
	}
	for _, d := range cfg.CustomAllowed {
		allowDomains[d] = struct{}{}
		customAllowedSet[d] = struct{}{}
		newAllowAttribution[d] = append(newAllowAttribution[d], "Custom Allowlist")
		if !strings.HasPrefix(d, "*.") {
			allowDomains["*."+d] = struct{}{}
			customAllowedSet["*."+d] = struct{}{}
			newAllowAttribution["*."+d] = append(newAllowAttribution["*."+d], "Custom Allowlist")
		}
	}

	for domain, attr := range GetBlockedServiceDomains(cfg) {
		newAttribution[domain] = append(newAttribution[domain], attr)
	}

	importantAttributionLock.RLock()
	importantCopy := make(map[string]struct{}, len(importantAttribution))
	for k := range importantAttribution {
		importantCopy[k] = struct{}{}
	}
	importantAttributionLock.RUnlock()

	effectiveMappings := GetSafeSearchMappings(cfg)
	for k, v := range cfg.CustomMappings {
		effectiveMappings[k] = v
	}

	if smartEngine {
		newAttribution["shielddns-maleware.test"] = []string{"ShieldDNS Built-in Test Domain"}
		eng := BuildBlockEngineFromAttribution(newAttribution, newAllowAttribution, allowDomains, importantCopy, customAllowedSet, cfg.AutoCompressBlocklists)
		activeBlockEngine.Store(eng)
		blockAttributionLock.Lock()
		blockAttribution = make(map[string][]string)
		blockAttributionLock.Unlock()
		var hostsMappings map[string]string
		if !cfg.PolicyProxyFastMappings {
			hostsMappings = effectiveMappings
		}
		_ = writeCombinedHostsStreaming(CombinedHostsPath, hostsMappings, nil, cfg.BlockPageIP, true)
		_ = symlinkOrCopyAtomic(CombinedHostsPath, BlocklistPath)
		writeMappingsFile(effectiveMappings)
		restartCoreDNS()
		debug.FreeOSMemory()
		return
	}

	activeBlockEngine.Store(nil)
	applyCurrentRules(newAttribution, newAllowAttribution, allowDomains, importantCopy, customAllowedSet, effectiveMappings, cfg.BlockPageIP, true)
}

func startBackgroundUpdater(ctx context.Context) {
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			updateBlocklist(nil, true)
		}
	}
}
