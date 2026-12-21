package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

var blocklistUpdateLock sync.Mutex

// hydrateBlockEngineFromCache loads cached blocklists into BlockEngine immediately at boot.
func hydrateBlockEngineFromCache(cfg *Config) bool {
	if cfg == nil {
		configLock.RLock()
		cfg = config.Clone()
		configLock.RUnlock()
	}
	if !cfg.SmartBlockEngineEnabled || !cfg.ListCacheEnabled || os.Getenv("DISABLE_POLICY_PROXY") == "true" {
		return false
	}
	return runBlocklistUpdate(cfg, false, true)
}

func updateBlocklist(cfg *Config, restartCore bool) {
	runBlocklistUpdate(cfg, restartCore, false)
}

func runBlocklistUpdate(cfg *Config, restartCore bool, cacheOnly bool) bool {
	blocklistUpdateLock.Lock()
	defer blocklistUpdateLock.Unlock()

	if cfg == nil {
		configLock.RLock()
		cfg = config.Clone()
		configLock.RUnlock()
	}

	smartEngine := cfg.SmartBlockEngineEnabled && os.Getenv("DISABLE_POLICY_PROXY") != "true"
	if cacheOnly {
		slog.Info("Hydrating Smart BlockEngine from local list cache")
	} else {
		slog.Info("Updating blocklists", "smart_engine", smartEngine, "cache_enabled", cfg.ListCacheEnabled)
	}

	blocklists := make([]List, len(cfg.Lists))
	copy(blocklists, cfg.Lists)
	allowlists := make([]List, len(cfg.Allowlists))
	copy(allowlists, cfg.Allowlists)

	concurrency := cfg.ListFetchConcurrency
	if concurrency <= 0 {
		concurrency = 6
	}
	useCache := cfg.ListCacheEnabled || cacheOnly

	blockResults := fetchListsParallel(blocklists, false, concurrency, useCache, cacheOnly)
	allowResults := fetchListsParallel(allowlists, true, concurrency, useCache, cacheOnly)

	if cacheOnly {
		anyCached := false
		for _, r := range blockResults {
			if r != nil && r.Err == nil && (r.CachePath != "" || r.LocalFile != "") {
				anyCached = true
				break
			}
		}
		if !anyCached {
			return false
		}
	}

	blockAttributionLock.RLock()
	prevCap := len(blockAttribution)
	blockAttributionLock.RUnlock()

	newBlockAttribution := make(map[string][]string, prevCap)
	newAllowAttribution := make(map[string][]string)
	allowDomains := make(map[string]struct{})
	importantBlocks := make(map[string]struct{})
	customAllowedSet := make(map[string]struct{})

	seenBlockSHA := make(map[string]struct{ name string; entries int })
	for i := range blocklists {
		list := &blocklists[i]
		if !list.Enabled || list.EmergencySuspended {
			if list.EmergencySuspended {
				slog.Info("Skipping blocklist due to emergency RAM shedding", "name", list.Name)
			}
			continue
		}
		res := blockResults[i]
		if res == nil || res.Err != nil {
			var errVal interface{}
			if res != nil {
				errVal = res.Err
			}
			slog.Warn("Skipping blocklist due to fetch error", "name", list.Name, "error", errVal)
			continue
		}
		list.RemoteUpdatedAt = res.RemoteUpdatedAt
		list.CacheStatus = res.CacheStatus
		list.ContentSHA256 = res.ContentSHA256
		list.DuplicateOf = ""

		if res.ContentSHA256 != "" {
			if orig, dup := seenBlockSHA[res.ContentSHA256]; dup {
				list.DuplicateOf = orig.name
				list.CacheStatus = "dedup_sha256"
				list.Entries = orig.entries
				list.UniqueEntries = 0
				list.SubsumedEntries = 0
				list.OverlapPercent = 100
				list.UpdatedAt = time.Now()
				slog.Info("Deduplicated identical blocklist via SHA-256", "name", list.Name, "duplicate_of", orig.name)
				continue
			}
		}

		reader, err := openFetchedListReader(res)
		if err != nil {
			slog.Warn("Could not open fetched blocklist", "name", list.Name, "error", err)
			continue
		}
		slog.Info("Processing blocklist", "name", list.Name, "cache_status", res.CacheStatus)
		parseListStream(reader, list, newBlockAttribution, allowDomains, nil, importantBlocks, !smartEngine)
		_ = reader.Close()

		if res.ContentSHA256 != "" {
			seenBlockSHA[res.ContentSHA256] = struct{ name string; entries int }{name: list.Name, entries: list.Entries}
		}
	}

	seenAllowSHA := make(map[string]struct{ name string; entries int })
	for i := range allowlists {
		list := &allowlists[i]
		if !list.Enabled {
			continue
		}
		res := allowResults[i]
		if res == nil || res.Err != nil {
			var errVal interface{}
			if res != nil {
				errVal = res.Err
			}
			slog.Warn("Skipping allowlist due to fetch error", "name", list.Name, "error", errVal)
			continue
		}
		list.RemoteUpdatedAt = res.RemoteUpdatedAt
		list.CacheStatus = res.CacheStatus
		list.ContentSHA256 = res.ContentSHA256
		list.DuplicateOf = ""

		if res.ContentSHA256 != "" {
			if orig, dup := seenAllowSHA[res.ContentSHA256]; dup {
				list.DuplicateOf = orig.name
				list.CacheStatus = "dedup_sha256"
				list.Entries = orig.entries
				list.UpdatedAt = time.Now()
				continue
			}
		}

		reader, err := openFetchedListReader(res)
		if err != nil {
			slog.Warn("Could not open fetched allowlist", "name", list.Name, "error", err)
			continue
		}
		slog.Info("Processing allowlist", "name", list.Name, "cache_status", res.CacheStatus)
		parseListStream(reader, list, nil, allowDomains, newAllowAttribution, nil, !smartEngine)
		_ = reader.Close()

		if res.ContentSHA256 != "" {
			seenAllowSHA[res.ContentSHA256] = struct{ name string; entries int }{name: list.Name, entries: list.Entries}
		}
	}

	for _, d := range cfg.CustomBlocked {
		newBlockAttribution[d] = append(newBlockAttribution[d], "Custom Blocklist")
		if !smartEngine && !strings.HasPrefix(d, "*.") {
			newBlockAttribution["*."+d] = append(newBlockAttribution["*."+d], "Custom Blocklist")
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
		newBlockAttribution[domain] = append(newBlockAttribution[domain], attr)
	}

	effectiveMappings := GetSafeSearchMappings(cfg)
	for k, v := range cfg.CustomMappings {
		effectiveMappings[k] = v
	}

	if smartEngine {
		newBlockAttribution["shielddns-maleware.test"] = []string{"ShieldDNS Built-in Test Domain"}
		eng := BuildBlockEngineFromAttribution(newBlockAttribution, newAllowAttribution, allowDomains, importantBlocks, customAllowedSet, cfg.AutoCompressBlocklists)
		activeBlockEngine.Store(eng)

		for i := range blocklists {
			if blocklists[i].DuplicateOf != "" {
				continue
			}
			if st, ok := eng.listStats[blocklists[i].Name]; ok {
				blocklists[i].UniqueEntries = st.UniqueEntries
				blocklists[i].SubsumedEntries = st.SubsumedEntries
				blocklists[i].OverlapPercent = st.OverlapPercent
			} else if blocklists[i].Enabled && blocklists[i].Entries > 0 {
				blocklists[i].UniqueEntries = 0
				blocklists[i].SubsumedEntries = 0
				blocklists[i].OverlapPercent = 100
			}
		}

		syncListMetadataToConfig(blocklists, allowlists, !cacheOnly)

		// Release temporary legacy maps so Go returns heap pages promptly (keep non-nil maps)
		blockAttributionLock.Lock()
		blockAttribution = make(map[string][]string)
		blockAttributionLock.Unlock()
		importantAttributionLock.Lock()
		importantAttribution = make(map[string]struct{})
		importantAttributionLock.Unlock()
		allowAttributionLock.Lock()
		allowAttribution = make(map[string][]string)
		allowAttributionLock.Unlock()

		var hostsMappings map[string]string
		if !cfg.PolicyProxyFastMappings {
			hostsMappings = effectiveMappings
		}
		os.MkdirAll(filepath.Dir(CombinedHostsPath), 0755)
		if err := writeCombinedHostsStreaming(CombinedHostsPath, hostsMappings, nil, cfg.BlockPageIP, true); err != nil {
			slog.Error("Failed to stream minimal CombinedHostsPath", "error", err)
		}
		if BlocklistPath != "" && BlocklistPath != CombinedHostsPath {
			if err := symlinkOrCopyAtomic(CombinedHostsPath, BlocklistPath); err != nil {
				slog.Error("Failed to link CombinedHostsPath to BlocklistPath", "error", err)
			}
		}
		if AllowlistPath != "" {
			if err := writeAllowlistStreaming(AllowlistPath, allowDomains); err != nil {
				slog.Error("Failed to stream AllowlistPath", "error", err)
			}
		}
		writeMappingsFile(effectiveMappings)

		slog.Info("Smart BlockEngine updated",
			"compressed_domains", eng.totalBlocked,
			"raw_unique", eng.rawUnique,
			"subsumed", eng.subsumedCount,
			"ram_mb", fmt.Sprintf("%.1f", float64(eng.ramBytes)/(1024*1024)))
		if restartCore {
			restartCoreDNS()
		}
		debug.FreeOSMemory()
		return true
	}

	// Legacy mode (SmartBlockEngineEnabled == false or DISABLE_POLICY_PROXY == true)
	activeBlockEngine.Store(nil)
	syncListMetadataToConfig(blocklists, allowlists, !cacheOnly)
	applyCurrentRules(newBlockAttribution, newAllowAttribution, allowDomains, importantBlocks, customAllowedSet, effectiveMappings, cfg.BlockPageIP, restartCore)
	return true
}

func syncListMetadataToConfig(blocklists, allowlists []List, save bool) {
	configLock.Lock()
	for _, l := range blocklists {
		targetURL := strings.ToLower(strings.TrimSpace(l.URL))
		for j, cl := range config.Lists {
			if strings.ToLower(strings.TrimSpace(cl.URL)) == targetURL {
				config.Lists[j].Entries = l.Entries
				config.Lists[j].UpdatedAt = l.UpdatedAt
				config.Lists[j].RemoteUpdatedAt = l.RemoteUpdatedAt
				config.Lists[j].UniqueEntries = l.UniqueEntries
				config.Lists[j].SubsumedEntries = l.SubsumedEntries
				config.Lists[j].OverlapPercent = l.OverlapPercent
				config.Lists[j].DuplicateOf = l.DuplicateOf
				config.Lists[j].CacheStatus = l.CacheStatus
				config.Lists[j].ContentSHA256 = l.ContentSHA256
				break
			}
		}
	}
	for _, l := range allowlists {
		targetURL := strings.ToLower(strings.TrimSpace(l.URL))
		for j, cl := range config.Allowlists {
			if strings.ToLower(strings.TrimSpace(cl.URL)) == targetURL {
				config.Allowlists[j].Entries = l.Entries
				config.Allowlists[j].UpdatedAt = l.UpdatedAt
				config.Allowlists[j].RemoteUpdatedAt = l.RemoteUpdatedAt
				config.Allowlists[j].DuplicateOf = l.DuplicateOf
				config.Allowlists[j].CacheStatus = l.CacheStatus
				config.Allowlists[j].ContentSHA256 = l.ContentSHA256
				break
			}
		}
	}
	if save {
		if err := saveConfigNoLock(); err != nil {
			slog.Error("Failed to save config after blocklist update", "error", err)
		}
	}
	configLock.Unlock()
}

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
	if blockAttribution == nil {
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
