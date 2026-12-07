package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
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

func writeMappingsFile(mappings map[string]string) {
	if MappingsPath == "" {
		return
	}
	var mappingsBuilder strings.Builder
	for domain, ip := range mappings {
		mappingsBuilder.WriteString(ip)
		mappingsBuilder.WriteByte(' ')
		mappingsBuilder.WriteString(domain)
		mappingsBuilder.WriteByte('\n')
	}
	_ = os.WriteFile(MappingsPath, []byte(mappingsBuilder.String()), 0644)
}

func writeCombinedHostsStreaming(targetPath string, mappings map[string]string, attribution map[string][]string, blockIP string, isIPv4 bool) error {
	tmpFile, err := os.CreateTemp(filepath.Dir(targetPath), ".shielddns_hosts_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	bw := bufio.NewWriterSize(tmpFile, 64*1024)

	_, _ = bw.WriteString("# ShieldDNS Combined Hosts File\n# Generated at ")
	_, _ = bw.WriteString(time.Now().Format(time.RFC3339))
	_, _ = bw.WriteString("\n\n# RFC 6761 Loopback Entries\n127.0.0.1 localhost\n::1 localhost\n\n# Custom Mappings\n")

	for domain, ip := range mappings {
		_, _ = bw.WriteString(ip)
		_ = bw.WriteByte(' ')
		_, _ = bw.WriteString(domain)
		_ = bw.WriteByte('\n')
	}

	_, _ = bw.WriteString("\n# Blocked Domains\n")
	for domain := range attribution {
		_, _ = bw.WriteString(blockIP)
		_ = bw.WriteByte(' ')
		_, _ = bw.WriteString(domain)
		_ = bw.WriteByte('\n')
		if isIPv4 {
			_, _ = bw.WriteString(":: ")
			_, _ = bw.WriteString(domain)
			_ = bw.WriteByte('\n')
		}
	}

	if err := bw.Flush(); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(tmpPath, 0644)
	return os.Rename(tmpPath, targetPath)
}

func writeAllowlistStreaming(targetPath string, allowSet map[string]struct{}) error {
	os.MkdirAll(filepath.Dir(targetPath), 0755)
	tmpFile, err := os.CreateTemp(filepath.Dir(targetPath), ".shielddns_allow_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	bw := bufio.NewWriterSize(tmpFile, 32*1024)
	for domain := range allowSet {
		_, _ = bw.WriteString("127.0.0.1 ")
		_, _ = bw.WriteString(domain)
		_ = bw.WriteByte('\n')
	}
	if err := bw.Flush(); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(tmpPath, 0644)
	return os.Rename(tmpPath, targetPath)
}

func symlinkOrCopyAtomic(src, dst string) error {
	if dst == "" || dst == src {
		return nil
	}
	os.MkdirAll(filepath.Dir(dst), 0755)
	target := src
	if filepath.Dir(src) == filepath.Dir(dst) {
		target = filepath.Base(src)
	}
	tmpLink := dst + ".symlink.tmp"
	_ = os.Remove(tmpLink)
	if err := os.Symlink(target, tmpLink); err == nil {
		if err := os.Rename(tmpLink, dst); err == nil {
			return nil
		}
		_ = os.Remove(tmpLink)
	}
	return copyFileAtomic(src, dst)
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	os.MkdirAll(filepath.Dir(dst), 0755)
	tmpFile, err := os.CreateTemp(filepath.Dir(dst), ".shielddns_copy_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	if _, err := io.Copy(tmpFile, in); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(tmpPath, 0644)
	return os.Rename(tmpPath, dst)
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

func processList(list *List, blockMap map[string][]string, allowMap map[string]struct{}, allowAttr map[string][]string, importantMap map[string]struct{}) {
	var reader io.Reader

	if strings.HasPrefix(list.URL, "file://") {
		path := strings.TrimPrefix(list.URL, "file://")
		absDataDir, _ := filepath.Abs(DataDir)
		absPath, _ := filepath.Abs(path)
		if !strings.HasPrefix(absPath, absDataDir) {
			slog.Warn("Access denied: local list file must be within DataDir", "name", list.Name, "path", path)
			return
		}
		file, err := os.Open(path)
		if err != nil {
			slog.Warn("Could not open local list file", "name", list.Name, "path", path, "error", err)
			return
		}
		defer file.Close()
		reader = file
	} else {
		useLocal := false
		var file *os.File
		var err error
		if strings.Contains(list.URL, "raw.githubusercontent.com/FaserF/ShieldDNS/") {
			parts := strings.Split(list.URL, "/official/")
			if len(parts) == 2 {
				switch parts[1] {
				case "allowlists/default.txt", "blocklists/default.txt", "blocklists/anti-adblock.txt", "blocklists/search-ads-hybrid.txt":
					file, err = openLocalOfficialFile(parts[1])
					if err == nil {
						useLocal = true
					}
				}
			}
		}

		if useLocal && err == nil {
			defer file.Close()
			list.RemoteUpdatedAt = time.Now()
			if info, err := file.Stat(); err == nil {
				list.RemoteUpdatedAt = info.ModTime()
			}
			reader = file
		} else {
			if !testMode && !isValidListURL(list.URL) {
				if strings.HasPrefix(strings.ToLower(list.URL), "http://") {
					slog.Warn("Blocklist URL rejected: only HTTPS is allowed, plain HTTP is insecure – skipping list", "name", list.Name, "url", list.URL)
				} else {
					slog.Warn("Blocklist URL rejected: not a safe remote URL", "name", list.Name, "url", list.URL)
				}
				return
			}
			ua := fmt.Sprintf("ShieldDNS/%s (https://github.com/FaserF/ShieldDNS)", FullVersion)
			resp, err := fetchBlocklistURL(list.URL, ua, map[string]string{"Accept": "text/plain, */*"}, 60)
			if err != nil {
				slog.Warn("Could not fetch remote list", "name", list.Name, "url", list.URL, "error", err)
				return
			}
			list.RemoteUpdatedAt = getRemoteUpdateTime(list.URL, resp.Header)
			reader = resp.Body
			defer resp.Body.Close()
		}
	}

	parseListStream(reader, list, blockMap, allowMap, allowAttr, importantMap, true)
}

func parseListStream(reader io.Reader, list *List, blockMap map[string][]string, allowMap map[string]struct{}, allowAttr map[string][]string, importantMap map[string]struct{}, expandWildcards bool) {
	listIsAllowlist := blockMap == nil
	scanner := bufio.NewScanner(reader)
	const maxCapacity = 1024 * 1024
	buf := make([]byte, maxCapacity)
	scanner.Buffer(buf, maxCapacity)

	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}

		if strings.Contains(line, "##") || strings.Contains(line, "#@#") ||
			strings.Contains(line, "#?#") || strings.Contains(line, "#$#") ||
			strings.Contains(line, "#@$#") || strings.Contains(line, "#%#") ||
			strings.Contains(line, "#@%#") || strings.Contains(line, "$$") {
			continue
		}

		isAllowlist := listIsAllowlist
		if strings.HasPrefix(line, "@@") {
			isAllowlist = true
			line = line[2:]
		}

		if parsedRule := ParseAdblockRule(line); parsedRule != nil && parsedRule.Domain != "" {
			if isAllowlist {
				parsedRule.IsAllowlist = true
			}
			hasBadFilter := false
			for _, m := range parsedRule.Modifiers {
				if m == "badfilter" {
					hasBadFilter = true
					break
				}
			}
			if !hasBadFilter {
				if added := addDomain(parsedRule.Domain, parsedRule.IsAllowlist, list.Name, expandWildcards, blockMap, allowMap, allowAttr); added {
					count++
					if parsedRule.IsImportant && !parsedRule.IsAllowlist && importantMap != nil {
						importantMap[parsedRule.Domain] = struct{}{}
						if expandWildcards && !strings.HasPrefix(parsedRule.Domain, "*.") {
							importantMap["*."+parsedRule.Domain] = struct{}{}
						}
					}
				}
				continue
			}
		}

		if strings.HasPrefix(line, "0.0.0.0 ") || strings.HasPrefix(line, "127.0.0.1 ") || strings.HasPrefix(line, "::1 ") || strings.HasPrefix(line, ":: ") {
			parts := strings.Fields(line)
			for i := 1; i < len(parts); i++ {
				d := NormalizeDomain(parts[i])
				if d != "" {
					if added := addDomain(d, isAllowlist, list.Name, expandWildcards, blockMap, allowMap, allowAttr); added {
						count++
					}
				}
			}
			continue
		}

		if strings.HasPrefix(line, "address=/") {
			parts := strings.Split(line, "/")
			if len(parts) >= 3 {
				d := NormalizeDomain(parts[1])
				if d != "" {
					if added := addDomain(d, isAllowlist, list.Name, expandWildcards, blockMap, allowMap, allowAttr); added {
						count++
					}
				}
			}
			continue
		}

		if idx := strings.Index(line, "#"); idx != -1 {
			if idx > 0 && (line[idx-1] == ' ' || line[idx-1] == '\t') {
				line = strings.TrimSpace(line[:idx])
			} else {
				continue
			}
		}
		if idx := strings.Index(line, "!"); idx != -1 {
			if idx > 0 && (line[idx-1] == ' ' || line[idx-1] == '\t') {
				line = strings.TrimSpace(line[:idx])
			} else {
				continue
			}
		}
		if line == "" || strings.ContainsAny(line, "/?=&:$*") {
			continue
		}
		parts := strings.Fields(line)
		for _, p := range parts {
			subParts := strings.Split(p, ",")
			for _, sub := range subParts {
				d := NormalizeDomain(sub)
				if d != "" {
					if added := addDomain(d, isAllowlist, list.Name, expandWildcards, blockMap, allowMap, allowAttr); added {
						count++
					}
				}
			}
		}
	}

	list.Entries = count
	list.UpdatedAt = time.Now()
	slog.Info("List processed", "name", list.Name, "entries", count, "url", list.URL)

	if err := scanner.Err(); err != nil {
		slog.Error("Error reading lines for list", "name", list.Name, "error", err)
	}
}

func addDomain(domain string, isAllowlist bool, listName string, isWildcard bool, blockMap map[string][]string, allowSet map[string]struct{}, allowAttr map[string][]string) bool {
	domains := []string{domain}
	if isWildcard && !strings.HasPrefix(domain, "*.") {
		domains = append(domains, "*."+domain)
	}

	addedAny := false
	for _, d := range domains {
		if isAllowlist {
			if allowSet != nil {
				if _, exists := allowSet[d]; !exists {
					allowSet[d] = struct{}{}
					addedAny = true
				}
				if allowAttr != nil {
					allowAttr[d] = append(allowAttr[d], listName)
				}
			}
		} else if blockMap != nil {
			alreadyPresent := false
			for _, name := range blockMap[d] {
				if name == listName {
					alreadyPresent = true
					break
				}
			}
			if !alreadyPresent {
				blockMap[d] = append(blockMap[d], listName)
				addedAny = true
			}
		}
	}
	return addedAny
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
