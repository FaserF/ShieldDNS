package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func isEngBlocked(eng *BlockEngine, domain string) bool {
	blocked, _, _, _ := eng.Check(domain)
	return blocked
}

func TestBlockEngineCompressionAndSubsumption(t *testing.T) {
	attribution := map[string][]string{
		"tracker.com":       {"ListA"},
		"sub.tracker.com":   {"ListA", "ListB"},
		"a.b.tracker.com":   {"ListB"},
		"unique-ad.example": {"ListB"},
	}
	eng := BuildBlockEngineFromAttribution(attribution, nil, nil, nil, nil, true)
	if eng == nil {
		t.Fatal("expected non-nil BlockEngine")
	}
	if eng.totalBlocked != 3 {
		t.Fatalf("expected 3 compressed domains (tracker.com + unique-ad.example + built-in test domain), got %d", eng.totalBlocked)
	}
	if eng.subsumedCount != 2 {
		t.Fatalf("expected 2 subsumed subdomains, got %d", eng.subsumedCount)
	}
	if !isEngBlocked(eng, "sub.tracker.com") || !isEngBlocked(eng, "a.b.tracker.com") {
		t.Fatal("expected subsumed subdomains to remain blocked via parent domain")
	}
	if !isEngBlocked(eng, "unique-ad.example") || isEngBlocked(eng, "clean.example") {
		t.Fatal("unexpected block evaluation for unique-ad.example or clean.example")
	}
	stB, ok := eng.listStats["ListB"]
	if !ok {
		t.Fatal("expected compression stats for ListB")
	}
	if stB.UniqueEntries != 2 || stB.SubsumedEntries != 2 {
		t.Fatalf("unexpected ListB stats: %+v", stB)
	}
}

func TestBlockEngineAllowlistAndImportantPrecedence(t *testing.T) {
	attribution := map[string][]string{
		"allowed.example":        {"ListA"},
		"important-ad.example":   {"ListA"},
		"custom-override.example": {"ListA"},
	}
	allowAttr := map[string][]string{
		"allowed.example":        {"Allow1"},
		"important-ad.example":   {"Allow1"},
		"custom-override.example": {"Custom Allowlist"},
	}
	allowSet := map[string]struct{}{
		"allowed.example":        {},
		"important-ad.example":   {},
		"custom-override.example": {},
	}
	importantSet := map[string]struct{}{
		"important-ad.example":   {},
		"custom-override.example": {},
	}
	customAllowed := map[string]struct{}{
		"custom-override.example": {},
	}

	eng := BuildBlockEngineFromAttribution(attribution, allowAttr, allowSet, importantSet, customAllowed, true)
	if isEngBlocked(eng, "allowed.example") {
		t.Fatal("expected allowlisted domain not to be blocked")
	}
	if !isEngBlocked(eng, "important-ad.example") {
		t.Fatal("expected $important block rule to override normal allowlist")
	}
	if isEngBlocked(eng, "custom-override.example") {
		t.Fatal("expected explicit custom allowlist to override $important block rule")
	}
}

func TestBlockEngineConcurrentReadsAndSwap(t *testing.T) {
	prev := activeBlockEngine.Load()
	defer activeBlockEngine.Store(prev)

	eng1 := BuildBlockEngineFromAttribution(map[string][]string{
		"bad1.example": {"List1"},
	}, nil, nil, nil, nil, true)
	eng2 := BuildBlockEngineFromAttribution(map[string][]string{
		"bad1.example": {"List1"},
		"bad2.example": {"List2"},
	}, nil, nil, nil, nil, true)
	activeBlockEngine.Store(eng1)

	var wg sync.WaitGroup
	var stop atomic.Bool
	for r := 0; r < 6; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_ = EngineIsDomainBlocked("sub.bad1.example")
				_, _, _ = EngineGetBlockAttribution("bad1.example")
				_ = EngineBlockedDomainCount()
			}
		}()
	}
	for i := 0; i < 40; i++ {
		if i%2 == 0 {
			activeBlockEngine.Store(eng2)
		} else {
			activeBlockEngine.Store(eng1)
		}
	}
	stop.Store(true)
	wg.Wait()
}

func TestBlockListCacheRoundTripAnd304(t *testing.T) {
	tmpDir := t.TempDir()
	oldDataDir := DataDir
	oldCacheDir := listCacheDir
	DataDir = tmpDir
	listCacheDir = filepath.Join(tmpDir, "list_cache")
	defer func() {
		DataDir = oldDataDir
		listCacheDir = oldCacheDir
		_ = os.RemoveAll(tmpDir)
	}()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		fmt.Fprintln(w, "0.0.0.0 cached-tracker.example")
	}))
	defer srv.Close()

	l := List{Name: "CacheTest", URL: srv.URL + "/list.txt", Enabled: true}
	fc1, err := fetchListContent(&l, false, true, false)
	if err != nil {
		t.Fatalf("first fetch failed: %v", err)
	}
	if fc1.CacheStatus != "fetched" || fc1.ContentSHA256 == "" {
		t.Fatalf("unexpected first cache status: %+v", fc1)
	}
	if r, err := openFetchedListReader(fc1); err == nil {
		_ = r.Close()
	} else {
		t.Fatalf("openFetchedListReader failed: %v", err)
	}

	fc2, err := fetchListContent(&l, false, true, false)
	if err != nil {
		t.Fatalf("second fetch failed: %v", err)
	}
	if fc2.CacheStatus != "304_not_modified" {
		t.Fatalf("expected 304_not_modified, got %q", fc2.CacheStatus)
	}
	if r, err := openFetchedListReader(fc2); err == nil {
		_ = r.Close()
	}

	fc3, err := fetchListContent(&l, false, true, true)
	if err != nil {
		t.Fatalf("cache-only boot hydration fetch failed: %v", err)
	}
	if fc3.CacheStatus != "cache_boot" {
		t.Fatalf("expected cache_boot, got %q", fc3.CacheStatus)
	}
	if r, err := openFetchedListReader(fc3); err == nil {
		_ = r.Close()
	}
	if hits.Load() != 2 {
		t.Fatalf("expected exactly 2 HTTP requests (cacheOnly must not hit network), got %d", hits.Load())
	}
}

func TestHydrateBlockEngineFromCache_DisabledAndEmpty(t *testing.T) {
	tmpDir := t.TempDir()
	oldDataDir := DataDir
	oldCacheDir := listCacheDir
	DataDir = tmpDir
	listCacheDir = filepath.Join(tmpDir, "list_cache")
	defer func() {
		DataDir = oldDataDir
		listCacheDir = oldCacheDir
	}()

	cfg := &Config{
		SmartBlockEngineEnabled: true,
		ListCacheEnabled:        true,
		Lists: []List{
			{Name: "DisabledList", URL: "https://example.invalid/disabled.txt", Enabled: false},
			{Name: "UncachedList", URL: "https://example.invalid/uncached.txt", Enabled: true},
		},
		Allowlists: []List{
			{Name: "DisabledAllow", URL: "https://example.invalid/allow.txt", Enabled: false},
		},
	}
	if hydrateBlockEngineFromCache(cfg) {
		t.Fatal("expected false when only disabled or uncached lists exist")
	}
}
