package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var listCacheDir = filepath.Join(DataDir, "list_cache")

func getListCacheDir() string {
	if listCacheDir != "" && strings.HasPrefix(listCacheDir, DataDir) {
		return listCacheDir
	}
	return filepath.Join(DataDir, "list_cache")
}

type cachedListMeta struct {
	URL             string    `json:"url"`
	ETag            string    `json:"etag,omitempty"`
	LastModified    string    `json:"last_modified,omitempty"`
	ContentSHA256   string    `json:"content_sha256"`
	RemoteUpdatedAt time.Time `json:"remote_updated_at"`
	FetchedAt       time.Time `json:"fetched_at"`
}

func listCacheKey(rawURL string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawURL)))
	return hex.EncodeToString(sum[:12])
}

func readCachedListMeta(key string) (*cachedListMeta, bool) {
	metaPath := filepath.Join(getListCacheDir(), key+".meta.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, false
	}
	var meta cachedListMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, false
	}
	gzPath := filepath.Join(getListCacheDir(), key+".gz")
	if _, err := os.Stat(gzPath); err != nil {
		return nil, false
	}
	return &meta, true
}

func openCachedListReader(key string) (io.ReadCloser, error) {
	gzPath := filepath.Join(getListCacheDir(), key+".gz")
	f, err := os.Open(gzPath)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &gzipReadCloser{Reader: gz, gz: gz, f: f}, nil
}

type gzipReadCloser struct {
	io.Reader
	gz *gzip.Reader
	f  *os.File
}

func (g *gzipReadCloser) Close() error {
	err1 := g.gz.Close()
	err2 := g.f.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

func writeListCacheAtomic(key string, rawBytes []byte, meta cachedListMeta) error {
	dir := getListCacheDir()
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	gzTmp := filepath.Join(dir, key+".gz.tmp")
	gzFinal := filepath.Join(dir, key+".gz")
	f, err := os.OpenFile(gzTmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	gw := gzip.NewWriter(f)
	if _, err := gw.Write(rawBytes); err != nil {
		gw.Close()
		f.Close()
		os.Remove(gzTmp)
		return err
	}
	if err := gw.Close(); err != nil {
		f.Close()
		os.Remove(gzTmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(gzTmp)
		return err
	}
	if err := os.Rename(gzTmp, gzFinal); err != nil {
		os.Remove(gzTmp)
		return err
	}

	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(dir, key+".meta.json"), metaBytes)
}

type fetchedListContent struct {
	Index           int
	URL             string
	Name            string
	IsAllowlist     bool
	Reader          io.ReadCloser
	CachePath       string
	LocalFile       string
	ContentSHA256   string
	RemoteUpdatedAt time.Time
	CacheStatus     string
	DuplicateOf     string
	Err             error
}

func openFetchedListReader(res *fetchedListContent) (io.ReadCloser, error) {
	if res == nil {
		return nil, fmt.Errorf("nil fetched list result")
	}
	if res.Reader != nil {
		r := res.Reader
		res.Reader = nil
		return r, nil
	}
	if res.CachePath != "" {
		f, err := os.Open(res.CachePath)
		if err != nil {
			return nil, err
		}
		gz, err := gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		return &gzipReadCloser{Reader: gz, gz: gz, f: f}, nil
	}
	if res.LocalFile != "" {
		return os.Open(res.LocalFile)
	}
	return nil, fmt.Errorf("no content source available for list %s", res.Name)
}

func fetchListContent(list *List, isAllowlist bool, useCache bool, cacheOnly bool) (*fetchedListContent, error) {
	res := &fetchedListContent{
		URL:         list.URL,
		Name:        list.Name,
		IsAllowlist: isAllowlist,
	}

	if strings.HasPrefix(list.URL, "file://") {
		path := strings.TrimPrefix(list.URL, "file://")
		absDataDir, _ := filepath.Abs(DataDir)
		absPath, _ := filepath.Abs(path)
		if !strings.HasPrefix(absPath, absDataDir) {
			return nil, fmt.Errorf("access denied: local list file must be within DataDir")
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		res.Reader = file
		res.LocalFile = path
		res.CacheStatus = "local"
		return res, nil
	}

	// Identify bundled official ShieldDNS list path for offline/error fallback (remote-first keeps nodes in sync).
	localOfficialRel := resolveOfficialListRelPath(list.URL)
	tryLocalOfficial := func() bool {
		if localOfficialRel == "" {
			return false
		}
		file, modTime, err := openOfficialListFallback(localOfficialRel)
		if err != nil {
			return false
		}
		res.RemoteUpdatedAt = modTime
		res.Reader = file
		res.CacheStatus = "local_fallback"
		return true
	}

	if !testMode && !isValidListURL(list.URL) {
		return nil, fmt.Errorf("invalid or forbidden list URL: %s", list.URL)
	}

	key := listCacheKey(list.URL)
	extraHeaders := map[string]string{"Accept": "text/plain, */*"}
	var meta *cachedListMeta
	var hasMeta bool
	if useCache {
		meta, hasMeta = readCachedListMeta(key)
		if cacheOnly {
			if hasMeta {
				if rdr, cErr := openCachedListReader(key); cErr == nil {
					res.Reader = rdr
					res.CachePath = filepath.Join(getListCacheDir(), key+".gz")
					res.ContentSHA256 = meta.ContentSHA256
					res.RemoteUpdatedAt = meta.RemoteUpdatedAt
					res.CacheStatus = "cache_boot"
					return res, nil
				}
			}
			if tryLocalOfficial() {
				return res, nil
			}
			return nil, fmt.Errorf("no cached copy for %s", list.Name)
		}
		if hasMeta {
			if meta.ETag != "" {
				extraHeaders["If-None-Match"] = meta.ETag
			}
			if meta.LastModified != "" {
				extraHeaders["If-Modified-Since"] = meta.LastModified
			}
		}
	} else if cacheOnly {
		return nil, fmt.Errorf("cache disabled")
	}

	ua := fmt.Sprintf("ShieldDNS/%s (https://github.com/FaserF/ShieldDNS)", FullVersion)
	resp, err := fetchBlocklistURL(list.URL, ua, extraHeaders, 60)
	if err != nil {
		if hasMeta {
			if rdr, cErr := openCachedListReader(key); cErr == nil {
				slog.Warn("Using cached list after network fetch failure", "name", list.Name, "error", err)
				res.Reader = rdr
				res.CachePath = filepath.Join(getListCacheDir(), key+".txt.gz")
				res.ContentSHA256 = meta.ContentSHA256
				res.RemoteUpdatedAt = meta.RemoteUpdatedAt
				res.CacheStatus = "cached_fallback"
				return res, nil
			}
		}
		if tryLocalOfficial() {
			slog.Warn("Using bundled official list after network fetch failure", "name", list.Name, "error", err)
			return res, nil
		}
		return nil, err
	}

	if resp.StatusCode == http.StatusNotModified && hasMeta {
		resp.Body.Close()
		rdr, cErr := openCachedListReader(key)
		if cErr == nil {
			res.Reader = rdr
			res.CachePath = filepath.Join(getListCacheDir(), key+".txt.gz")
			res.ContentSHA256 = meta.ContentSHA256
			res.RemoteUpdatedAt = meta.RemoteUpdatedAt
			res.CacheStatus = "304_not_modified"
			return res, nil
		}
	}

	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if hasMeta {
			if rdr, cErr := openCachedListReader(key); cErr == nil {
				slog.Warn("Using cached list after HTTP error", "name", list.Name, "status", resp.StatusCode)
				res.Reader = rdr
				res.CachePath = filepath.Join(getListCacheDir(), key+".txt.gz")
				res.ContentSHA256 = meta.ContentSHA256
				res.RemoteUpdatedAt = meta.RemoteUpdatedAt
				res.CacheStatus = "cached_fallback"
				return res, nil
			}
		}
		if tryLocalOfficial() {
			slog.Warn("Using bundled official list after HTTP error", "name", list.Name, "status", resp.StatusCode)
			return res, nil
		}
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	remoteUpd := getRemoteUpdateTime(list.URL, resp.Header)
	res.RemoteUpdatedAt = remoteUpd

	if !useCache {
		res.Reader = resp.Body
		res.CacheStatus = "fetched"
		return res, nil
	}

	defer resp.Body.Close()
	rawBytes, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024*1024))
	if err != nil {
		if hasMeta {
			if rdr, cErr := openCachedListReader(key); cErr == nil {
				res.Reader = rdr
				res.CachePath = filepath.Join(getListCacheDir(), key+".txt.gz")
				res.ContentSHA256 = meta.ContentSHA256
				res.RemoteUpdatedAt = meta.RemoteUpdatedAt
				res.CacheStatus = "cached_fallback"
				return res, nil
			}
		}
		if tryLocalOfficial() {
			slog.Warn("Using bundled official list after network fetch failure", "name", list.Name, "error", err)
			return res, nil
		}
		return nil, err
	}

	sum := sha256.Sum256(rawBytes)
	shaHex := hex.EncodeToString(sum[:])
	newMeta := cachedListMeta{
		URL:             list.URL,
		ETag:            resp.Header.Get("ETag"),
		LastModified:    resp.Header.Get("Last-Modified"),
		ContentSHA256:   shaHex,
		RemoteUpdatedAt: remoteUpd,
		FetchedAt:       time.Now().UTC(),
	}
	if err := writeListCacheAtomic(key, rawBytes, newMeta); err != nil {
		slog.Debug("Failed to persist list cache", "name", list.Name, "error", err)
	}

	res.ContentSHA256 = shaHex
	res.CacheStatus = "fetched"
	res.Reader = io.NopCloser(bytes.NewReader(rawBytes))
	return res, nil
}

// fetchListsParallel downloads/validates enabled lists concurrently with bounded workers.
func fetchListsParallel(lists []List, isAllowlist bool, concurrency int, useCache bool, cacheOnly bool) []*fetchedListContent {
	if concurrency <= 0 {
		concurrency = 6
	}
	if concurrency > 32 {
		concurrency = 32
	}

	results := make([]*fetchedListContent, len(lists))
	type job struct {
		idx  int
		list List
	}
	jobs := make(chan job, len(lists))
	for i := range lists {
		if !lists[i].Enabled || (!isAllowlist && lists[i].EmergencySuspended) {
			continue
		}
		jobs <- job{idx: i, list: lists[i]}
	}
	close(jobs)

	var wg sync.WaitGroup
	workers := concurrency
	if len(lists) < workers {
		workers = len(lists)
	}
	if workers < 1 {
		workers = 1
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				l := j.list
				fc, err := fetchListContent(&l, isAllowlist, useCache, cacheOnly)
				if err != nil {
					slog.Warn("Could not fetch list", "name", l.Name, "url", l.URL, "error", err)
					results[j.idx] = &fetchedListContent{
						Index:       j.idx,
						URL:         l.URL,
						Name:        l.Name,
						IsAllowlist: isAllowlist,
						Err:         err,
					}
					continue
				}
				fc.Index = j.idx
				results[j.idx] = fc
			}
		}()
	}
	wg.Wait()
	return results
}
