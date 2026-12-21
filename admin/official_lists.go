package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

const officialListURLMarker = "raw.githubusercontent.com/FaserF/ShieldDNS/"

var officialListRelPaths = map[string]string{
	"allowlists/default.txt":           "allowlists/default.txt",
	"blocklists/default.txt":           "blocklists/default.txt",
	"blocklists/anti-adblock.txt":      "blocklists/anti-adblock.txt",
	"blocklists/search-ads-hybrid.txt": "blocklists/search-ads-hybrid.txt",
}

// resolveOfficialListRelPath maps a raw GitHub URL for an official ShieldDNS
// list to its allow-listed relative path under official/, or returns "".
func resolveOfficialListRelPath(rawURL string) string {
	if !strings.Contains(rawURL, officialListURLMarker) {
		return ""
	}
	parts := strings.Split(rawURL, "/official/")
	if len(parts) != 2 {
		return ""
	}
	rel := strings.TrimSpace(parts[1])
	if strings.Contains(rel, "..") || strings.Contains(rel, "\\") {
		return ""
	}
	if safe, ok := officialListRelPaths[rel]; ok {
		return safe
	}
	return ""
}

// openOfficialListFallback opens a bundled official ShieldDNS list file from
// well-known container/repo locations and returns its file handle and modTime.
func openOfficialListFallback(relPath string) (*os.File, time.Time, error) {
	if strings.Contains(relPath, "..") || strings.Contains(relPath, "\\") {
		return nil, time.Time{}, os.ErrNotExist
	}
	safeRel, ok := officialListRelPaths[relPath]
	if !ok {
		return nil, time.Time{}, os.ErrNotExist
	}
	for _, base := range []string{"official", "/official", "/app/official"} {
		f, err := os.Open(filepath.Join(base, safeRel))
		if err == nil {
			modTime := time.Now()
			if info, sErr := f.Stat(); sErr == nil {
				modTime = info.ModTime()
			}
			return f, modTime, nil
		}
	}
	return nil, time.Time{}, os.ErrNotExist
}
