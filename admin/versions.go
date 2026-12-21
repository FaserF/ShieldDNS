package main

import (
	"encoding/json"

	"io"
	"log/slog"

	"net/http"
	"os"
	"os/exec"

	"strings"
	"sync"
	"time"
)

type VersionInfo struct {
	ShieldDNS string
	CoreDNS   string
	Alpine    string
	LastCheck time.Time
}

var (
	latestVersions VersionInfo
	versionLock    sync.RWMutex
	coreDNSVersion string
	coreDNSLock    sync.RWMutex
	alpineVersion  string
	alpineLock     sync.RWMutex

	// GitHub API ETag and response cache to avoid consuming rate limits
	githubETags   = make(map[string]string)
	githubCached  = make(map[string]string)
	githubCacheMu sync.RWMutex
)

func getCoreDNSVersion() string {
	coreDNSLock.RLock()
	if coreDNSVersion != "" {
		defer coreDNSLock.RUnlock()
		return coreDNSVersion
	}
	coreDNSLock.RUnlock()

	coreDNSLock.Lock()
	defer coreDNSLock.Unlock()

	// Re-check after lock
	if coreDNSVersion != "" {
		return coreDNSVersion
	}

	// Try to get version from binary (both Stdout and Stderr)
	out, err := exec.Command("coredns", "-version").CombinedOutput()
	if err != nil {
		// Try absolute path as fallback
		out, err = exec.Command("/usr/bin/coredns", "-version").CombinedOutput()
	}

	if err != nil {
		// Fallback to current target version if not found (e.g. in dev environment)
		slog.Debug("Could not execute coredns -version, using fallback", "error", err)
		coreDNSVersion = "v1.14.3"
		return coreDNSVersion
	}

	// Output format is usually: "CoreDNS-1.14.2" or "v1.14.2 ..."
	s := strings.TrimSpace(string(out))
	fields := strings.Fields(s)

	if len(fields) > 0 {
		// Output can be: "CoreDNS-1.14.2", "v1.14.2", "1.14.2", etc.
		for _, f := range fields {
			fClean := strings.Trim(f, ",()")
			fLower := strings.ToLower(fClean)

			// Look for something that looks like a version (starts with v or a digit or coredns)
			// and contains at least one dot (to avoid architecture names like arm64)
			if (strings.HasPrefix(fLower, "v") || strings.HasPrefix(fLower, "coredns-") || (len(fLower) > 0 && fLower[0] >= '0' && fLower[0] <= '9')) &&
				strings.Contains(fLower, ".") {

				v := fClean
				if strings.HasPrefix(fLower, "coredns-") {
					v = v[8:]
				}
				if !strings.HasPrefix(strings.ToLower(v), "v") {
					v = "v" + v
				}
				coreDNSVersion = v
				break
			}
		}
	}

	if coreDNSVersion == "" {
		coreDNSVersion = s
	}

	// Final cleanup (remove any trailing metadata after a space or hyphen if not part of version)
	coreDNSVersion = strings.Split(coreDNSVersion, " ")[0]
	coreDNSVersion = strings.Split(coreDNSVersion, "-")[0]
	coreDNSVersion = strings.TrimRight(coreDNSVersion, ",()")
	coreDNSVersion = strings.ToLower(coreDNSVersion)

	return coreDNSVersion
}

func getOSVersion() string {
	alpineLock.RLock()
	if alpineVersion != "" {
		defer alpineLock.RUnlock()
		return alpineVersion
	}
	alpineLock.RUnlock()

	alpineLock.Lock()
	defer alpineLock.Unlock()

	if alpineVersion != "" {
		return alpineVersion
	}

	// Try to read Alpine version
	ver := "3.23" // Fallback
	if b, err := os.ReadFile("/etc/alpine-release"); err == nil {
		ver = strings.TrimSpace(string(b))
	}
	alpineVersion = ver
	return alpineVersion
}

func getLatestVersions() VersionInfo {
	versionLock.RLock()
	lastCheck := latestVersions.LastCheck
	shieldV := latestVersions.ShieldDNS
	versionLock.RUnlock()

	// If never checked or checked >1h ago, trigger update in background
	if time.Since(lastCheck) > 1*time.Hour || shieldV == "" {
		go updateVersions()
	}

	versionLock.RLock()
	defer versionLock.RUnlock()
	return latestVersions
}

func updateVersions() {
	// Mark as checking immediately to prevent rapid re-entry on failure
	versionLock.Lock()
	latestVersions.LastCheck = time.Now()
	versionLock.Unlock()

	if testMode {
		slog.Info("Mocking updateVersions in testMode")
		return
	}

	slog.Debug("Checking for component updates (GitHub/Alpine)")

	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		configLock.RLock()
		channel := config.UpdateChannel
		configLock.RUnlock()

		v := fetchShieldDNSVersion(channel)
		if v != "" {
			versionLock.Lock()
			latestVersions.ShieldDNS = v
			versionLock.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		v := fetchGitHubLatestTag("coredns/coredns")
		if v != "" {
			versionLock.Lock()
			latestVersions.CoreDNS = v
			versionLock.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		v := fetchAlpineLatest()
		if v != "" {
			versionLock.Lock()
			latestVersions.Alpine = v
			versionLock.Unlock()
		}
	}()

	wg.Wait()

	versionLock.RLock()
	defer versionLock.RUnlock()
	slog.Debug("Update check complete",
		"ShieldDNS", latestVersions.ShieldDNS,
		"CoreDNS", latestVersions.CoreDNS,
		"Alpine", latestVersions.Alpine)
}

func fetchShieldDNSVersion(channel string) string {
	client := &http.Client{Timeout: 5 * time.Second}

	var endpoint string
	if channel == "beta" {
		endpoint = "https://api.github.com/repos/FaserF/ShieldDNS/releases"
	} else if channel == "dev" {
		endpoint = "https://api.github.com/repos/FaserF/ShieldDNS/commits?sha=main"
	} else {
		endpoint = "https://api.github.com/repos/FaserF/ShieldDNS/releases/latest"
	}

	req, err := http.NewRequest("GET", endpoint, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "ShieldDNS-Updater")

	githubCacheMu.RLock()
	etag := githubETags[endpoint]
	cachedVal := githubCached[endpoint]
	githubCacheMu.RUnlock()

	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := client.Do(req)
	if err != nil {
		slog.Debug("Error fetching version info from GitHub", "endpoint", endpoint, "error", err)
		return cachedVal
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		// 304 Not Modified: counts as 0 against rate limits
		return cachedVal
	}

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			slog.Debug("GitHub API access issue (likely rate limit or missing repo)", "endpoint", endpoint, "status", resp.StatusCode)
		} else {
			slog.Warn("Unexpected status from GitHub API", "endpoint", endpoint, "status", resp.StatusCode)
		}
		return cachedVal
	}

	newEtag := resp.Header.Get("ETag")
	var result string

	if channel == "beta" {
		var releases []struct {
			TagName string `json:"tag_name"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&releases); err == nil && len(releases) > 0 {
			result = releases[0].TagName
		}
	} else if channel == "dev" {
		var commits []struct {
			SHA string `json:"sha"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&commits); err == nil && len(commits) > 0 {
			sha := commits[0].SHA
			if len(sha) > 7 {
				sha = sha[:7]
			}
			result = "dev-" + sha
		}
	} else {
		var data struct {
			TagName string `json:"tag_name"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&data); err == nil {
			result = data.TagName
		}
	}

	if result != "" {
		githubCacheMu.Lock()
		githubCached[endpoint] = result
		if newEtag != "" {
			githubETags[endpoint] = newEtag
		}
		githubCacheMu.Unlock()
		return result
	}

	return cachedVal
}

func fetchGitHubLatestTag(repo string) string {
	client := &http.Client{Timeout: 5 * time.Second}
	endpoint := "https://api.github.com/repos/" + repo + "/releases/latest"

	req, err := http.NewRequest("GET", endpoint, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "ShieldDNS-Updater")

	githubCacheMu.RLock()
	etag := githubETags[endpoint]
	cachedVal := githubCached[endpoint]
	githubCacheMu.RUnlock()

	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := client.Do(req)
	if err != nil {
		slog.Debug("Error fetching latest version", "repo", repo, "error", err)
		return cachedVal
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return cachedVal
	}

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			slog.Debug("GitHub API access issue (likely rate limit or missing repo)", "repo", repo, "status", resp.StatusCode)
		} else {
			slog.Warn("Unexpected status from GitHub API", "repo", repo, "status", resp.StatusCode)
		}
		return cachedVal
	}

	newEtag := resp.Header.Get("ETag")
	var data struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return cachedVal
	}

	if data.TagName != "" {
		githubCacheMu.Lock()
		githubCached[endpoint] = data.TagName
		if newEtag != "" {
			githubETags[endpoint] = newEtag
		}
		githubCacheMu.Unlock()
		return data.TagName
	}

	return cachedVal
}

func fetchAlpineLatest() string {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	lr := io.LimitReader(resp.Body, 1*1024*1024)
	b, _ := io.ReadAll(lr)
	content := string(b)

	lines := strings.Split(content, "\n")
	for _, line := range lines {
		if strings.Contains(line, "version:") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				return parts[1]
			}
		}
	}
	return ""
}
