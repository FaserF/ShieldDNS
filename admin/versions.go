package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/FaserF/repo-template/go/updatecheck"
)

// VersionInfo represents cached component versions, update availability, and aggregated changelog.
type VersionInfo struct {
	Current         string    `json:"current"`
	Latest          string    `json:"latest"`
	ShieldDNS       string    `json:"shielddns"`
	CoreDNS         string    `json:"coredns"`
	Alpine          string    `json:"alpine"`
	UpdateAvailable bool      `json:"update_available"`
	LastCheck       time.Time `json:"last_check"`
	Source          string    `json:"source"`
	Stale           bool      `json:"stale"`
	Channel         string    `json:"channel"`
	ReleaseURL      string    `json:"release_url,omitempty"`
	Changelog       string    `json:"changelog,omitempty"`
	NextAllowedAt   int64     `json:"next_allowed_at,omitempty"`
}

var (
	latestVersions VersionInfo
	versionLock    sync.RWMutex
	coreDNSVersion string
	coreDNSLock    sync.RWMutex
	alpineVersion  string
	alpineLock     sync.RWMutex

	updateCheckerMu sync.Mutex
	updateChecker   *updatecheck.Checker
)

func getUpdateChecker() *updatecheck.Checker {
	updateCheckerMu.Lock()
	defer updateCheckerMu.Unlock()
	if updateChecker != nil {
		return updateChecker
	}
	cachePath := filepath.Join(DataDir, "update-cache.json")
	updateChecker = updatecheck.NewChecker(updatecheck.NewCacheStore(cachePath), "ShieldDNS", Version)
	return updateChecker
}

func getCoreDNSVersion() string {
	coreDNSLock.RLock()
	if coreDNSVersion != "" {
		defer coreDNSLock.RUnlock()
		return coreDNSVersion
	}
	coreDNSLock.RUnlock()

	coreDNSLock.Lock()
	defer coreDNSLock.Unlock()
	if coreDNSVersion != "" {
		return coreDNSVersion
	}

	out, err := exec.Command("coredns", "-version").CombinedOutput()
	if err != nil {
		out, err = exec.Command("/usr/bin/coredns", "-version").CombinedOutput()
	}
	if err != nil {
		slog.Debug("Could not execute coredns -version, using fallback", "error", err)
		coreDNSVersion = "v1.14.3"
		return coreDNSVersion
	}

	s := strings.TrimSpace(string(out))
	for _, f := range strings.Fields(s) {
		fClean := strings.Trim(f, ",()")
		fLower := strings.ToLower(fClean)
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
	if coreDNSVersion == "" {
		coreDNSVersion = s
	}
	coreDNSVersion = strings.ToLower(strings.TrimRight(strings.Split(strings.Split(coreDNSVersion, " ")[0], "-")[0], ",()"))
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
	ver := "3.23"
	if b, err := os.ReadFile("/etc/alpine-release"); err == nil {
		ver = strings.TrimSpace(string(b))
	}
	alpineVersion = ver
	return alpineVersion
}

func getLatestVersions() VersionInfo {
	configLock.RLock()
	isReplica := config.ClusterRole == "replica"
	configLock.RUnlock()

	versionLock.RLock()
	cur := latestVersions
	versionLock.RUnlock()

	// Replicas display the primary's synced VersionInfo instead of querying GitHub.
	if !isReplica && (time.Since(cur.LastCheck) > 24*time.Hour || cur.ShieldDNS == "") {
		go updateVersions(false)
	}
	return cur
}

func buildAggregatedChangelog(between []updatecheck.ReleaseInfo) string {
	if len(between) == 0 {
		return ""
	}
	var b strings.Builder
	for i, rel := range between {
		if i > 0 {
			b.WriteString("\n\n---\n\n")
		}
		b.WriteString("## ")
		b.WriteString(rel.TagName)
		if len(rel.PublishedAt) >= 10 {
			b.WriteString(" (")
			b.WriteString(rel.PublishedAt[:10])
			b.WriteString(")")
		}
		b.WriteString("\n\n")
		body := strings.TrimSpace(rel.Body)
		if body == "" && rel.HTMLURL != "" {
			body = "[View release notes](" + rel.HTMLURL + ")"
		}
		b.WriteString(body)
	}
	return b.String()
}

func mapUpdateChannel(ch string) updatecheck.Channel {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case "beta":
		return updatecheck.ChannelBeta
	case "dev":
		return updatecheck.ChannelDev
	default:
		return updatecheck.ChannelStable
	}
}

func updateVersions(force bool) {
	configLock.RLock()
	channelRaw := config.UpdateChannel
	isReplica := config.ClusterRole == "replica"
	configLock.RUnlock()

	if isReplica {
		slog.Debug("Skipping GitHub update check on cluster replica (uses primary VersionInfo)")
		return
	}

	versionLock.Lock()
	latestVersions.LastCheck = time.Now()
	versionLock.Unlock()

	if testMode {
		slog.Info("Mocking updateVersions in testMode")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	checker := getUpdateChecker()
	channel := mapUpdateChannel(channelRaw)

	var wg sync.WaitGroup
	wg.Add(3)

	var (
		shieldRes updatecheck.CheckResult
		coreRes   updatecheck.CheckResult
		alpineVer string
	)

	go func() {
		defer wg.Done()
		shieldRes = checker.Check(ctx, "FaserF/ShieldDNS", Version, channel, force, "")
	}()
	go func() {
		defer wg.Done()
		coreRes = checker.Check(ctx, "coredns/coredns", getCoreDNSVersion(), updatecheck.ChannelStable, force, "")
	}()
	go func() {
		defer wg.Done()
		alpineVer = fetchAlpineLatest()
	}()

	wg.Wait()

	versionLock.Lock()
	defer versionLock.Unlock()
	latestVersions.Current = Version
	latestVersions.Channel = string(channel)
	latestVersions.Source = shieldRes.Source
	latestVersions.Stale = shieldRes.Stale
	latestVersions.NextAllowedAt = shieldRes.NextAllowedAt
	latestVersions.LastCheck = time.Now()

	if shieldRes.Target != nil {
		latestVersions.ShieldDNS = shieldRes.Target.TagName
		latestVersions.Latest = shieldRes.Target.TagName
		latestVersions.UpdateAvailable = updatecheck.IsNewer(shieldRes.Target.TagName, Version, shieldRes.Target.PublishedAt, "")
		latestVersions.ReleaseURL = shieldRes.Target.HTMLURL
		latestVersions.Changelog = buildAggregatedChangelog(shieldRes.Between)
	} else if shieldRes.Status == "up_to_date" {
		latestVersions.ShieldDNS = Version
		latestVersions.Latest = Version
		latestVersions.UpdateAvailable = false
		latestVersions.Changelog = ""
	}
	if coreRes.Target != nil {
		latestVersions.CoreDNS = coreRes.Target.TagName
	} else if latestVersions.CoreDNS == "" {
		latestVersions.CoreDNS = getCoreDNSVersion()
	}
	if alpineVer != "" {
		latestVersions.Alpine = alpineVer
	}

	slog.Debug("Update check complete",
		"ShieldDNS", latestVersions.ShieldDNS,
		"UpdateAvailable", latestVersions.UpdateAvailable,
		"Source", latestVersions.Source,
		"Stale", latestVersions.Stale,
		"CoreDNS", latestVersions.CoreDNS,
		"Alpine", latestVersions.Alpine)
}

func fetchAlpineLatest() string {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slog.Debug("Alpine latest-releases returned non-200 status", "status", resp.StatusCode)
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "version:") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				return parts[1]
			}
		}
	}
	return ""
}
