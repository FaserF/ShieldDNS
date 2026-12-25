package main

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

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
	if dir := filepath.Dir(targetPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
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
		localOfficialRel := resolveOfficialListRelPath(list.URL)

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
			if localOfficialRel != "" {
				if file, modTime, fErr := openOfficialListFallback(localOfficialRel); fErr == nil {
					defer file.Close()
					list.RemoteUpdatedAt = modTime
					slog.Warn("Using bundled official list after remote fetch failure", "name", list.Name, "error", err)
					reader = file
				} else {
					slog.Warn("Could not fetch remote list", "name", list.Name, "url", list.URL, "error", err)
					return
				}
			} else {
				slog.Warn("Could not fetch remote list", "name", list.Name, "url", list.URL, "error", err)
				return
			}
		} else {
			list.RemoteUpdatedAt = getRemoteUpdateTime(list.URL, resp.Header)
			reader = resp.Body
			defer resp.Body.Close()
		}
	}

	parseListStream(reader, list, blockMap, allowMap, allowAttr, importantMap, true)
}

