package main

import (
	"encoding/json"
	"fmt"

	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func ensureOfficialLists() {
	// Auto-migrate broken/outdated upstream URLs from previous versions
	urlMigrations := map[string]string{
		"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/pro.txt":      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
		"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/light.txt":    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt",
		"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/multi.txt":    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
		"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/pro.plus.txt": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt",
		"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/ultimate.txt": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt",
	}

	for i := range config.Lists {
		if newURL, ok := urlMigrations[config.Lists[i].URL]; ok {
			slog.Info("Migrated outdated list URL", "name", config.Lists[i].Name, "old_url", config.Lists[i].URL, "new_url", newURL)
			config.Lists[i].URL = newURL
		}
	}
	for i := range config.Allowlists {
		if newURL, ok := urlMigrations[config.Allowlists[i].URL]; ok {
			slog.Info("Migrated outdated allowlist URL", "name", config.Allowlists[i].Name, "old_url", config.Allowlists[i].URL, "new_url", newURL)
			config.Allowlists[i].URL = newURL
		}
	}

	hasOfficialBlock := false
	for _, l := range config.Lists {
		if strings.Contains(l.URL, "FaserF/ShieldDNS") {
			hasOfficialBlock = true
			break
		}
	}
	if !hasOfficialBlock {
		config.Lists = append([]List{{
			Name:    "ShieldDNS Official Blocklist",
			URL:     "https://raw.githubusercontent.com/FaserF/ShieldDNS/main/official/blocklists/default.txt",
			Enabled: true,
		}}, config.Lists...)
	}

	hasOfficialWhite := false
	for _, l := range config.Allowlists {
		if strings.Contains(l.URL, "FaserF/ShieldDNS") {
			hasOfficialWhite = true
			break
		}
	}
	if !hasOfficialWhite {
		config.Allowlists = append([]List{{
			Name:    "ShieldDNS Official Allowlist",
			URL:     "https://raw.githubusercontent.com/FaserF/ShieldDNS/main/official/allowlists/default.txt",
			Enabled: true,
		}}, config.Allowlists...)
	}
	setAtomicAdminDomain(config.AdminDomain)
}

func saveConfig() error {
	configLock.Lock()
	defer configLock.Unlock()
	return saveConfigNoLock()
}

func saveConfigNoLock() error {
	// CRITICAL SAFETY CHECK: Never save an empty or masked password/API keys if setup is done.
	// This prevents the "json:-" regression from corrupting the config on disk.
	if config.SetupDone {
		if config.AdminPasswordHashed == "" || config.AdminPasswordHashed == "********" {
			return fmt.Errorf("attempted to save config with invalid password hash")
		}
		for _, k := range config.APIKeys {
			if k.TokenHash == "********" {
				return fmt.Errorf("attempted to save config with masked API key hashes")
			}
		}
		if config.MFAEnabled && len(config.TOTPConfigs) == 0 && len(config.WebAuthnCredentials) == 0 {
			return fmt.Errorf("attempted to save config with MFA enabled but NO methods registered")
		}
	}

	debugModeEnabled.Store(config.DebugMode)
	setAtomicAdminDomain(config.AdminDomain)
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	os.MkdirAll(filepath.Dir(ConfigPath), 0755)
	if err := atomicWriteFile(ConfigPath, data); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	slog.Debug("Config saved", "path", ConfigPath)
	return nil
}

// RetrofitBlockedClientsInfo ensures all blocked clients have metadata including country codes.
// Returns true if any changes were made to the config.
func RetrofitBlockedClientsInfo() bool {
	if config.BlockedClientsInfo == nil {
		config.BlockedClientsInfo = make(map[string]BlockedClientInfo)
	}

	changed := false
	// Retrofit any clients in BlockedClients that don't have info or have missing/pending country codes
	for _, ip := range config.BlockedClients {
		entry, ok := config.BlockedClientsInfo[ip]
		if !ok {
			cc := GetCountryCodeCached(ip)
			config.BlockedClientsInfo[ip] = BlockedClientInfo{
				Reason:      "manual",
				BlockedAt:   time.Now(),
				Auto:        false,
				CountryCode: cc,
			}
			changed = true
		} else if entry.CountryCode == "" || entry.CountryCode == "-" {
			// Initialize or upgrade missing/pending country code
			cc := GetCountryCodeCached(ip)
			if cc != "" && cc != entry.CountryCode {
				entry.CountryCode = cc
				config.BlockedClientsInfo[ip] = entry
				changed = true
			}
		}
	}
	return changed
}

func atomicWriteFile(filename string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(filename), ".shielddns-tmp-*")
	if err != nil {
		return err
	}
	tmpFile := f.Name()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		_ = os.Remove(tmpFile)
		return err
	}

	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmpFile)
		return err
	}

	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmpFile)
		return err
	}

	if err := f.Close(); err != nil {
		_ = os.Remove(tmpFile)
		return err
	}

	// On Windows, rename fails if the target file already exists.
	// Retry loop for Windows file locking issues.
	var errRename error
	for i := 0; i < 5; i++ {
		errRename = os.Rename(tmpFile, filename)
		if errRename == nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Fallback: overwrite in place without deleting the existing file first
	if errWrite := os.WriteFile(filename, data, 0o600); errWrite != nil {
		_ = os.Remove(tmpFile)
		return errRename
	}
	_ = os.Remove(tmpFile)
	return nil
}

func isPrivateOrTailnetIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	// Check CGNAT / Tailscale range 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}
