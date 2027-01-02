package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"

	"io"
	"log/slog"
	"net"
	"net/http"
	"os"

	"strings"
)

func handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 55<<20)
	err := r.ParseMultipartForm(50 << 20) // Allow up to 50MB for ZIP backups
	if err != nil {
		http.Error(w, "Failed to parse form", http.StatusBadRequest)
		return
	}

	file, _, err := r.FormFile("config")
	if err != nil {
		http.Error(w, "Restore file field 'config' required", http.StatusBadRequest)
		return
	}
	defer file.Close()

	const maxUploadBytes = 50 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(file, maxUploadBytes+1))
	if err != nil {
		http.Error(w, "Failed to read file", http.StatusInternalServerError)
		return
	}
	if int64(len(data)) > maxUploadBytes {
		http.Error(w, "Backup file exceeds 50MB limit", http.StatusRequestEntityTooLarge)
		return
	}

	action := r.FormValue("action")
	password := r.FormValue("password")

	encrypted := IsBackupEncrypted(data)
	var rawZipBytes []byte

	if encrypted {
		if password == "" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"encrypted": true,
				"error":     "password_required",
			})
			return
		}
		rawZipBytes, err = DecryptBackup(data, password)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"encrypted": true,
				"error":     "invalid_password",
			})
			return
		}
	} else {
		rawZipBytes = data
	}

	isJson := len(rawZipBytes) > 0 && rawZipBytes[0] == '{'

	if action == "" {
		if isJson {
			action = "apply"
		} else {
			action = "preview"
		}
	}

	var backupCfg *Config
	hasData := false
	var blocklistData []byte
	var allowlistData []byte
	var dbFileInZip *zip.File

	if isJson {
		var c Config
		if err := json.Unmarshal(rawZipBytes, &c); err != nil {
			http.Error(w, "Invalid JSON format: "+err.Error(), http.StatusBadRequest)
			return
		}
		backupCfg = &c
	} else {
		if len(rawZipBytes) < 4 || string(rawZipBytes[:4]) != "PK\x03\x04" {
			http.Error(w, "Invalid backup format: Must be ZIP or JSON", http.StatusBadRequest)
			return
		}

		zr, err := zip.NewReader(bytes.NewReader(rawZipBytes), int64(len(rawZipBytes)))
		if err != nil {
			http.Error(w, "Corrupt ZIP file", http.StatusBadRequest)
			return
		}

		for _, f := range zr.File {
			// Security: Prevent path traversal
			if strings.Contains(f.Name, "..") || strings.HasPrefix(f.Name, "/") {
				continue
			}

			// Security: Prevention of ZIP bomb/Resource exhaustion
			// Skip files larger than 100MB
			if f.UncompressedSize64 > 100*1024*1024 {
				slog.Warn("Restore: Skipping oversized file in ZIP", "name", f.Name, "size", f.UncompressedSize64)
				continue
			}

			if f.Name == "config.json" {
				rc, err := f.Open()
				if err == nil {
					lr := io.LimitReader(rc, 2*1024*1024) // 2MB limit for config
					content, _ := io.ReadAll(lr)
					rc.Close()
					var c Config
					if err := json.Unmarshal(content, &c); err == nil {
						backupCfg = &c
					}
				}
			} else if f.Name == "shielddns.db" {
				hasData = true
				dbFileInZip = f
			} else if f.Name == "shielddns.hosts" {
				rc, err := f.Open()
				if err == nil {
					const maxHostsBytes = 100 * 1024 * 1024
					content, readErr := io.ReadAll(io.LimitReader(rc, maxHostsBytes+1))
					rc.Close()
					if readErr == nil && int64(len(content)) <= maxHostsBytes {
						blocklistData = content
					} else if int64(len(content)) > maxHostsBytes {
						http.Error(w, "Restore rejected: shielddns.hosts exceeds 100MB limit", http.StatusRequestEntityTooLarge)
						return
					}
				}
			} else if f.Name == "allow.hosts" {
				rc, err := f.Open()
				if err == nil {
					const maxHostsBytes = 100 * 1024 * 1024
					content, readErr := io.ReadAll(io.LimitReader(rc, maxHostsBytes+1))
					rc.Close()
					if readErr == nil && int64(len(content)) <= maxHostsBytes {
						allowlistData = content
					} else if int64(len(content)) > maxHostsBytes {
						http.Error(w, "Restore rejected: allow.hosts exceeds 100MB limit", http.StatusRequestEntityTooLarge)
						return
					}
				}
			}
		}
	}

	if backupCfg == nil {
		http.Error(w, "Backup missing config.json", http.StatusBadRequest)
		return
	}

	if action == "preview" {
		currentBytes, _ := json.Marshal(config)
		var currentMap map[string]interface{}
		json.Unmarshal(currentBytes, &currentMap)

		backupBytes, _ := json.Marshal(backupCfg)
		var backupMap map[string]interface{}
		json.Unmarshal(backupBytes, &backupMap)

		type ValueCompare struct {
			Current  interface{} `json:"current"`
			Backup   interface{} `json:"backup"`
			Category string      `json:"category"`
			Changed  bool        `json:"changed"`
		}

		previewData := make(map[string]ValueCompare)

		for k, cat := range configKeyCategories {
			curVal := currentMap[k]
			bakVal := backupMap[k]

			if cat == "auth" {
				if k == "admin_password_hashed" {
					curVal = "********"
					if bakVal != nil && bakVal != "" {
						bakVal = "********"
					} else {
						bakVal = ""
					}
				} else if k == "api_keys" || k == "totp_configs" || k == "webauthn_credentials" {
					curVal = getLenOrDesc(curVal)
					bakVal = getLenOrDesc(bakVal)
				}
			}

			changed := !jsonEquals(curVal, bakVal)

			previewData[k] = ValueCompare{
				Current:  curVal,
				Backup:   bakVal,
				Category: cat,
				Changed:  changed,
			}
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"encrypted": false,
			"has_data":  hasData,
			"preview":   previewData,
		})
		return
	}

	if action == "apply" {
		var selectedCategories []string
		selCatsRaw := r.FormValue("selected_categories")
		if selCatsRaw != "" {
			json.Unmarshal([]byte(selCatsRaw), &selectedCategories)
		} else {
			selectedCategories = []string{"dns", "filtering", "lists", "clients", "abuse", "system", "auth"}
		}

		restoreData := false
		for _, cat := range selectedCategories {
			if cat == "data" {
				restoreData = true
				break
			}
		}

		configLock.Lock()
		applyBackupConfig(&config, backupCfg, selectedCategories)
		if err := saveConfigNoLock(); err != nil {
			slog.Error("Failed to save config in backup restore", "error", err)
			http.Error(w, "Failed to save configuration", http.StatusInternalServerError)
			configLock.Unlock()
			return
		}
		configLock.Unlock()

		for _, cat := range selectedCategories {
			if cat == "lists" {
				if len(blocklistData) > 0 {
					atomicWriteFile(BlocklistPath, blocklistData)
				}
				if len(allowlistData) > 0 {
					atomicWriteFile(AllowlistPath, allowlistData)
				}
			}
		}

		if restoreData && dbFileInZip != nil {
			closeDB()
			tmpDB, err := os.CreateTemp("", "shielddns-restore-db-*.db")
			if err == nil {
				rc, err := dbFileInZip.Open()
				if err == nil {
					lr := io.LimitReader(rc, 100*1024*1024) // 100MB limit for DB
					io.Copy(tmpDB, lr)
					rc.Close()
				}
				tmpDB.Close()

				// Move the temp DB into place
				if err := os.Rename(tmpDB.Name(), DBPath); err != nil {
					// Fallback to atomicWrite if rename fails
					data, _ := os.ReadFile(tmpDB.Name())
					atomicWriteFile(DBPath, data)
				}
				os.Remove(tmpDB.Name())
			}
			initDB()
		}

		updateCorefile()
		go updateBlocklist(nil, true)

		ip := r.Header.Get("X-Real-IP")
		if ip == "" {
			ip, _, _ = net.SplitHostPort(r.RemoteAddr)
		}
		slog.Info("Selective System Restore Completed", "ip", ip, "categories", selectedCategories)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{"status": "success"})
		return
	}

	http.Error(w, "Invalid action", http.StatusBadRequest)
}
