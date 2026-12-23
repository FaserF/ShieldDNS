package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

// UpdateInstructions describes notify-only update guidance for the active deployment.
type UpdateInstructions struct {
	Success      bool   `json:"success"`
	Mode         string `json:"mode"` // ha_addon | docker | binary
	Instructions string `json:"instructions"`
	ReleaseURL   string `json:"release_url"`
	Message      string `json:"message"`
}

func checkVersionsNow() VersionInfo {
	versionLock.RLock()
	lastCheck := latestVersions.LastCheck
	shieldV := latestVersions.ShieldDNS
	versionLock.RUnlock()

	if time.Since(lastCheck) > 15*time.Minute || shieldV == "" {
		updateVersions(true)
	}

	versionLock.RLock()
	defer versionLock.RUnlock()
	return latestVersions
}

func createAutoBackup() error {
	slog.Info("Creating pre-update backup...")
	backupBytes, err := GenerateBackupZIP(true)
	if err != nil {
		return fmt.Errorf("failed to generate backup ZIP: %w", err)
	}
	backupFile := filepath.Join(DataDir, "backup_before_update.zip")
	if err := os.WriteFile(backupFile, backupBytes, 0600); err != nil {
		return fmt.Errorf("failed to write backup file: %w", err)
	}
	slog.Info("Backup created successfully before update", "path", backupFile)
	return nil
}

func detectDeploymentMode() string {
	if os.Getenv("SUPERVISOR_TOKEN") != "" {
		return "ha_addon"
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	return "binary"
}

func buildUpdateInstructions() UpdateInstructions {
	versionLock.RLock()
	relURL := latestVersions.ReleaseURL
	versionLock.RUnlock()
	if relURL == "" {
		relURL = "https://github.com/FaserF/ShieldDNS/releases/latest"
	}
	mode := detectDeploymentMode()
	switch mode {
	case "ha_addon":
		return UpdateInstructions{
			Success:      true,
			Mode:         mode,
			Instructions: "Open Home Assistant Settings → Add-ons → ShieldDNS and click Update.",
			ReleaseURL:   relURL,
			Message:      "Updates for Home Assistant add-on installations are managed by the Supervisor.",
		}
	case "docker":
		return UpdateInstructions{
			Success:      true,
			Mode:         mode,
			Instructions: "docker compose pull && docker compose up -d",
			ReleaseURL:   relURL,
			Message:      "Docker installations are notify-only. Run the compose command on your host to upgrade.",
		}
	default:
		return UpdateInstructions{
			Success:      true,
			Mode:         mode,
			Instructions: "Download the latest release container image or update from source.",
			ReleaseURL:   relURL,
			Message:      "ShieldDNS updates are notify-only in this deployment.",
		}
	}
}
