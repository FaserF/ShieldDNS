package main

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

// TopologyNode represents a unified network entity merged across ShieldDNS, OpenWrt, and Fritz!Box.
type TopologyNode struct {
	ID         string  `json:"id"`
	Label      string  `json:"label"`
	Type       string  `json:"type"` // wan, gateway, dns, ap, client
	IP         string  `json:"ip"`
	MAC        string  `json:"mac,omitempty"`
	Source     string  `json:"source"`
	Status     string  `json:"status"`
	Connection string  `json:"connection,omitempty"`
	Queries    int     `json:"queries,omitempty"`
	BlockedPct float64 `json:"blocked_pct,omitempty"`
}

// TopologyEdge represents a physical or wireless link between two topology nodes.
type TopologyEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Link string `json:"link"`
}

// UnifiedDeviceInput normalizes device records from any app for priority merging.
type UnifiedDeviceInput struct {
	IP         string
	MAC        string
	Name       string
	Source     string
	Priority   int // 5=UserAlias, 4=ShieldDNS, 3=OpenWrt, 2=FritzBox, 1=rDNS
	Type       string
	Connection string
	Queries    int
	BlockedPct float64
}

// MergeTopologyEntities resolves naming conflicts using strict priority:
// User Alias (5) > ShieldDNS Identity (4) > OpenWrt DHCP/uapi (3) > Fritz!Box Host (2) > rDNS/OUI (1).
func MergeTopologyEntities(inputs []UnifiedDeviceInput) []TopologyNode {
	byKey := map[string]*TopologyNode{}
	prioByKey := map[string]int{}

	for _, in := range inputs {
		key := strings.TrimSpace(in.IP)
		if key == "" {
			key = strings.ToUpper(strings.TrimSpace(in.MAC))
		}
		if key == "" {
			continue
		}

		node, exists := byKey[key]
		if !exists {
			nodeType := in.Type
			if nodeType == "" {
				nodeType = "client"
			}
			byKey[key] = &TopologyNode{
				ID:         "node-" + strings.NewReplacer(".", "-", ":", "-").Replace(key),
				Label:      in.Name,
				Type:       nodeType,
				IP:         in.IP,
				MAC:        strings.ToUpper(in.MAC),
				Source:     in.Source,
				Status:     "online",
				Connection: in.Connection,
				Queries:    in.Queries,
				BlockedPct: in.BlockedPct,
			}
			prioByKey[key] = in.Priority
			continue
		}

		if in.Priority > prioByKey[key] && in.Name != "" {
			node.Label = in.Name
			prioByKey[key] = in.Priority
		}
		if node.MAC == "" && in.MAC != "" {
			node.MAC = strings.ToUpper(in.MAC)
		}
		if node.Connection == "" && in.Connection != "" {
			node.Connection = in.Connection
		}
		if in.Queries > node.Queries {
			node.Queries = in.Queries
			node.BlockedPct = in.BlockedPct
		}
		if !strings.Contains(node.Source, in.Source) {
			node.Source = "merged"
		}
	}

	out := make([]TopologyNode, 0, len(byKey))
	for _, n := range byKey {
		if n.Label == "" {
			n.Label = n.IP
		}
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

func handleAppsStatus(w http.ResponseWriter, r *http.Request) {
	configLock.RLock()
	ow := config.OpenWrt
	fb := config.FritzBox
	ri := config.RefreshIntervals
	owEnabled := (ow.Enabled || config.IntegrationOpenWrt) && strings.TrimSpace(ow.BaseURL) != ""
	fbEnabled := (fb.Enabled || config.IntegrationFritzBox) && strings.TrimSpace(fb.BaseURL) != ""
	configLock.RUnlock()

	if ri.ShieldDNS <= 0 {
		ri.ShieldDNS = 10
	}
	if ri.OpenWrt <= 0 {
		ri.OpenWrt = 15
	}
	if ri.FritzBox <= 0 {
		ri.FritzBox = 15
	}
	if ri.Topology <= 0 {
		ri.Topology = 30
	}

	enabledApps := []string{"shielddns"}
	if owEnabled {
		enabledApps = append(enabledApps, "openwrt")
	}
	if fbEnabled {
		enabledApps = append(enabledApps, "fritzbox")
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled_apps":      enabledApps,
		"show_launcher":     false,
		"refresh_intervals": ri,
		"openwrt": map[string]any{
			"enabled":          owEnabled,
			"base_url":         ow.BaseURL,
			"auth_mode":        ow.AuthMode,
			"username":         ow.Username,
			"save_credentials": ow.SaveCredentials,
			"has_credentials":  ow.EncryptedSecret != "",
			"verify_tls":       ow.VerifyTLS,
		},
		"fritzbox": map[string]any{
			"enabled":          fbEnabled,
			"base_url":         fb.BaseURL,
			"username":         fb.Username,
			"save_credentials": fb.SaveCredentials,
			"has_credentials":  fb.EncryptedSecret != "",
			"verify_tls":       fb.VerifyTLS,
		},
	})
}

func handleUnifiedTopology(w http.ResponseWriter, r *http.Request) {
	var inputs []UnifiedDeviceInput

	configLock.RLock()
	for ip, alias := range config.ClientAliases {
		inputs = append(inputs, UnifiedDeviceInput{
			IP:       ip,
			Name:     alias,
			Source:   "shielddns",
			Priority: 5,
		})
	}
	configLock.RUnlock()

	nodes := MergeTopologyEntities(inputs)
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"nodes":        nodes,
		"edges":        []TopologyEdge{},
	})
}

func handleSaveIntegrations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		OpenWrt *struct {
			Enabled         bool   `json:"enabled"`
			BaseURL         string `json:"base_url"`
			AuthMode        string `json:"auth_mode"`
			Username        string `json:"username"`
			Secret          string `json:"secret"`
			SaveCredentials bool   `json:"save_credentials"`
			VerifyTLS       bool   `json:"verify_tls"`
			ClearSecret     bool   `json:"clear_secret"`
		} `json:"openwrt"`
		FritzBox *struct {
			Enabled         bool   `json:"enabled"`
			BaseURL         string `json:"base_url"`
			Username        string `json:"username"`
			Secret          string `json:"secret"`
			SaveCredentials bool   `json:"save_credentials"`
			VerifyTLS       bool   `json:"verify_tls"`
			ClearSecret     bool   `json:"clear_secret"`
		} `json:"fritzbox"`
		RefreshIntervals *RefreshIntervalsConfig `json:"refresh_intervals"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	configLock.Lock()
	if req.OpenWrt != nil {
		config.OpenWrt.Enabled = req.OpenWrt.Enabled
		config.IntegrationOpenWrt = req.OpenWrt.Enabled
		config.OpenWrt.BaseURL = strings.TrimSpace(req.OpenWrt.BaseURL)
		config.OpenWrt.AuthMode = req.OpenWrt.AuthMode
		config.OpenWrt.Username = req.OpenWrt.Username
		config.OpenWrt.SaveCredentials = req.OpenWrt.SaveCredentials
		config.OpenWrt.VerifyTLS = req.OpenWrt.VerifyTLS
		if req.OpenWrt.ClearSecret || !req.OpenWrt.SaveCredentials {
			config.OpenWrt.EncryptedSecret = ""
		} else if req.OpenWrt.Secret != "" {
			if enc, err := EncryptSecret(req.OpenWrt.Secret); err == nil {
				config.OpenWrt.EncryptedSecret = enc
			}
		}
	}
	if req.FritzBox != nil {
		config.FritzBox.Enabled = req.FritzBox.Enabled
		config.IntegrationFritzBox = req.FritzBox.Enabled
		config.FritzBox.BaseURL = strings.TrimSpace(req.FritzBox.BaseURL)
		config.FritzBox.Username = req.FritzBox.Username
		config.FritzBox.SaveCredentials = req.FritzBox.SaveCredentials
		config.FritzBox.VerifyTLS = req.FritzBox.VerifyTLS
		if req.FritzBox.ClearSecret || !req.FritzBox.SaveCredentials {
			config.FritzBox.EncryptedSecret = ""
		} else if req.FritzBox.Secret != "" {
			if enc, err := EncryptSecret(req.FritzBox.Secret); err == nil {
				config.FritzBox.EncryptedSecret = enc
			}
		}
	}
	if req.RefreshIntervals != nil {
		config.RefreshIntervals = *req.RefreshIntervals
	}
	saveConfig()
	configLock.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"status": "saved"})
}
