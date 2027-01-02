package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	nativeVPNMu           sync.Mutex
	nativeVPNCmd          *exec.Cmd
	nativeVPNCancel       context.CancelFunc
	nativeVPNRestartTimer *time.Timer
	nativeVPNGeneration   uint64
	nativeVPNActiveIf     string
	nativeVPNLastError    string
	nativeVPNStartedAt    time.Time
	validVPNInterfaceRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,15}$`)
)

var privadoCountryEndpoints = map[string]string{
	"AL": "tia-001.vpn.privado.io",
	"CH": "zrh-001.vpn.privado.io",
	"NL": "ams-001.vpn.privado.io",
	"DE": "fra-001.vpn.privado.io",
	"US": "nyc-001.vpn.privado.io",
	"GB": "lon-001.vpn.privado.io",
}

// GetVPNInterfaceIP returns the first IPv4 address assigned to the specified network interface.
func GetVPNInterfaceIP(ifaceName string) string {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		return ""
	}
	ief, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return ""
	}
	addrs, err := ief.Addrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil && ip.To4() != nil && !ip.IsLoopback() {
			return ip.To4().String()
		}
	}
	return ""
}

// GetEffectiveGeoBindIP resolves the local source IPv4 address to bind to when native VPN or interface/Tailscale mode is configured.
func GetEffectiveGeoBindIP(cfg *Config) string {
	if cfg == nil {
		return ""
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.VPNMode))
	iface := strings.TrimSpace(cfg.VPNInterface)
	switch mode {
	case "native_openvpn":
		if iface == "" {
			iface = "tun_shield"
		}
	case "native_wireguard":
		if iface == "" {
			iface = "wg_shield"
		}
	case "tailscale":
		if iface == "" {
			iface = "tailscale0"
		}
	case "interface":
		if iface == "" {
			iface = "tun0"
		}
	default:
		return ""
	}
	return GetVPNInterfaceIP(iface)
}

// resolveUpstreamTarget resolves targetAddr ("host:port") using external public resolvers
// so the SNI proxy never hairpins onto its own GeoProxyIP via local ShieldDNS CoreDNS.
func resolveUpstreamTarget(targetAddr, geoProxyIP string, timeout time.Duration) string {
	host, port, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return targetAddr
	}
	if net.ParseIP(host) != nil {
		return targetAddr
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	for _, dnsServer := range []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"} {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", dnsServer)
			},
		}
		ips, err := r.LookupIP(ctx, "ip4", host)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			s := ip.String()
			if s != "" && s != geoProxyIP && !ip.IsLoopback() {
				return net.JoinHostPort(s, port)
			}
		}
	}
	return targetAddr
}

func dialViaInterfaceOrDirect(targetAddr, overrideIface string, timeout time.Duration) (net.Conn, error) {
	configLock.RLock()
	cfg := config.Clone()
	configLock.RUnlock()

	resolvedTarget := resolveUpstreamTarget(targetAddr, GetEffectiveGeoProxyIP(cfg), timeout)

	if overrideIface != "" {
		if ip := GetVPNInterfaceIP(overrideIface); ip != "" {
			if parsed := net.ParseIP(ip); parsed != nil {
				d := &net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: parsed}}
				if conn, err := d.Dial("tcp", resolvedTarget); err == nil {
					return conn, nil
				}
			}
		}
	}

	if bindIP := GetEffectiveGeoBindIP(cfg); bindIP != "" {
		if parsed := net.ParseIP(bindIP); parsed != nil {
			dialer := &net.Dialer{
				Timeout:   timeout,
				LocalAddr: &net.TCPAddr{IP: parsed},
			}
			if conn, err := dialer.Dial("tcp", resolvedTarget); err == nil {
				return conn, nil
			}
		}
	}
	return net.DialTimeout("tcp", resolvedTarget, timeout)
}

// syncNativeVPN starts, stops, or restarts the embedded OpenVPN / WireGuard tunnel inside ShieldDNS.
// It uses --route-nopull / Table=off so the host's default routing table is never hijacked.
func syncNativeVPN(cfg *Config) {
	if testMode || cfg == nil {
		return
	}
	nativeVPNMu.Lock()
	defer nativeVPNMu.Unlock()

	stopLocked := func() {
		nativeVPNGeneration++
		if nativeVPNRestartTimer != nil {
			nativeVPNRestartTimer.Stop()
			nativeVPNRestartTimer = nil
		}
		if nativeVPNCancel != nil {
			nativeVPNCancel()
			nativeVPNCancel = nil
		}
		if nativeVPNCmd != nil && nativeVPNCmd.Process != nil {
			_ = nativeVPNCmd.Process.Kill()
			nativeVPNCmd = nil
		}
		switch nativeVPNActiveIf {
		case "wg0":
			_ = exec.Command("wg-quick", "down", filepath.Join(DataDir, "wg0.conf")).Run()
		case "wg1":
			_ = exec.Command("wg-quick", "down", filepath.Join(DataDir, "wg1.conf")).Run()
		case "wg_shield":
			_ = exec.Command("wg-quick", "down", filepath.Join(DataDir, "wg_shield.conf")).Run()
		}
		nativeVPNActiveIf = ""
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.VPNMode))
	if mode != "native_openvpn" && mode != "native_wireguard" {
		stopLocked()
		return
	}

	stopLocked()

	if cfg.ClusterRole == "replica" && strings.TrimSpace(cfg.GeoProxyIP) != "" {
		slog.Debug("Native VPN skipped on cluster replica using remote Geo-Proxy", "mode", mode, "geo_proxy_ip", cfg.GeoProxyIP)
		return
	}

	if mode == "native_openvpn" {
		if _, err := exec.LookPath("openvpn"); err != nil {
			nativeVPNLastError = "openvpn binary not found in PATH"
			if cfg.ClusterRole == "replica" {
				slog.Debug("Native OpenVPN skipped on replica: openvpn executable not found in PATH")
			} else {
				slog.Info("Native OpenVPN skipped: openvpn executable not found in PATH")
			}
			return
		}
		iface := strings.TrimSpace(cfg.VPNInterface)
		if iface == "" {
			iface = "tun_shield"
		}
		if !validVPNInterfaceRe.MatchString(iface) {
			nativeVPNLastError = fmt.Sprintf("invalid VPN interface name: %q", iface)
			slog.Warn("Native OpenVPN rejected invalid interface name", "interface", iface)
			return
		}
		ovpnContent := strings.TrimSpace(cfg.VPNConfigContent)
		if ovpnContent == "" && strings.EqualFold(cfg.VPNProvider, "privado") {
			country := strings.ToUpper(strings.TrimSpace(cfg.VPNDefaultCountry))
			host, ok := privadoCountryEndpoints[country]
			if !ok {
				host = privadoCountryEndpoints["AL"]
			}
			ovpnContent = fmt.Sprintf("client\ndev %s\nproto udp\nremote %s 1194\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\ncipher AES-256-GCM\nauth SHA256\nverb 3\n", iface, host)
		}
		if ovpnContent == "" {
			nativeVPNLastError = "missing OpenVPN configuration (.ovpn)"
			return
		}

		// Ensure route-nopull and custom tun interface so host routing is untouched
		if !strings.Contains(ovpnContent, "route-nopull") {
			ovpnContent += "\nroute-nopull\n"
		}
		ovpnPath := filepath.Join(DataDir, "native_vpn.ovpn")
		args := []string{"--config", ovpnPath, "--dev", iface, "--dev-type", "tun", "--route-nopull"}

		if strings.TrimSpace(cfg.VPNUsername) != "" {
			authPath := filepath.Join(DataDir, "native_vpn.auth")
			authData := fmt.Sprintf("%s\n%s\n", strings.TrimSpace(cfg.VPNUsername), cfg.VPNPassword)
			_ = os.WriteFile(authPath, []byte(authData), 0600)
			args = append(args, "--auth-user-pass", authPath)
		}
		if err := os.WriteFile(ovpnPath, []byte(ovpnContent), 0600); err != nil {
			nativeVPNLastError = err.Error()
			return
		}

		ctx, cancel := context.WithCancel(appCtx)
		cmd := exec.CommandContext(ctx, "openvpn", args...)
		if err := cmd.Start(); err != nil {
			cancel()
			nativeVPNLastError = fmt.Sprintf("openvpn start failed: %v", err)
			slog.Warn("Native OpenVPN failed to start", "error", err)
			return
		}
		nativeVPNCmd = cmd
		nativeVPNCancel = cancel
		nativeVPNActiveIf = iface
		nativeVPNLastError = ""
		nativeVPNStartedAt = time.Now()
		gen := nativeVPNGeneration
		go func(c *exec.Cmd, ifaceName string, cfgCopy *Config, runGen uint64) {
			err := c.Wait()
			if ctx.Err() != nil {
				return
			}
			nativeVPNMu.Lock()
			stillCurrent := nativeVPNGeneration == runGen && nativeVPNCmd == c
			if stillCurrent {
				if err != nil {
					nativeVPNLastError = fmt.Sprintf("openvpn exited: %v", err)
				} else {
					nativeVPNLastError = "openvpn exited unexpectedly"
				}
				nativeVPNCmd = nil
				if nativeVPNRestartTimer != nil {
					nativeVPNRestartTimer.Stop()
				}
				nativeVPNRestartTimer = time.AfterFunc(15*time.Second, func() {
					nativeVPNMu.Lock()
					if nativeVPNGeneration != runGen {
						nativeVPNMu.Unlock()
						return
					}
					nativeVPNRestartTimer = nil
					nativeVPNMu.Unlock()
					if appCtx.Err() == nil {
						syncNativeVPN(cfgCopy)
					}
				})
			}
			nativeVPNMu.Unlock()
			slog.Warn("Native OpenVPN process exited; scheduling restart", "interface", ifaceName, "error", err)
		}(cmd, iface, cfg.Clone(), gen)
		slog.Info("Native OpenVPN started in non-intrusive split-tunnel mode", "interface", iface)
		return
	}

	if mode == "native_wireguard" {
		if _, err := exec.LookPath("wg-quick"); err != nil {
			nativeVPNLastError = "wg-quick binary not found in PATH"
			slog.Info("Native WireGuard skipped: wg-quick executable not found in PATH")
			return
		}
		var safeIface, safeConfFile string
		switch strings.TrimSpace(cfg.VPNInterface) {
		case "wg0":
			safeIface = "wg0"
			safeConfFile = "wg0.conf"
		case "wg1":
			safeIface = "wg1"
			safeConfFile = "wg1.conf"
		default:
			safeIface = "wg_shield"
			safeConfFile = "wg_shield.conf"
		}
		wgContent := strings.TrimSpace(cfg.VPNConfigContent)
		if wgContent == "" {
			nativeVPNLastError = "missing WireGuard configuration (.conf)"
			return
		}
		if !strings.Contains(wgContent, "Table") {
			wgContent = strings.Replace(wgContent, "[Interface]", "[Interface]\nTable = off", 1)
		}
		wgPath := filepath.Join(DataDir, safeConfFile)
		if err := os.WriteFile(wgPath, []byte(wgContent), 0600); err != nil {
			nativeVPNLastError = err.Error()
			return
		}
		if out, err := exec.Command("wg-quick", "up", wgPath).CombinedOutput(); err != nil {
			nativeVPNLastError = fmt.Sprintf("wg-quick failed: %v (%s)", err, strings.TrimSpace(string(out)))
			slog.Warn("Native WireGuard failed to start", "error", nativeVPNLastError)
			return
		}
		nativeVPNActiveIf = safeIface
		nativeVPNLastError = ""
		nativeVPNStartedAt = time.Now()
		slog.Info("Native WireGuard started in split-tunnel mode (Table = off)", "interface", safeIface)
	}
}

func handleVPNStatus(w http.ResponseWriter, r *http.Request) {
	configLock.RLock()
	cfg := config.Clone()
	configLock.RUnlock()

	nativeVPNMu.Lock()
	activeIf := nativeVPNActiveIf
	lastErr := nativeVPNLastError
	startedAt := nativeVPNStartedAt
	nativeVPNMu.Unlock()

	mode := cfg.VPNMode
	if mode == "" {
		mode = "proxy"
	}
	bindIP := GetEffectiveGeoBindIP(cfg)
	if activeIf == "" && cfg.VPNInterface != "" {
		activeIf = cfg.VPNInterface
	}
	tailscaleIP := GetVPNInterfaceIP("tailscale0")

	resp := map[string]interface{}{
		"vpn_mode":         mode,
		"vpn_provider":     cfg.VPNProvider,
		"vpn_country":      cfg.VPNDefaultCountry,
		"vpn_proxy_url":    cfg.VPNProxyURL,
		"vpn_interface":    activeIf,
		"interface_ip":     bindIP,
		"tailscale_ip":     tailscaleIP,
		"geo_proxy_ip":     GetEffectiveGeoProxyIP(cfg),
		"sni_proxy_port":   cfg.SNIProxyPort,
		"last_error":       lastErr,
		"started_at":       startedAt,
		"geo_routed_zones": len(GetGeoRoutedZones(cfg)),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
