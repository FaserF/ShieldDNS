package main

import (
	"fmt"
	"net"
	"strings"
)

func parseClientSubnets(subnets []string) ([]*net.IPNet, error) {
	if len(subnets) == 0 {
		return nil, nil
	}
	nets := make([]*net.IPNet, 0, len(subnets))
	for _, raw := range subnets {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			_, ipNet, err := net.ParseCIDR(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
			}
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP %q", s)
		}
		if v4 := ip.To4(); v4 != nil {
			nets = append(nets, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}
	return nets, nil
}

func localRecordMatchesNodeScope(rec LocalRecord, cfg *Config) bool {
	if len(rec.NodeScope) == 0 || cfg == nil {
		return true
	}
	role := strings.ToLower(strings.TrimSpace(cfg.ClusterRole))
	if role == "" {
		role = "standalone"
	}
	instType := strings.ToLower(strings.TrimSpace(cfg.ClusterInstanceType))
	nodeName := strings.ToLower(strings.TrimSpace(cfg.ClusterNodeName))
	for _, raw := range rec.NodeScope {
		token := strings.ToLower(strings.TrimSpace(raw))
		if token == "" || token == "*" || token == "all" {
			return true
		}
		if token == "master" {
			token = "primary"
		} else if token == "slave" {
			token = "replica"
		}
		if token == role || (instType != "" && token == instType) || (nodeName != "" && token == nodeName) {
			return true
		}
	}
	return false
}
