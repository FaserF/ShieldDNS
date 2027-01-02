package main

func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	newCfg := *c

	// Deep copy List slices
	if c.Lists != nil {
		newCfg.Lists = make([]List, len(c.Lists))
		copy(newCfg.Lists, c.Lists)
	}
	if c.Allowlists != nil {
		newCfg.Allowlists = make([]List, len(c.Allowlists))
		copy(newCfg.Allowlists, c.Allowlists)
	}

	// Deep copy string slices
	if c.CustomBlocked != nil {
		newCfg.CustomBlocked = make([]string, len(c.CustomBlocked))
		copy(newCfg.CustomBlocked, c.CustomBlocked)
	}
	if c.CustomAllowed != nil {
		newCfg.CustomAllowed = make([]string, len(c.CustomAllowed))
		copy(newCfg.CustomAllowed, c.CustomAllowed)
	}
	if c.Upstreams != nil {
		newCfg.Upstreams = make([]string, len(c.Upstreams))
		copy(newCfg.Upstreams, c.Upstreams)
	}
	if c.UpstreamDoT != nil {
		newCfg.UpstreamDoT = make([]string, len(c.UpstreamDoT))
		copy(newCfg.UpstreamDoT, c.UpstreamDoT)
	}
	if c.BlockedCountries != nil {
		newCfg.BlockedCountries = make([]string, len(c.BlockedCountries))
		copy(newCfg.BlockedCountries, c.BlockedCountries)
	}
	if c.BlockedClients != nil {
		newCfg.BlockedClients = make([]string, len(c.BlockedClients))
		copy(newCfg.BlockedClients, c.BlockedClients)
	}
	if c.BlockedServices != nil {
		newCfg.BlockedServices = make([]string, len(c.BlockedServices))
		copy(newCfg.BlockedServices, c.BlockedServices)
	}

	// Deep copy maps
	if c.CustomMappings != nil {
		newCfg.CustomMappings = make(map[string]string)
		for k, v := range c.CustomMappings {
			newCfg.CustomMappings[k] = v
		}
	}
	if c.ClusterLocalMappings != nil {
		newCfg.ClusterLocalMappings = make(map[string]string)
		for k, v := range c.ClusterLocalMappings {
			newCfg.ClusterLocalMappings[k] = v
		}
	}
	if c.ClusterExcludedMappings != nil {
		newCfg.ClusterExcludedMappings = make([]string, len(c.ClusterExcludedMappings))
		copy(newCfg.ClusterExcludedMappings, c.ClusterExcludedMappings)
	}
	if c.SplitMappings != nil {
		newCfg.SplitMappings = make([]SplitMapping, len(c.SplitMappings))
		copy(newCfg.SplitMappings, c.SplitMappings)
	}
	if c.BlockedClientsInfo != nil {
		newCfg.BlockedClientsInfo = make(map[string]BlockedClientInfo)
		for k, v := range c.BlockedClientsInfo {
			newCfg.BlockedClientsInfo[k] = v
		}
	}
	if c.ClientAliases != nil {
		newCfg.ClientAliases = make(map[string]string)
		for k, v := range c.ClientAliases {
			newCfg.ClientAliases[k] = v
		}
	}
	if c.VPNCountryProxies != nil {
		newCfg.VPNCountryProxies = make(map[string]string)
		for k, v := range c.VPNCountryProxies {
			newCfg.VPNCountryProxies[k] = v
		}
	}
	if c.AIRules != nil {
		newCfg.AIRules = make(map[string]AIRuleMetadata)
		for k, v := range c.AIRules {
			newCfg.AIRules[k] = v
		}
	}

	// Deep copy APIKeys
	if c.APIKeys != nil {
		newCfg.APIKeys = make([]APIKey, len(c.APIKeys))
		for i, k := range c.APIKeys {
			newCfg.APIKeys[i] = k
			if k.Permissions != nil {
				newCfg.APIKeys[i].Permissions = make([]string, len(k.Permissions))
				copy(newCfg.APIKeys[i].Permissions, k.Permissions)
			}
		}
	}
	if c.WebAuthnCredentials != nil {
		newCfg.WebAuthnCredentials = make([]WebAuthnCredential, len(c.WebAuthnCredentials))
		for i, cred := range c.WebAuthnCredentials {
			newCfg.WebAuthnCredentials[i] = cred
			if cred.ID != nil {
				newCfg.WebAuthnCredentials[i].ID = make([]byte, len(cred.ID))
				copy(newCfg.WebAuthnCredentials[i].ID, cred.ID)
			}
			if cred.PublicKey != nil {
				newCfg.WebAuthnCredentials[i].PublicKey = make([]byte, len(cred.PublicKey))
				copy(newCfg.WebAuthnCredentials[i].PublicKey, cred.PublicKey)
			}
			if cred.Authenticator.AAGUID != nil {
				newCfg.WebAuthnCredentials[i].Authenticator.AAGUID = make([]byte, len(cred.Authenticator.AAGUID))
				copy(newCfg.WebAuthnCredentials[i].Authenticator.AAGUID, cred.Authenticator.AAGUID)
			}
			if cred.Transport != nil {
				newCfg.WebAuthnCredentials[i].Transport = make([]string, len(cred.Transport))
				copy(newCfg.WebAuthnCredentials[i].Transport, cred.Transport)
			}
		}
	}
	if c.ClusterReplicas != nil {
		newCfg.ClusterReplicas = make([]ClusterReplica, len(c.ClusterReplicas))
		copy(newCfg.ClusterReplicas, c.ClusterReplicas)
	}
	if c.RoutingRules != nil {
		newCfg.RoutingRules = make([]RoutingRule, len(c.RoutingRules))
		copy(newCfg.RoutingRules, c.RoutingRules)
	}
	if c.LocalPTRUpstreams != nil {
		newCfg.LocalPTRUpstreams = make([]string, len(c.LocalPTRUpstreams))
		copy(newCfg.LocalPTRUpstreams, c.LocalPTRUpstreams)
	}
	if c.LANExtraCIDRs != nil {
		newCfg.LANExtraCIDRs = make([]string, len(c.LANExtraCIDRs))
		copy(newCfg.LANExtraCIDRs, c.LANExtraCIDRs)
	}
	if c.ClientRules != nil {
		newCfg.ClientRules = make([]ClientRule, len(c.ClientRules))
		copy(newCfg.ClientRules, c.ClientRules)
	}
	if c.AutoblockWhitelist != nil {
		newCfg.AutoblockWhitelist = append([]string(nil), c.AutoblockWhitelist...)
	}
	if c.TrustedHostDomains != nil {
		newCfg.TrustedHostDomains = append([]string(nil), c.TrustedHostDomains...)
	}
	if c.EmergencyShedLists != nil {
		newCfg.EmergencyShedLists = append([]string(nil), c.EmergencyShedLists...)
	}
	if c.FilterAAAADomains != nil {
		newCfg.FilterAAAADomains = append([]string(nil), c.FilterAAAADomains...)
	}
	if c.OIDCAllowedUsers != nil {
		newCfg.OIDCAllowedUsers = append([]string(nil), c.OIDCAllowedUsers...)
	}
	if c.OIDCUserMapping != nil {
		newCfg.OIDCUserMapping = make(map[string]string, len(c.OIDCUserMapping))
		for k, v := range c.OIDCUserMapping {
			newCfg.OIDCUserMapping[k] = v
		}
	}
	if c.TOTPConfigs != nil {
		newCfg.TOTPConfigs = make([]TOTPConfig, len(c.TOTPConfigs))
		copy(newCfg.TOTPConfigs, c.TOTPConfigs)
	}
	if c.Groups != nil {
		newCfg.Groups = make([]ClientGroup, len(c.Groups))
		for i, g := range c.Groups {
			cg := g
			if g.Members != nil {
				cg.Members = append([]string(nil), g.Members...)
			}
			if g.Lists != nil {
				cg.Lists = append([]string(nil), g.Lists...)
			}
			if g.BlockedServices != nil {
				cg.BlockedServices = append([]string(nil), g.BlockedServices...)
			}
			if g.CustomBlocked != nil {
				cg.CustomBlocked = append([]string(nil), g.CustomBlocked...)
			}
			if g.CustomAllowed != nil {
				cg.CustomAllowed = append([]string(nil), g.CustomAllowed...)
			}
			if g.Upstreams != nil {
				cg.Upstreams = append([]string(nil), g.Upstreams...)
			}
			if g.ScheduleIDs != nil {
				cg.ScheduleIDs = append([]string(nil), g.ScheduleIDs...)
			}
			if g.SafeSearchEnabled != nil {
				v := *g.SafeSearchEnabled
				cg.SafeSearchEnabled = &v
			}
			newCfg.Groups[i] = cg
		}
	}
	if c.Schedules != nil {
		newCfg.Schedules = make([]ScheduleRule, len(c.Schedules))
		for i, s := range c.Schedules {
			cs := s
			if s.Days != nil {
				cs.Days = append([]string(nil), s.Days...)
			}
			if s.BlockedServices != nil {
				cs.BlockedServices = append([]string(nil), s.BlockedServices...)
			}
			if s.Lists != nil {
				cs.Lists = append([]string(nil), s.Lists...)
			}
			newCfg.Schedules[i] = cs
		}
	}
	if c.LocalRecords != nil {
		newCfg.LocalRecords = make([]LocalRecord, len(c.LocalRecords))
		for i, rec := range c.LocalRecords {
			cloned := rec
			if rec.ClientSubnets != nil {
				cloned.ClientSubnets = append([]string(nil), rec.ClientSubnets...)
			}
			if rec.NodeScope != nil {
				cloned.NodeScope = append([]string(nil), rec.NodeScope...)
			}
			newCfg.LocalRecords[i] = cloned
		}
	}
	if c.QuickRules != nil {
		newCfg.QuickRules = make([]QuickRule, len(c.QuickRules))
		for i, qr := range c.QuickRules {
			cqr := qr
			if qr.ExpiresAt != nil {
				t := *qr.ExpiresAt
				cqr.ExpiresAt = &t
			}
			newCfg.QuickRules[i] = cqr
		}
	}
	if c.SIEMSinks != nil {
		newCfg.SIEMSinks = make([]SIEMSinkConfig, len(c.SIEMSinks))
		copy(newCfg.SIEMSinks, c.SIEMSinks)
	}

	return &newCfg
}

// SanitizedCopy returns a copy of the config with sensitive fields masked.
// This is used for API responses to prevent leaking hashes.
func (c *Config) SanitizedCopy() Config {
	cloned := c.Clone()
	if cloned == nil {
		return Config{}
	}
	clone := *cloned
	mask := func(s *string) {
		if *s != "" {
			*s = "********"
		}
	}
	mask(&clone.AdminPasswordHashed)
	mask(&clone.VPNPassword)
	mask(&clone.VPNUsername)
	mask(&clone.VPNConfigContent)
	mask(&clone.VPNProxyURL)
	mask(&clone.NextDNSAPIKey)
	mask(&clone.OIDCClientSecret)
	mask(&clone.ClusterWorkerToken)
	mask(&clone.ClusterPrimaryToken)
	mask(&clone.WebhookToken)
	mask(&clone.AIAPIKey)
	mask(&clone.DatabaseURL)
	mask(&clone.OpenWrt.EncryptedSecret)
	mask(&clone.FritzBox.EncryptedSecret)
	for i := range clone.TOTPConfigs {
		clone.TOTPConfigs[i].Secret = "********"
	}
	for i := range clone.APIKeys {
		clone.APIKeys[i].TokenHash = "********"
	}
	for i := range clone.ClusterReplicas {
		clone.ClusterReplicas[i].TokenHash = "********"
	}
	for i := range clone.SIEMSinks {
		if clone.SIEMSinks[i].Token != "" {
			clone.SIEMSinks[i].Token = "********"
		}
	}
	for k, v := range clone.VPNCountryProxies {
		if v != "" {
			clone.VPNCountryProxies[k] = "********"
		}
	}
	return clone
}
