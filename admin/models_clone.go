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
	if c.Groups != nil {
		newCfg.Groups = make([]ClientGroup, len(c.Groups))
		copy(newCfg.Groups, c.Groups)
	}
	if c.Schedules != nil {
		newCfg.Schedules = make([]ScheduleRule, len(c.Schedules))
		copy(newCfg.Schedules, c.Schedules)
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
		copy(newCfg.QuickRules, c.QuickRules)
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
	clone := *c
	if clone.AdminPasswordHashed != "" {
		clone.AdminPasswordHashed = "********"
	}
	if clone.VPNPassword != "" {
		clone.VPNPassword = "********"
	}
	if clone.NextDNSAPIKey != "" {
		clone.NextDNSAPIKey = "********"
	}
	if clone.OIDCClientSecret != "" {
		clone.OIDCClientSecret = "********"
	}
	if clone.TOTPConfigs != nil {
		clone.TOTPConfigs = make([]TOTPConfig, len(c.TOTPConfigs))
		for i, tc := range c.TOTPConfigs {
			tc.Secret = "********"
			clone.TOTPConfigs[i] = tc
		}
	}
	if clone.APIKeys != nil {
		clone.APIKeys = make([]APIKey, len(c.APIKeys))
		for i, k := range c.APIKeys {
			k.TokenHash = "********"
			clone.APIKeys[i] = k
		}
	}
	if clone.SIEMSinks != nil {
		clone.SIEMSinks = make([]SIEMSinkConfig, len(c.SIEMSinks))
		for i, s := range c.SIEMSinks {
			if s.Token != "" {
				s.Token = "********"
			}
			clone.SIEMSinks[i] = s
		}
	}
	return clone
}
