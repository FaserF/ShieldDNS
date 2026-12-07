package main

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	geoCacheDir = filepath.Join(DataDir, "geo")
	geoMu       sync.Mutex
	geoHTTP     = &http.Client{Timeout: 15 * time.Second}
)

func getGeoCacheDir() string {
	if geoCacheDir != "" && geoCacheDir != filepath.Join("/data", "geo") {
		return geoCacheDir
	}
	if DataDir != "" {
		return filepath.Join(DataDir, "geo")
	}
	return geoCacheDir
}

const (
	maxCountryRulesPerCountry = 250
	maxTotalCountryRules      = 2000
)

func initGeo() {
	dir := getGeoCacheDir()
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		os.MkdirAll(dir, 0755)
	}
}

// syncCountryIPs downloads the CIDR list for a given country code (e.g., "cn", "ru") with backoff retries.
func syncCountryIPs(countryCode string) error {
	countryCode = strings.ToLower(countryCode)
	// Security: Explicit check to satisfy CodeQL go/path-injection rule
	if strings.Contains(countryCode, "/") || strings.Contains(countryCode, "\\") || strings.Contains(countryCode, "..") {
		return fmt.Errorf("invalid country code: %q", countryCode)
	}
	// Security: validate country code to prevent path traversal (must be exactly 2 letters a-z)
	for _, r := range countryCode {
		if r < 'a' || r > 'z' {
			return fmt.Errorf("invalid country code: %q", countryCode)
		}
	}
	if len(countryCode) != 2 {
		return fmt.Errorf("invalid country code: %q", countryCode)
	}
	url := fmt.Sprintf("https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone", countryCode)

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(1<<(attempt-1)) * time.Second)
		}
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "ShieldDNS/"+FullVersion)
		resp, err := geoHTTP.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode >= 500 {
			resp.Body.Close()
			lastErr = fmt.Errorf("failed to download: status %d", resp.StatusCode)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return fmt.Errorf("failed to download: status %d", resp.StatusCode)
		}

		dir := getGeoCacheDir()
		_ = os.MkdirAll(dir, 0755)
		dest := filepath.Join(dir, countryCode+".zone")
		out, err := os.CreateTemp(dir, countryCode+".zone.*.tmp")
		if err != nil {
			resp.Body.Close()
			return err
		}
		tmp := out.Name()
		_, copyErr := io.Copy(out, resp.Body)
		closeErr := out.Close()
		resp.Body.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			return copyErr
		}
		if closeErr != nil {
			_ = os.Remove(tmp)
			return closeErr
		}
		return os.Rename(tmp, dest)
	}
	return lastErr
}

func getGeoACLRules(cfg *Config) string {
	if cfg == nil {
		return ""
	}
	countries := cfg.BlockedCountries
	blockedClients := cfg.BlockedClients

	var countryRules []string
	var activeBroaderPrefixes []netip.Prefix

	skipCountryACLs := cfg.ClusterRole == "replica" && cfg.ClusterInstanceType != "public" && !cfg.GeoBlockOnReplicas

	// Add country-based CIDRs unless disabled for non-public replicas
	geoDir := getGeoCacheDir()
	for _, cc := range countries {
		if skipCountryACLs || len(countryRules) >= maxTotalCountryRules {
			break
		}
		cc = strings.ToLower(cc)
		// Security: Explicit check to satisfy CodeQL go/path-injection rule
		if strings.Contains(cc, "/") || strings.Contains(cc, "\\") || strings.Contains(cc, "..") {
			slog.Warn("Skipping invalid country code (path injection)", "country", cc)
			continue
		}
		// Security: validate country code to prevent path traversal
		validCC := len(cc) == 2
		for _, r := range cc {
			if r < 'a' || r > 'z' {
				validCC = false
				break
			}
		}
		if !validCC {
			slog.Warn("Skipping invalid country code", "country", cc)
			continue
		}
		path := filepath.Join(geoDir, cc+".zone")

		// If file doesn't exist, try to sync it once (with pacing to avoid ipdeny 503 rate limits)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if err := syncCountryIPs(cc); err != nil {
				slog.Error("Failed to sync country IPs", "country", cc, "error", err)
				continue
			}
			time.Sleep(300 * time.Millisecond)
		}

		file, err := os.Open(path)
		if err != nil {
			continue
		}

		var parsedPrefixes []netip.Prefix
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			cidr := strings.TrimSpace(scanner.Text())
			if cidr == "" || strings.HasPrefix(cidr, "#") {
				continue
			}
			p, err := netip.ParsePrefix(cidr)
			if err == nil {
				parsedPrefixes = append(parsedPrefixes, p)
			}
		}
		file.Close()

		// Sort by prefix length ascending (broadest CIDRs first: /8, /12, /16, ...)
		sort.Slice(parsedPrefixes, func(i, j int) bool {
			return parsedPrefixes[i].Bits() < parsedPrefixes[j].Bits()
		})

		countryCount := 0
		for _, p := range parsedPrefixes {
			if countryCount >= maxCountryRulesPerCountry || len(countryRules) >= maxTotalCountryRules {
				break
			}
			// Check if already covered by an earlier broader prefix
			covered := false
			for _, broader := range activeBroaderPrefixes {
				if broader.Bits() <= p.Bits() && broader.Contains(p.Addr()) {
					covered = true
					break
				}
			}
			if covered {
				continue
			}
			activeBroaderPrefixes = append(activeBroaderPrefixes, p)
			countryRules = append(countryRules, p.String())
			countryCount++
		}
	}

	sanitizeRule := func(r string) string {
		r = strings.TrimSpace(r)
		if r != "" && !strings.ContainsAny(r, " \t\n\r{}#;\"'") {
			return r
		}
		return ""
	}

	var safeBlockedClients []string
	for _, ip := range blockedClients {
		if sr := sanitizeRule(ip); sr != "" {
			safeBlockedClients = append(safeBlockedClients, sr)
		}
	}

	var safeCountryRules []string
	for _, rule := range countryRules {
		if sr := sanitizeRule(rule); sr != "" {
			safeCountryRules = append(safeCountryRules, sr)
		}
	}

	if len(safeBlockedClients) == 0 && len(safeCountryRules) == 0 {
		return ""
	}

	// Build acl block with explicit client blocks first, optional private/Tailnet fast-allow, then country blocks
	var sb strings.Builder
	sb.WriteString("\n    acl {\n")
	for _, rule := range safeBlockedClients {
		sb.WriteString("        block net ")
		sb.WriteString(rule)
		sb.WriteString("\n")
	}
	if len(safeCountryRules) > 0 && cfg.GeoACLPrivateFastAllow {
		sb.WriteString("        allow net 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 ::1 fc00::/7 fe80::/10\n")
	}
	for _, rule := range safeCountryRules {
		sb.WriteString("        block net ")
		sb.WriteString(rule)
		sb.WriteString("\n")
	}
	sb.WriteString("        allow\n    }")
	return sb.String()
}

// GetCountryList returns a map of ISO codes to names for the UI
func GetCountryList() map[string]string {
	return map[string]string{
		"AF": "Afghanistan", "AX": "Aland Islands", "AL": "Albania", "DZ": "Algeria", "AS": "American Samoa",
		"AD": "Andorra", "AO": "Angola", "AI": "Anguilla", "AQ": "Antarctica", "AG": "Antigua and Barbuda",
		"AR": "Argentina", "AM": "Armenia", "AW": "Aruba", "AU": "Australia", "AT": "Austria",
		"AZ": "Azerbaijan", "BS": "Bahamas", "BH": "Bahrain", "BD": "Bangladesh", "BB": "Barbados",
		"BY": "Belarus", "BE": "Belgium", "BZ": "Belize", "BJ": "Benin", "BM": "Bermuda",
		"BT": "Bhutan", "BO": "Bolivia", "BA": "Bosnia and Herzegovina", "BW": "Botswana", "BV": "Bouvet Island",
		"BR": "Brazil", "IO": "British Indian Ocean Territory", "BN": "Brunei Darussalam", "BG": "Bulgaria", "BF": "Burkina Faso",
		"BI": "Burundi", "KH": "Cambodia", "CM": "Cameroon", "CA": "Canada", "CV": "Cape Verde",
		"KY": "Cayman Islands", "CF": "Central African Republic", "TD": "Chad", "CL": "Chile", "CN": "China",
		"CX": "Christmas Island", "CC": "Cocos (Keeling) Islands", "CO": "Colombia", "KM": "Comoros", "CG": "Congo",
		"CD": "Congo, Democratic Republic of", "CK": "Cook Islands", "CR": "Costa Rica", "CI": "Cote d'Ivoire", "HR": "Croatia",
		"CU": "Cuba", "CY": "Cyprus", "CZ": "Czech Republic", "DK": "Denmark", "DJ": "Djibouti",
		"DM": "Dominica", "DO": "Dominican Republic", "EC": "Ecuador", "EG": "Egypt", "SV": "El Salvador",
		"GQ": "Equatorial Guinea", "ER": "Eritrea", "EE": "Estonia", "ET": "Ethiopia", "FK": "Falkland Islands",
		"FO": "Faroe Islands", "FJ": "Fiji", "FI": "Finland", "FR": "France", "GF": "French Guiana",
		"PF": "French Polynesia", "TF": "French Southern Territories", "GA": "Gabon", "GM": "Gambia", "GE": "Georgia",
		"DE": "Germany", "GH": "Ghana", "GI": "Gibraltar", "GR": "Greece", "GL": "Greenland",
		"GD": "Grenada", "GP": "Guadeloupe", "GU": "Guam", "GT": "Guatemala", "GG": "Guernsey",
		"GN": "Guinea", "GW": "Guinea-Bissau", "GY": "Guyana", "HT": "Haiti", "HM": "Heard Island and McDonald Islands",
		"VA": "Holy See (Vatican City State)", "HN": "Honduras", "HK": "Hong Kong", "HU": "Hungary", "IS": "Iceland",
		"IN": "India", "ID": "Indonesia", "IR": "Iran", "IQ": "Iraq", "IE": "Ireland",
		"IM": "Isle of Man", "IL": "Israel", "IT": "Italy", "JM": "Jamaica", "JP": "Japan",
		"JE": "Jersey", "JO": "Jordan", "KZ": "Kazakhstan", "KE": "Kenya", "KI": "Kiribati",
		"KP": "Korea, Democratic People's Rep of", "KR": "Korea, Republic of", "KW": "Kuwait", "KG": "Kyrgyzstan", "LA": "Lao People's Democratic Republic",
		"LV": "Latvia", "LB": "Lebanon", "LS": "Lesotho", "LR": "Liberia", "LY": "Libya",
		"LI": "Liechtenstein", "LT": "Lithuania", "LU": "Luxembourg", "MO": "Macao", "MK": "Macedonia",
		"MG": "Madagascar", "MW": "Malawi", "MY": "Malaysia", "MV": "Maldives", "ML": "Mali",
		"MT": "Malta", "MH": "Marshall Islands", "MQ": "Martinique", "MR": "Mauritania", "MU": "Mauritius",
		"YT": "Mayotte", "MX": "Mexico", "FM": "Micronesia, Federated States of", "MD": "Moldova", "MC": "Monaco",
		"MN": "Mongolia", "ME": "Montenegro", "MS": "Montserrat", "MA": "Morocco", "MZ": "Mozambique",
		"MM": "Myanmar", "NA": "Namibia", "NR": "Nauru", "NP": "Nepal", "NL": "Netherlands",
		"AN": "Netherlands Antilles", "NC": "New Caledonia", "NZ": "New Zealand", "NI": "Nicaragua", "NE": "Niger",
		"NG": "Nigeria", "NU": "Niue", "NF": "Norfolk Island", "MP": "Northern Mariana Islands", "NO": "Norway",
		"OM": "Oman", "PK": "Pakistan", "PW": "Palau", "PS": "Palestinian Territory, Occupied", "PA": "Panama",
		"PG": "Papua New Guinea", "PY": "Paraguay", "PE": "Peru", "PH": "Philippines", "PN": "Pitcairn",
		"PL": "Poland", "PT": "Portugal", "PR": "Puerto Rico", "QA": "Qatar", "RE": "Reunion",
		"RO": "Romania", "RU": "Russian Federation", "RW": "Rwanda", "BL": "Saint Barthelemy", "SH": "Saint Helena",
		"KN": "Saint Kitts and Nevis", "LC": "Saint Lucia", "MF": "Saint Martin", "PM": "Saint Pierre and Miquelon", "VC": "Saint Vincent and the Grenadines",
		"WS": "Samoa", "SM": "San Marino", "ST": "Sao Tome and Principe", "SA": "Saudi Arabia", "SN": "Senegal",
		"RS": "Serbia", "SC": "Seychelles", "SL": "Sierra Leone", "SG": "Singapore", "SK": "Slovakia",
		"SI": "Slovenia", "SB": "Solomon Islands", "SO": "Somalia", "ZA": "South Africa", "GS": "South Georgia and the South Sandwich Islands",
		"ES": "Spain", "LK": "Sri Lanka", "SD": "Sudan", "SR": "Suriname", "SJ": "Svalbard and Jan Mayen",
		"SZ": "Swaziland", "SE": "Sweden", "CH": "Switzerland", "SY": "Syrian Arab Republic", "TW": "Taiwan, Province of China",
		"TJ": "Tajikistan", "TZ": "Tanzania", "TH": "Thailand", "TL": "Timor-Leste", "TG": "Togo",
		"TK": "Tokelau", "TO": "Tonga", "TT": "Trinidad and Tobago", "TN": "Tunisia", "TR": "Turkey",
		"TM": "Turkmenistan", "TC": "Turks and Caicos Islands", "TV": "Tuvalu", "UG": "Uganda", "UA": "Ukraine",
		"AE": "United Arab Emirates", "GB": "United Kingdom", "US": "United States", "UM": "United States Minor Outlying Islands", "UY": "Uruguay",
		"UZ": "Uzbekistan", "VU": "Vanuatu", "VE": "Venezuela", "VN": "Viet Nam", "VG": "Virgin Islands, British",
		"VI": "Virgin Islands, U.S.", "WF": "Wallis and Futuna", "EH": "Western Sahara", "YE": "Yemen", "ZM": "Zambia",
		"ZW": "Zimbabwe",
	}
}
