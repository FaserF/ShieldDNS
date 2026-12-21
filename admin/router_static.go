package main

import (
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"

	"net/url"

	"strings"
)

func setupStaticHandlers(mux *http.ServeMux) {
	// Root filesystem for everything under www/
	wwwFS, err := fs.Sub(WebAssets, "www")
	if err != nil {
		slog.Error("Failed to create sub-filesystem for web assets", "error", err)
		return
	}

	// Specialized filesystem for the admin subdirectory
	adminFS, err := fs.Sub(wwwFS, "admin")
	if err != nil {
		slog.Error("Failed to create sub-filesystem for admin assets", "error", err)
		// Fallback to searching manually if Sub fails, but it shouldn't
	}

	// Pre-parse the admin templates once at startup for high performance
	adminTmpl, tmplErr := template.ParseFS(adminFS, "index.html", "views/*.html", "partials/*.html")
	if tmplErr != nil {
		slog.Error("Failed to pre-parse admin index templates", "error", tmplErr)
	}

	// 1. Admin Index & Assets Handler
	adminHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.Header().Set("Location", "admin/")
			w.WriteHeader(http.StatusMovedPermanently)
			return
		}
		if r.URL.Path == "/admin/" || r.URL.Path == "/admin/index.html" {
			tmpl := adminTmpl
			if tmpl == nil {
				var err error
				tmpl, err = template.ParseFS(adminFS, "index.html", "views/*.html", "partials/*.html")
				if err != nil {
					slog.Error("Failed to parse admin index templates", "error", err)
					http.Error(w, "Internal Server Error", http.StatusInternalServerError)
					return
				}
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			tmpl.Execute(w, struct {
				FullVersion    string
				CacheVersion   string
				CoreDNSVersion string
				OSVersion      string
			}{
				FullVersion:    FullVersion,
				CacheVersion:   CacheVersion,
				CoreDNSVersion: getCoreDNSVersion(),
				OSVersion:      getOSVersion(),
			})
			return
		}

		// Use the specialized adminFS for all other requests under /admin/ (CSS, JS, etc.)
		http.StripPrefix("/admin/", http.FileServer(http.FS(adminFS))).ServeHTTP(w, r)
	}

	mux.HandleFunc("/admin", adminHandler)
	mux.HandleFunc("/admin/", adminHandler)

	// 2. Service Worker Handler
	mux.HandleFunc("/admin/sw.js", func(w http.ResponseWriter, r *http.Request) {
		tmplBytes, err := fs.ReadFile(adminFS, "sw.js")
		if err != nil {
			slog.Error("Failed to read sw.js from embedded FS", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		tmpl, err := template.New("sw.js").Parse(string(tmplBytes))
		if err != nil {
			slog.Error("Failed to parse service worker template", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		tmpl.Execute(w, struct{ CacheVersion string }{CacheVersion: CacheVersion})
	})

	// 2.5 icon.png fallback (HA Ingress looks for this)
	mux.HandleFunc("/icon.png", func(w http.ResponseWriter, r *http.Request) {
		data, err := fs.ReadFile(wwwFS, "logo.png")
		if err != nil {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write(data)
	})

	// 2.6 manifest.json route (for root/PWA requests)
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		data, err := fs.ReadFile(adminFS, "manifest.json")
		if err != nil {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/manifest+json")
		w.Write(data)
	})

	// 3. Root landing page and public assets
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		configLock.RLock()
		adminDomain := config.AdminDomain
		isSetupMode := config.AdminPasswordHashed == ""
		configLock.RUnlock()

		// Case 1: Special block/stop pages
		if r.URL.Path == "/blocked" || r.URL.Path == "/stopped" {
			data, err := fs.ReadFile(wwwFS, "blocked.html")
			if err != nil {
				http.Error(w, "Error loading block page", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			w.Write(data)
			return
		}

		// Case 2: Redirection for blocked domains
		isInternal := strings.HasPrefix(r.URL.Path, "/api/") ||
			r.URL.Path == "/test" ||
			r.URL.Path == "/privacy" ||
			r.URL.Path == "/admin" || strings.HasPrefix(r.URL.Path, "/admin/") ||
			strings.HasPrefix(r.URL.Path, "/favicon.ico") ||
			strings.HasPrefix(r.URL.Path, "/logo.png") ||
			strings.HasPrefix(r.URL.Path, "/icon.png") ||
			strings.HasSuffix(r.URL.Path, ".css") ||
			strings.HasSuffix(r.URL.Path, ".js") ||
			strings.HasSuffix(r.URL.Path, ".json") ||
			r.URL.Path == "/stopped" ||
			r.URL.Path == "/blocked"

		isIngress := r.Header.Get("X-Ingress-Path") != ""
		if !isInternal && !isSetupMode && !isIngress && adminDomain != "" && r.Host != adminDomain &&
			!isLocalOrTailnetHost(r.Host) {
			// Security: Use url.QueryEscape to prevent URI injection/Open Redirect via r.Host
			target := "https://" + adminDomain + "/stopped?domain=" + url.QueryEscape(r.Host)
			http.Redirect(w, r, sanitizeRedirect(target), http.StatusFound)
			return
		}

		// Shortcut redirections: /master, /primary, /slave, /replica
		pathLower := strings.TrimRight(strings.ToLower(r.URL.Path), "/")
		if pathLower == "/master" || pathLower == "/primary" {
			configLock.RLock()
			target := "/admin/"
			if config.ClusterRole == "replica" && config.ClusterPrimaryURL != "" {
				target = strings.TrimRight(config.ClusterPrimaryURL, "/") + "/admin/"
			}
			configLock.RUnlock()
			http.Redirect(w, r, sanitizeRedirect(target), http.StatusTemporaryRedirect)
			return
		}
		if pathLower == "/slave" || pathLower == "/replica" {
			configLock.RLock()
			target := "/admin/"
			if config.ClusterRole == "primary" && len(config.ClusterReplicas) > 0 {
				for _, rep := range config.ClusterReplicas {
					if rep.URL != "" {
						target = strings.TrimRight(rep.URL, "/") + "/admin/"
						break
					}
				}
			}
			configLock.RUnlock()
			http.Redirect(w, r, sanitizeRedirect(target), http.StatusTemporaryRedirect)
			return
		}

		// Test page
		if r.URL.Path == "/test" || r.URL.Path == "/test/" {
			data, err := fs.ReadFile(wwwFS, "test.html")
			if err != nil {
				http.Error(w, "Error loading test page", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			w.Write(data)
			return
		}

		// Privacy policy & transparency report
		if r.URL.Path == "/privacy" || r.URL.Path == "/privacy/" {
			tmplBytes, err := fs.ReadFile(wwwFS, "privacy.html")
			if err != nil {
				http.Error(w, "Error loading privacy page", http.StatusInternalServerError)
				return
			}
			tmpl, err := template.New("privacy.html").Parse(string(tmplBytes))
			if err != nil {
				http.Error(w, "Error parsing privacy page template", http.StatusInternalServerError)
				return
			}
			configLock.RLock()
			retentionDays := config.RetentionDays
			anonymizeIPs := config.AnonymizeClientIPs
			preferEncrypted := config.PreferEncrypted
			stripECS := config.StripECS
			filteringEnabled := config.FilteringEnabled
			configLock.RUnlock()

			w.Header().Set("Content-Type", "text/html")
			tmpl.Execute(w, struct {
				CacheVersion     string
				RetentionDays    int
				AnonymizeIPs     bool
				PreferEncrypted  bool
				StripECS         bool
				FilteringEnabled bool
			}{
				CacheVersion:     CacheVersion,
				RetentionDays:    retentionDays,
				AnonymizeIPs:     anonymizeIPs,
				PreferEncrypted:  preferEncrypted,
				StripECS:         stripECS,
				FilteringEnabled: filteringEnabled,
			})
			return
		}

		// Case 3: Root landing page (Server-Side Rendered)
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			tmplBytes, err := fs.ReadFile(wwwFS, "index.html")
			if err != nil {
				http.Error(w, "Error loading landing page template", http.StatusInternalServerError)
				return
			}
			tmpl, err := template.New("index.html").Parse(string(tmplBytes))
			if err != nil {
				http.Error(w, "Error parsing landing page template", http.StatusInternalServerError)
				return
			}
			host := r.Host
			if strings.Contains(host, ":") {
				host = strings.Split(host, ":")[0]
			}
			configLock.RLock()
			signEnabled := config.SignMobileConfig
			retentionDays := config.RetentionDays
			anonymizeIPs := config.AnonymizeClientIPs
			preferEncrypted := config.PreferEncrypted
			stripECS := config.StripECS
			dnsRebinding := config.DNSRebindingProtection
			filteringEnabled := config.FilteringEnabled
			clusterRole := config.ClusterRole
			clusterInstType := config.ClusterInstanceType
			clusterPrimaryURL := config.ClusterPrimaryURL
			workerDomain := config.ClusterWorkerDomain
			configLock.RUnlock()

			// Trust worker: If ClusterWorkerDomain is set and Host matches or request passed through worker
			effectiveHost := host
			if workerDomain != "" {
				// Display the worker domain for DoH/DoT endpoints
				effectiveHost = workerDomain
			}

			isPrivate := clusterInstType == "private"
			isHybrid := clusterInstType == "hybrid"
			isReplica := clusterRole == "replica"

			w.Header().Set("Content-Type", "text/html")
			tmpl.Execute(w, struct {
				Host             string
				SignEnabled      bool
				FullVersion      string
				CacheVersion     string
				RetentionDays    int
				AnonymizeIPs     bool
				PreferEncrypted  bool
				StripECS         bool
				DNSRebinding     bool
				FilteringEnabled bool
				ClusterRole      string
				InstanceType     string
				IsPrivate        bool
				IsHybrid         bool
				IsReplica        bool
				PrimaryURL       string
				WorkerDomain     string
			}{
				Host:             effectiveHost,
				SignEnabled:      signEnabled && !isPrivate,
				FullVersion:      FullVersion,
				CacheVersion:     CacheVersion,
				RetentionDays:    retentionDays,
				AnonymizeIPs:     anonymizeIPs,
				PreferEncrypted:  preferEncrypted,
				StripECS:         stripECS,
				DNSRebinding:     dnsRebinding,
				FilteringEnabled: filteringEnabled,
				ClusterRole:      clusterRole,
				InstanceType:     clusterInstType,
				IsPrivate:        isPrivate,
				IsHybrid:         isHybrid,
				IsReplica:        isReplica,
				PrimaryURL:       clusterPrimaryURL,
				WorkerDomain:     workerDomain,
			})
			return
		}

		// Case 4: Static assets
		http.FileServer(http.FS(wwwFS)).ServeHTTP(w, r)
	})
}
