package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

type adAuditRequest struct {
	URL             string `json:"url"`
	FollowRedirects *bool  `json:"follow_redirects"`
}

// handleAdAudit handles POST /api/ad-audit to inspect a webpage for leaked
// ad/popunder/redirect domains and first-party anti-adblock scripts.
func handleAdAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req adAuditRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		sendJSONError(w, "invalid JSON request body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.URL) == "" {
		sendJSONError(w, "url is required", http.StatusBadRequest)
		return
	}

	follow := true
	if req.FollowRedirects != nil {
		follow = *req.FollowRedirects
	}

	result, err := AuditAdPage(r.Context(), req.URL, follow)
	if err != nil {
		sendJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}
