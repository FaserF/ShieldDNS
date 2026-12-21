package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// listsEqual compares two list slices by normalized URL and enabled state,
// intentionally ignoring local-only EmergencySuspended state so replica sync
// does not repeatedly trigger unnecessary reloads when a list is locally shed.
func listsEqual(a, b []List) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.TrimSpace(a[i].URL) != strings.TrimSpace(b[i].URL) || a[i].Enabled != b[i].Enabled {
			return false
		}
	}
	return true
}

// mergeClusterListsPreservingShed replaces local lists with primary's exported
// lists while preserving local EmergencySuspended and EmergencyShedLists state.
func mergeClusterListsPreservingShed(localLists, exportedLists []List, localShedLists []string) ([]List, bool, []string) {
	suspendedMap := make(map[string]bool)
	hasSuspended := false
	for _, l := range localLists {
		if l.EmergencySuspended {
			suspendedMap[strings.ToLower(strings.TrimSpace(l.URL))] = true
			hasSuspended = true
		}
	}
	merged := make([]List, len(exportedLists))
	copy(merged, exportedLists)
	for i := range merged {
		if suspendedMap[strings.ToLower(strings.TrimSpace(merged[i].URL))] {
			merged[i].EmergencySuspended = true
		}
	}
	var shedOut []string
	if hasSuspended {
		shedOut = slices.Clone(localShedLists)
		for u := range suspendedMap {
			found := false
			for _, existing := range shedOut {
				if strings.ToLower(strings.TrimSpace(existing)) == u {
					found = true
					break
				}
			}
			if !found {
				shedOut = append(shedOut, u)
			}
		}
	}
	return merged, hasSuspended, shedOut
}

// mergeClusterMappings merges primary custom mappings with replica-local
// exclusions and overrides.
func mergeClusterMappings(exported, localOverrides map[string]string, excluded []string) map[string]string {
	merged := make(map[string]string, len(exported)+len(localOverrides))
	for k, v := range exported {
		merged[k] = v
	}
	for _, ex := range excluded {
		exNorm := strings.ToLower(strings.TrimSpace(ex))
		delete(merged, exNorm)
		for k := range merged {
			if strings.ToLower(strings.TrimSpace(k)) == exNorm {
				delete(merged, k)
			}
		}
	}
	for k, v := range localOverrides {
		merged[k] = v
	}
	return merged
}

func readLocalClusterSyncBatch(minID int64, nodeName string, limit int) ([]Query, int64, error) {
	rows, err := dbQuery(`
		SELECT id, timestamp, domain, type, status, client_ip, is_cache_hit, duration_ms, country_code, node_name
		FROM queries
		WHERE id > ? AND (node_name IS NULL OR node_name = '' OR node_name = ?)
		ORDER BY id ASC LIMIT ?
	`, minID, nodeName, limit)
	if err != nil {
		return nil, minID, fmt.Errorf("failed to read local queries for cluster sync: %w", err)
	}
	defer rows.Close()

	var queriesToPush []Query
	maxSeenID := minID
	for rows.Next() {
		var q Query
		var ts string
		var rawNode *string
		if err := rows.Scan(&q.ID, &ts, &q.Domain, &q.Type, &q.Status, &q.ClientIP, &q.IsCacheHit, &q.DurationMs, &q.CountryCode, &rawNode); err != nil {
			continue
		}
		q.Time, _ = ParseFlexibleTime(ts)
		if rawNode != nil && *rawNode != "" {
			q.NodeName = *rawNode
		} else {
			q.NodeName = nodeName
		}
		if q.ID > maxSeenID {
			maxSeenID = q.ID
		}
		queriesToPush = append(queriesToPush, q)
	}
	if err := rows.Err(); err != nil {
		return queriesToPush, maxSeenID, err
	}
	return queriesToPush, maxSeenID, nil
}

// SyncClusterLogs forwards recent query logs to the primary (or replica) if configured
func SyncClusterLogs() error {
	configLock.RLock()
	role := config.ClusterRole
	logMode := config.ClusterLogSharingMode
	primaryURL := config.ClusterPrimaryURL
	apiToken := config.ClusterPrimaryToken
	nodeName := config.ClusterNodeName
	verifyTLS := config.VerifyUpstreamTLS
	configLock.RUnlock()

	if logMode == "" || logMode == "local_only" {
		return nil
	}

	if role != "replica" || primaryURL == "" || apiToken == "" {
		return nil
	}

	if nodeName == "" {
		nodeName = "ShieldDNS Replica"
	}

	if !isValidRedirectUrl(primaryURL) {
		return fmt.Errorf("invalid or disallowed primary URL: %s", primaryURL)
	}

	parsedURL, err := url.Parse(primaryURL)
	if err != nil {
		return fmt.Errorf("invalid primary URL: %s: %w", primaryURL, err)
	}
	if err := isSafeClusterTarget(parsedURL); err != nil {
		return fmt.Errorf("invalid host in primary URL: %w", err)
	}

	endpoint := (&url.URL{
		Scheme: parsedURL.Scheme,
		Host:   parsedURL.Host,
		Path:   "/api/cluster/logs/ingest",
	}).String()

	if !isValidRedirectUrl(endpoint) {
		return fmt.Errorf("invalid cluster log ingest endpoint: %s", endpoint)
	}

	lastSyncQueryMu.Lock()
	if !lastSyncQueryInitialized {
		if lastSyncQueryID == 0 {
			var initID sql.NullInt64
			cutoff := time.Now().UTC().Add(-10 * time.Minute)
			if row := dbQueryRow("SELECT COALESCE(MAX(id), 0) FROM queries WHERE timestamp < ?", cutoff); row != nil {
				_ = row.Scan(&initID)
			}
			if initID.Valid && initID.Int64 > lastSyncQueryID {
				lastSyncQueryID = initID.Int64
			}
		}
		lastSyncQueryInitialized = true
	}
	minID := lastSyncQueryID
	lastSyncQueryMu.Unlock()

	const batchSize = 500
	const maxBatches = 5
	client := newClusterHTTPClient(25*time.Second, verifyTLS)

	for batchIdx := 0; batchIdx < maxBatches; batchIdx++ {
		queriesToPush, maxSeenID, err := readLocalClusterSyncBatch(minID, nodeName, batchSize)
		if err != nil {
			return err
		}
		if len(queriesToPush) == 0 {
			break
		}

		payloadData, err := json.Marshal(map[string]interface{}{
			"node_name": nodeName,
			"queries":   queriesToPush,
		})
		if err != nil {
			return fmt.Errorf("failed to encode queries payload: %w", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payloadData))
		if err != nil {
			cancel()
			return err
		}

		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("X-API-Key", apiToken)
		httpReq.Header.Set("X-Shield-Request", "true")

		resp, err := client.Do(httpReq)
		if err != nil {
			cancel()
			return fmt.Errorf("error pushing query logs to primary: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			resp.Body.Close()
			cancel()
			return fmt.Errorf("primary returned HTTP %d on log ingest: %s", resp.StatusCode, string(b))
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		cancel()

		lastSyncQueryMu.Lock()
		if maxSeenID > lastSyncQueryID {
			lastSyncQueryID = maxSeenID
		}
		minID = lastSyncQueryID
		lastSyncQueryMu.Unlock()

		if len(queriesToPush) < batchSize {
			break
		}
	}

	return nil
}

