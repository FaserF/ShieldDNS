/**
 * Configuration & Rule List Renderers
 */
import { state, uiRefs, getEl } from '../core/state.js';
import * as api from '../services/api.js';
import * as helpers from './helpers.js';
import { getFlagHTML } from './helpers.js';
import { applyReplicaSyncedLocks as applyLocks } from './renderers_replica_locks.js';
import { renderRAMCapacity, renderAutoblockWhitelist, updateMFAStatus } from './renderers_widgets.js';

export function renderConfig(cfg) {
    renderRAMCapacity(state.latestStats || {}, cfg);
    const domain = cfg.admin_domain || window.location.hostname;

    const dotHost = getEl('guide-dot-host');
    const dotUrl = getEl('guide-dot-url');
    const dohUrl = getEl('guide-doh-url');
    const doqUrl = getEl('guide-doq-url');
    const clusterNote = getEl('guide-cluster-note');
    const clusterWorkerHost = getEl('guide-cluster-worker-host');

    if (dotHost) dotHost.value = domain;
    if (dotUrl) dotUrl.value = `tls://${domain}`;
    if (doqUrl) doqUrl.value = `quic://${domain}`;

    const workerDomain = cfg.cluster_worker_domain;
    if (workerDomain) {
        if (dohUrl) dohUrl.value = `https://${workerDomain}/dns-query`;
        if (clusterNote) clusterNote.classList.remove('hidden');
        if (clusterWorkerHost) clusterWorkerHost.textContent = workerDomain;
    } else {
        if (dohUrl) dohUrl.value = `https://${domain}/dns-query`;
        if (clusterNote) clusterNote.classList.add('hidden');
    }

    const g = uiRefs.guide;
    if (g && g.mobileBtn && g.mobileQR) {
        const fullUrl = `https://${domain}/api/mobileconfig`;
        g.mobileBtn.href = fullUrl;
        g.mobileQR.src = `../api/qr?data=${encodeURIComponent(fullUrl)}`;
    }

    const lastLoginEl = getEl('dashboard-last-login');
    if (lastLoginEl && cfg.previous_login) {
        const prev = new Date(cfg.previous_login);
        if (prev.getTime() > 0) {
            lastLoginEl.textContent = `Last login: ${prev.toLocaleString()}`;
        }
    }

    const statusTitle = getEl('status-title');
    const statusDesc = getEl('status-desc');
    const statusIcon = getEl('status-icon');
    const toggleBtn = getEl('toggle-protection-btn');

    if (statusTitle && statusDesc && statusIcon && toggleBtn) {
        if (cfg.filtering_enabled) {
            statusTitle.textContent = 'ShieldDNS is Active';
            statusDesc.textContent = 'Your requests are being filtered and secured.';
            statusIcon.className = 'status-icon-wrapper protected';
            toggleBtn.textContent = 'Disable Protection';
            toggleBtn.className = 'btn btn-primary';
        } else {
            statusTitle.textContent = 'Protection Disabled';
            statusDesc.textContent = 'Filtering is currently inactive. Your network is unprotected.';
            statusIcon.className = 'status-icon-wrapper disabled';
            toggleBtn.textContent = 'Enable Protection';
            toggleBtn.className = 'btn btn-success';
        }
    }

    const upstreamsInput = getEl('upstreams-input');
    if (upstreamsInput) upstreamsInput.value = (cfg.upstreams || []).join(', ');
    const dotInput = getEl('dot-upstreams-input');
    if (dotInput) dotInput.value = (cfg.upstream_dot || []).join(', ');
    const adminDomainInput = getEl('admin-domain-input');
    if (adminDomainInput) adminDomainInput.value = cfg.admin_domain || '';
    const trustedHostDomainsInput = getEl('trusted-host-domains-input');
    if (trustedHostDomainsInput) trustedHostDomainsInput.value = (cfg.trusted_host_domains || []).join(', ');
    const blockIpInput = getEl('block-ip-input');
    if (blockIpInput) blockIpInput.value = cfg.block_page_ip || '';

    if (getEl('prefer-encrypted-check')) getEl('prefer-encrypted-check').checked = !!cfg.prefer_encrypted;
    if (getEl('doh3-enabled-check')) getEl('doh3-enabled-check').checked = cfg.doh3_enabled !== false;
    if (getEl('ech-optimization-check')) getEl('ech-optimization-check').checked = cfg.ech_optimization_enabled !== false;
    if (getEl('debug-mode-check')) getEl('debug-mode-check').checked = !!cfg.debug_mode;
    if (getEl('sign-mobileconfig-check')) {
        const signEl = getEl('sign-mobileconfig-check');
        const signHint = getEl('sign-mobileconfig-private-hint');
        const isPurePrivate = cfg.cluster_instance_type === 'private';
        if (isPurePrivate) {
            signEl.checked = false;
            signEl.disabled = true;
            if (signHint) signHint.style.display = 'inline';
        } else {
            signEl.disabled = false;
            signEl.checked = !!cfg.sign_mobileconfig;
            if (signHint) signHint.style.display = 'none';
        }
    }
    if (getEl('abuse-detection-check')) getEl('abuse-detection-check').checked = !!cfg.abuse_detection_enabled;
    if (getEl('dnssec-check')) getEl('dnssec-check').checked = !!cfg.dnssec_enabled;
    if (getEl('serve-stale-check')) getEl('serve-stale-check').checked = !!cfg.serve_stale;
    if (getEl('smart-upstream-check')) getEl('smart-upstream-check').checked = !!cfg.use_fastest_upstream;
    if (getEl('smart-selection-policy-input')) getEl('smart-selection-policy-input').value = cfg.smart_selection_policy || 'fastest';
    if (getEl('latency-interval-input')) getEl('latency-interval-input').value = cfg.latency_test_interval || 10;
    if (getEl('diagnostics-interval-input')) getEl('diagnostics-interval-input').value = cfg.diagnostics_refresh_interval || 30;
    if (getEl('retention-input')) getEl('retention-input').value = cfg.retention_days || 30;
    if (getEl('doh-rate-limit-input')) getEl('doh-rate-limit-input').value = cfg.doh_rate_limit || 30;
    if (getEl('rate-limit-rate-input')) getEl('rate-limit-rate-input').value = cfg.rate_limit_rate !== undefined ? cfg.rate_limit_rate : 100;
    if (getEl('rate-limit-burst-input')) getEl('rate-limit-burst-input').value = cfg.rate_limit_burst !== undefined ? cfg.rate_limit_burst : 250;
    if (getEl('abuse-dga-threshold-input')) getEl('abuse-dga-threshold-input').value = cfg.abuse_dga_threshold || 3.8;
    if (getEl('abuse-dga-min-len-input')) getEl('abuse-dga-min-len-input').value = cfg.abuse_dga_min_len || 8;

    if (getEl('malicious-check')) getEl('malicious-check').checked = cfg.malicious_ip_blocking_enabled;
    if (getEl('malicious-interval-input')) getEl('malicious-interval-input').value = cfg.malicious_ip_interval || 8;

    renderAutoblockWhitelist(cfg.autoblock_whitelist || []);

    if (getEl('verify-upstream-tls-check')) getEl('verify-upstream-tls-check').checked = !!cfg.verify_upstream_tls;

    // OIDC SSO settings
    if (getEl('oidc-enabled-check')) getEl('oidc-enabled-check').checked = !!cfg.oidc_enabled;
    if (getEl('oidc-force-sso-check')) getEl('oidc-force-sso-check').checked = !!cfg.oidc_force_sso;
    if (getEl('oidc-provider-name-input')) getEl('oidc-provider-name-input').value = cfg.oidc_provider_name || '';
    if (getEl('oidc-issuer-url-input')) getEl('oidc-issuer-url-input').value = cfg.oidc_issuer_url || '';
    if (getEl('oidc-client-id-input')) getEl('oidc-client-id-input').value = cfg.oidc_client_id || '';
    if (getEl('oidc-client-secret-input')) getEl('oidc-client-secret-input').value = '';
    if (getEl('oidc-redirect-uri-input')) getEl('oidc-redirect-uri-input').value = cfg.oidc_redirect_url || '';
    if (getEl('oidc-allowed-users-input')) getEl('oidc-allowed-users-input').value = (cfg.oidc_allowed_users || []).join(', ');
    if (getEl('oidc-user-mapping-input')) {
        const mapping = cfg.oidc_user_mapping || {};
        getEl('oidc-user-mapping-input').value = Object.entries(mapping).map(([k, v]) => `${k}=${v}`).join(', ');
    }

    // Multi-App Integrations inputs
    if (cfg.openwrt) {
        if (getEl('int-openwrt-enabled')) getEl('int-openwrt-enabled').checked = !!cfg.openwrt.enabled;
        if (getEl('int-openwrt-url')) getEl('int-openwrt-url').value = cfg.openwrt.base_url || '';
        if (getEl('int-openwrt-user')) getEl('int-openwrt-user').value = cfg.openwrt.username || '';
        if (getEl('int-openwrt-save')) getEl('int-openwrt-save').checked = !!cfg.openwrt.save_credentials;
    }
    if (cfg.fritzbox) {
        if (getEl('int-fritz-enabled')) getEl('int-fritz-enabled').checked = !!cfg.fritzbox.enabled;
        if (getEl('int-fritz-url')) getEl('int-fritz-url').value = cfg.fritzbox.base_url || '';
        if (getEl('int-fritz-user')) getEl('int-fritz-user').value = cfg.fritzbox.username || '';
        if (getEl('int-fritz-save')) getEl('int-fritz-save').checked = !!cfg.fritzbox.save_credentials;
    }
    if (cfg.refresh_intervals) {
        if (getEl('int-refresh-shielddns')) getEl('int-refresh-shielddns').value = cfg.refresh_intervals.shielddns_sec ?? 10;
        if (getEl('int-refresh-openwrt')) getEl('int-refresh-openwrt').value = cfg.refresh_intervals.openwrt_sec ?? 15;
        if (getEl('int-refresh-fritz')) getEl('int-refresh-fritz').value = cfg.refresh_intervals.fritzbox_sec ?? 15;
        if (getEl('int-refresh-topology')) getEl('int-refresh-topology').value = cfg.refresh_intervals.topology_sec ?? 30;
    }
    if (getEl('mcp-server-enabled-check')) getEl('mcp-server-enabled-check').checked = !!cfg.mcp_server_enabled;
    if (getEl('ai-enabled-check')) getEl('ai-enabled-check').checked = !!cfg.ai_enabled;
    if (getEl('ai-base-url-input')) getEl('ai-base-url-input').value = cfg.ai_base_url || 'http://127.0.0.1:20128/v1';
    if (getEl('ai-model-input')) getEl('ai-model-input').value = cfg.ai_model || 'security-threat-cascade';
    if (getEl('ai-api-key-input')) getEl('ai-api-key-input').value = cfg.ai_api_key || '';
    if (getEl('ai-auto-block-threats-check')) getEl('ai-auto-block-threats-check').checked = cfg.ai_auto_block_threats !== false;
    if (getEl('ai-auto-block-ads-check')) getEl('ai-auto-block-ads-check').checked = !!cfg.ai_auto_block_ads;
    if (getEl('ai-auto-flag-fp-check')) getEl('ai-auto-flag-fp-check').checked = cfg.ai_auto_flag_false_positives !== false;
    if (getEl('ai-confidence-input')) getEl('ai-confidence-input').value = Math.round((cfg.ai_confidence_threshold || 0.8) * 100);
    if (getEl('ai-audit-interval-input')) getEl('ai-audit-interval-input').value = cfg.ai_audit_interval_minutes || 5;
    if (getEl('anonymize-client-ips-check')) getEl('anonymize-client-ips-check').checked = !!cfg.anonymize_client_ips;
    if (getEl('dns-rebinding-protection-check')) getEl('dns-rebinding-protection-check').checked = !!cfg.dns_rebinding_protection;
    if (getEl('smart-block-engine-check')) getEl('smart-block-engine-check').checked = cfg.smart_block_engine_enabled !== false;
    if (getEl('auto-compress-blocklists-check')) getEl('auto-compress-blocklists-check').checked = cfg.auto_compress_blocklists !== false;
    if (getEl('list-cache-enabled-check')) getEl('list-cache-enabled-check').checked = cfg.list_cache_enabled !== false;
    if (getEl('list-fetch-concurrency-input')) getEl('list-fetch-concurrency-input').value = cfg.list_fetch_concurrency || 6;
    if (getEl('cname-cloaking-check')) getEl('cname-cloaking-check').checked = cfg.cname_cloaking_enabled !== false;
    if (getEl('policy-proxy-fast-mappings-check')) getEl('policy-proxy-fast-mappings-check').checked = cfg.policy_proxy_fast_mappings !== false;
    if (getEl('negative-cache-ttl-input')) getEl('negative-cache-ttl-input').value = cfg.negative_cache_ttl_seconds !== undefined ? cfg.negative_cache_ttl_seconds : 300;
    if (getEl('max-query-rows-input')) getEl('max-query-rows-input').value = cfg.max_query_rows || 2000000;
    if (getEl('stats-refresh-interval-input')) getEl('stats-refresh-interval-input').value = cfg.stats_refresh_interval_seconds || 300;
    if (getEl('nextdns-quota-sync-interval-input')) getEl('nextdns-quota-sync-interval-input').value = cfg.nextdns_quota_sync_interval_minutes || 60;
    if (getEl('geo-acl-private-fast-allow-check')) getEl('geo-acl-private-fast-allow-check').checked = cfg.geo_acl_private_fast_allow !== false;
    if (getEl('replica-retention-input')) getEl('replica-retention-input').value = cfg.replica_retention_days || 3;
    if (getEl('geo-block-on-replicas-check')) getEl('geo-block-on-replicas-check').checked = !!cfg.geo_block_on_replicas;
    if (getEl('strip-ecs-check')) getEl('strip-ecs-check').checked = !!cfg.strip_ecs;
    if (getEl('youtube-adblock-check')) getEl('youtube-adblock-check').checked = !!cfg.youtube_adblock_enabled;
    if (getEl('twitch-adblock-check')) getEl('twitch-adblock-check').checked = !!cfg.twitch_adblock_enabled;
    if (getEl('reddit-adblock-check')) getEl('reddit-adblock-check').checked = !!cfg.reddit_adblock_enabled;
    if (getEl('spotify-adblock-check')) getEl('spotify-adblock-check').checked = !!cfg.spotify_adblock_enabled;
    if (getEl('social-adblock-check')) getEl('social-adblock-check').checked = !!cfg.social_adblock_enabled;
    if (getEl('smarttv-adblock-check')) getEl('smarttv-adblock-check').checked = !!cfg.smarttv_adblock_enabled;
    if (getEl('vpn-provider-select')) getEl('vpn-provider-select').value = cfg.vpn_provider || 'privado';
    if (getEl('vpn-mode-select')) getEl('vpn-mode-select').value = cfg.vpn_mode || 'proxy';
    if (getEl('vpn-country-select')) getEl('vpn-country-select').value = cfg.vpn_default_country || 'AL';
    if (getEl('vpn-proxy-url-input')) getEl('vpn-proxy-url-input').value = cfg.vpn_proxy_url || '';
    if (getEl('vpn-interface-input')) getEl('vpn-interface-input').value = cfg.vpn_interface || '';
    if (getEl('vpn-username-input')) getEl('vpn-username-input').value = cfg.vpn_username || '';
    if (getEl('vpn-password-input')) getEl('vpn-password-input').value = cfg.vpn_password || '';
    if (getEl('vpn-config-content-input')) getEl('vpn-config-content-input').value = cfg.vpn_config_content || '';
    if (getEl('geo-proxy-ip-input')) getEl('geo-proxy-ip-input').value = cfg.geo_proxy_ip || '';
    if (getEl('nextdns-profile-id-input')) getEl('nextdns-profile-id-input').value = cfg.nextdns_profile_id || '';
    if (getEl('nextdns-api-key-input')) getEl('nextdns-api-key-input').value = cfg.nextdns_api_key || '';
    if (getEl('nextdns-youtube-check')) getEl('nextdns-youtube-check').checked = !!cfg.nextdns_youtube;
    if (getEl('nextdns-reddit-check')) getEl('nextdns-reddit-check').checked = !!cfg.nextdns_reddit;
    if (getEl('nextdns-monthly-limit-input')) getEl('nextdns-monthly-limit-input').value = cfg.nextdns_monthly_limit || 300000;

    const quotaBox = getEl('nextdns-quota-status-box');
    if (quotaBox && cfg.nextdns_profile_id) {
        quotaBox.style.display = 'block';
        api.apiFetch('/api/routing/nextdns-status').then(st => {
            if (!st) return;
            const badge = getEl('nextdns-status-badge'), qText = getEl('nextdns-queries-text'), pText = getEl('nextdns-percent-text'), prog = getEl('nextdns-quota-progress'), rText = getEl('nextdns-reset-text');
            if (qText) qText.textContent = `Monthly Queries: ${Number(st.monthly_queries || 0).toLocaleString()} / ${Number(st.monthly_limit || 300000).toLocaleString()}`;
            const pct = Math.min(100, Math.max(0, st.percentage_used || 0));
            if (pText) pText.textContent = `${pct.toFixed(1)}%`;
            if (prog) {
                prog.style.width = `${pct}%`;
                prog.style.background = st.quota_exceeded ? '#ef4444' : (pct > 85 ? '#f59e0b' : '#10b981');
            }
            if (badge) {
                badge.textContent = st.quota_exceeded ? 'Quota Exceeded (Fallback Active)' : 'Active (NextDNS DoT)';
                badge.style.background = st.quota_exceeded ? '#ef4444' : '#10b981';
            }
            if (rText && st.reset_date) {
                const rd = new Date(st.reset_date);
                rText.textContent = `Resets on: ${rd.toLocaleDateString(undefined, {month: 'short', day: 'numeric', year: 'numeric'})} (Auto-resumes)`;
            }
        }).catch(() => {});
    } else if (quotaBox) {
        quotaBox.style.display = 'none';
    }

    const currentOrigin = (cfg && cfg.admin_domain) ? `https://${cfg.admin_domain}` : (window.location.origin || 'https://shielddns.local');

    if (getEl('mcp-endpoint-url')) {
        getEl('mcp-endpoint-url').textContent = `${currentOrigin}/api/mcp?token=<YOUR_API_TOKEN>`;
    }
    if (getEl('mcp-antigravity-config-code')) {
        const agyConfig = JSON.stringify({
            mcpServers: {
                shielddns: {
                    url: `${currentOrigin}/api/mcp?token=<YOUR_API_TOKEN>`
                }
            }
        });
        getEl('mcp-antigravity-config-code').textContent = agyConfig;
    }

    if (getEl('update-channel')) getEl('update-channel').value = cfg.update_channel || 'stable';
    if (getEl('auto-update-enabled')) {
        const autoUpCheck = getEl('auto-update-enabled');
        autoUpCheck.checked = !!cfg.auto_update_enabled;
        const timeContainer = getEl('auto-update-time-container');
        if (timeContainer) {
            timeContainer.style.display = autoUpCheck.checked ? 'flex' : 'none';
        }
    }
    if (getEl('auto-update-hour')) getEl('auto-update-hour').value = cfg.auto_update_hour !== undefined ? cfg.auto_update_hour.toString() : '3';

    updateMFAStatus(cfg);

    const renderCustomList = (id, items) => {
        const el = getEl(id);
        if (!el) return;
        el.innerHTML = items?.map(domain => {
            const aiMeta = cfg.ai_rules && cfg.ai_rules[domain];
            const aiBadge = aiMeta ? `<span class="badge" style="background: rgba(147, 51, 234, 0.15); color: #c084fc; border: 1px solid rgba(147, 51, 234, 0.35); margin-left: 8px; font-size: 0.75rem; padding: 2px 7px; border-radius: 4px;" title="AI Guardian: ${helpers.escapeHTML(aiMeta.reason || '')} (Confidence: ${Math.round((aiMeta.confidence || 0) * 100)}%, Model: ${helpers.escapeHTML(aiMeta.model || '')})"><i class="fas fa-robot"></i> AI: ${helpers.escapeHTML(aiMeta.threat_type || 'flagged')} (${Math.round((aiMeta.confidence || 0) * 100)}%)</span>` : '';
            return `
            <div class="preset-selection-item" style="display:flex; justify-content:space-between; align-items:center;">
                <span style="display:flex; align-items:center; gap:6px;">${helpers.escapeHTML(domain)}${aiBadge}</span>
                <button type="button" class="btn btn-sm secondary" onclick="removeCustomRule('${helpers.escapeHTML(domain)}', event)" title="Remove Rule"><i class="fas fa-trash"></i></button>
            </div>`;
        }).join('') || '';
    };

    renderCustomList('custom-blocked-list', cfg.custom_blocked);
    renderCustomList('custom-allowed-list', cfg.custom_allowed);

    const mappingsList = getEl('custom-mappings-list');
    if (mappingsList) {
        mappingsList.innerHTML = Object.entries(cfg.custom_mappings || {}).map(([domain, ip]) => `
            <div class="preset-selection-item">
                <span style="flex:1">${helpers.escapeHTML(domain)}</span>
                <span class="badge secondary" style="font-family:monospace; margin-right: 15px;">${helpers.escapeHTML(ip)}</span>
                <button class="btn btn-sm secondary" onclick="removeCustomMapping('${helpers.escapeHTML(domain)}', event)" title="Remove Mapping"><i class="fas fa-trash"></i></button>
            </div>
        `).join('');
    }

    const routingList = getEl('routing-rules-list');
    if (routingList) {
        const rules = cfg.routing_rules || [];
        if (rules.length === 0) {
            routingList.innerHTML = '<p class="help" style="margin: 8px 0;">No routing rules configured. Queries use standard default routing.</p>';
        } else {
            routingList.innerHTML = rules.map(rule => {
                let badgeClass = 'secondary';
                let targetText = 'Normal Routing';
                if (rule.target === 'host') {
                    badgeClass = 'official';
                    targetText = `Host: ${rule.host_target || 'Master/Slave'}`;
                } else if (rule.target === 'wireguard') {
                    badgeClass = 'success';
                    targetText = `WireGuard: ${rule.wireguard_config || cfg.wireguard_gateway || 'VPN'}`;
                } else if (rule.target === 'vpn' || rule.target === 'geo_proxy') {
                    badgeClass = 'success';
                    const countryLabel = rule.country || cfg.vpn_default_country || 'AL';
                    targetText = `Geo-Proxy (${countryLabel})${rule.proxy_url ? ' [' + rule.proxy_url + ']' : ''}`;
                } else if (rule.target === 'nextdns') {
                    badgeClass = 'official';
                    targetText = `NextDNS: ${rule.host_target || cfg.nextdns_profile_id || 'Profile'}`;
                }
                const matchIcon = rule.match_type === 'client_ip' ? 'fa-laptop' : 'fa-globe';
                return `
                <div class="preset-selection-item" style="display: flex; align-items: center; justify-content: space-between;">
                    <div style="display: flex; align-items: center; gap: 8px; flex: 1;">
                        <i class="fas ${matchIcon}" style="color: var(--accent); font-size: 0.9rem;"></i>
                        <strong style="font-family: monospace;">${helpers.escapeHTML(rule.match)}</strong>
                        ${rule.name ? `<span class="help">(${helpers.escapeHTML(rule.name)})</span>` : ''}
                    </div>
                    <div style="display: flex; align-items: center; gap: 12px;">
                        <span class="badge ${badgeClass}">${helpers.escapeHTML(targetText)}</span>
                        <button class="btn btn-sm secondary" onclick="removeRoutingRule('${helpers.escapeHTML(rule.id || rule.match)}', event)" title="Remove Routing Rule"><i class="fas fa-trash"></i></button>
                    </div>
                </div>`;
            }).join('');
        }
    }

    const smartEngine = cfg.smart_block_engine_enabled !== false;
    const perDomainFactor = smartEngine ? 0.18 : 1.3;

    const activeBlocks = getEl('active-blocklists-list');
    if (activeBlocks) {
        activeBlocks.innerHTML = (cfg.lists || []).map((list, i) => {
            const effectiveEntries = (list.unique_entries !== undefined && list.unique_entries > 0) ? list.unique_entries : (list.entries || 0);
            const ramMB = Math.max(0, Math.round(effectiveEntries * perDomainFactor / 1024));
            const ramBadge = list.enabled ? `<span class="badge secondary" style="margin-left: 8px; font-weight: 500;">~${ramMB} MB RAM</span>` : '';
            const dedupBadge = (list.enabled && list.duplicate_of) ? `<span class="badge warning" style="margin-left: 6px; font-weight: 500;" title="Exact content duplicate of ${helpers.escapeHTML(list.duplicate_of)}">Dup of ${helpers.escapeHTML(list.duplicate_of)}</span>` :
                ((list.enabled && list.overlap_percent > 0) ? `<span class="badge secondary" style="margin-left: 6px; font-weight: 500;" title="Unique: ${(list.unique_entries || 0).toLocaleString()}, Subsumed: ${(list.subsumed_entries || 0).toLocaleString()}">${list.overlap_percent.toFixed(0)}% overlap</span>` : '');
            const cacheBadge = (list.enabled && list.cache_status) ? `<span class="badge secondary" style="margin-left: 6px; font-size: 0.7rem; opacity: 0.85;">${helpers.escapeHTML(list.cache_status)}</span>` : '';
            
            // Priority Selector
            const prio = (list.priority || 'normal').toLowerCase();
            const prioPill = `
                <select class="list-prio-select" onchange="event.stopPropagation(); window.setListPriority('${helpers.escapeHTML(list.url)}', this.value, event)" onclick="event.stopPropagation();" style="background: var(--card-bg); border: 1px solid var(--border); border-radius: 4px; color: var(--text-color); font-size: 0.75rem; padding: 2px 6px; margin-left: 6px; cursor: pointer;">
                    <option value="high" ${prio === 'high' ? 'selected' : ''}>🛡️ High (Protected)</option>
                    <option value="normal" ${prio === 'normal' ? 'selected' : ''}>⚡ Normal</option>
                    <option value="low" ${prio === 'low' ? 'selected' : ''}>📦 Low (Shed First)</option>
                </select>
            `;

            let suspendedBadge = '';
            let toggleBtnText = list.enabled ? 'Disable' : 'Enable';
            if (list.emergency_suspended) {
                suspendedBadge = `<span class="badge danger" style="margin-left: 8px; background: rgba(239, 68, 68, 0.2); color: #ef4444; border: 1px solid #ef4444;"><i class="fas fa-pause-circle"></i> Suspended (RAM Relief)</span>`;
                toggleBtnText = 'Paused (RAM Relief)';
            }

            return `
            <div class="list-item ${list.emergency_suspended ? 'suspended' : ''}" onclick="window.openListDetailsModal(${i}, 'block')">
                <div class="list-info">
                    <h3 style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px;">
                        ${helpers.escapeHTML(list.name)}
                        ${ramBadge}
                        ${dedupBadge}
                        ${cacheBadge}
                        ${suspendedBadge}
                        ${prioPill}
                    </h3>
                    <p>${helpers.escapeHTML(list.url)}</p>
                </div>
                <div class="list-actions">
                    <button class="btn btn-sm secondary" 
                        onmouseenter="window.previewProjectedRAM(${list.entries || 0}, '${helpers.escapeHTML(list.name)}', ${!list.enabled})"
                        onmouseleave="window.clearProjectedRAM()"
                        onclick="event.stopPropagation(); window.toggleList(${i}, ${!list.enabled}, 'block', event)">${toggleBtnText}</button>
                    <button class="btn btn-sm secondary danger" onclick="event.stopPropagation(); window.removeList(${i}, 'block', event)" title="Remove List"><i class="fas fa-trash"></i></button>
                </div>
            </div>
            `;
        }).join('') || '<p class="help">No active blocklists.</p>';
    }

    const activeAllows = getEl('active-allowlists-list');
    if (activeAllows) {
        activeAllows.innerHTML = (cfg.allowlists || []).map((list, i) => {
            const ramMB = Math.round((list.entries || 0) * 1.1 / 1024);
            const ramBadge = list.enabled ? `<span class="badge secondary" style="margin-left: 10px; font-weight: 500;">~${ramMB} MB RAM</span>` : '';
            return `
            <div class="list-item" onclick="window.openListDetailsModal(${i}, 'allow')">
                <div class="list-info">
                    <h3 style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px;">${helpers.escapeHTML(list.name)}${ramBadge}</h3>
                    <p>${helpers.escapeHTML(list.url)}</p>
                </div>
                <div class="list-actions">
                    <button class="btn btn-sm secondary" onclick="event.stopPropagation(); window.toggleList(${i}, ${!list.enabled}, 'allow', event)">${list.enabled ? 'Disable' : 'Enable'}</button>
                    <button class="btn btn-sm secondary danger" onclick="event.stopPropagation(); window.removeList(${i}, 'allow', event)" title="Remove List"><i class="fas fa-trash"></i></button>
                </div>
            </div>
            `;
        }).join('') || '<p class="help">No active allowlists.</p>';
    }

    const tags = getEl('blocked-countries-tags');
    if (tags) {
        tags.innerHTML = (cfg.blocked_countries || []).map(code => `
            <div class="tag">
                ${getFlagHTML(code)}
                <span>${helpers.escapeHTML(state.allCountries[code] || code)}</span>
                <span class="remove-tag" onclick="removeCountry('${helpers.escapeHTML(code)}', event)">&times;</span>
            </div>
        `).join('');
    }

    const blockedBadge = getEl('blocked-clients-count-badge');
    if (blockedBadge) {
        const count = cfg.blocked_clients?.length || 0;
        blockedBadge.textContent = `${count} Client${count !== 1 ? 's' : ''} Blocked`;
        blockedBadge.style.display = count > 0 ? 'inline-block' : 'none';
    }

    const isReplica = (state.clusterStatus && state.clusterStatus.role === 'replica') || (cfg.cluster_role === 'replica');
    applyLocks(isReplica);
}
