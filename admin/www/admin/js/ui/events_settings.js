/**
 * Settings Form & Save Logic
 */
import * as api from '../services/api.js';
import * as helpers from './helpers.js';
import { state, getEl } from '../core/state.js';
import { renderConfig } from './renderers.js';
import { requestNotificationPermission } from '../core/notifications.js';
import { setRefreshIntervals } from '../core/refresh_manager.js';
import { initAppShell } from '../core/app_shell.js';

export function setSettingsDirty(dirty) {
    state.isDirty = dirty;
    const footer = document.querySelector('.settings-save-footer');
    const status = getEl('settings-save-status');
    if (!footer) return;

    if (dirty) {
        footer.classList.add('visible');
        if (status) {
            status.innerHTML = `<strong>UNSAVED</strong> Configuration changed. Please save to apply.`;
            status.classList.add('dirty');
        }
    } else {
        footer.classList.remove('visible');
        if (status) {
            status.classList.remove('dirty');
            status.innerHTML = `All changes must be saved. Reboot might be required for core changes.`;
        }
    }
}

export async function saveConfig(fetchConfig) {
    const saveBtn = getEl('save-settings-btn') || document.querySelector('.settings-save-footer .btn.primary') || document.querySelector('#settings-form button[type="submit"]');
    helpers.setBtnLoading(saveBtn, true, 'Saving...');

    const upstreams = getEl('upstreams-input')?.value.split(',').map(s => s.trim()).filter(Boolean);
    const dotUpstreams = getEl('dot-upstreams-input')?.value.split(',').map(s => s.trim()).filter(Boolean);
    
    const newConfig = {
        ...state.currentConfig,
        upstreams,
        upstream_dot: dotUpstreams,
        prefer_encrypted: getEl('prefer-encrypted-check')?.checked,
        doh3_enabled: getEl('doh3-enabled-check')?.checked,
        ech_optimization_enabled: getEl('ech-optimization-check')?.checked,
        admin_domain: getEl('admin-domain-input')?.value.trim() || state.currentConfig.admin_domain,
        trusted_host_domains: getEl('trusted-host-domains-input') ? getEl('trusted-host-domains-input').value.split(',').map(s => s.trim()).filter(Boolean) : (state.currentConfig?.trusted_host_domains || []),
        block_page_ip: getEl('block-ip-input')?.value.trim() || state.currentConfig.block_page_ip,
        debug_mode: getEl('debug-mode-check')?.checked,
        sign_mobileconfig: getEl('sign-mobileconfig-check')?.checked,
        abuse_detection_enabled: getEl('abuse-detection-check')?.checked,
        dnssec_enabled: getEl('dnssec-check')?.checked,
        serve_stale: getEl('serve-stale-check')?.checked,
        use_fastest_upstream: getEl('smart-upstream-check')?.checked,
        smart_selection_policy: getEl('smart-selection-policy-input')?.value || 'fastest',
        latency_test_interval: parseInt(getEl('latency-interval-input')?.value) || 10,
        diagnostics_refresh_interval: parseInt(getEl('diagnostics-interval-input')?.value) || 600,
        retention_days: parseInt(getEl('retention-input')?.value) || 30,
        doh_rate_limit: (parseInt(getEl('doh-rate-limit-input')?.value, 10) || 0) || state.currentConfig?.doh_rate_limit || 50,
        rate_limit_rate: !isNaN(parseInt(getEl('rate-limit-rate-input')?.value, 10)) ? parseInt(getEl('rate-limit-rate-input')?.value, 10) : (state.currentConfig?.rate_limit_rate ?? 50),
        rate_limit_burst: !isNaN(parseInt(getEl('rate-limit-burst-input')?.value, 10)) ? parseInt(getEl('rate-limit-burst-input')?.value, 10) : (state.currentConfig?.rate_limit_burst ?? 100),
        abuse_dga_threshold: parseFloat(getEl('abuse-dga-threshold-input')?.value) || 3.8,
        abuse_dga_min_len: parseInt(getEl('abuse-dga-min-len-input')?.value) || 8,
        malicious_ip_blocking_enabled: getEl('malicious-check')?.checked,
        malicious_ip_interval: parseInt(getEl('malicious-interval-input')?.value) || 8,
        verify_upstream_tls: getEl('verify-upstream-tls-check')?.checked,
        mcp_server_enabled: getEl('mcp-server-enabled-check')?.checked,
        cluster_role: getEl('cluster-role-select')?.value || state.currentConfig?.cluster_role || 'standalone',
        cluster_instance_type: getEl('cluster-inst-type-select')?.value || state.currentConfig?.cluster_instance_type || 'private',
        cluster_node_name: getEl('cluster-node-name-input')?.value !== undefined ? getEl('cluster-node-name-input')?.value.trim() : (state.currentConfig?.cluster_node_name || ''),
        cluster_log_sharing_mode: getEl('cluster-log-sharing-select')?.value || state.currentConfig?.cluster_log_sharing_mode || 'local_only',
        cluster_worker_domain: getEl('cluster-worker-domain-input')?.value !== undefined ? getEl('cluster-worker-domain-input')?.value.trim() : (state.currentConfig?.cluster_worker_domain || ''),
        cluster_failover_mode: getEl('cluster-failover-check') ? getEl('cluster-failover-check').checked : (state.currentConfig?.cluster_failover_mode || false),
        cluster_sync_interval: parseInt(getEl('cluster-sync-interval')?.value || '0', 10) || state.currentConfig?.cluster_sync_interval || 0,
        ai_enabled: !!getEl('ai-enabled-check')?.checked,
        ai_base_url: getEl('ai-base-url-input')?.value.trim() || 'http://127.0.0.1:20128/v1',
        ai_api_key: getEl('ai-api-key-input')?.value.trim() || '',
        ai_model: getEl('ai-model-input')?.value.trim() || 'security-threat-cascade',
        ai_auto_block_threats: !!getEl('ai-auto-block-threats-check')?.checked,
        ai_auto_block_ads: !!getEl('ai-auto-block-ads-check')?.checked,
        ai_auto_flag_false_positives: !!getEl('ai-auto-flag-fp-check')?.checked,
        ai_confidence_threshold: (parseFloat(getEl('ai-confidence-input')?.value) || 80) / 100,
        ai_audit_interval_minutes: parseInt(getEl('ai-audit-interval-input')?.value, 10) || 5,
        server_country: getEl('manual-server-country-select')?.value || '',
        update_channel: getEl('update-channel')?.value || 'stable',
        anonymize_client_ips: getEl('anonymize-client-ips-check')?.checked,
        dns_rebinding_protection: getEl('dns-rebinding-protection-check')?.checked,
        smart_block_engine_enabled: getEl('smart-block-engine-check') ? getEl('smart-block-engine-check').checked : (state.currentConfig?.smart_block_engine_enabled !== false),
        auto_compress_blocklists: getEl('auto-compress-blocklists-check') ? getEl('auto-compress-blocklists-check').checked : (state.currentConfig?.auto_compress_blocklists !== false),
        list_cache_enabled: getEl('list-cache-enabled-check') ? getEl('list-cache-enabled-check').checked : (state.currentConfig?.list_cache_enabled !== false),
        list_fetch_concurrency: parseInt(getEl('list-fetch-concurrency-input')?.value, 10) || 6,
        cname_cloaking_enabled: getEl('cname-cloaking-check') ? getEl('cname-cloaking-check').checked : (state.currentConfig?.cname_cloaking_enabled !== false),
        policy_proxy_fast_mappings: getEl('policy-proxy-fast-mappings-check') ? getEl('policy-proxy-fast-mappings-check').checked : (state.currentConfig?.policy_proxy_fast_mappings !== false),
        negative_cache_ttl_seconds: !isNaN(parseInt(getEl('negative-cache-ttl-input')?.value, 10)) ? parseInt(getEl('negative-cache-ttl-input').value, 10) : 300,
        max_query_rows: parseInt(getEl('max-query-rows-input')?.value, 10) || 2000000,
        stats_refresh_interval_seconds: parseInt(getEl('stats-refresh-interval-input')?.value, 10) || 300,
        nextdns_quota_sync_interval_minutes: parseInt(getEl('nextdns-quota-sync-interval-input')?.value, 10) || 60,
        geo_acl_private_fast_allow: getEl('geo-acl-private-fast-allow-check') ? getEl('geo-acl-private-fast-allow-check').checked : (state.currentConfig?.geo_acl_private_fast_allow !== false),
        replica_retention_days: parseInt(getEl('replica-retention-input')?.value, 10) || 3,
        geo_block_on_replicas: !!getEl('geo-block-on-replicas-check')?.checked,
        strip_ecs: getEl('strip-ecs-check')?.checked,
        youtube_adblock_enabled: !!getEl('youtube-adblock-check')?.checked,
        twitch_adblock_enabled: !!getEl('twitch-adblock-check')?.checked,
        reddit_adblock_enabled: !!getEl('reddit-adblock-check')?.checked,
        spotify_adblock_enabled: !!getEl('spotify-adblock-check')?.checked,
        social_adblock_enabled: !!getEl('social-adblock-check')?.checked,
        smarttv_adblock_enabled: !!getEl('smarttv-adblock-check')?.checked,
        vpn_provider: getEl('vpn-provider-select')?.value || 'privado',
        vpn_mode: getEl('vpn-mode-select')?.value || 'proxy',
        vpn_default_country: getEl('vpn-country-select')?.value || 'AL',
        vpn_proxy_url: getEl('vpn-proxy-url-input')?.value.trim() || '',
        vpn_interface: getEl('vpn-interface-input')?.value.trim() || '',
        vpn_username: getEl('vpn-username-input')?.value.trim() || '',
        vpn_password: getEl('vpn-password-input')?.value || '',
        vpn_config_content: getEl('vpn-config-content-input')?.value.trim() || '',
        geo_proxy_ip: getEl('geo-proxy-ip-input')?.value.trim() || '',
        nextdns_profile_id: getEl('nextdns-profile-id-input')?.value.trim() || '',
        nextdns_api_key: getEl('nextdns-api-key-input')?.value.trim() || '',
        nextdns_monthly_limit: parseInt(getEl('nextdns-monthly-limit-input')?.value, 10) || 300000,
        nextdns_youtube: !!getEl('nextdns-youtube-check')?.checked,
        nextdns_reddit: !!getEl('nextdns-reddit-check')?.checked,
        oidc_enabled: getEl('oidc-enabled-check') ? !!getEl('oidc-enabled-check').checked : !!state.currentConfig?.oidc_enabled,
        oidc_force_sso: getEl('oidc-force-sso-check') ? !!getEl('oidc-force-sso-check').checked : !!state.currentConfig?.oidc_force_sso,
        oidc_provider_name: getEl('oidc-provider-name-input')?.value.trim() ?? (state.currentConfig?.oidc_provider_name || ''),
        oidc_issuer_url: getEl('oidc-issuer-url-input')?.value.trim() ?? (state.currentConfig?.oidc_issuer_url || ''),
        oidc_client_id: getEl('oidc-client-id-input')?.value.trim() ?? (state.currentConfig?.oidc_client_id || ''),
        oidc_redirect_url: getEl('oidc-redirect-uri-input')?.value.trim() ?? (state.currentConfig?.oidc_redirect_url || ''),
        oidc_allowed_users: getEl('oidc-allowed-users-input')
            ? getEl('oidc-allowed-users-input').value.split(',').map(s => s.trim()).filter(Boolean)
            : (state.currentConfig?.oidc_allowed_users || []),
        oidc_user_mapping: getEl('oidc-user-mapping-input')
            ? Object.fromEntries(
                getEl('oidc-user-mapping-input').value
                    .split(',')
                    .map(s => s.trim())
                    .filter(Boolean)
                    .map(pair => {
                        const sep = pair.includes('=') ? '=' : ':';
                        const idx = pair.indexOf(sep);
                        return idx > 0 ? [pair.slice(0, idx).trim(), pair.slice(idx + 1).trim()] : null;
                    })
                    .filter(Boolean)
            )
            : (state.currentConfig?.oidc_user_mapping || {})
    };

    const oidcSecretInput = getEl('oidc-client-secret-input')?.value;
    if (oidcSecretInput && oidcSecretInput.trim() !== '') {
        newConfig.oidc_client_secret = oidcSecretInput.trim();
    }

    try {
        await api.apiFetch(api.endpoints.config, {
            method: 'POST',
            body: JSON.stringify(newConfig)
        });
        state.currentConfig = newConfig;
        helpers.showToast('Configuration saved successfully!');
        setSettingsDirty(false);
        renderConfig(state.currentConfig);
        if (typeof fetchConfig === 'function') {
            await fetchConfig();
        }
    } catch (e) {
        helpers.showAlert('Failed to save configuration: ' + e.message);
    } finally {
        helpers.setBtnLoading(saveBtn, false);
    }
}

export function initSettingsEvents(fetchConfig) {
    let activeSettingsTab = 'all';

    const settingsTabCategories = {
        dns: ['dns', 'security'],
        connections: ['access', 'cluster', 'integrations'],
        system: ['system'],
    };

    const filterSettings = () => {
        const query = getEl('settings-search-input')?.value.toLowerCase().trim() || '';
        const sections = document.querySelectorAll('#settings-form .settings-section, #settings .settings-section');

        sections.forEach(section => {
            const category = section.getAttribute('data-category');
            const allowedCategories = settingsTabCategories[activeSettingsTab];
            const matchesTab = (
                activeSettingsTab === 'all'
                || (allowedCategories ? allowedCategories.includes(category) : category === activeSettingsTab)
                || query !== ''
            );
            
            if (!matchesTab) {
                section.style.display = 'none';
                return;
            }

            let sectionHasMatch = false;
            const groups = section.querySelectorAll('.form-group, .checkbox-group, .table-header-actions, .card.overflow-x');
            const h2 = section.querySelector('h2');
            const titleMatch = h2 && h2.textContent.toLowerCase().includes(query);

            if (titleMatch && query !== '') {
                sectionHasMatch = true;
                groups.forEach(g => g.style.display = '');
            } else {
                groups.forEach(group => {
                    const text = group.textContent.toLowerCase();
                    const isMatch = (query === '' || text.includes(query));
                    group.style.display = isMatch ? '' : 'none';
                    if (isMatch) sectionHasMatch = true;
                });
            }

            section.style.display = sectionHasMatch ? '' : 'none';
        });
    };

    const tabNav = getEl('settings-tabs-nav');
    tabNav?.querySelectorAll('.settings-tab-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            tabNav.querySelectorAll('.settings-tab-btn').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            activeSettingsTab = btn.getAttribute('data-tab') || 'all';

            const searchInput = getEl('settings-search-input');
            if (searchInput && searchInput.value) {
                searchInput.value = '';
            }
            filterSettings();
        });
    });

    const settingsSearchInput = getEl('settings-search-input');
    settingsSearchInput?.addEventListener('input', () => {
        filterSettings();
    });

    const settingsPresetSelector = getEl('settings-preset-selector');
    settingsPresetSelector?.addEventListener('change', (e) => {
        const val = e.target.value;
        if (!val) return;
        
        const host = window.location.hostname || 'shielddns.local';
        
        if (val === 'shielddns') {
            state.currentConfig.upstreams = ["86.54.11.100", "1.1.1.1", "9.9.9.9", "8.8.8.8", "1.0.0.1"];
            state.currentConfig.upstream_dot = ["unfiltered.joindns4.eu", "dns.quad9.net", "one.one.one.one", "dns.google"];
            state.currentConfig.prefer_encrypted = true;
            state.currentConfig.admin_domain = host;
            state.currentConfig.block_page_ip = host;
            state.currentConfig.sign_mobileconfig = true;
            state.currentConfig.abuse_detection_enabled = true;
            state.currentConfig.dnssec_enabled = true;
            state.currentConfig.serve_stale = true;
            state.currentConfig.use_fastest_upstream = true;
            state.currentConfig.smart_selection_policy = "fastest";
            state.currentConfig.latency_test_interval = 10;
            state.currentConfig.diagnostics_refresh_interval = 30;
            state.currentConfig.retention_days = 30;
            state.currentConfig.malicious_ip_blocking_enabled = true;
            state.currentConfig.malicious_ip_interval = 8;
            state.currentConfig.verify_upstream_tls = true;
            state.currentConfig.blocked_countries = [];
            state.currentConfig.youtube_adblock_enabled = false;
        } else if (val === 'minimal') {
            state.currentConfig.upstreams = ["86.54.11.100", "1.1.1.1", "9.9.9.9", "8.8.8.8", "1.0.0.1"];
            state.currentConfig.upstream_dot = ["unfiltered.joindns4.eu", "dns.quad9.net", "one.one.one.one", "dns.google"];
            state.currentConfig.prefer_encrypted = true;
            state.currentConfig.admin_domain = host;
            state.currentConfig.block_page_ip = host;
            state.currentConfig.sign_mobileconfig = false;
            state.currentConfig.abuse_detection_enabled = false;
            state.currentConfig.dnssec_enabled = true;
            state.currentConfig.serve_stale = true;
            state.currentConfig.use_fastest_upstream = true;
            state.currentConfig.smart_selection_policy = "fastest";
            state.currentConfig.latency_test_interval = 10;
            state.currentConfig.diagnostics_refresh_interval = 60;
            state.currentConfig.retention_days = 7;
            state.currentConfig.malicious_ip_blocking_enabled = false;
            state.currentConfig.malicious_ip_interval = 24;
            state.currentConfig.verify_upstream_tls = true;
            state.currentConfig.blocked_countries = [];
            state.currentConfig.youtube_adblock_enabled = false;
        } else if (val === 'maxperf') {
            state.currentConfig.upstreams = ["86.54.11.100", "1.1.1.1", "9.9.9.9", "8.8.8.8", "1.0.0.1"];
            state.currentConfig.upstream_dot = ["unfiltered.joindns4.eu", "dns.quad9.net", "one.one.one.one", "dns.google"];
            state.currentConfig.prefer_encrypted = true;
            state.currentConfig.admin_domain = host;
            state.currentConfig.block_page_ip = host;
            state.currentConfig.sign_mobileconfig = true;
            state.currentConfig.abuse_detection_enabled = true;
            state.currentConfig.dnssec_enabled = true;
            state.currentConfig.serve_stale = true;
            state.currentConfig.use_fastest_upstream = true;
            state.currentConfig.smart_selection_policy = "fastest";
            state.currentConfig.latency_test_interval = 5;
            state.currentConfig.diagnostics_refresh_interval = 300;
            state.currentConfig.retention_days = 14;
            state.currentConfig.malicious_ip_blocking_enabled = true;
            state.currentConfig.malicious_ip_interval = 12;
            state.currentConfig.verify_upstream_tls = true;
            state.currentConfig.blocked_countries = [];
            state.currentConfig.youtube_adblock_enabled = false;
        } else if (val === 'faserf') {
            state.currentConfig.upstreams = ["86.54.11.100", "9.9.9.9", "1.1.1.1", "8.8.8.8", "1.0.0.1"];
            state.currentConfig.upstream_dot = ["unfiltered.joindns4.eu", "dns.quad9.net", "one.one.one.one", "dns.google"];
            state.currentConfig.prefer_encrypted = true;
            state.currentConfig.admin_domain = "";
            state.currentConfig.block_page_ip = "";
            state.currentConfig.sign_mobileconfig = true;
            state.currentConfig.abuse_detection_enabled = true;
            state.currentConfig.dnssec_enabled = false;
            state.currentConfig.serve_stale = true;
            state.currentConfig.use_fastest_upstream = true;
            state.currentConfig.smart_selection_policy = "fastest";
            state.currentConfig.latency_test_interval = 15;
            state.currentConfig.diagnostics_refresh_interval = 300;
            state.currentConfig.retention_days = 90;
            state.currentConfig.malicious_ip_blocking_enabled = true;
            state.currentConfig.malicious_ip_interval = 12;
            state.currentConfig.verify_upstream_tls = true;
            state.currentConfig.blocked_countries = ["CN", "RU", "IR", "KP", "VN", "BR", "BY", "IQ", "UA"];
            state.currentConfig.trusted_host_domains = [".ts.net"];
            state.currentConfig.youtube_adblock_enabled = true;
            state.currentConfig.twitch_adblock_enabled = true;
            state.currentConfig.reddit_adblock_enabled = true;
            state.currentConfig.spotify_adblock_enabled = true;
            state.currentConfig.social_adblock_enabled = true;
            state.currentConfig.smarttv_adblock_enabled = true;
            state.currentConfig.vpn_provider = "privado";
            state.currentConfig.vpn_default_country = "AL";
            state.currentConfig.vpn_proxy_url = "http://127.0.0.1:18888";
        }
        
        renderConfig(state.currentConfig);
        setSettingsDirty(true);
        helpers.showToast(`Loaded preset: ${val}`);
        settingsPresetSelector.value = "";
    });

    window.saveShieldSettings = () => saveConfig(fetchConfig);
    const saveBtn = getEl('save-settings-btn');
    if (saveBtn) {
        saveBtn.addEventListener('click', (e) => {
            e.preventDefault();
            saveConfig(fetchConfig);
        });
    }

    const aiAuditBtn = getEl('run-ai-audit-now-btn');
    if (aiAuditBtn) {
        aiAuditBtn.addEventListener('click', async (e) => {
            e.preventDefault();
            aiAuditBtn.disabled = true;
            aiAuditBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Auditing...';
            try {
                const res = await api.apiFetch('/api/ai/audit', { method: 'POST' });
                if (res) {
                    helpers.showToast(`AI Audit complete: Inspected ${res.domains_inspected || 0} domains, found ${res.threats_detected || 0} threats, auto-blocked ${res.auto_blocked_domains?.length || 0}.`);
                    if (fetchConfig) fetchConfig();
                }
            } catch (err) {
                helpers.showToast('AI Audit failed: ' + (err.message || err), 'error');
            } finally {
                aiAuditBtn.disabled = false;
                aiAuditBtn.innerHTML = '<i class="fas fa-play"></i> Run AI Audit Now';
            }
        });
    }

    const settingsForm = getEl('settings-form');
    settingsForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        saveConfig(fetchConfig);
    });

    settingsForm?.addEventListener('input', () => setSettingsDirty(true));
    settingsForm?.addEventListener('change', () => setSettingsDirty(true));

    const settingsContainer = getEl('settings');
    if (settingsContainer) {
        ['input', 'change'].forEach(evt => {
            settingsContainer.addEventListener(evt, (e) => {
                if (e.target.id === 'settings-search-input') return;
                setSettingsDirty(true);
            });
        });
        settingsContainer.addEventListener('reset', () => setSettingsDirty(false));
    }

    window.setSettingsDirty = setSettingsDirty;

    getEl('enable-pwa-notify-btn')?.addEventListener('click', async () => {
        const perm = await requestNotificationPermission();
        helpers.showToast(`Browser notifications: ${perm}`, perm === 'granted' ? 'success' : 'info');
    });

    getEl('save-integrations-btn')?.addEventListener('click', async () => {
        const payload = {
            openwrt: {
                enabled: Boolean(getEl('int-openwrt-enabled')?.checked),
                base_url: getEl('int-openwrt-url')?.value.trim() || '',
                auth_mode: 'bearer',
                username: getEl('int-openwrt-user')?.value.trim() || '',
                secret: getEl('int-openwrt-secret')?.value || '',
                save_credentials: Boolean(getEl('int-openwrt-save')?.checked)
            },
            fritzbox: {
                enabled: Boolean(getEl('int-fritz-enabled')?.checked),
                base_url: getEl('int-fritz-url')?.value.trim() || '',
                username: getEl('int-fritz-user')?.value.trim() || '',
                secret: getEl('int-fritz-secret')?.value || '',
                save_credentials: Boolean(getEl('int-fritz-save')?.checked)
            },
            refresh_intervals: {
                shielddns_sec: Number(getEl('int-refresh-shielddns')?.value || 10),
                openwrt_sec: Number(getEl('int-refresh-openwrt')?.value || 15),
                fritzbox_sec: Number(getEl('int-refresh-fritz')?.value || 15),
                topology_sec: Number(getEl('int-refresh-topology')?.value || 30)
            }
        };
        try {
            await api.apiFetch(api.endpoints.integrations, { method: 'POST', body: JSON.stringify(payload) });
            setRefreshIntervals(payload.refresh_intervals);
            await initAppShell();
            helpers.showToast('Integrations & refresh intervals saved', 'success');
        } catch (err) {
            helpers.showToast('Failed to save integrations: ' + err.message, 'error');
        }
    });
}
