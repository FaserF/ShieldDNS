/**
 * Settings Preset Selector, Custom Rules, Mappings & Routing Event Handlers
 */
import * as api from '../services/api.js';
import * as helpers from './helpers.js';
import { state, getEl } from '../core/state.js';
import { renderConfig } from './renderers.js';
import * as fetchService from '../services/fetch.js';
import { setSettingsDirty } from './events_settings.js';

export function initRuleEvents(fetchConfig) {
    // Preset Selection Settings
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
        } else if (val === 'faserf') {
            state.currentConfig.upstreams = ["86.54.11.100", "9.9.9.9", "1.1.1.1", "8.8.8.8", "1.0.0.1"];
            state.currentConfig.upstream_dot = ["unfiltered.joindns4.eu", "dns.quad9.net", "one.one.one.one", "dns.google"];
            state.currentConfig.prefer_encrypted = true;
            state.currentConfig.admin_domain = "dns.fabiseitz.de";
            state.currentConfig.block_page_ip = "89.168.74.120";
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
            state.currentConfig.trusted_host_domains = [".ts.net", ".fabiseitz.de", "fabiseitz.de"];
            state.currentConfig.youtube_adblock_enabled = true;
            state.currentConfig.vpn_provider = "privado";
            state.currentConfig.vpn_default_country = "AL";
            state.currentConfig.vpn_proxy_url = "http://127.0.0.1:18888";
        }
        
        renderConfig(state.currentConfig);
        setSettingsDirty(true);
        helpers.showToast(`Loaded preset: ${val}`);
        settingsPresetSelector.value = "";
    });

    window.addCustomRule = async (action, domainArg, event) => {
        const type = action === 'blocked' ? 'block' : (action === 'allowed' ? 'allow' : action);
        const inputId = action === 'blocked' ? 'custom-block-input' : 'custom-allow-input';
        const domain = domainArg || getEl(inputId)?.value.trim();
        
        if (!domain) return;
        
        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Saving...');
        
        try {
            await api.apiFetch(api.endpoints.addRule, {
                method: 'POST',
                body: JSON.stringify({ domain, type })
            });
            if (getEl(inputId)) getEl(inputId).value = '';
            helpers.showToast(`${domain} added to ${action} list.`);
            fetchConfig();
            fetchService.fetchStats();
        } catch (err) { 
            helpers.showAlert('Failed to add rule: ' + err.message); 
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    };

    window.addCustomMapping = async (event) => {
        const domain = getEl('custom-map-domain')?.value.trim();
        const ip = getEl('custom-map-ip')?.value.trim();
        if (!domain || !ip) return helpers.showAlert('Both Domain and IP are required.');
        
        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Adding Mapping...');

        try {
            await api.apiFetch(api.endpoints.addRule, {
                method: 'POST',
                body: JSON.stringify({ domain, ip, type: 'mapping' })
            });
            if (getEl('custom-map-domain')) getEl('custom-map-domain').value = '';
            if (getEl('custom-map-ip')) getEl('custom-map-ip').value = '';
            helpers.showToast(`Mapping ${domain} -> ${ip} created.`);
            fetchConfig();
            fetchService.fetchStats();
        } catch (err) { 
            helpers.showAlert('Failed to add mapping: ' + err.message); 
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    };

    window.addRoutingRule = async (event) => {
        const match = getEl('routing-match-input')?.value.trim();
        const target = getEl('routing-target-select')?.value;
        const targetParam = getEl('routing-target-param')?.value.trim();

        if (!match) return helpers.showAlert('Match criteria (Domain or IP) is required.');

        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Adding Route...');

        const isVpnTarget = target === 'vpn' || target === 'geo_proxy';
        const isProxyUrl = isVpnTarget && (targetParam.includes('://') || targetParam.includes(':'));
        const payload = {
            match,
            target: target || 'default',
            host_target: (target === 'host' || target === 'nextdns') ? targetParam : '',
            wireguard_config: target === 'wireguard' ? targetParam : '',
            country: (isVpnTarget && !isProxyUrl) ? (targetParam || state.currentConfig?.vpn_default_country || 'AL') : '',
            proxy_url: isProxyUrl ? targetParam : '',
            enabled: true
        };

        try {
            await api.apiFetch(api.endpoints.routingRules, {
                method: 'POST',
                body: JSON.stringify(payload)
            });
            if (getEl('routing-match-input')) getEl('routing-match-input').value = '';
            if (getEl('routing-target-param')) getEl('routing-target-param').value = '';
            helpers.showToast(`Routing rule for ${match} saved.`);
            fetchConfig();
            fetchService.fetchStats();
        } catch (err) {
            helpers.showAlert('Failed to add routing rule: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    };

    window.removeRoutingRule = async (ruleIdOrMatch, event) => {
        if (!await helpers.showConfirm(`Remove routing rule for ${ruleIdOrMatch}?`)) return;

        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Removing...');

        try {
            await api.apiFetch(`${api.endpoints.routingRules}?id=${encodeURIComponent(ruleIdOrMatch)}`, {
                method: 'DELETE'
            });
            helpers.showToast('Routing rule removed');
            fetchConfig();
            fetchService.fetchStats();
        } catch (err) {
            helpers.showAlert('Failed to remove routing rule: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    };
}
