/**
 * Window Hooks for HTML inline onclick compatibility
 */
import { state, getEl } from '../core/state.js';
import * as auth from '../core/auth.js';
import * as nav from '../core/navigation.js';
import * as fetchService from '../services/fetch.js';
import * as events from './events.js';
import * as render from './renderers.js';
import * as api from '../services/api.js';
import * as helpers from './helpers.js';
import { showActivityOverlay, hideActivityOverlay } from './activity.js';

export function registerWindowHooks(refreshAll) {

    window.nextSetupStep = auth.nextSetupStep;
    window.fetchQueries = fetchService.fetchQueries;
    window.navigateTo = nav.navigateTo;
    window.refreshAll = refreshAll;
    window.showDomainDetails = (domain) => fetchService.fetchDomainDetails(domain);
    window.showIPDetails = (ip) => fetchService.fetchIPDetails(ip);

    window.toggleLiveUpdate = () => {
        state.liveUpdatesEnabled = !state.liveUpdatesEnabled;
        const btn = document.getElementById('live-update-toggle');
        if (btn) {
            if (state.liveUpdatesEnabled) {
                btn.innerHTML = '<i class="fas fa-pause"></i> <span>Pause Live</span>';
                btn.classList.remove('primary');
            } else {
                btn.innerHTML = '<i class="fas fa-play"></i> <span>Resume Live</span>';
                btn.classList.add('primary');
            }
        }
    };

    window.previewProjectedRAM = render.previewProjectedRAM;
    window.clearProjectedRAM = render.clearProjectedRAM;

    window.setListPriority = async (url, priority, event) => {
        try {
            await api.apiFetch(api.endpoints.setListPriority, {
                method: 'POST',
                body: JSON.stringify({ url, priority })
            });
            helpers.showToast(`Priority set to ${priority.toUpperCase()}`);
            fetchService.fetchConfig();
        } catch (e) {
            helpers.showAlert(`Failed to set priority: ${e.message}`);
        }
    };

    window.restoreShedLists = async (event) => {
        const btn = event?.currentTarget || getEl('restore-shed-lists-btn');
        helpers.setBtnLoading(btn, true, 'Restoring...');
        try {
            const res = await api.apiFetch(api.endpoints.restoreShedLists, { method: 'POST' });
            helpers.showToast(res.message || 'Lists restored successfully');
            fetchService.fetchConfig();
            fetchService.fetchStats();
        } catch (e) {
            helpers.showAlert(`Failed to restore shed lists: ${e.message}`);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    };

    window.addPreset = async (name, url, event) => {
        const listUrl = (url || '').toLowerCase().trim();
        if ((state.currentConfig.lists || []).some(l => (l.url || '').toLowerCase().trim() === listUrl)) {
            return helpers.showToast('List already added', 'info');
        }

        const presetObj = (state.blockPresets || []).find(p => (p.url || '').toLowerCase().trim() === listUrl);
        const entries = presetObj?.entries || 0;
        const deltaMB = Math.round(entries * 1.3 / 1024);
        const stats = state.latestStats || {};
        const totalMB = Number(stats.ram_total_mb || 4096);
        const domainCount = Number(stats.blocked_domains || 0);
        const currentShieldMB = Number(stats.coredns_estimated_mb || (domainCount * 1.3 / 1024));
        const budgetMB = Number(stats.ram_budget_mb || (state.currentConfig.max_ram_budget_mb > 0 ? state.currentConfig.max_ram_budget_mb : Math.max(256, totalMB * 0.8)));

        if (currentShieldMB + deltaMB > budgetMB) {
            if (!await helpers.showConfirm(
                `Adding "${name}" (+${entries.toLocaleString()} domains, +~${deltaMB} MB RAM) will exceed your safe RAM budget of ${Math.round(budgetMB)} MB. This could cause high latency or host lockups.\n\nDo you want to proceed anyway?`,
                'RAM Budget Warning',
                true
            )) {
                return;
            }
        }

        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Adding...');
        showActivityOverlay('Adding Blocklist', `Downloading and processing ${name}...`);

        if (!state.currentConfig.lists) state.currentConfig.lists = [];
        state.currentConfig.lists.push({ name, url, enabled: true });
        try {
            await events.saveConfig(fetchService.fetchConfig);
            helpers.showToast(`${name} added!`);
            hideActivityOverlay(true);
        } catch (e) {
            hideActivityOverlay(false);
            helpers.showAlert('Failed to add preset: ' + e.message);
        } finally {
            helpers.setBtnLoading(btn, false);
            fetchService.fetchPresets(); // Refresh presets UI
        }
    };

    window.addAllowPreset = async (name, url, event) => {
        const listUrl = (url || '').toLowerCase().trim();
        if ((state.currentConfig.allowlists || []).some(l => (l.url || '').toLowerCase().trim() === listUrl)) {
            return helpers.showToast('Allowlist already added', 'info');
        }

        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Adding...');
        showActivityOverlay('Adding Allowlist', `Processing ${name} preset...`);

        if (!state.currentConfig.allowlists) state.currentConfig.allowlists = [];
        state.currentConfig.allowlists.push({ name, url, enabled: true, category: 'Official' });
        try {
            await events.saveConfig(fetchService.fetchConfig);
            helpers.showToast(`${name} added to Allowlist!`);
            hideActivityOverlay(true);
        } catch (e) {
            hideActivityOverlay(false);
            helpers.showAlert('Failed to add allow preset: ' + e.message);
        } finally {
            helpers.setBtnLoading(btn, false);
            fetchService.fetchAllowlistPresets(); // Refresh UI
        }
    };

    window.removeCustomRule = async (domain, event) => {
        if (!await helpers.showConfirm(`Are you sure you want to remove the rule for ${domain}?`, 'Remove Rule', true)) return;

        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Removing...');

        try {
            await api.apiFetch(api.endpoints.removeRule, {
                method: 'POST',
                body: JSON.stringify({ domain })
            });
            helpers.showToast('Rule removed');
            fetchService.fetchConfig();
        } catch (e) { 
            helpers.setBtnLoading(btn, false);
            helpers.showAlert(`Failed to remove rule: ${e.message}`); 
        }
    };

    window.removeCustomMapping = async (domain, event) => {
        if (!await helpers.showConfirm(`Are you sure you want to remove the mapping for ${domain}?`)) return;

        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Removing...');

        try {
            await api.apiFetch(api.endpoints.removeRule, {
                method: 'POST',
                body: JSON.stringify({ domain })
            });
            helpers.showToast('Mapping removed');
            fetchService.fetchConfig();
        } catch (e) { 
            helpers.setBtnLoading(btn, false);
            helpers.showAlert(`Failed to remove mapping: ${e.message}`); 
        }
    };

    window.toggleList = async (idx, enabled, type, event) => {
        const list = type === 'block' ? state.currentConfig.lists[idx] : state.currentConfig.allowlists[idx];

        // Clear any active projected preview on click
        render.clearProjectedRAM();

        if (enabled && type === 'block' && list) {
            const entries = list.entries || 0;
            const deltaMB = Math.round(entries * 1.3 / 1024);
            const stats = state.latestStats || {};
            const totalMB = Number(stats.ram_total_mb || 4096);
            const domainCount = Number(stats.blocked_domains || 0);
            const currentShieldMB = Number(stats.coredns_estimated_mb || (domainCount * 1.3 / 1024));
            const budgetMB = Number(stats.ram_budget_mb || (state.currentConfig.max_ram_budget_mb > 0 ? state.currentConfig.max_ram_budget_mb : Math.max(256, totalMB * 0.8)));

            if (currentShieldMB + deltaMB > budgetMB) {
                if (!await helpers.showConfirm(
                    `Enabling "${list.name}" (+${entries.toLocaleString()} domains, +~${deltaMB} MB RAM) will exceed your safe RAM budget of ${Math.round(budgetMB)} MB.\n\nDo you want to proceed anyway?`,
                    'RAM Budget Warning',
                    true
                )) {
                    return;
                }
            }
        }

        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Saving...');

        if (type === 'block') {
            state.currentConfig.lists[idx].enabled = enabled;
            // If enabling, clear emergency suspended flag
            if (enabled) state.currentConfig.lists[idx].emergency_suspended = false;
        } else {
            state.currentConfig.allowlists[idx].enabled = enabled;
        }

        try {
            await api.apiFetch(api.endpoints.config, { method: 'POST', body: JSON.stringify(state.currentConfig) });
            helpers.showToast(enabled ? 'List enabled' : 'List disabled');
            fetchService.fetchConfig();
        } catch(e) { 
            helpers.setBtnLoading(btn, false);
            helpers.showAlert('Failed to toggle list: ' + e.message); 
        }
    };

    window.removeList = async (idx, type, event) => {
        if (!await helpers.showConfirm(`Remove this ${type}list?`, 'Remove List', true)) return;

        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Removing...');

        if (type === 'block') state.currentConfig.lists.splice(idx, 1);
        else state.currentConfig.allowlists.splice(idx, 1);

        try {
            await api.apiFetch(api.endpoints.config, { method: 'POST', body: JSON.stringify(state.currentConfig) });
            helpers.showToast('List removed');
            fetchService.fetchConfig();
        } catch(e) { 
            helpers.setBtnLoading(btn, false);
            helpers.showAlert('Failed to remove list: ' + e.message); 
        }
    };

    window.removeCountry = async (code, event) => {
        const btn = event?.currentTarget;
        if (btn) btn.style.pointerEvents = 'none';

        state.currentConfig.blocked_countries = (state.currentConfig.blocked_countries || []).filter(c => c !== code);
        try {
            await events.saveConfig(fetchService.fetchConfig);
            helpers.showToast(`${code} removed from Geo-Block`);
        } catch (e) {
            if (btn) btn.style.pointerEvents = 'auto';
            helpers.showAlert('Failed to remove country geo-block');
        }
    };

    window.clearSystemLogs = (event) => {
        const btn = event?.currentTarget;
        if (btn) {
            helpers.setBtnLoading(btn, true, 'Clearing...');
            setTimeout(() => helpers.setBtnLoading(btn, false), 500);
        }
        nav.stopSystemLogStream();
        getEl('system-log-terminal').textContent = 'Terminal cleared. Click a nav item to resume logs.';
    };

    window.recheckUpstreams = async (btn) => {
        if (btn) helpers.setBtnLoading(btn, true, 'Testing...');
        try {
            await api.apiFetch(api.endpoints.recheckDiagnostics, { method: 'POST' });
            helpers.showToast('Latency re-check triggered. Updating badges...', 'info');
            setTimeout(fetchService.fetchDiagnostics, 1500);
        } catch (e) {
            helpers.showAlert('Failed to trigger re-check: ' + e.message);
        } finally {
            if (btn) helpers.setBtnLoading(btn, false);
        }
    };
}
