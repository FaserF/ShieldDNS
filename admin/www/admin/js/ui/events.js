/**
 * Event Listeners and Button Handlers (Coordinator)
 */
import * as api from '../services/api.js';
import * as helpers from './helpers.js';
import { state, getEl } from '../core/state.js';
import { renderConfig } from './renderers.js';
import { showActivityOverlay, hideActivityOverlay } from './activity.js';
import * as fetchService from '../services/fetch.js';
import { initSettingsEvents, saveConfig, setSettingsDirty } from './events_settings.js';
import { initMFA } from './events_mfa.js';
import { initBackupEvents } from './events_backup.js';
import { initAPIKeyEvents } from './events_apikeys.js';
import { initGeoEvents, detectServerLocation } from './events_geo.js';

import { initRuleEvents } from './events_rules.js';
export { setSettingsDirty, saveConfig, detectServerLocation, initMFA };

export function initEvents(fetchConfig) {
    // Logout handler (moved to top for maximum reliability)
    const handleLogout = async (e) => {
        console.log('Logout triggered');
        if (e) e.preventDefault();
        const confirmed = await helpers.showConfirm('Are you sure you want to log out?', 'Logout', true);
        if (!confirmed) return;

        try {
            await api.apiFetch(api.endpoints.logout, { method: 'POST' });
            window.location.reload(); 
        } catch (err) {
            helpers.showAlert('Logout failed: ' + err.message);
        }
    };

    getEl('logout-btn')?.addEventListener('click', handleLogout);
    getEl('nav-logout-btn')?.addEventListener('click', handleLogout);
    window.handleLogout = handleLogout; // Global hook for debugging/failsafe

    // Domain Protection Switcher
    const searchBtn = getEl('search-btn');
    const searchInput = getEl('domain-search');
    
    const handleCheck = async () => {
        const domain = searchInput.value.trim();
        if (!domain) return;
        
        const loader = getEl('search-loading');
        const result = getEl('search-result');
        
        helpers.setBtnLoading(searchBtn, true, 'Checking...');
        if (loader) loader.classList.remove('hidden');
        if (result) result.classList.add('hidden');
        
        try {
            const res = await api.apiFetch(`${api.endpoints.search}?q=${encodeURIComponent(domain)}`);
            import('./renderers.js').then(m => m.renderProtectionResult(res, domain));
        } catch (e) {
            helpers.showAlert('Check failed: ' + e.message);
        } finally {
            helpers.setBtnLoading(searchBtn, false);
            if (loader) loader.classList.add('hidden');
        }
    };

    searchBtn?.addEventListener('click', handleCheck);
    searchInput?.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') handleCheck();
    });

    // Support legacy onclick handlers
    window.checkProtection = handleCheck;

    // Settings Tabs & Search Logic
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

    // Tab buttons click handler
    const tabNav = getEl('settings-tabs-nav');
    tabNav?.querySelectorAll('.settings-tab-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            tabNav.querySelectorAll('.settings-tab-btn').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            activeSettingsTab = btn.getAttribute('data-tab') || 'all';

            // Clear search when switching tabs for clean experience
            const searchInput = getEl('settings-search-input');
            if (searchInput && searchInput.value) {
                searchInput.value = '';
            }
            filterSettings();
        });
    });

    // Settings Search input
    const settingsSearchInput = getEl('settings-search-input');
    settingsSearchInput?.addEventListener('input', () => {
        filterSettings();
    });

    // General Update/Refresh
    const refreshBtn = getEl('refresh-btn');
    refreshBtn?.addEventListener('click', async () => {
        helpers.setBtnLoading(refreshBtn, true, 'Updating...');
        try {
            await api.apiFetch(api.endpoints.refresh, { method: 'POST' });
            helpers.showToast('Update started in background...');
        } catch (e) { 
            helpers.showAlert('Failed to start update: ' + e.message); 
        } finally {
            helpers.setBtnLoading(refreshBtn, false);
        }
    });

    const updateBtn = getEl('check-updates-btn');
    updateBtn?.addEventListener('click', async () => {
        helpers.setBtnLoading(updateBtn, true, 'Checking...');
        try {
            await api.apiFetch(api.endpoints.refresh, { method: 'POST' });
            helpers.showToast('Update check started...');
        } catch (e) { 
            helpers.showAlert('Failed to check updates: ' + e.message); 
        } finally {
            helpers.setBtnLoading(updateBtn, false);
        }
    });

    const fullRefreshBtn = getEl('full-system-refresh-btn');
    fullRefreshBtn?.addEventListener('click', async () => {
        const confirmed = await helpers.showConfirm('Are you sure you want to perform a full system refresh? This will re-download all lists and restart the DNS server.');
        if (!confirmed) return;

        helpers.setBtnLoading(fullRefreshBtn, true, 'Restarting System...');
        showActivityOverlay('Full System Refresh', 'Re-downloading lists and restarting CoreDNS...');
        try {
             await api.apiFetch(api.endpoints.fullReload, { method: 'POST' });
             helpers.showToast('Full system refresh initiated.', 'info');
             hideActivityOverlay(true);
        } catch (e) { 
            helpers.setBtnLoading(fullRefreshBtn, false);
            hideActivityOverlay(false);
            helpers.showAlert('Failed to start full refresh: ' + e.message); 
        }
    });

    // Filtering Toggle
    const toggleBtn = getEl('toggle-protection-btn');
    toggleBtn?.addEventListener('click', async () => {
        const newStatus = !state.currentConfig.filtering_enabled;
        helpers.setBtnLoading(toggleBtn, true, 'Toggling...');
        try {
            await api.apiFetch(api.endpoints.toggleFiltering, {
                method: 'POST',
                body: JSON.stringify({ enabled: newStatus })
            });
            state.currentConfig.filtering_enabled = newStatus;
            renderConfig(state.currentConfig);
            helpers.showToast(newStatus ? 'Protection Enabled' : 'Protection Disabled', newStatus ? 'success' : 'info');
            // Refresh stats to show impact
            fetchService.fetchStats();
        } catch (e) { 
            helpers.showAlert('Failed to toggle protection: ' + e.message); 
        } finally {
            helpers.setBtnLoading(toggleBtn, false);
        }
    });

    // List Management Modals
    getEl('add-list-btn')?.addEventListener('click', () => {
        getEl('modal-title').textContent = 'Add Blocklist';
        getEl('list-type').value = 'block';
        getEl('list-name').value = '';
        getEl('list-url').value = '';
        getEl('modal')?.classList.remove('hidden');
    });

    getEl('add-allowlist-btn')?.addEventListener('click', () => {
        getEl('modal-title').textContent = 'Add Allowlist';
        getEl('list-type').value = 'allow';
        getEl('list-name').value = '';
        getEl('list-url').value = '';
        getEl('modal')?.classList.remove('hidden');
    });

    getEl('modal-cancel')?.addEventListener('click', () => getEl('modal')?.classList.add('hidden'));

    getEl('modal-confirm')?.addEventListener('click', async (e) => {
        const type = getEl('list-type').value;
        const name = getEl('list-name').value.trim();
        const url = getEl('list-url').value.trim();
        const category = getEl('list-category').value;

        if (!name || !url) return helpers.showAlert('Name and URL are required');

        const btn = e.target;
        helpers.setBtnLoading(btn, true, 'Adding...');

        const listObj = { name, url, enabled: true, category };
        if (type === 'block') state.currentConfig.lists.push(listObj);
        else state.currentConfig.allowlists.push(listObj);

        try {
            await api.apiFetch(api.endpoints.config, {
                method: 'POST',
                body: JSON.stringify(state.currentConfig)
            });
            getEl('modal').classList.add('hidden');
            helpers.showToast(`${name} added!`);
            fetchConfig();
        } catch (err) {
            helpers.showAlert('Failed to add list: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    });

    getEl('apply-recommended-btn')?.addEventListener('click', async (e) => {
        const btn = e.target;
        helpers.setBtnLoading(btn, true, 'Applying...');
        showActivityOverlay('Applying Recommendations', 'Adding ShieldDNS official blocklists...');
        try {
            await api.apiFetch(api.endpoints.refresh, { method: 'POST', body: JSON.stringify({ action: 'recommended' }) });
            helpers.showToast('Recommended lists are being applied...');
            hideActivityOverlay(true);
            fetchConfig();
        } catch (err) {
            hideActivityOverlay(false);
            helpers.showAlert('Failed to apply recommended lists: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    });

    getEl('deselect-all-blocklists')?.addEventListener('click', async (e) => {
        if (!await helpers.showConfirm('Deselect all blocklists?')) return;
        const btn = e.target;
        helpers.setBtnLoading(btn, true, 'Clearing...');
        state.currentConfig.lists.forEach(l => l.enabled = false);
        try {
            await api.apiFetch(api.endpoints.config, { method: 'POST', body: JSON.stringify(state.currentConfig) });
            helpers.showToast('All blocklists deseledted');
            fetchConfig();
        } catch (err) {
            helpers.showAlert('Failed to deselect lists: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    });

    getEl('deselect-all-allowlists')?.addEventListener('click', async (e) => {
        if (!await helpers.showConfirm('Deselect all allowlists?')) return;
        const btn = e.target;
        helpers.setBtnLoading(btn, true, 'Clearing...');
        state.currentConfig.allowlists.forEach(l => l.enabled = false);
        try {
            await api.apiFetch(api.endpoints.config, { method: 'POST', body: JSON.stringify(state.currentConfig) });
            helpers.showToast('All allowlists deselected');
            fetchConfig();
        } catch (err) {
            helpers.showAlert('Failed to deselect allowlists: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    });

    const resetListsBtn = getEl('reset-lists-btn');
    resetListsBtn?.addEventListener('click', async (e) => {
        if (!await helpers.showConfirm('Are you sure you want to restore all filtering lists to defaults? Your custom lists will be removed.', 'Restore Defaults', true)) return;
        
        const btn = e.target;
        helpers.setBtnLoading(btn, true, 'Resetting...');
        showActivityOverlay('Restoring Defaults', 'Downloading factory blocklist presets...');
        
        try {
            await api.apiFetch(api.endpoints.resetLists, { method: 'POST' });
            helpers.showToast('Filtering lists restored to defaults');
            hideActivityOverlay(true);
            setTimeout(() => fetchConfig(), 200); // Tiny delay to ensure server state is persisted
        } catch (err) {
            hideActivityOverlay(false);
            helpers.showAlert('Failed to restore lists: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    });

    window.copyText = async (id) => {
        const el = getEl(id);
        if (el) {
            const val = el.value !== undefined ? el.value : el.textContent;
            const ok = await helpers.copyToClipboard(val);
            if (ok) {
                helpers.showToast('Copied to clipboard');
            } else {
                helpers.showToast('Failed to copy to clipboard', 'error');
            }
        }
    };

    window.exportLogs = async (type, event) => {
        const btn = event?.currentTarget;
        if (btn) helpers.setBtnLoading(btn, true, 'Exporting...');
        try {
            const token = localStorage.getItem('api_token');
            const search = document.getElementById('query-search')?.value.trim() || '';
            const status = document.getElementById('query-filter-status')?.value || '';
            const fromTime = document.getElementById('query-time-from')?.value || '';
            const toTime = document.getElementById('query-time-to')?.value || '';
            
            const params = new URLSearchParams({ format: type });
            if (search) params.set('search', search);
            if (status) params.set('status', status);
            if (fromTime) params.set('from_time', fromTime);
            if (toTime) params.set('to_time', toTime);

            const headers = {};
            if (token) headers['X-API-Key'] = token;
            const resp = await fetch(`${api.endpoints.exportLogs}?${params.toString()}`, {
                method: 'GET',
                headers,
                credentials: 'same-origin'
            });
            if (!resp.ok) throw new Error(`Export failed (HTTP ${resp.status})`);
            const blob = await resp.blob();
            const blobUrl = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = blobUrl;
            a.download = `shielddns-queries.${type}`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(blobUrl), 5000);
            helpers.showToast(`Log export (${type}) started`, 'info');
        } catch (err) {
            helpers.showAlert('Export failed: ' + err.message);
        } finally {
            if (btn) setTimeout(() => helpers.setBtnLoading(btn, false), 2000);
        }
    };

    window.unblockClient = async (ip, event) => {
        if (!await helpers.showConfirm(`Unblock client ${ip}?`)) return;
        const btn = event?.currentTarget;
        helpers.setBtnLoading(btn, true, 'Unblocking...');
        try {
            await api.apiFetch(api.endpoints.clientBlock, {
                method: 'POST',
                body: JSON.stringify({ ip, action: 'unblock' })
            });
            helpers.showToast(`Client ${ip} unblocked`);
            
            // Refresh config and UI
            await fetchService.fetchConfig();
            fetchService.fetchStats();
            
            // If the modal is open, re-render it
            const modal = getEl('blocked-clients-modal');
            if (modal && !modal.classList.contains('hidden')) {
                const m = await import('./renderers.js');
                m.renderBlockedClientsModal(state.currentConfig.blocked_clients, state.currentConfig.blocked_clients_info || {});
            }
        } catch (err) {
            helpers.showAlert('Failed to unblock client: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    };

    // Initialize modular event domains
    initSettingsEvents(fetchConfig);
    initAPIKeyEvents();
    initGeoEvents(fetchConfig);
    initBackupEvents(fetchConfig);
    initMFA();
    initRuleEvents(fetchConfig);
}
