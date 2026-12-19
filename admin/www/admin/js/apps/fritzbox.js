/**
 * Fritz!Box App Module (Fritz!OS login_sid.lua v2 + data.lua + TR-064)
 * Uses shared_ui.js primitives for 100% visual parity and zero duplication.
 */
import * as api from '../services/api.js';
import { saveOfflineSnapshot, loadOfflineSnapshot, updateOfflineBanner } from '../core/offline_store.js';
import {
    escapeHtml,
    formatUptime,
    renderKpiGrid,
    renderDataTable,
    bindTableSearch,
    renderResourcePage,
    renderRouterLoginPrompt
} from '../ui/shared_ui.js';

let activeTab = 'overview';

const TABS = [
    { id: 'overview', label: 'Overview', icon: 'fas fa-tachometer-alt' },
    { id: 'internet', label: 'Internet & DSL', icon: 'fas fa-globe' },
    { id: 'homenet', label: 'Home Network & Mesh', icon: 'fas fa-network-wired' },
    { id: 'wifi', label: 'Wi-Fi', icon: 'fas fa-wifi' },
    { id: 'telephony', label: 'Telephony & DECT', icon: 'fas fa-phone' },
    { id: 'smarthome', label: 'Smart Home', icon: 'fas fa-lightbulb' },
    { id: 'events', label: 'System & Events', icon: 'fas fa-list-alt' }
];

export async function renderFritzBoxApp(mount, cfg = {}) {
    let data = null;
    try {
        data = await api.apiFetch(api.endpoints.fritzboxOverview, { skipAuthReload: true });
        await saveOfflineSnapshot('fritzbox_overview', data);
        updateOfflineBanner();
    } catch (err) {
        if (err.needs_login || (err.message && err.message.includes('401'))) {
            renderRouterLoginPrompt(mount, {
                appName: 'Fritz!Box',
                fields: [
                    { name: 'username', label: 'FRITZ!Box User', value: cfg?.username || 'admin' },
                    { name: 'password', label: 'Password', type: 'password', required: true }
                ],
                onSubmit: async (payload) => {
                    await api.apiFetch(api.endpoints.fritzboxLogin, { method: 'POST', body: JSON.stringify(payload), skipAuthReload: true });
                    await renderFritzBoxApp(mount, cfg);
                }
            });
            return;
        }
        const cached = await loadOfflineSnapshot('fritzbox_overview');
        if (cached) {
            data = cached.data;
            updateOfflineBanner(cached.ts);
        } else {
            mount.innerHTML = `<div class="card"><h3>Fritz!Box Unreachable</h3><p class="help">${escapeHtml(err.message)}</p></div>`;
            return;
        }
    }

    const sys = data.system || {};
    const net = data.internet || {};
    const mesh = data.mesh?.nodes || [];
    const hosts = data.hosts || [];
    const wifi = data.wifi || {};
    const tel = data.telephony || {};
    const smart = data.smarthome || [];
    const forwards = data.port_forwards || [];
    const events = data.events || [];

    let bodyHtml = '';
    if (activeTab === 'overview') {
        bodyHtml = renderKpiGrid([
            { label: 'Model', value: sys.model || 'FRITZ!Box', sub: `FRITZ!OS ${sys.fritzos_version || '—'}` },
            { label: 'Internet', value: net.connected ? 'Connected' : 'Offline', sub: `${net.downstream_mbps || 0} / ${net.upstream_mbps || 0} Mbit/s` },
            { label: 'CPU / Temp', value: `${sys.cpu_usage_pct || 0}%`, sub: `${sys.cpu_temp_c || 0}°C • RAM ${sys.ram_usage_pct || 0}%` },
            { label: 'Uptime', value: formatUptime(sys.uptime_seconds), sub: `Energy ${sys.energy_pct || 0}%` }
        ]) + `<h3>Mesh Overview</h3>` + renderDataTable({
            columns: [
                { label: 'Device', key: 'name' },
                { label: 'Role', key: 'role' },
                { label: 'IP', key: 'ip' },
                { label: 'Connection', key: 'connection' },
                { label: 'Clients', key: 'clients' }
            ],
            rows: mesh
        });
    } else if (activeTab === 'internet') {
        bodyHtml = renderKpiGrid([
            { label: 'Provider', value: net.provider || 'ISP', sub: net.dsl_sync_state || 'Online' },
            { label: 'IPv4 Address', value: net.ipv4 || '—', sub: net.ipv6_prefix || 'IPv6' },
            { label: 'Downstream', value: `${net.downstream_mbps || 0} Mbit/s` },
            { label: 'Upstream', value: `${net.upstream_mbps || 0} Mbit/s`, sub: `CRC Errors: ${net.dsl_crc_errors ?? 0}` }
        ]) + `<h3>Permit Access (Port Sharing)</h3>` + renderDataTable({
            columns: [
                { label: 'Service', key: 'name' },
                { label: 'Proto', key: 'proto' },
                { label: 'Port', key: 'port' },
                { label: 'Target', render: r => `${escapeHtml(r.target_ip)}:${escapeHtml(r.target_port)}` },
                { label: 'State', render: r => r.enabled ? '<span class="badge success">Active</span>' : '<span class="badge">Off</span>' }
            ],
            rows: forwards
        });
    } else if (activeTab === 'homenet') {
        bodyHtml = renderDataTable({
            searchId: 'fb-host-search',
            columns: [
                { label: 'Name', key: 'name' },
                { label: 'IP Address', key: 'ip' },
                { label: 'MAC', key: 'mac' },
                { label: 'Connection', key: 'connection' },
                { label: 'Speed (Mbps)', key: 'speed_mbps' }
            ],
            rows: hosts
        });
    } else if (activeTab === 'wifi') {
        bodyHtml = renderKpiGrid([
            { label: 'SSID', value: wifi.ssid || 'FRITZ!Box' },
            { label: '2.4 GHz', value: wifi.enabled_24 ? `Ch ${wifi.channel_24}` : 'Disabled' },
            { label: '5 GHz', value: wifi.enabled_5 ? `Ch ${wifi.channel_5}` : 'Disabled' },
            { label: 'Guest Wi-Fi', value: wifi.guest_enabled ? 'Active' : 'Off' }
        ]);
    } else if (activeTab === 'telephony') {
        bodyHtml = `<h3>DECT Handsets</h3>` + renderDataTable({
            columns: [
                { label: 'Handset', key: 'name' },
                { label: 'Battery', render: r => `${r.battery_pct || 0}%` },
                { label: 'Status', render: r => r.online ? '<span class="badge success">Online</span>' : '<span class="badge">Offline</span>' }
            ],
            rows: tel.handsets || []
        }) + `<h3>Recent Calls</h3>` + renderDataTable({
            columns: [
                { label: 'Type', key: 'type' },
                { label: 'Caller', key: 'caller' },
                { label: 'Name', key: 'name' },
                { label: 'Duration', key: 'duration' },
                { label: 'Timestamp', key: 'timestamp' }
            ],
            rows: tel.recent_calls || []
        });
    } else if (activeTab === 'smarthome') {
        bodyHtml = renderDataTable({
            columns: [
                { label: 'Device', key: 'name' },
                { label: 'Type', key: 'type' },
                { label: 'State', key: 'state' },
                { label: 'Power (W)', render: r => r.power_w != null ? `${r.power_w} W` : '—' },
                { label: 'Temp', render: r => r.temp_c != null ? `${r.temp_c}°C` : '—' }
            ],
            rows: smart
        });
    } else if (activeTab === 'events') {
        bodyHtml = renderDataTable({
            searchId: 'fb-evt-search',
            columns: [
                { label: 'Timestamp', key: 'timestamp' },
                { label: 'Category', key: 'category' },
                { label: 'Message', key: 'message' }
            ],
            rows: events
        });
    }

    renderResourcePage(mount, {
        title: sys.model || 'FRITZ!Box Control Center',
        subtitle: `FRITZ!OS ${sys.fritzos_version || '—'} • ${net.ipv4 || ''}`,
        tabs: TABS,
        activeTab,
        bodyHtml,
        onTabChange: (tabId) => {
            activeTab = tabId;
            renderFritzBoxApp(mount, cfg);
        }
    });

    bindTableSearch(mount, 'fb-host-search');
    bindTableSearch(mount, 'fb-evt-search');
}
