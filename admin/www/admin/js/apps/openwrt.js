/**
 * OpenWrt App Module (via openwrt-iac/uapi + NetUI UX & Safety)
 * Uses shared_ui.js primitives for 100% visual parity and zero duplication.
 */
import * as api from '../services/api.js';
import { saveOfflineSnapshot, loadOfflineSnapshot, updateOfflineBanner } from '../core/offline_store.js';
import { notifyNetworkEvent } from '../core/notifications.js';
import {
    escapeHtml,
    formatUptime,
    renderKpiGrid,
    renderDataTable,
    bindTableSearch,
    renderResourcePage,
    renderRollbackBanner,
    renderAuditPanel,
    renderRouterLoginPrompt
} from '../ui/shared_ui.js';

let activeTab = 'overview';

const TABS = [
    { id: 'overview', label: 'Overview', icon: 'fas fa-tachometer-alt' },
    { id: 'network', label: 'Interfaces & VLANs', icon: 'fas fa-ethernet' },
    { id: 'wireless', label: 'Wi-Fi & Mesh APs', icon: 'fas fa-wifi' },
    { id: 'leases', label: 'DHCP & DNS', icon: 'fas fa-laptop' },
    { id: 'firewall', label: 'Firewall & SQM', icon: 'fas fa-fire-alt' },
    { id: 'packages', label: 'Software & System', icon: 'fas fa-cubes' },
    { id: 'audit', label: 'NetUI Audit & History', icon: 'fas fa-shield-alt' }
];

export async function renderOpenWrtApp(mount, cfg = {}) {
    let data = null;
    try {
        data = await api.apiFetch(api.endpoints.openwrtOverview, { skipAuthReload: true });
        await saveOfflineSnapshot('openwrt_overview', data);
        updateOfflineBanner();
    } catch (err) {
        if (err.needs_login || (err.message && err.message.includes('401'))) {
            renderRouterLoginPrompt(mount, {
                appName: 'OpenWrt (uapi)',
                fields: [
                    { name: 'username', label: 'Username', value: cfg?.username || 'root' },
                    { name: 'token', label: 'uapi Bearer Token / Password', type: 'password', required: true }
                ],
                onSubmit: async (payload) => {
                    await api.apiFetch(api.endpoints.openwrtLogin, { method: 'POST', body: JSON.stringify(payload), skipAuthReload: true });
                    await renderOpenWrtApp(mount, cfg);
                }
            });
            return;
        }
        const cached = await loadOfflineSnapshot('openwrt_overview');
        if (cached) {
            data = cached.data;
            updateOfflineBanner(cached.ts);
        } else {
            mount.innerHTML = `<div class="card"><h3>OpenWrt Unreachable</h3><p class="help">${escapeHtml(err.message)}</p></div>`;
            return;
        }
    }

    const sys = data.system || {};
    const mem = sys.memory || {};
    const interfaces = data.interfaces || [];
    const leases = data.leases || [];
    const wireless = data.wireless || [];
    const meshNodes = data.mesh_nodes || [];
    const fwForwards = data.firewall?.forwards || [];
    const sqm = data.sqm || [];
    const packages = data.packages || [];
    const findings = data.audit_findings || [];
    const history = data.history || [];

    let bodyHtml = '';
    if (activeTab === 'overview') {
        bodyHtml = renderKpiGrid([
            { label: 'Hostname', value: sys.hostname || 'OpenWrt', sub: sys.model || 'Router' },
            { label: 'Firmware', value: sys.firmware || '24.10', sub: `uapi ${sys.uapi_version || 'v3'}` },
            { label: 'Uptime', value: formatUptime(sys.uptime_seconds), sub: `Load: ${(sys.load || [0]).join(', ')}` },
            { label: 'Memory', value: `${mem.used_mb || 0} / ${mem.total_mb || 0} MB`, sub: `${Math.round(((mem.used_mb || 0) / Math.max(1, mem.total_mb || 1)) * 100)}% used` }
        ]) + `<h3>Active Mesh & AP Nodes</h3>` + renderDataTable({
            columns: [
                { label: 'Node', key: 'name' },
                { label: 'IP', key: 'ip' },
                { label: 'Role', key: 'role' },
                { label: 'Status', render: r => `<span class="badge ${r.adopted ? 'success' : 'warning'}">${escapeHtml(r.adopted ? 'Adopted' : 'Discovered')}</span>` },
                { label: 'Clients', key: 'clients' }
            ],
            rows: meshNodes
        });
    } else if (activeTab === 'network') {
        bodyHtml = renderDataTable({
            searchId: 'ow-net-search',
            columns: [
                { label: 'Interface', key: 'name' },
                { label: 'Device', key: 'device' },
                { label: 'Proto', key: 'proto' },
                { label: 'IPv4', key: 'ip' },
                { label: 'VLAN', key: 'vlan' },
                { label: 'RX / TX (MB)', render: r => `${r.rx_mb || 0} / ${r.tx_mb || 0}` }
            ],
            rows: interfaces
        });
    } else if (activeTab === 'wireless') {
        bodyHtml = renderDataTable({
            columns: [
                { label: 'Radio', key: 'radio' },
                { label: 'Band', key: 'band' },
                { label: 'SSID', key: 'ssid' },
                { label: 'Channel / Width', render: r => `Ch ${r.channel} (${r.width})` },
                { label: 'Encryption', key: 'encryption' },
                { label: 'Clients', key: 'clients' },
                { label: 'Mesh', render: r => r.mesh ? '<span class="badge success">802.11s</span>' : '—' }
            ],
            rows: wireless
        }) + `<h3>AP Adoption & Centralized Wi-Fi Sync</h3>` + renderDataTable({
            columns: [
                { label: 'AP Name', key: 'name' },
                { label: 'IP', key: 'ip' },
                { label: 'Firmware', key: 'firmware' },
                { label: 'Action', render: r => r.adopted ? '<span class="badge success">Synced</span>' : `<button type="button" class="btn primary btn-sm" data-ow-adopt="${escapeHtml(r.id)}">Adopt AP</button>` }
            ],
            rows: meshNodes
        });
    } else if (activeTab === 'leases') {
        bodyHtml = renderDataTable({
            searchId: 'ow-lease-search',
            columns: [
                { label: 'Hostname', key: 'hostname' },
                { label: 'IP Address', key: 'ip' },
                { label: 'MAC', key: 'mac' },
                { label: 'Interface', key: 'interface' },
                { label: 'Expires (s)', key: 'expires_in' }
            ],
            rows: leases
        });
    } else if (activeTab === 'firewall') {
        bodyHtml = `<h3>Port Forwards</h3>` + renderDataTable({
            columns: [
                { label: 'Name', key: 'name' },
                { label: 'Proto', key: 'proto' },
                { label: 'External Port', key: 'src_dport' },
                { label: 'Target', render: r => `${escapeHtml(r.dest_ip)}:${escapeHtml(r.dest_port)}` },
                { label: 'State', render: r => r.enabled ? '<span class="badge success">Enabled</span>' : '<span class="badge">Disabled</span>' }
            ],
            rows: fwForwards
        }) + `<h3>Smart Queue Management (SQM)</h3>` + renderDataTable({
            columns: [
                { label: 'Interface', key: 'interface' },
                { label: 'Qdisc', key: 'qdisc' },
                { label: 'Down (kbps)', key: 'download_kbps' },
                { label: 'Up (kbps)', key: 'upload_kbps' }
            ],
            rows: sqm
        });
    } else if (activeTab === 'packages') {
        bodyHtml = renderDataTable({
            searchId: 'ow-pkg-search',
            columns: [
                { label: 'Package', key: 'name' },
                { label: 'Version', key: 'version' },
                { label: 'Description', key: 'description' },
                { label: 'Status', render: r => r.installed ? '<span class="badge success">Installed</span>' : '<span class="badge">Available</span>' }
            ],
            rows: packages
        });
    } else if (activeTab === 'audit') {
        bodyHtml = `<h3>NetUI Security & Performance Audit</h3>` +
            renderAuditPanel(findings, 'data-ow-fix') +
            `<h3 style="margin-top:18px;">Transactional Change History</h3>` +
            renderDataTable({
                columns: [
                    { label: 'Tx ID', key: 'tx_id' },
                    { label: 'Time', key: 'timestamp' },
                    { label: 'Actor', render: r => `<span class="badge ${r.external ? 'warning' : 'success'}">${escapeHtml(r.actor)}</span>` },
                    { label: 'Summary', key: 'summary' }
                ],
                rows: history
            });
    }

    renderResourcePage(mount, {
        title: 'OpenWrt Control Plane',
        subtitle: `${sys.hostname || 'Router'} • ${sys.firmware || 'uapi'}`,
        tabs: TABS,
        activeTab,
        actionsHtml: `<button type="button" class="btn secondary btn-sm" id="ow-test-rollback-btn"><i class="fas fa-shield-alt"></i> Safe Apply (30s Guard)</button>`,
        bodyHtml,
        onTabChange: (tabId) => {
            activeTab = tabId;
            renderOpenWrtApp(mount, cfg);
        }
    });

    bindTableSearch(mount, 'ow-net-search');
    bindTableSearch(mount, 'ow-lease-search');
    bindTableSearch(mount, 'ow-pkg-search');

    const banner = renderRollbackBanner(
        data.pending_tx,
        async () => {
            await api.apiFetch(api.endpoints.openwrtConfirm, { method: 'POST', skipAuthReload: true });
            renderOpenWrtApp(mount, cfg);
        },
        async () => {
            await api.apiFetch(api.endpoints.openwrtRevert, { method: 'POST', skipAuthReload: true });
            notifyNetworkEvent('openwrt_rollback');
            renderOpenWrtApp(mount, cfg);
        }
    );
    if (banner) mount.prepend(banner);

    mount.querySelector('#ow-test-rollback-btn')?.addEventListener('click', async () => {
        await api.apiFetch(api.endpoints.openwrtApply, {
            method: 'POST',
            body: JSON.stringify({ summary: 'Apply UCI transaction with 30s safety guard', operations: [], rollback_guard: true }),
            skipAuthReload: true
        });
        renderOpenWrtApp(mount, cfg);
    });

    mount.querySelectorAll('[data-ow-fix]').forEach(btn => {
        btn.addEventListener('click', async () => {
            const id = btn.getAttribute('data-ow-fix');
            await api.apiFetch(api.endpoints.openwrtApply, {
                method: 'POST',
                body: JSON.stringify({ summary: `Remediate ${id}`, operations: [{ fix: id }], rollback_guard: true }),
                skipAuthReload: true
            });
            renderOpenWrtApp(mount, cfg);
        });
    });
}
