/**
 * Unified Cross-App Topology & Enriched Device Map
 */
import * as api from '../services/api.js';
import { saveOfflineSnapshot, loadOfflineSnapshot, updateOfflineBanner } from '../core/offline_store.js';
import {
    escapeHtml,
    renderKpiGrid,
    renderDataTable,
    bindTableSearch,
    renderResourcePage
} from '../ui/shared_ui.js';

function renderTopologySVG(nodes = [], edges = []) {
    if (!nodes.length) return '<p class="help">No topology nodes available yet.</p>';

    const cols = { wan: 105, gateway: 300, dns: 495, ap: 690, client: 895 };
    const laneCount = {};
    const pos = {};

    nodes.forEach(n => {
        const type = cols[n.type] ? n.type : 'client';
        const idx = laneCount[type] || 0;
        laneCount[type] = idx + 1;
        pos[n.id] = { x: cols[type], y: 65 + idx * 96 };
    });

    const maxH = Math.max(280, ...Object.values(pos).map(p => p.y + 65));
    const lines = edges.map(e => {
        const a = pos[e.from];
        const b = pos[e.to];
        if (!a || !b) return '';
        const mx = (a.x + b.x) / 2;
        const my = (a.y + b.y) / 2 - 8;
        return `
            <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="rgba(96,165,250,0.45)" stroke-width="2" />
            <rect x="${mx - 48}" y="${my - 10}" width="96" height="14" rx="4" fill="rgba(10,11,14,0.85)" />
            <text x="${mx}" y="${my}" fill="#9ca3af" font-size="9.5" text-anchor="middle">${escapeHtml(e.link)}</text>
        `;
    }).join('');

    const nodeEls = nodes.map(n => {
        const p = pos[n.id];
        const color = n.type === 'wan' ? '#10b981' : n.type === 'gateway' ? '#3b82f6' : n.type === 'dns' ? '#8b5cf6' : n.type === 'ap' ? '#f59e0b' : '#64748b';
        const labelText = n.label.length > 22 ? n.label.slice(0, 20) + '…' : n.label;
        return `
            <g transform="translate(${p.x}, ${p.y})">
                <rect x="-88" y="-24" width="176" height="48" rx="10" fill="rgba(17,24,39,0.92)" stroke="${color}" stroke-width="1.8" />
                <text x="0" y="-3" fill="#f3f4f6" font-size="11" font-weight="600" text-anchor="middle">${escapeHtml(labelText)}</text>
                <text x="0" y="14" fill="#9ca3af" font-size="10" text-anchor="middle">${escapeHtml(n.ip || n.type)}</text>
            </g>
        `;
    }).join('');

    return `
        <div class="topology-canvas-wrap">
            <svg viewBox="0 0 1010 ${maxH}" width="100%" style="min-width:760px; height:auto;">
                ${lines}
                ${nodeEls}
            </svg>
        </div>
    `;
}

export async function renderTopologyApp(mount) {
    let data = null;
    try {
        data = await api.apiFetch(api.endpoints.topology, { skipAuthReload: true });
        await saveOfflineSnapshot('unified_topology', data);
        updateOfflineBanner();
    } catch (err) {
        const cached = await loadOfflineSnapshot('unified_topology');
        if (cached) {
            data = cached.data;
            updateOfflineBanner(cached.ts);
        } else {
            mount.innerHTML = `<div class="card"><h3>Topology Unavailable</h3><p class="help">${escapeHtml(err.message)}</p></div>`;
            return;
        }
    }

    const nodes = data.nodes || [];
    const edges = data.edges || [];

    const bodyHtml = renderKpiGrid([
        { label: 'Unified Nodes', value: nodes.length },
        { label: 'Active Links', value: edges.length },
        { label: 'Data Sources', value: (data.sources || ['shielddns']).join(', ') }
    ]) + renderTopologySVG(nodes, edges) + `<h3>Enriched Device Registry</h3>` + renderDataTable({
        searchId: 'topo-search',
        columns: [
            { label: 'Device Name', key: 'label' },
            { label: 'Type', render: r => `<span class="badge">${escapeHtml(r.type)}</span>` },
            { label: 'IP', key: 'ip' },
            { label: 'MAC', key: 'mac' },
            { label: 'Source', key: 'source' },
            { label: 'DNS Queries', render: r => r.queries ? `${r.queries} (${r.blocked_pct || 0}% blocked)` : '—' }
        ],
        rows: nodes
    });

    renderResourcePage(mount, {
        title: 'Unified Network Topology',
        subtitle: 'Cross-app priority merge: User Alias > ShieldDNS > OpenWrt > Fritz!Box',
        bodyHtml
    });
    bindTableSearch(mount, 'topo-search');
}
