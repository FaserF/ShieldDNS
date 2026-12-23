/**
 * UI Renderers Module
 * Core dashboard, queries, and analytics renderers
 */
import { state, uiRefs, getEl } from '../core/state.js';
import * as helpers from './helpers.js';
import { getFlagHTML } from './helpers.js';
import { VirtualScroller } from './scroller.js';
import { renderClientChipHTML } from './insights.js';
import { renderRAMCapacity } from './renderers_widgets.js';

// Re-export specialized renderers to maintain backward compatibility for existing callers
export {
    renderBlockedClientsModal,
    renderIPDetails,
    renderDomainDetails,
    renderProtectionResult
} from './renderers_details.js';

export {
    renderDiagnostics,
    renderAboutData,
    renderClusterStatus,
    applyReplicaSyncedLocks
} from './renderers_system.js';

export { renderConfig } from './renderers_config.js';

export {
    renderAPIKeys,
    renderAutoblockWhitelist,
    updateMFAStatus,
    renderTOTPList,
    renderPasskeys,
    renderRAMCapacity,
    previewProjectedRAM,
    clearProjectedRAM
} from './renderers_widgets.js';

export function renderDashStats(data) {
    if (data) {
        state.latestStats = data;
        renderRAMCapacity(data, state.currentConfig || {});
    }
    const c = uiRefs.statsContainer;
    if (!c.total) return;

    helpers.countTo(c.total, data.total_queries);
    helpers.countTo(c.blocked, data.blocked_queries);

    const ratio = data.total_queries > 0 ? (data.blocked_queries / data.total_queries * 100) : 0;
    helpers.countTo(c.ratio, ratio, 800, ' %', 1);

    const cache = data.total_queries > 0 ? (data.cache_hits / data.total_queries * 100) : 0;
    helpers.countTo(c.cache, cache, 800, ' %', 1);

    helpers.countTo(c.latency, data.average_latency || 0, 800, ' ms');
    helpers.countTo(c.clients, data.unique_clients || 0);

    if (c.qps) {
        c.qps.textContent = (data.active_qps || 0).toFixed(1);
    }

    helpers.countTo(c.blockedDomains, data.blocked_domains || 0);
    const badge = getEl('stat-blocked-domains-list-badge');
    if (badge) {
        badge.textContent = (data.blocked_domains || 0).toLocaleString() + ' domains';
    }

    // Dashboard System & Engine Snapshot
    const dashRam = getEl('dash-sys-ram');
    if (dashRam) {
        const used = Math.round(Number(data.ram_used_mb || 0));
        const total = Math.round(Number(data.ram_total_mb || 0));
        dashRam.textContent = total > 0 ? `${used} / ${total} MB` : '—';
    }
    const dashEngine = getEl('dash-engine-ram');
    if (dashEngine) {
        const eng = Number(data.block_engine_ram_mb || data.coredns_estimated_mb || 0);
        dashEngine.textContent = eng > 0 ? `${eng.toFixed(1)} MB` : '—';
    }
    const dashDb = getEl('dash-db-size');
    if (dashDb) {
        const db = Number(data.db_size_mb || 0);
        dashDb.textContent = db > 0 ? `${db.toFixed(1)} MB` : '—';
    }
    const dashUptime = getEl('dash-uptime');
    if (dashUptime) {
        const sec = Number(data.uptime_seconds || 0);
        if (sec > 0) {
            const d = Math.floor(sec / 86400);
            const h = Math.floor((sec % 86400) / 3600);
            const m = Math.floor((sec % 3600) / 60);
            dashUptime.textContent = d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
        } else {
            dashUptime.textContent = '—';
        }
    }
    const dashCpu = getEl('dash-cpu');
    if (dashCpu) {
        dashCpu.textContent = data.cpu_usage !== undefined ? `${Number(data.cpu_usage).toFixed(1)}%` : '—';
    }
    const dashCoreDns = getEl('dash-coredns-ver');
    if (dashCoreDns) {
        dashCoreDns.textContent = data.coredns_version || '—';
    }

    const appVer = getEl('app-version');
    if (appVer) {
        appVer.textContent = data.version;
        const appVerLink = getEl('app-version-link');
        if (appVerLink && data.version) {
            const tag = data.version.startsWith('v') ? data.version : `v${data.version}`;
            appVerLink.href = `https://github.com/FaserF/ShieldDNS/releases/tag/${tag}`;
        }
    }
    const aboutAppVer = getEl('about-shielddns-ver');
    if (aboutAppVer) aboutAppVer.textContent = data.version;

    const latestVer = getEl('update-latest-ver');
    if (latestVer) {
        const suffix = data.update_stale ? ' (cached)' : '';
        latestVer.textContent = (data.latest_version || 'Unknown') + suffix;
        const btnUpdate = getEl('btn-update-now');
        if (btnUpdate) {
            btnUpdate.style.display = data.update_available ? 'block' : 'none';
        }
        const btnLog = getEl('btn-view-changelog');
        if (btnLog) {
            btnLog.style.display = data.update_changelog ? 'block' : 'none';
            btnLog.dataset.changelog = data.update_changelog || '';
        }
    }
}

export function renderQueries(queries) {
    const filtered = state.filterDohProxy ?
        queries.filter(q => q.client_ip !== '127.0.0.1' && q.client_ip !== '::1' && q.client_ip !== '::ffff:127.0.0.1') :
        queries;

    if (uiRefs.queryLogItems) {
        uiRefs.queryLogItems.innerHTML = '';
        filtered.slice(0, 20).forEach(q => uiRefs.queryLogItems.appendChild(createQueryRow(q)));
    }

    if (uiRefs.fullQueryLogItems) {
        if (!state.fullQueryScroller) {
            state.fullQueryScroller = new VirtualScroller('full-query-log-items', 48, createQueryRow);
        }
        state.cachedQueries = queries;
        state.fullQueryScroller.setData(filtered);
    }
}

export function createQueryRow(q) {
    const row = document.createElement('tr');
    const time = q.time ? new Date(q.time).toLocaleTimeString() : 'Unknown';
    const actionBtn = q.status.includes('Blocked') ?
        `<button class="btn btn-sm secondary" onclick="addCustomRule('allowed', '${helpers.escapeHTML(q.domain)}', event)" title="Whitelist Domain">Allow</button>` :
        `<button class="btn btn-sm secondary" onclick="addCustomRule('blocked', '${helpers.escapeHTML(q.domain)}', event)" title="Blacklist Domain">Block</button>`;

    let statusClass = 'official';
    if (q.status.includes('Blocked')) {
        statusClass = 'danger';
    } else if (q.status === 'Allowed') {
        statusClass = 'success';
    }
    const escapedAlias = q.client_alias ? helpers.escapeHTML(q.client_alias) : '';
    const displayIp = q.client_alias ? `${escapedAlias} (${helpers.escapeHTML(q.client_ip)})` : helpers.escapeHTML(q.client_ip);

    let nodeBadge = '';
    if (q.node_name) {
        nodeBadge = `<span class="badge" style="background: rgba(59, 130, 246, 0.15); color: #3b82f6; border: 1px solid rgba(59, 130, 246, 0.35); font-size: 0.72rem; padding: 2px 6px; margin-left: 6px; border-radius: 4px; vertical-align: middle;" title="Origin Node: ${helpers.escapeHTML(q.node_name)}"><i class="fas fa-server" style="font-size: 0.65rem; margin-right: 3px;"></i>${helpers.escapeHTML(q.node_name)}</span>`;
    }

    let aiBadge = '';
    const aiRule = state.currentConfig && state.currentConfig.ai_rules && state.currentConfig.ai_rules[q.domain];
    if (aiRule) {
        aiBadge = `<span class="badge" style="background: rgba(147, 51, 234, 0.15); color: #c084fc; border: 1px solid rgba(147, 51, 234, 0.35); font-size: 0.72rem; padding: 2px 6px; margin-left: 6px; border-radius: 4px; vertical-align: middle;" title="AI Guardian: ${helpers.escapeHTML(aiRule.reason || '')} (${Math.round((aiRule.confidence || 0) * 100)}%)"><i class="fas fa-robot"></i> AI ${helpers.escapeHTML(aiRule.threat_type || 'Guard')}</span>`;
    }

    row.innerHTML = `
        <td>${time}</td>
        <td><span class="domain-link" onclick="showDomainDetails('${helpers.escapeHTML(q.domain)}')">${helpers.escapeHTML(q.domain)}</span>${nodeBadge}${aiBadge}</td>
        <td>${renderClientChipHTML(q.client_ip, q.client_alias)}</td>
        <td class="hide-mobile">${helpers.escapeHTML(q.type) || 'A'}</td>
        <td><span class="badge ${statusClass}">${helpers.escapeHTML(q.status)}</span></td>
        <td class="hide-mobile"><div style="display:flex; gap:4px;">${actionBtn}<button class="btn btn-sm secondary" onclick="explainDomainFromLog('${helpers.escapeHTML(q.domain)}', '${helpers.escapeHTML(q.client_ip)}', '${helpers.escapeHTML(q.type || 'A')}', event)" title="Explain why this query was allowed or blocked">Why?</button></div></td>
    `;
    return row;
}

export function renderAnalytics(blocked, clients) {
    const topBlockedList = getEl('top-blocked-list');
    if (topBlockedList) {
        topBlockedList.innerHTML = (blocked || []).map(b => `
            <tr>
                <td><span class="domain-link" onclick="showDomainDetails('${helpers.escapeHTML(b.domain)}')">${helpers.escapeHTML(b.domain)}</span></td>
                <td class="text-right">${helpers.escapeHTML(b.count?.toString() || '0')}</td>
            </tr>
        `).join('') || '<tr><td colspan="2">No data available</td></tr>';
    }

    const topClientsList = getEl('top-clients-list');
    if (topClientsList) {
        topClientsList.innerHTML = (clients || [])
            .filter(c => c.client_ip !== 'DoH Proxy')
            .map(c => {
                const display = c.client_alias ? `${helpers.escapeHTML(c.client_alias)} (${helpers.escapeHTML(c.client_ip)})` : helpers.escapeHTML(c.client_ip);
                let countryCell = '<span style="color:var(--text-secondary)">🏠 Local</span>';
                if (c.country_code && c.country_code.length === 2 && c.country_code.toLowerCase() !== 'ge') {
                    const flag = getFlagHTML(c.country_code);
                    countryCell = `${flag} <span style="margin-left: 4px;">${helpers.escapeHTML(c.country_code.toUpperCase())}</span>`;
                } else if (c.country_code === '') {
                    countryCell = '<span style="color:var(--text-secondary)">—</span>';
                }
                return `<tr>
                    <td>${renderClientChipHTML(c.client_ip, c.client_alias)}</td>
                    <td>${countryCell}</td>
                    <td class="text-right">${helpers.escapeHTML(c.count?.toString() || '0')}</td>
                </tr>`;
            }).join('') || '<tr><td colspan="3">No data available</td></tr>';
    }
}
