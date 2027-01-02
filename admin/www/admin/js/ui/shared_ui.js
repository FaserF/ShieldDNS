/**
 * Shared UI Primitives for ShieldDNS, OpenWrt, Fritz!Box, and Topology.
 * Guarantees 100% visual and structural parity without code duplication.
 */

export function escapeHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

export function formatUptime(seconds) {
    const s = Number(seconds || 0);
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
}

export function renderKpiGrid(cards = []) {
    return `
        <div class="shared-kpi-grid">
            ${cards.map(c => `
                <div class="shared-kpi-card">
                    <div class="shared-kpi-label">${escapeHtml(c.label)}</div>
                    <div class="shared-kpi-value">${escapeHtml(c.value)}</div>
                    ${c.sub ? `<div class="help u-6b1f0d">${escapeHtml(c.sub)}</div>` : ''}
                </div>
            `).join('')}
        </div>
    `;
}

export function renderDataTable({ columns = [], rows = [], emptyText = 'No entries found.', searchId = '' } = {}) {
    const searchHtml = searchId ? `
        <div class="u-39ae4d">
            <input type="text" id="${escapeHtml(searchId)}" class="shared-table-search u-c26114" placeholder="Filter...">
        </div>` : '';

    const headerHtml = columns.map(c => `<th>${escapeHtml(c.label)}</th>`).join('');
    const bodyHtml = rows.length === 0
        ? `<tr><td colspan="${columns.length}" class="help">${escapeHtml(emptyText)}</td></tr>`
        : rows.map(row => `
            <tr>
                ${columns.map(c => {
                    const val = typeof c.render === 'function' ? c.render(row) : escapeHtml(row[c.key] ?? '');
                    return `<td>${val}</td>`;
                }).join('')}
            </tr>
        `).join('');

    return `
        ${searchHtml}
        <div class="table-container">
            <table class="data-table">
                <thead><tr>${headerHtml}</tr></thead>
                <tbody>${bodyHtml}</tbody>
            </table>
        </div>
    `;
}

export function bindTableSearch(container, inputId) {
    const input = container.querySelector(`#${inputId}`);
    if (!input) return;
    input.addEventListener('input', () => {
        const q = input.value.trim().toLowerCase();
        container.querySelectorAll('tbody tr').forEach(tr => {
            tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
        });
    });
}

export function renderResourcePage(container, { title, subtitle = '', tabs = [], activeTab = '', actionsHtml = '', bodyHtml = '', onTabChange = null }) {
    const tabsHtml = tabs.length ? `
        <div class="shared-tabs">
            ${tabs.map(t => `
                <button type="button" class="shared-tab-btn ${t.id === activeTab ? 'active' : ''}" data-shared-tab="${escapeHtml(t.id)}">
                    ${t.icon ? `<i class="${escapeHtml(t.icon)}"></i> ` : ''}${escapeHtml(t.label)}
                </button>
            `).join('')}
        </div>
    ` : '';

    container.innerHTML = `
        <div class="card u-2f23af">
            <div class="u-613d5a">
                <div>
                    <h2 class="u-2a0ca8">${escapeHtml(title)}</h2>
                    ${subtitle ? `<p class="help u-d59d30">${escapeHtml(subtitle)}</p>` : ''}
                </div>
                <div class="u-192902">${actionsHtml}</div>
            </div>
            ${tabsHtml}
            <div class="shared-page-body">${bodyHtml}</div>
        </div>
    `;

    if (typeof onTabChange === 'function') {
        container.querySelectorAll('[data-shared-tab]').forEach(btn => {
            btn.addEventListener('click', () => onTabChange(btn.getAttribute('data-shared-tab')));
        });
    }
}

export function renderRollbackBanner(pendingTx, onConfirm, onRevert) {
    if (!pendingTx || pendingTx.confirmed) return null;
    const banner = document.createElement('div');
    banner.className = 'rollback-banner';
    const expiresAt = pendingTx.expires_at ? new Date(pendingTx.expires_at).getTime() : Date.now() + 30000;
    let timer = null;
    const stopTimer = () => { if (timer) { clearInterval(timer); timer = null; } };
    const updateTimer = () => {
        if (!banner.isConnected && timer) { stopTimer(); return; }
        const sec = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
        banner.innerHTML = `
            <div>
                <i class="fas fa-shield-alt"></i>
                <strong>NetUI Safety Rollback Active:</strong> "${escapeHtml(pendingTx.summary)}" — auto-reverting in <strong>${sec}s</strong> unless confirmed.
            </div>
            <div class="u-b9b7b5">
                <button type="button" class="btn primary btn-sm" data-action="confirm">Keep Changes</button>
                <button type="button" class="btn secondary btn-sm" data-action="revert">Revert Now</button>
            </div>
        `;
        banner.querySelector('[data-action="confirm"]')?.addEventListener('click', () => { stopTimer(); onConfirm(); });
        banner.querySelector('[data-action="revert"]')?.addEventListener('click', () => { stopTimer(); onRevert(); });
        if (sec === 0) stopTimer();
    };
    updateTimer();
    timer = setInterval(updateTimer, 1000);
    return banner;
}

export function renderAuditPanel(findings = [], onFixAttr = 'data-audit-fix') {
    if (!findings.length) {
        return `<div class="help"><i class="fas fa-check-circle u-7cbc82"></i> All NetUI security & performance checks passed.</div>`;
    }
    return findings.map(f => `
        <div class="audit-finding-card">
            <div>
                <span class="badge ${f.severity === 'high' ? 'danger' : 'warning'}">${escapeHtml(f.severity.toUpperCase())}</span>
                <strong class="u-8ce609">${escapeHtml(f.title)}</strong>
                <div class="help u-6b1f0d">${escapeHtml(f.description)}</div>
            </div>
            ${f.remediable && !f.fixed
                ? `<button type="button" class="btn primary btn-sm" ${onFixAttr}="${escapeHtml(f.id)}">One-Click Fix</button>`
                : `<span class="badge success">Resolved</span>`}
        </div>
    `).join('');
}

export function renderRouterLoginPrompt(container, { appName, fields = [], onSubmit }) {
    container.innerHTML = `
        <div class="card u-bdb099">
            <h3 class="u-ec0f7f"><i class="fas fa-lock"></i> Connect to ${escapeHtml(appName)}</h3>
            <p class="help">Enter credentials to open ${escapeHtml(appName)}. Optionally save them encrypted in ShieldDNS Vault for 1-click launch.</p>
            <form id="router-login-form" class="u-a4aea4">
                ${fields.map(f => `
                    <label class="u-bc0172">
                        <span>${escapeHtml(f.label)}</span>
                        <input type="${escapeHtml(f.type || 'text')}" name="${escapeHtml(f.name)}" value="${escapeHtml(f.value || '')}" placeholder="${escapeHtml(f.placeholder || '')}" ${f.required ? 'required' : ''}>
                    </label>
                `).join('')}
                <label class="u-a9ad03">
                    <input type="checkbox" name="save" checked>
                    <span>Opt-in: Save encrypted credentials for 1-click auto-login</span>
                </label>
                <button type="submit" class="btn primary">Connect & Open ${escapeHtml(appName)}</button>
            </form>
        </div>
    `;
    container.querySelector('#router-login-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const fd = new FormData(e.target);
        const payload = Object.fromEntries(fd.entries());
        payload.save = fd.get('save') === 'on';
        await onSubmit(payload);
    });
}
