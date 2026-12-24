/**
 * API Keys, Whitelist, MFA & RAM Capacity Widget Renderers
 */
import { state, getEl } from '../core/state.js';
import * as helpers from './helpers.js';

export function renderAPIKeys(keys) {
    const list = getEl('api-keys-list') || getEl('api-keys-list-container');
    if (!list) return;

    const isReplica = state.currentConfig && state.currentConfig.cluster_role === 'replica';

    list.innerHTML = (keys || []).map(k => {
        const createdDate = (!k.created_at || k.created_at.startsWith('0001')) ? 'Unknown' : new Date(k.created_at).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
        const lastUsed = (!k.last_used || k.last_used.startsWith('0001')) ? 'Never' : new Date(k.last_used).toLocaleString();

        return `
            <tr>
                <td>${helpers.escapeHTML(k.name)}</td>
                <td>${(k.permissions || []).map(p => `<span class="badge secondary u-9f209c">${helpers.escapeHTML(p)}</span>`).join('') || '-'}</td>
                <td class="help u-de0c80">${createdDate}</td>
                <td class="help u-de0c80">${lastUsed}</td>
                <td>
                    <div class="u-b9b7b5">
                        <button type="button" class="btn btn-sm secondary" onclick="window.editAPIKey('${k.id}')" ${isReplica ? 'disabled' : ''}><i class="fas fa-edit"></i></button>
                        <button type="button" class="btn btn-sm secondary danger" onclick="window.deleteAPIKey('${k.id}', event)" ${isReplica ? 'disabled' : ''} title="Delete Key"><i class="fas fa-trash"></i></button>
                    </div>
                </td>
            </tr>
        `;
    }).join('') || '<tr><td colspan="5" class="help">No API keys generated.</td></tr>';
}

export function renderAutoblockWhitelist(whitelist) {
    const container = getEl('autoblock-whitelist-tags');
    if (!container) return;

    if (!whitelist || whitelist.length === 0) {
        container.innerHTML = '<p class="help">No IP addresses whitelisted.</p>';
        return;
    }

    container.innerHTML = whitelist.map(ip => `
        <div class="tag">
            <span>${helpers.escapeHTML(ip)}</span>
            <button type="button" class="tag-remove" onclick="removeWhitelistIP('${helpers.escapeHTML(ip)}')" title="Remove from Whitelist">
                <i class="fas fa-times"></i>
            </button>
        </div>
    `).join('');
}

export function updateMFAStatus(cfg) {
    const config = cfg || state.currentConfig;
    const badge = getEl('mfa-status-badge');
    const toggleBtn = getEl('mfa-toggle-btn');
    if (!badge || !toggleBtn) return;

    if (config.mfa_enabled) {
        badge.textContent = 'ENABLED';
        badge.className = 'badge success';
        toggleBtn.textContent = 'Manage MFA';
    } else {
        badge.textContent = 'DISABLED';
        badge.className = 'badge secondary';
        toggleBtn.textContent = 'Set Up MFA';
    }
    
    if (getEl('mfa-manage-area') && !getEl('mfa-manage-area').classList.contains('hidden')) {
        renderTOTPList(config);
        renderPasskeys(config);
    }
}

export function renderTOTPList(cfg) {
    const list = getEl('mfa-totp-list');
    if (!list) return;

    const config = cfg || state.currentConfig;
    const totps = config.totp_configs || [];
    if (totps.length === 0) {
        list.innerHTML = 'No authenticator apps registered.';
        return;
    }

    list.innerHTML = totps.map(c => `
        <div class="mfa-item">
            <div class="mfa-item-info">
                <i class="fas fa-mobile-alt"></i>
                <div class="mfa-item-text">
                    <div class="mfa-item-name">${helpers.escapeHTML(c.name || 'Authenticator App')}</div>
                    <div class="mfa-item-meta">Added ${helpers.formatDate(c.created_at)}</div>
                </div>
            </div>
            <button type="button" class="btn btn-sm secondary danger" onclick="window.deleteMFAMethod('totp', '${c.id}', event)" title="Remove TOTP">
                <i class="fas fa-trash"></i>
            </button>
        </div>
    `).join('');
}

export function renderPasskeys(cfg) {
    const list = getEl('mfa-passkey-list');
    if (!list) return;

    const config = cfg || state.currentConfig;
    const creds = config.webauthn_credentials || [];
    if (creds.length === 0) {
        list.innerHTML = 'No passkeys registered.';
        return;
    }

    list.innerHTML = creds.map(c => {
        const idStr = typeof c.id === 'string' ? c.id : helpers.base64FromBuffer(c.id);
        return `
            <div class="mfa-item">
                <div class="mfa-item-info">
                    <i class="fas fa-key"></i>
                    <div class="mfa-item-text">
                        <div class="mfa-item-name">${helpers.escapeHTML(c.name || 'Security Key')}</div>
                        <div class="mfa-item-meta">Added ${helpers.formatDate(c.created_at)}</div>
                    </div>
                </div>
                <button type="button" class="btn btn-sm secondary danger" onclick="window.deleteMFAMethod('webauthn', '${idStr}', event)" title="Remove Passkey">
                    <i class="fas fa-trash"></i>
                </button>
            </div>
        `;
    }).join('');
}

export function renderRAMCapacity(stats, cfg) {
    stats = stats || state.latestStats || {};
    cfg = cfg || state.currentConfig || {};

    const widget = getEl('ram-capacity-widget');
    if (!widget) return;

    const totalMB = Number(stats.ram_total_mb || 0);
    const usedMB = Number(stats.ram_used_mb || 0);
    const availMB = Number(stats.ram_available_mb || Math.max(0, totalMB - usedMB));
    const budgetMB = Number(stats.ram_budget_mb || (cfg.max_ram_budget_mb > 0 ? cfg.max_ram_budget_mb : Math.max(256, totalMB * 0.8)));
    const safetyMB = Number(stats.ram_safety_buffer_mb || (cfg.ram_safety_buffer_mb > 0 ? cfg.ram_safety_buffer_mb : Math.max(256, totalMB * 0.2)));
    const domainCount = Number(stats.blocked_domains || 0);
    const smartEngine = cfg.smart_block_engine_enabled !== false;
    const perDomainFactor = smartEngine ? 0.18 : 1.3;
    const shieldMB = Number(stats.block_engine_ram_mb > 0 ? stats.block_engine_ram_mb : (stats.coredns_estimated_mb || (domainCount * perDomainFactor / 1024)));

    const shieldValEl = getEl('ram-shielddns-val');
    const budgetValEl = getEl('ram-budget-val');
    const freeValEl = getEl('ram-free-val');
    const statusBadge = getEl('ram-status-badge');
    const barUsed = getEl('ram-bar-used');
    const barSafety = getEl('ram-bar-safety');
    const warningBanner = getEl('ram-warning-banner');
    const warningText = getEl('ram-warning-text');
    const emBanner = getEl('ram-emergency-banner');
    const emDesc = getEl('ram-emergency-desc');

    if (shieldValEl) shieldValEl.textContent = `~${Math.round(shieldMB)} MB (${domainCount.toLocaleString()} domains)`;
    if (budgetValEl) budgetValEl.textContent = `${Math.round(budgetMB)} MB`;
    if (freeValEl) freeValEl.textContent = `${Math.round(availMB)} MB`;

    if (totalMB > 0) {
        if (barUsed) {
            const usedPct = Math.min(100, Math.max(0, (shieldMB / totalMB) * 100));
            barUsed.style.width = `${usedPct}%`;
            barUsed.style.background = (shieldMB > budgetMB) ? 'var(--faserf-err)' : (shieldMB > budgetMB * 0.8 ? 'var(--faserf-warn)' : 'var(--faserf-info)');
        }
        if (barSafety) {
            const safetyPct = Math.min(50, Math.max(10, (safetyMB / totalMB) * 100));
            barSafety.style.width = `${safetyPct}%`;
        }
    }

    // Status Level & Warnings
    const pressureLevel = stats.ram_pressure_level || (availMB < 250 || (totalMB > 0 && usedMB / totalMB > 0.88) ? 'critical' : (availMB < 500 ? 'caution' : 'optimal'));
    if (statusBadge) {
        if (pressureLevel === 'critical') {
            statusBadge.className = 'badge danger';
            statusBadge.textContent = 'Critical Pressure';
        } else if (pressureLevel === 'caution' || shieldMB > budgetMB * 0.85) {
            statusBadge.className = 'badge warning';
            statusBadge.textContent = 'High Load';
        } else {
            statusBadge.className = 'badge success';
            statusBadge.textContent = 'Optimal';
        }
    }

    if (warningBanner && warningText) {
        if (stats.ram_warning) {
            warningBanner.classList.remove('hidden');
            warningText.textContent = stats.ram_warning;
        } else if (shieldMB > budgetMB) {
            warningBanner.classList.remove('hidden');
            warningText.textContent = `ShieldDNS memory footprint (~${Math.round(shieldMB)} MB) exceeds safe budget (${Math.round(budgetMB)} MB)! High risk of freezing.`;
        } else {
            warningBanner.classList.add('hidden');
        }
    }

    // Emergency Load Shedding Banner
    const isShedding = !!(cfg.emergency_shedding_active || stats.emergency_shedding_active);
    if (emBanner) {
        if (isShedding) {
            emBanner.classList.remove('hidden');
            const count = (cfg.emergency_shed_lists || stats.emergency_shed_lists || []).length;
            if (emDesc) {
                const baseMsg = (count > 0) ?
                    `${count} heavy blocklist${count > 1 ? 's were' : ' was'} temporarily suspended by autonomous watchdog to protect system from freezing / OOM.` :
                    'Heavy blocklists were temporarily suspended to protect system from freezing / OOM.';
                const offloadMsg = stats.peer_offload_target ?
                    ` Unblocked DNS queries are automatically forwarded to healthy cluster peer (${stats.peer_offload_target}) to preserve full filtering.` :
                    '';
                emDesc.textContent = baseMsg + offloadMsg;
            }
        } else {
            emBanner.classList.add('hidden');
        }
    }
}

export function previewProjectedRAM(entries, listName, isEnabling) {
    const stats = state.latestStats || {};
    const cfg = state.currentConfig || {};
    const totalMB = Number(stats.ram_total_mb || 4096);
    const domainCount = Number(stats.blocked_domains || 0);
    const smartEngine = cfg.smart_block_engine_enabled !== false;
    const perDomainFactor = smartEngine ? 0.18 : 1.3;
    const currentShieldMB = Number(stats.block_engine_ram_mb > 0 ? stats.block_engine_ram_mb : (stats.coredns_estimated_mb || (domainCount * perDomainFactor / 1024)));
    const budgetMB = Number(stats.ram_budget_mb || (cfg.max_ram_budget_mb > 0 ? cfg.max_ram_budget_mb : Math.max(256, totalMB * 0.8)));

    const deltaMB = Math.round((Number(entries) || 0) * perDomainFactor / 1024);
    const projectedShieldMB = isEnabling ? (currentShieldMB + deltaMB) : Math.max(0, currentShieldMB - deltaMB);

    const callout = getEl('ram-projected-callout');
    const calloutText = getEl('ram-projected-text');
    const calloutBadge = getEl('ram-projected-status');
    const barProjected = getEl('ram-bar-projected');

    if (!callout) return;

    const opSign = isEnabling ? '+' : '-';
    callout.classList.remove('hidden');

    if (totalMB > 0 && barProjected) {
        const deltaPct = Math.min(100, (deltaMB / totalMB) * 100);
        barProjected.style.width = `${deltaPct}%`;
        barProjected.style.background = isEnabling ?
            (projectedShieldMB > budgetMB ? 'var(--faserf-err)' : 'repeating-linear-gradient(45deg, var(--faserf-warn), var(--faserf-warn) 8px, color-mix(in srgb, var(--faserf-warn) 75%, black) 8px, color-mix(in srgb, var(--faserf-warn) 75%, black) 16px)') :
            'repeating-linear-gradient(45deg, var(--faserf-ok), var(--faserf-ok) 8px, color-mix(in srgb, var(--faserf-ok) 75%, black) 8px, color-mix(in srgb, var(--faserf-ok) 75%, black) 16px)';
    }

    if (isEnabling && projectedShieldMB > budgetMB) {
        callout.style.background = 'rgba(239, 68, 68, 0.15)';
        callout.style.border = '1px solid var(--faserf-err)';
        calloutText.innerHTML = `<strong>⚠️ Warning:</strong> Enabling <em>${helpers.escapeHTML(listName)}</em> (${opSign}${Number(entries).toLocaleString()} domains, ${opSign}${deltaMB} MB) will exceed safe budget of ${Math.round(budgetMB)} MB!`;
        if (calloutBadge) {
            calloutBadge.className = 'badge danger';
            calloutBadge.textContent = `Exceeds Budget (${Math.round(projectedShieldMB)} MB)`;
        }
    } else {
        callout.style.background = 'var(--bg-secondary, rgba(255,255,255,0.05))';
        callout.style.border = '1px solid var(--border)';
        calloutText.innerHTML = `<strong>Projected:</strong> ${isEnabling ? 'Enabling' : 'Disabling'} <em>${helpers.escapeHTML(listName)}</em> will change RAM by <strong>${opSign}${deltaMB} MB</strong> (${Math.round(projectedShieldMB)} MB total).`;
        if (calloutBadge) {
            calloutBadge.className = isEnabling ? 'badge warning' : 'badge success';
            calloutBadge.textContent = isEnabling ? `${opSign}${deltaMB} MB` : `Frees ${deltaMB} MB`;
        }
    }
}

export function clearProjectedRAM() {
    const callout = getEl('ram-projected-callout');
    const barProjected = getEl('ram-bar-projected');
    if (callout) callout.classList.add('hidden');
    if (barProjected) barProjected.style.width = '0%';
}
