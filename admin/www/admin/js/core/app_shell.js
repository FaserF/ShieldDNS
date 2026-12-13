/**
 * Unified Multi-App Shell: App Launcher, Top-Bar App Switcher & View Mounting
 */
import * as api from '../services/api.js';
import { escapeHtml, renderKpiGrid } from '../ui/shared_ui.js';
import { startLiveRefresh, stopLiveRefresh, setRefreshIntervals } from './refresh_manager.js';
import { renderOpenWrtApp } from '../apps/openwrt.js';
import { renderFritzBoxApp } from '../apps/fritzbox.js';
import { renderTopologyApp } from '../apps/topology.js';

const APP_META = {
    shielddns: { id: 'shielddns', title: 'ShieldDNS', icon: 'fas fa-shield-alt', desc: 'DNS Filtering, Threat Intel, Analytics & Cluster' },
    openwrt: { id: 'openwrt', title: 'OpenWrt', icon: 'fas fa-wifi', desc: 'uapi + NetUI Safety Rollback, Wi-Fi, Mesh & Firewall' },
    fritzbox: { id: 'fritzbox', title: 'Fritz!Box', icon: 'fas fa-network-wired', desc: 'Fritz!OS Gateway, DSL/Fiber, DECT, Mesh & Smart Home' },
    topology: { id: 'topology', title: 'Topology', icon: 'fas fa-project-diagram', desc: 'Cross-App Entity Graph & Enriched Device Map' }
};

export const appShellState = {
    enabledApps: ['shielddns'],
    showLauncher: false,
    activeApp: 'shielddns',
    appsStatus: null
};

function ensureShellContainers() {
    const content = document.querySelector('main.content');
    if (!content) return {};

    let bar = document.getElementById('app-switcher-bar');
    if (!bar) {
        bar = document.createElement('div');
        bar.id = 'app-switcher-bar';
        bar.className = 'app-switcher-bar hidden';
        content.prepend(bar);
    }

    let mount = document.getElementById('multi-app-mount');
    if (!mount) {
        mount = document.createElement('section');
        mount.id = 'multi-app-mount';
        mount.className = 'view hidden';
        content.appendChild(mount);
    }
    return { content, bar, mount };
}

function renderSwitcherBar() {
    const { bar } = ensureShellContainers();
    if (!bar) return;
    if (appShellState.enabledApps.length < 2) {
        bar.classList.add('hidden');
        return;
    }

    bar.classList.remove('hidden');
    const pills = [
        { id: 'launcher', title: 'All Apps', icon: 'fas fa-th-large' },
        ...appShellState.enabledApps.map(id => APP_META[id]),
        APP_META.topology
    ];

    bar.innerHTML = `
        <div class="app-switcher-pills">
            ${pills.map(p => `
                <button type="button" class="app-pill ${appShellState.activeApp === p.id ? 'active' : ''}" data-switch-app="${escapeHtml(p.id)}">
                    <i class="${escapeHtml(p.icon)}"></i>
                    <span>${escapeHtml(p.title)}</span>
                </button>
            `).join('')}
        </div>
        <div style="display:flex; align-items:center; gap:8px;">
            ${window.__SHIELDDNS_DEMO__ ? '<span class="badge success"><i class="fas fa-flask"></i> Demo Mode</span>' : ''}
            <button type="button" class="btn secondary btn-sm" id="shell-live-refresh-btn" title="Refresh active view now">
                <i class="fas fa-sync-alt"></i> Live Sync
            </button>
        </div>
    `;

    bar.querySelectorAll('[data-switch-app]').forEach(btn => {
        btn.addEventListener('click', () => switchApp(btn.getAttribute('data-switch-app')));
    });
    bar.querySelector('#shell-live-refresh-btn')?.addEventListener('click', () => {
        switchApp(appShellState.activeApp);
    });
}

function renderLauncher(mount) {
    const cards = [...appShellState.enabledApps, 'topology'].map(id => {
        const meta = APP_META[id];
        const cfg = appShellState.appsStatus?.[id];
        const badge = id === 'shielddns' || id === 'topology'
            ? '<span class="badge success">Active</span>'
            : (cfg?.has_credentials ? '<span class="badge success">1-Click Ready</span>' : '<span class="badge warning">Login Required</span>');

        return `
            <div class="app-launcher-card" data-launch-app="${escapeHtml(id)}">
                <div class="app-launcher-header">
                    <div style="display:flex; align-items:center; gap:12px;">
                        <div class="app-launcher-icon"><i class="${escapeHtml(meta.icon)}"></i></div>
                        <div>
                            <h3 style="margin:0;">${escapeHtml(meta.title)}</h3>
                            <div class="help">${escapeHtml(cfg?.base_url || 'Built-in Service')}</div>
                        </div>
                    </div>
                    ${badge}
                </div>
                <p class="help" style="margin:0;">${escapeHtml(meta.desc)}</p>
                <div class="app-launcher-metrics">
                    <div><span class="help">Mode</span><div><strong>${id === 'openwrt' ? 'uapi + NetUI' : id === 'fritzbox' ? 'Fritz!OS' : 'Native'}</strong></div></div>
                    <div><span class="help">Action</span><div><strong style="color:var(--accent,#60a5fa);">Open App &rarr;</strong></div></div>
                </div>
            </div>
        `;
    }).join('');

    mount.innerHTML = `
        <div class="card">
            <h2 style="margin-top:0;"><i class="fas fa-th-large"></i> Network Control Center</h2>
            <p class="help">Select a service to open its full management interface. Enabled services share enriched device identities and live topology.</p>
            ${renderKpiGrid([
                { label: 'Enabled Services', value: appShellState.enabledApps.length },
                { label: 'Topology Sync', value: 'Active', sub: 'Priority IP/MAC Merge' },
                { label: 'Offline Cache', value: 'IndexedDB', sub: navigator.onLine ? 'Online' : 'Offline Read-Only' }
            ])}
            <div class="app-launcher-grid">${cards}</div>
        </div>
    `;

    mount.querySelectorAll('[data-launch-app]').forEach(card => {
        card.addEventListener('click', () => switchApp(card.getAttribute('data-launch-app')));
    });
}

export function switchApp(appId) {
    const { mount } = ensureShellContainers();
    if (!mount) return;
    stopLiveRefresh();
    appShellState.activeApp = appId;
    renderSwitcherBar();

    const shieldViews = document.querySelectorAll('main.content > .view:not(#multi-app-mount)');
    if (appId === 'shielddns') {
        mount.classList.add('hidden');
        shieldViews.forEach(v => v.classList.add('hidden'));
        document.getElementById('dashboard')?.classList.remove('hidden');
        document.querySelector('.sidebar nav')?.classList.remove('hidden');
        return;
    }

    shieldViews.forEach(v => v.classList.add('hidden'));
    mount.classList.remove('hidden');

    if (appId === 'launcher') {
        renderLauncher(mount);
    } else if (appId === 'openwrt') {
        startLiveRefresh('openwrt', () => renderOpenWrtApp(mount, appShellState.appsStatus?.openwrt), true);
    } else if (appId === 'fritzbox') {
        startLiveRefresh('fritzbox', () => renderFritzBoxApp(mount, appShellState.appsStatus?.fritzbox), true);
    } else if (appId === 'topology') {
        startLiveRefresh('topology', () => renderTopologyApp(mount), true);
    }
}

export async function initAppShell() {
    ensureShellContainers();
    try {
        const status = await api.apiFetch('/api/apps/status');
        appShellState.appsStatus = status;
        appShellState.enabledApps = status.enabled_apps || ['shielddns'];
        appShellState.showLauncher = Boolean(status.show_launcher);
        if (status.refresh_intervals) {
            setRefreshIntervals(status.refresh_intervals);
        }
        renderSwitcherBar();
        if (appShellState.showLauncher) {
            switchApp('launcher');
        }
    } catch (err) {
        console.debug('[AppShell] status fetch skipped:', err);
    }
}
