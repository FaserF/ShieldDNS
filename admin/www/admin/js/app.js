/**
 * ShieldDNS Main Application Entry Point
 * Modular architecture for improved maintainability.
 */
import { state, uiRefs, getEl, updateUIRefs } from './core/state.js';
import * as auth from './core/auth.js';
import * as nav from './core/navigation.js';
import * as fetchService from './services/fetch.js';
import * as events from './ui/events.js';
import * as render from './ui/renderers.js';
import * as api from './services/api.js';
import * as helpers from './ui/helpers.js';
import { initClusterUI } from './ui/cluster.js';
import { initModalsUI } from './ui/modals.js';
import { initUIMode } from './core/mode.js';
import { initHelpDrawer } from './core/help.js';
import { initAppShell } from './core/app_shell.js';
import { registerWindowHooks } from './ui/window_hooks.js';
import { updateChartAnnotations } from './ui/charts.js';
import {
    loadExtendedAnalytics,
    loadPolicyExtensions,
    loadPrivacyAndAudit,
    loadClusterAndSIEM
} from './ui/telltale_features.js';
import {
    refreshDeviceIdentities,
    loadServicesCatalog,
    loadAnomalies,
    loadAgentPlans,
    startWallMode,
    stopWallMode,
    runExplainQuery
} from './ui/insights.js';

/**
 * Global Initialization
 */
window.state = state; // Expose for testing/debugging

document.addEventListener('DOMContentLoaded', () => {
    initTheme();
    
    // Attach Setup/Auth listeners globally
    getEl('setup-finish-btn')?.addEventListener('click', auth.finishSetup);
    getEl('setup-join-cluster-btn')?.addEventListener('click', auth.joinClusterSetup);
    getEl('setup-preset-selector')?.addEventListener('change', (e) => {
        auth.applySetupPreset(e.target.value);
    });
    getEl('login-passkey-btn')?.addEventListener('click', auth.handlePasskeyLogin);
    getEl('login-confirm-btn')?.addEventListener('click', auth.handleLogin);
    getEl('login-oidc-btn')?.addEventListener('click', auth.handleOIDCLogin);
    getEl('login-password')?.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') auth.handleLogin();
    });
    
    getEl('mfa-confirm-btn')?.addEventListener('click', auth.handleMFAVerify);
    getEl('mfa-code')?.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') auth.handleMFAVerify();
    });
    getEl('mfa-use-passkey-btn')?.addEventListener('click', auth.handlePasskeyLogin);
    getEl('mfa-use-totp-btn')?.addEventListener('click', () => {
        getEl('mfa-method-selector').classList.add('hidden');
        getEl('mfa-totp-input-area').classList.remove('hidden');
        getEl('mfa-code').focus();
    });
    getEl('mfa-back-to-selector')?.addEventListener('click', () => {
        getEl('mfa-totp-input-area').classList.add('hidden');
        getEl('mfa-method-selector').classList.remove('hidden');
    });

    auth.checkAuthStatus(initializeApp);

    // Global cleanup on window close
    window.addEventListener('beforeunload', () => {
        nav.stopSSE();
        nav.stopSystemLogStream();
        nav.stopDiagTimer();
    });
});

/**
 * App Initialization
 */
function initializeApp() {
    // 0. Ensure UI references are captured
    updateUIRefs();
    initModalsUI();
    initClusterUI();
    initUIMode();
    initHelpDrawer();
    window.refreshAnomalies = loadAnomalies;
    window.explainDomainFromLog = (domain, clientIP, qtype, event) => {
        if (event) event.stopPropagation();
        nav.navigateTo('custom-rules');
        const di = getEl('explain-domain-input');
        const ci = getEl('explain-client-input');
        const qi = getEl('explain-qtype-select');
        if (di) di.value = domain || '';
        if (ci) ci.value = clientIP || '';
        if (qi && qtype) qi.value = qtype;
        runExplainQuery();
    };
    
    // 1. Init Navigation with view-specific handlers
    nav.initNavigation({
        'queries': () => { stopWallMode(); fetchService.fetchQueries(); },
        'analytics': () => { stopWallMode(); fetchService.fetchAnalytics(); loadExtendedAnalytics(); fetchService.fetchStats(); },
        'system-logs': () => { stopWallMode(); nav.startSystemLogStream(); },
        'diagnostics': () => { stopWallMode(); fetchService.fetchDiagnostics(); loadAnomalies(); nav.startDiagTimer(() => { fetchService.fetchDiagnostics(); loadAnomalies(); }); },
        'custom-rules': () => { stopWallMode(); loadServicesCatalog(); loadPolicyExtensions(); },
        'lists': () => { stopWallMode(); fetchService.fetchPresets(); fetchService.fetchAllowlistPresets(); },
        'settings': () => { stopWallMode(); fetchService.fetchConfig(); fetchService.fetchAPIKeys(); loadClusterAndSIEM(); },
        'dashboard': () => { stopWallMode(); fetchService.fetchStats(); fetchService.fetchHistory(); },
        'wall': () => startWallMode(),
        'about': () => { stopWallMode(); loadAboutData(); },
        'privacy': () => { stopWallMode(); loadPrivacyStatus(); loadPrivacyAndAudit(); }
    });

    // 2. Init global event listeners
    events.initEvents(fetchService.fetchConfig);
    
    // 3. Initial data load
    refreshAll();
    
    // 4. Start real-time stream
    nav.startSSE(render.createQueryRow, updateDashboardFeed);
    
    // 5. Auto-refresh loops (paused while tab is hidden)
    setInterval(() => { if (!document.hidden) fetchService.fetchStats(); }, 30000);
    setInterval(() => { if (!document.hidden) fetchService.fetchHistory(); }, 60000);
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) fetchService.fetchStats();
    });

    // 6. Feature init
    initDohFilterToggle();
    initMobileTooltips();
    initAppShell();
    registerWindowHooks(refreshAll);
}

async function refreshAll() {
    await Promise.all([
        fetchService.fetchStats(),
        fetchService.fetchConfig(),
        fetchService.fetchQueries(true),
        fetchService.fetchHistory(),
        fetchService.fetchAPIKeys(),
        fetchService.fetchCountries(),
        refreshDeviceIdentities(),
        loadAgentPlans(),
        api.apiFetch(api.endpoints.annotations).then(r => updateChartAnnotations(r.annotations)).catch(() => {})
    ]);
    events.detectServerLocation();
}

function updateDashboardFeed(query) {
    if (!uiRefs.queryLogItems) return;
    // Skip DoH proxy entries when filter is active
    if (state.filterDohProxy &&
        (query.client_ip === '127.0.0.1' || query.client_ip === '::1' || query.client_ip === '::ffff:127.0.0.1')) {
        return;
    }
    const row = render.createQueryRow(query);
    uiRefs.queryLogItems.prepend(row);
    if (uiRefs.queryLogItems.children.length > 20) uiRefs.queryLogItems.lastElementChild.remove();
}

/**
 * Reveal the DoH-filter toggle once we've seen at least one 127.0.0.1 query,
 * meaning the DoH proxy is actually active on this installation.
 */
function initDohFilterToggle() {
    const toggle = getEl('doh-filter-toggle');
    const label = getEl('doh-filter-label');
    if (!toggle || !label) return;

    toggle.addEventListener('change', () => {
        state.filterDohProxy = toggle.checked;
        // Re-render current cached queries with new filter
        render.renderQueries(state.cachedQueries || []);
    });

    // Show the toggle once a DoH proxy request is detected in cached queries
    function checkForDohQueries() {
        const cached = state.cachedQueries || [];
        const hasDoh = cached.some(q =>
            q.client_ip === '127.0.0.1' || q.client_ip === '::1' || q.client_ip === '::ffff:127.0.0.1'
        );
        if (hasDoh) label.style.display = '';
    }

    // Poll once initially after data loads, then on each update
    setTimeout(checkForDohQueries, 2000);
    setInterval(() => { if (!document.hidden) checkForDohQueries(); }, 30000);
}

/**
 * Mobile tooltip: tap .info-icon or [data-tooltip] to toggle tooltip visibility.
 * Tapping outside dismisses all open tooltips.
 */
function initMobileTooltips() {
    const isTouchDevice = () => window.matchMedia('(hover: none)').matches;

    document.addEventListener('click', (e) => {
        if (!isTouchDevice()) return;

        const target = e.target.closest('[data-tooltip]');
        if (target) {
            e.preventDefault();
            const wasActive = target.classList.contains('tooltip-active');
            // Close all open tooltips first
            document.querySelectorAll('[data-tooltip].tooltip-active')
                .forEach(el => el.classList.remove('tooltip-active'));
            if (!wasActive) target.classList.add('tooltip-active');
        } else {
            // Tap outside → close all
            document.querySelectorAll('[data-tooltip].tooltip-active')
                .forEach(el => el.classList.remove('tooltip-active'));
        }
    }, true);
}

/**
 * Theme and Layout
 */
function initTheme() {
    const savedTheme = localStorage.getItem('faserf-theme') || localStorage.getItem('theme') || 'auto';
    const resolveEffective = (theme) => {
        if (theme === 'auto') {
            return window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
        }
        return theme === 'light' ? 'light' : 'dark';
    };
    const syncBodyClass = (theme) => {
        const effective = resolveEffective(theme);
        document.body.classList.remove('dark', 'light');
        document.body.classList.add(effective);
    };
    const apply = (theme) => {
        document.documentElement.setAttribute('data-faserf-theme', theme);
        document.documentElement.setAttribute('data-faserf-eco', 'infra');
        syncBodyClass(theme);
    };

    apply(savedTheme);

    // Keep body.dark / body.light reactive when <faserf-theme-switch> updates data-faserf-theme
    const observer = new MutationObserver(() => {
        const current = document.documentElement.getAttribute('data-faserf-theme') || 'auto';
        syncBodyClass(current);
    });
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-faserf-theme'] });

    const sidebar = document.querySelector('.sidebar');
    const sidebarOverlay = getEl('sidebar-overlay');
    const toggleSidebar = () => {
        sidebar?.classList.toggle('open');
        sidebarOverlay?.classList.toggle('open');
    };
    getEl('sidebar-toggle')?.addEventListener('click', toggleSidebar);
    sidebarOverlay?.addEventListener('click', toggleSidebar);
}


async function loadAboutData() {
    try {
        const [statsRes, contribsRes] = await Promise.all([
            fetch('assets/project_stats.json').then(r => r.ok ? r.json() : null),
            fetch('assets/contributors.json').then(r => r.ok ? r.json() : null)
        ]);
        if (statsRes || contribsRes) {
            render.renderAboutData(statsRes, contribsRes);
        }
    } catch (e) {
        console.error('Failed to load about data:', e);
    }
}

function loadPrivacyStatus() {
    const cfg = state.currentConfig;
    if (!cfg) {
        fetchService.fetchConfig().then(() => loadPrivacyStatus());
        return;
    }

    const setBadge = (id, text, colorClass) => {
        const el = document.getElementById(id);
        if (!el) return;
        el.textContent = text;
        el.className = 'badge';
        if (colorClass) el.classList.add(colorClass);
    };

    if (cfg.anonymize_client_ips) {
        setBadge('privacy-anon-badge', 'Active — /24 IPv4, /64 IPv6', 'success');
    } else {
        setBadge('privacy-anon-badge', 'Disabled — Full IPs stored', 'warning');
    }

    if (cfg.strip_ecs) {
        setBadge('privacy-ecs-badge', 'Active — No subnet forwarded', 'success');
    } else {
        setBadge('privacy-ecs-badge', 'Disabled — Subnet may be forwarded', 'warning');
    }

    const hasUpstreams = Array.isArray(cfg.upstream_dns) && cfg.upstream_dns.length > 0;
    const hasDoT = Array.isArray(cfg.upstream_dot) && cfg.upstream_dot.length > 0;
    if (hasDoT) {
        setBadge('privacy-encrypt-badge', 'DNS-over-TLS (DoT)', 'success');
    } else if (hasUpstreams) {
        setBadge('privacy-encrypt-badge', 'Configured', 'official');
    } else {
        setBadge('privacy-encrypt-badge', 'System default', 'official');
    }

    const days = cfg.retention_days;
    if (days === 0 || days === undefined) {
        setBadge('privacy-retention-badge', 'No logging (0 days)', 'success');
    } else {
        setBadge('privacy-retention-badge', `${days} day${days !== 1 ? 's' : ''} — auto-purged`, 'official');
    }

    if (cfg.filtering_enabled !== false) {
        setBadge('privacy-filter-badge', 'Active — Malware & Trackers Blocked', 'success');
    } else {
        setBadge('privacy-filter-badge', 'Disabled', 'warning');
    }
}
