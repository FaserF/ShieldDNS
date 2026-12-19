/**
 * API Module - Handles all communication with the ShieldDNS backend
 */

// Simple request queue/debounce management to avoid saturating backend
const pendingRequests = new Map();

export async function apiFetch(endpoint, options = {}) {
    // Basic debouncing for frequent GET requests
    if (options.method?.toUpperCase() !== 'POST') {
        const cacheKey = `${options.method || 'GET'}:${endpoint}`;
        if (pendingRequests.has(cacheKey)) {
            return pendingRequests.get(cacheKey);
        }
    }

    const timeoutMs = options.timeout || 25000;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

    // Inject CSRF protection header for state-changing requests
    const method = options.method?.toUpperCase();
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
        options.headers = {
            'Content-Type': 'application/json',
            ...options.headers,
            'X-Shield-Request': 'true'
        };
        if (options.body instanceof FormData) {
            delete options.headers['Content-Type'];
        }
    }

    const requestPromise = (async () => {
        try {
            const response = await fetch(endpoint, {
                ...options,
                signal: controller.signal
            });
            clearTimeout(timeoutId);
            
            const text = await response.text();

            if (response.status === 403) {
                if (text.includes('Setup required') || text.includes('SETUP_REQUIRED')) {
                    document.getElementById('auth-overlay')?.classList.remove('hidden');
                    document.getElementById('setup-view')?.classList.remove('hidden');
                    throw new Error('SETUP_REQUIRED');
                }
            }
            
            if (response.status === 401) {
                let errData = {};
                if (text) {
                    try { errData = JSON.parse(text); } catch (_) { errData = {}; }
                }
                if (options.skipAuthReload || errData.needs_login) {
                    const err = new Error(errData.error || errData.message || 'Authentication required (401)');
                    err.status = 401;
                    err.needs_login = true;
                    throw err;
                }
                localStorage.removeItem('api_token');
                window.location.reload();
                throw new Error('UNAUTHORIZED');
            }
            
            let data = {};
            if (text) {
                try {
                    data = JSON.parse(text);
                } catch (e) {
                    if (!response.ok) {
                        throw new Error(text.substring(0, 100) || response.statusText);
                    }
                }
            }

            if (!response.ok) {
                throw new Error(data.error || data.message || `Server error: ${response.status}`);
            }
            
            return data;
        } catch (err) {
            clearTimeout(timeoutId);
            if (err.name === 'AbortError') {
                throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)} seconds`);
            }
            throw err;
        }
    })();

    if (options.method?.toUpperCase() !== 'POST') {
        const cacheKey = `${options.method || 'GET'}:${endpoint}`;
        pendingRequests.set(cacheKey, requestPromise);
        requestPromise.finally(() => pendingRequests.delete(cacheKey));
    }
    
    return requestPromise;
}

// Determine API base path dynamically for Home Assistant Ingress
const getBasePath = () => {
    const path = window.location.pathname;
    if (path.includes('/admin/')) {
        return path.substring(0, path.indexOf('/admin/'));
    }
    if (path.endsWith('/admin')) {
        return path.substring(0, path.length - 6);
    }
    return '';
};

const basePath = getBasePath();

export const endpoints = {
    stats: basePath + '/api/stats',
    history: basePath + '/api/history',
    statsHistory: basePath + '/api/stats/history',
    config: basePath + '/api/config',
    queries: basePath + '/api/queries',
    search: basePath + '/api/search',
    events: basePath + '/api/events',
    tokens: basePath + '/api/tokens',
    createToken: basePath + '/api/tokens/create',
    updateToken: basePath + '/api/tokens/update',
    deleteToken: basePath + '/api/tokens/delete',
    presets: basePath + '/api/presets',
    allowlistPresets: basePath + '/api/presets/allow',
    countries: basePath + '/api/countries',
    authStatus: basePath + '/api/auth-status',
    topBlocked: basePath + '/api/top-blocked',
    topClients: basePath + '/api/top-clients',
    diagnostics: basePath + '/api/diagnostics',
    systemLogs: basePath + '/api/system-logs',
    refresh: basePath + '/api/refresh',
    toggleFiltering: basePath + '/api/filtering/toggle',
    addRule: basePath + '/api/rules/add',
    removeRule: basePath + '/api/rules/remove',
    fullReload: basePath + '/api/system/full-reload',
    reset: basePath + '/api/reset',
    resetLists: basePath + '/api/config/reset-lists',
    memoryCapacity: basePath + '/api/memory/capacity',
    restoreShedLists: basePath + '/api/memory/shedding/restore',
    setListPriority: basePath + '/api/lists/priority',
    clientBlock: basePath + '/api/client/block',
    clientAlias: basePath + '/api/client/alias',
    clientStats: basePath + '/api/client/stats',
    clientTopDomains: basePath + '/api/client/top-domains',
    clientTopBlocked: basePath + '/api/client/top-blocked',
    domainStats: basePath + '/api/domain/stats',
    domainClients: basePath + '/api/domain/clients',
    changePassword: basePath + '/api/change-password',
    backup: basePath + '/api/backup',
    restore: basePath + '/api/restore',
    blockInfo: basePath + '/api/block-info',
    recheckDiagnostics: basePath + '/api/diagnostics/recheck',
    ipInfo: basePath + '/api/ip-info',
    clients: basePath + '/api/clients',
    blockedClients: basePath + '/api/config',
    metrics: basePath + '/api/metrics',
    exportLogs: basePath + '/api/export',
    clearLogs: basePath + '/api/logs/clear',
    filteringStatus: basePath + '/api/filtering/status',
    health: basePath + '/api/health',
    highRiskCountries: basePath + '/api/system/high-risk-countries',
    serverCountry: basePath + '/api/system/server-country',
    login: basePath + '/api/login',
    oidcConfig: basePath + '/api/auth/oidc/config',
    oidcLogin: basePath + '/api/auth/oidc/login',
    logout: basePath + '/api/logout',
    setup: basePath + '/api/setup',
    mfaChallenge: basePath + '/api/mfa/challenge',
    mfaTOTPSetup: basePath + '/api/mfa/totp/setup',
    mfaTOTPVerify: basePath + '/api/mfa/totp/verify',
    mfaDisable: basePath + '/api/mfa/disable',
    mfaDelete: basePath + '/api/mfa/delete',
    mfaWebAuthnRegisterStart: basePath + '/api/mfa/webauthn/register/start',
    mfaWebAuthnRegisterFinish: basePath + '/api/mfa/webauthn/register/finish',
    mfaWebAuthnLoginStart: basePath + '/api/mfa/webauthn/login/start',
    mfaWebAuthnLoginFinish: basePath + '/api/mfa/webauthn/login/finish',
    checkVersion: basePath + '/api/system/check-version',
    systemUpdate: basePath + '/api/system/update',
    clusterStatus: basePath + '/api/cluster/status',
    clusterConnectionStatus: basePath + '/api/cluster/connection-status',
    clusterJoin: basePath + '/api/cluster/join',
    clusterSync: basePath + '/api/cluster/sync',
    clusterLeave: basePath + '/api/cluster/leave',
    clusterSettings: basePath + '/api/cluster/settings',
    clusterRevokeReplica: basePath + '/api/cluster/replicas/revoke',
    clusterWorkerScript: basePath + '/api/cluster/worker-script',
    routingRules: basePath + '/api/routing/rules',
    explain: basePath + '/api/explain',
    simulateRule: basePath + '/api/rules/simulate',
    servicesCatalog: basePath + '/api/services/catalog',
    servicesUpdate: basePath + '/api/services/update',
    clientIdentities: basePath + '/api/clients/identities',
    clientIdentity: basePath + '/api/client/identity',
    anomalies: basePath + '/api/anomalies',
    acknowledgeAnomaly: basePath + '/api/anomalies/acknowledge',
    muteAnomaly: basePath + '/api/anomalies/mute',
    annotations: basePath + '/api/annotations',
    supportPackage: basePath + '/api/system/support-package',
    agentPlans: basePath + '/api/agent/plans',
    applyAgentPlan: basePath + '/api/agent/plans/apply',
    discardAgentPlan: basePath + '/api/agent/plans/discard',
    groups: basePath + '/api/groups',
    schedules: basePath + '/api/schedules',
    localRecords: basePath + '/api/local-records',
    splitMappings: basePath + '/api/rules/split-mappings',
    quickRules: basePath + '/api/quick-rules',
    statsFlow: basePath + '/api/stats/flow',
    statsHeatmap: basePath + '/api/stats/heatmap',
    statsLatencyHeatmap: basePath + '/api/stats/latency-heatmap',
    statsSLO: basePath + '/api/stats/slo',
    clientTimeline: basePath + '/api/client/timeline',
    auditLog: basePath + '/api/audit',
    auditVerify: basePath + '/api/audit/verify',
    clusterMaintenance: basePath + '/api/cluster/maintenance',
    clusterCompare: basePath + '/api/cluster/compare',
    appsStatus: basePath + '/api/apps/status',
    integrations: basePath + '/api/integrations',
    topology: basePath + '/api/topology',
    openwrtLogin: basePath + '/api/openwrt/login',
    openwrtOverview: basePath + '/api/openwrt/overview',
    openwrtApply: basePath + '/api/openwrt/apply',
    openwrtConfirm: basePath + '/api/openwrt/confirm',
    openwrtRevert: basePath + '/api/openwrt/revert',
    fritzboxLogin: basePath + '/api/fritzbox/login',
    fritzboxOverview: basePath + '/api/fritzbox/overview'
};
