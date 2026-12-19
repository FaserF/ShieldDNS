/**
 * Interactive Static Demo Mode Interceptor
 * Activates automatically on *.github.io or when ?demo=1 is present.
 * Backed by the exact same shared fixtures in testdata/fixtures/*.json used by Go & Playwright tests.
 */

const isDemoMode =
    new URLSearchParams(window.location.search).get('demo') === '1' ||
    window.location.hostname.endsWith('.github.io');

window.__SHIELDDNS_DEMO__ = isDemoMode;

if (isDemoMode) {
    const originalFetch = window.fetch.bind(window);
    let fixturesCache = null;
    let demoOpenWrtPendingTx = null;
    const demoConfig = {
        setup_done: true,
        filtering_enabled: true,
        upstreams: ['https://1.1.1.1/dns-query', 'https://9.9.9.9/dns-query'],
        openwrt: { enabled: true, base_url: 'https://192.168.178.2', auth_mode: 'bearer', username: 'root', save_credentials: true, has_credentials: true },
        fritzbox: { enabled: true, base_url: 'https://192.168.178.1', username: 'admin', save_credentials: true, has_credentials: true },
        refresh_intervals: { shielddns_sec: 10, openwrt_sec: 15, fritzbox_sec: 15, topology_sec: 30 }
    };

    async function loadFixtures() {
        if (fixturesCache) return fixturesCache;
        const [shielddns, openwrt, fritzbox, topology] = await Promise.all([
            originalFetch('demo/fixtures/shielddns.json').then(r => r.json()),
            originalFetch('demo/fixtures/openwrt_uapi.json').then(r => r.json()),
            originalFetch('demo/fixtures/fritzbox.json').then(r => r.json()),
            originalFetch('demo/fixtures/topology.json').then(r => r.json())
        ]);
        fixturesCache = { shielddns, openwrt, fritzbox, topology };
        return fixturesCache;
    }

    function jsonResponse(data, status = 200) {
        return new Response(JSON.stringify(data), {
            status,
            headers: { 'Content-Type': 'application/json' }
        });
    }

    window.fetch = async (input, init = {}) => {
        const urlStr = typeof input === 'string' ? input : input.url;
        const url = new URL(urlStr, window.location.origin);
        if (!url.pathname.includes('/api/')) {
            return originalFetch(input, init);
        }

        const fx = await loadFixtures();
        const path = url.pathname.replace(/^.*\/api\//, '/api/');
        const method = (init.method || 'GET').toUpperCase();

        if (path === '/api/auth-status') return jsonResponse({ logged_in: true, need_setup: false, mfa_required: false, has_passkey: false, username: 'Fabian', auth_method: 'oidc', force_sso: false, demo: true });
        if (path === '/api/stats') return jsonResponse(fx.shielddns.stats);
        if (path === '/api/history') return jsonResponse(fx.shielddns.history);
        if (path === '/api/queries') return jsonResponse(fx.shielddns.queries);
        if (path === '/api/top-blocked') return jsonResponse(fx.shielddns.top_blocked || []);
        if (path === '/api/top-clients') return jsonResponse(fx.shielddns.top_clients || []);
        if (path === '/api/clients') return jsonResponse(fx.shielddns.clients);
        if (path === '/api/tokens' || path === '/api/groups' || path === '/api/schedules' || path === '/api/local-records' || path === '/api/quick-rules' || path === '/api/anomalies' || path === '/api/agent/plans') {
            return jsonResponse([]);
        }
        if (path === '/api/config') return jsonResponse(demoConfig);
        if (path === '/api/apps/status') {
            return jsonResponse({
                enabled_apps: ['shielddns', 'openwrt', 'fritzbox'],
                show_launcher: false,
                refresh_intervals: demoConfig.refresh_intervals,
                openwrt: demoConfig.openwrt,
                fritzbox: demoConfig.fritzbox
            });
        }
        if (path === '/api/integrations' && method === 'POST') {
            const body = JSON.parse(init.body || '{}');
            if (body.openwrt) Object.assign(demoConfig.openwrt, body.openwrt);
            if (body.fritzbox) Object.assign(demoConfig.fritzbox, body.fritzbox);
            if (body.refresh_intervals) Object.assign(demoConfig.refresh_intervals, body.refresh_intervals);
            return jsonResponse({ status: 'saved' });
        }
        if (path === '/api/topology') return jsonResponse(fx.topology);
        if (path === '/api/openwrt/overview') {
            return jsonResponse({ ...fx.openwrt, pending_tx: demoOpenWrtPendingTx });
        }
        if (path === '/api/openwrt/apply' && method === 'POST') {
            const body = JSON.parse(init.body || '{}');
            demoOpenWrtPendingTx = {
                tx_id: `tx-demo-${Date.now()}`,
                timestamp: new Date().toISOString(),
                actor: 'ShieldDNS (Demo)',
                summary: body.summary || 'Applied UCI change',
                confirmed: !body.rollback_guard,
                expires_at: new Date(Date.now() + 30000).toISOString()
            };
            fx.openwrt.history.unshift(demoOpenWrtPendingTx);
            return jsonResponse({ result: { ok: true }, transaction: demoOpenWrtPendingTx });
        }
        if (path === '/api/openwrt/confirm' && method === 'POST') {
            if (demoOpenWrtPendingTx) demoOpenWrtPendingTx.confirmed = true;
            demoOpenWrtPendingTx = null;
            return jsonResponse({ confirmed: true });
        }
        if (path === '/api/openwrt/revert' && method === 'POST') {
            demoOpenWrtPendingTx = null;
            return jsonResponse({ reverted: true });
        }
        if (path === '/api/fritzbox/overview') return jsonResponse(fx.fritzbox);

        return jsonResponse({ ok: true, demo: true });
    };

    // Mock EventSource in Demo Mode so /api/events does not 404 on static hosts
    const NativeEventSource = window.EventSource;
    window.EventSource = class DemoEventSource {
        constructor(url) {
            this.url = url;
            this.readyState = 1;
            if (String(url).includes('/api/events')) {
                this._timer = setInterval(async () => {
                    if (typeof this.onmessage === 'function') {
                        const fx = await loadFixtures();
                        const sample = fx.shielddns.queries[Math.floor(Math.random() * fx.shielddns.queries.length)];
                        this.onmessage({ data: JSON.stringify({ ...sample, time: new Date().toISOString() }) });
                    }
                }, 8000);
            } else if (NativeEventSource) {
                return new NativeEventSource(url);
            }
        }
        close() {
            this.readyState = 2;
            if (this._timer) clearInterval(this._timer);
        }
    };
}
