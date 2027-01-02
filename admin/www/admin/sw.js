/* jshint worker: true */
const CACHE_NAME = 'shielddns-admin-{{.CacheVersion}}';
const ASSETS = [
    './',
    'index.html',
    'style.css',
    '../vendor/faserf/faserf-tokens.css',
    '../vendor/faserf/faserf-themes.css',
    '../vendor/faserf/faserf-base.css',
    '../vendor/faserf/ui-core.css',
    '../vendor/faserf/ui-core.js',
    'css/variables.css',
    'css/base.css',
    'css/layout.css',
    'css/components.css',
    'css/components_features.css',
    'css/widgets.css',
    'css/tables.css',
    'css/utilities.css',
    'css/responsive.css',
    'css/forms.css',
    'css/modals.css',
    'css/querylog.css',
    'css/app-shell.css',
    'css/helpers.css',
    'css/helpers_1.css',
    'css/helpers_2.css',
    'js/app.js',
    'utils.js',
    'manifest.json',
    'js/services/api.js',
    'js/services/demo_api.js',
    'js/services/fetch.js',
    'js/ui/shared_ui.js',
    'js/core/app_shell.js',
    'js/core/refresh_manager.js',
    'js/core/offline_store.js',
    'js/core/notifications.js',
    'js/apps/openwrt.js',
    'js/apps/fritzbox.js',
    'js/apps/topology.js',
    'js/ui/helpers.js',
    'js/ui/charts.js',
    'js/ui/scroller.js',
    'js/ui/ui.js',
    'js/ui/renderers.js',
    'js/ui/renderers_details.js',
    'js/ui/renderers_system.js',
    'js/ui/renderers_widgets.js',
    'js/ui/renderers_config.js',
    'js/ui/renderers_replica_locks.js',
    'js/ui/events.js',
    'js/ui/events_rules.js',
    'js/ui/events_settings.js',
    'js/ui/events_mfa.js',
    'js/ui/events_backup.js',
    'js/ui/events_apikeys.js',
    'js/ui/events_geo.js',
    'js/ui/cluster.js',
    'js/ui/modals.js',
    'js/ui/window_hooks.js',
    'js/ui/activity.js',
    'js/core/state.js',
    'js/core/auth.js',
    'js/core/auth_setup.js',
    'js/core/navigation.js'
];

/**
 * ShieldDNS Service Worker
 */

// Install event - Cache static assets
self.addEventListener('install', (event) => {
    self.skipWaiting(); // Force new service worker to become active
    event.waitUntil(
        caches.open(CACHE_NAME).then((cache) => {
            return Promise.allSettled(ASSETS.map((asset) => cache.add(asset)));
        })
    );
});

// Activate event - Cleanup old caches
self.addEventListener('activate', (event) => {
    event.waitUntil(
        Promise.all([
            self.clients.claim(), // Take control of all open clients immediately
            caches.keys().then((cacheNames) => {
                return Promise.all(
                    cacheNames.map((cache) => {
                        if (cache !== CACHE_NAME) {
                            return caches.delete(cache);
                        }
                    })
                );
            })
        ])
    );
});

// Fetch event - Stale-while-revalidate for assets
self.addEventListener('fetch', (event) => {
    // Only handle same-origin GET requests and http/https schemes
    if (event.request.method !== 'GET') return;
    if (!event.request.url.startsWith('http')) return;
    if (new URL(event.request.url).origin !== self.location.origin) return;

    // Skip API requests to ensure real-time data
    if (event.request.url.includes('/api/')) return;

    event.respondWith(
        caches.match(event.request).then((cachedResponse) => {
            const fetchPromise = fetch(event.request).then((networkResponse) => {
                // Only cache valid responses that do not opt out of caching
                const cc = networkResponse?.headers?.get('Cache-Control') || '';
                if (networkResponse && networkResponse.status === 200 && !cc.toLowerCase().includes('no-store')) {
                    const responseToCache = networkResponse.clone();
                    caches.open(CACHE_NAME).then((cache) => {
                        cache.put(event.request, responseToCache);
                    });
                }
                return networkResponse;
            }).catch((err) => {
                // Return cached response if offline/fetch fails, don't crash the worker
                console.debug(`[SW] Fetch failed for ${event.request.url}:`, err);
                return cachedResponse || new Response('Network error occurred', { status: 503, statusText: 'Service Unavailable' });
            });

            // Return cached response if available, otherwise wait for network
            return cachedResponse || fetchPromise;
        })
    );
});

self.addEventListener('notificationclick', (event) => {
    event.notification.close();
    const targetUrl = (event.notification.data && event.notification.data.url) || './';
    event.waitUntil(
        self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
            for (const client of clients) {
                if ('focus' in client) return client.focus();
            }
            if (self.clients.openWindow) return self.clients.openWindow(targetUrl);
        })
    );
});