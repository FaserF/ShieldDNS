/**
 * PWA Service Worker Notifications & Event Alert Dispatcher
 */

export async function requestNotificationPermission() {
    if (!('Notification' in window)) return 'unsupported';
    if (Notification.permission === 'granted') return 'granted';
    return await Notification.requestPermission();
}

export async function dispatchAppNotification(title, body, tag = 'shielddns-alert', url = './') {
    if (!('Notification' in window) || Notification.permission !== 'granted') return;
    try {
        if ('serviceWorker' in navigator) {
            const reg = await navigator.serviceWorker.ready;
            if (reg && reg.showNotification) {
                await reg.showNotification(title, {
                    body,
                    tag,
                    icon: 'icons/icon-192x192.png',
                    badge: 'icons/icon-96x96.png',
                    data: { url }
                });
                return;
            }
        }
        new Notification(title, { body, tag, icon: 'icons/icon-192x192.png' });
    } catch (err) {
        console.debug('[Notifications] dispatch failed:', err);
    }
}

export function notifyNetworkEvent(eventType, details = {}) {
    const map = {
        new_device: ['New Device Joined Network', `${details.name || details.ip || 'Unknown device'} connected.`],
        wan_ip_change: ['Fritz!Box WAN IP Changed', `New external IP: ${details.ip || 'updated'}.`],
        openwrt_rollback: ['OpenWrt Safety Rollback', `Changes reverted automatically after 30s timeout.`],
        node_unreachable: ['Node Unreachable', `${details.node || 'Router'} did not respond.`],
        threat_spike: ['High-Risk DNS Block', `${details.domain || 'Suspicious domain'} blocked for ${details.client || 'client'}.`]
    };
    const [title, body] = map[eventType] || ['ShieldDNS Alert', details.message || 'System event occurred.'];
    dispatchAppNotification(title, body, `shielddns-${eventType}`);
}
