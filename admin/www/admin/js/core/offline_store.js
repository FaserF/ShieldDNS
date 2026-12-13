/**
 * IndexedDB Stale-While-Revalidate Snapshot Cache & Read-Only Offline Guard
 */

const DB_NAME = 'shielddns_offline_v1';
const STORE_NAME = 'snapshots';

function openDB() {
    return new Promise((resolve, reject) => {
        if (!('indexedDB' in window)) {
            reject(new Error('IndexedDB unavailable'));
            return;
        }
        const req = indexedDB.open(DB_NAME, 1);
        req.onupgradeneeded = () => {
            if (!req.result.objectStoreNames.contains(STORE_NAME)) {
                req.result.createObjectStore(STORE_NAME, { keyPath: 'key' });
            }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
    });
}

export async function saveOfflineSnapshot(key, data) {
    try {
        const db = await openDB();
        const tx = db.transaction(STORE_NAME, 'readwrite');
        tx.objectStore(STORE_NAME).put({ key, data, ts: Date.now() });
    } catch (err) {
        console.debug('[OfflineStore] save skipped:', err);
    }
}

export async function loadOfflineSnapshot(key) {
    try {
        const db = await openDB();
        return await new Promise((resolve) => {
            const tx = db.transaction(STORE_NAME, 'readonly');
            const req = tx.objectStore(STORE_NAME).get(key);
            req.onsuccess = () => resolve(req.result || null);
            req.onerror = () => resolve(null);
        });
    } catch (err) {
        console.debug('[OfflineStore] load failed:', err);
        return null;
    }
}

export function isOfflineMode() {
    return !navigator.onLine;
}

export function updateOfflineBanner(lastSyncTs = null) {
    let banner = document.getElementById('global-offline-banner');
    if (navigator.onLine) {
        if (banner) banner.remove();
        document.body.classList.remove('is-offline');
        return;
    }

    document.body.classList.add('is-offline');
    if (!banner) {
        banner = document.createElement('div');
        banner.id = 'global-offline-banner';
        banner.className = 'offline-banner';
        const content = document.querySelector('main.content');
        if (content) content.prepend(banner);
    }
    const tsText = lastSyncTs ? new Date(lastSyncTs).toLocaleTimeString() : 'cached snapshot';
    banner.innerHTML = `
        <div><i class="fas fa-wifi-slash"></i> <strong>Offline Mode (Read-Only):</strong> Showing cached data (${tsText}). Router mutations are paused until reconnected.</div>
    `;
}

window.addEventListener('online', () => updateOfflineBanner());
window.addEventListener('offline', () => updateOfflineBanner());
