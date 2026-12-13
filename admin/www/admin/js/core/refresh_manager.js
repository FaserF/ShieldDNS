/**
 * Configurable Live Refresh Manager
 * - Always executes an immediate live fetch on page/view open.
 * - Polls at user-configured intervals (seconds; 0 = manual/on-open only).
 */

const DEFAULT_INTERVALS = {
    shielddns_sec: 10,
    openwrt_sec: 15,
    fritzbox_sec: 15,
    topology_sec: 30
};

let activeTimer = null;
let activeKey = null;
let activeCallback = null;
let intervals = { ...DEFAULT_INTERVALS };

export function setRefreshIntervals(cfg = {}) {
    intervals = {
        shielddns_sec: Number(cfg.shielddns_sec ?? intervals.shielddns_sec),
        openwrt_sec: Number(cfg.openwrt_sec ?? intervals.openwrt_sec),
        fritzbox_sec: Number(cfg.fritzbox_sec ?? intervals.fritzbox_sec),
        topology_sec: Number(cfg.topology_sec ?? intervals.topology_sec)
    };
    if (activeKey && activeCallback) {
        startLiveRefresh(activeKey, activeCallback, false);
    }
}

export function getRefreshIntervals() {
    return { ...intervals };
}

export function stopLiveRefresh() {
    if (activeTimer) {
        clearInterval(activeTimer);
        activeTimer = null;
    }
    activeKey = null;
    activeCallback = null;
}

export function startLiveRefresh(appKey, fetchFn, runImmediately = true) {
    if (activeTimer) {
        clearInterval(activeTimer);
        activeTimer = null;
    }
    activeKey = appKey;
    activeCallback = fetchFn;

    if (runImmediately && typeof fetchFn === 'function') {
        Promise.resolve(fetchFn()).catch(err => console.debug('[RefreshManager] initial fetch failed:', err));
    }

    const sec = Number(intervals[`${appKey}_sec`] ?? 15);
    if (sec > 0 && typeof fetchFn === 'function') {
        activeTimer = setInterval(() => {
            if (!document.hidden && navigator.onLine) {
                Promise.resolve(fetchFn()).catch(err => console.debug('[RefreshManager] poll failed:', err));
            }
        }, sec * 1000);
    }
}

// Re-sync live whenever user switches back to the browser tab
document.addEventListener('visibilitychange', () => {
    if (!document.hidden && activeCallback && navigator.onLine) {
        Promise.resolve(activeCallback()).catch(err => console.debug('[RefreshManager] focus sync failed:', err));
    }
});
