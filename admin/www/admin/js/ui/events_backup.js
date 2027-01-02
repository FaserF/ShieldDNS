/**
 * Backup, Restore and System Maintenance Handlers
 */
import * as api from '../services/api.js';
import * as helpers from './helpers.js';
import { state, getEl } from '../core/state.js';
import { showActivityOverlay, hideActivityOverlay } from './activity.js';

export function initBackupEvents(fetchConfig) {
    const backupModal = getEl('backup-modal');
    const restorePasswordModal = getEl('restore-password-modal');
    const restorePreviewModal = getEl('restore-preview-modal');

    const closeModal = (modal) => modal?.classList.add('hidden');
    const openModal = (modal) => modal?.classList.remove('hidden');

    getEl('backup-btn')?.addEventListener('click', () => {
        getEl('backup-password').value = '';
        getEl('backup-type').value = 'settings';
        openModal(backupModal);
    });

    getEl('backup-modal-cancel')?.addEventListener('click', () => closeModal(backupModal));
    getEl('backup-modal-confirm')?.addEventListener('click', async () => {
        const type = getEl('backup-type').value;
        const password = getEl('backup-password').value;
        const token = localStorage.getItem('api_token');
        closeModal(backupModal);
        try {
            const backupUrl = new URL(api.endpoints.backup, window.location.origin);
            backupUrl.searchParams.set('type', type);
            const headers = { 'X-Shield-Request': 'true' };
            if (token) headers['X-API-Key'] = token;
            if (password) {
                const bytes = new TextEncoder().encode(password);
                let bin = '';
                for (const b of bytes) bin += String.fromCharCode(b);
                headers['X-Backup-Password-B64'] = btoa(bin);
            }
            const resp = await fetch(backupUrl.toString(), {
                method: 'GET',
                headers,
                credentials: 'same-origin'
            });
            if (!resp.ok) throw new Error(`Backup failed (HTTP ${resp.status})`);
            const disp = resp.headers.get('Content-Disposition') || '';
            const match = disp.match(/filename="?([^";]+)"?/i);
            const blob = await resp.blob();
            const blobUrl = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = blobUrl;
            a.download = match ? match[1] : `shielddns-backup.${type === 'config' ? 'json' : 'zip'}`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(blobUrl), 5000);
        } catch (err) {
            helpers.showAlert('Backup failed: ' + err.message);
        }
    });

    let uploadedFile = null;
    let decryptionPassword = '';

    getEl('restore-file-input')?.addEventListener('change', async (e) => {
        const file = e.target.files[0];
        if (!file) return;
        uploadedFile = file;
        decryptionPassword = '';
        e.target.value = '';
        await handleRestorePreview();
    });

    getEl('restore-password-cancel')?.addEventListener('click', () => closeModal(restorePasswordModal));
    getEl('restore-preview-cancel')?.addEventListener('click', () => closeModal(restorePreviewModal));

    getEl('restore-password-confirm')?.addEventListener('click', async () => {
        decryptionPassword = getEl('restore-decrypt-password').value;
        closeModal(restorePasswordModal);
        await handleRestorePreview();
    });

    async function handleRestorePreview() {
        const formData = new FormData();
        formData.append('config', uploadedFile);
        formData.append('action', 'preview');
        if (decryptionPassword) {
            formData.append('password', decryptionPassword);
        }

        helpers.showToast('Analyzing backup...', 'info');
        try {
            const res = await api.apiFetch(api.endpoints.restore, {
                method: 'POST',
                body: formData
            });

            if (res.encrypted) {
                getEl('restore-decrypt-password').value = '';
                openModal(restorePasswordModal);
                helpers.showToast('Password required', 'warning');
                return;
            }

            const tbody = getEl('restore-preview-tbody');
            tbody.innerHTML = '';
            const preview = res.preview;
            const hasData = res.has_data;

            const dataWrapper = getEl('sel-cat-data-wrapper');
            const dataCheckbox = getEl('sel-cat-data');
            if (hasData) {
                dataWrapper.style.display = 'flex';
                dataCheckbox.checked = true;
            } else {
                dataWrapper.style.display = 'none';
                dataCheckbox.checked = false;
            }

            const keys = Object.keys(preview).sort((a, b) => {
                if (preview[a].category !== preview[b].category) {
                    return preview[a].category.localeCompare(preview[b].category);
                }
                return a.localeCompare(b);
            });

            for (const key of keys) {
                const item = preview[key];
                const tr = document.createElement('tr');
                if (item.changed) {
                    tr.style.background = 'rgba(239, 68, 68, 0.08)';
                }

                const formatVal = (v) => {
                    if (v === null || v === undefined) return '—';
                    if (typeof v === 'object') return JSON.stringify(v);
                    return String(v);
                };

                const currentText = formatVal(item.current);
                const backupText = formatVal(item.backup);

                const tdKey = document.createElement('td');
                tdKey.className = 'u-d6fc48';
                tdKey.textContent = key;

                const tdCat = document.createElement('td');
                tdCat.className = 'u-e29e77';
                const catBadge = document.createElement('span');
                catBadge.className = 'badge u-5f4e06';
                catBadge.textContent = item.category;
                tdCat.appendChild(catBadge);

                const tdCur = document.createElement('td');
                tdCur.className = 'u-9c2ec9';
                tdCur.title = currentText;
                tdCur.textContent = currentText;

                const tdBak = document.createElement('td');
                tdBak.className = 'u-574918';
                tdBak.title = backupText;
                tdBak.textContent = backupText;

                const tdStatus = document.createElement('td');
                tdStatus.className = `u-backup-cell ${item.changed ? 'u-err' : 'u-ok'}`;
                tdStatus.textContent = item.changed ? 'Overwrites' : 'Identical';

                tr.append(tdKey, tdCat, tdCur, tdBak, tdStatus);
                tbody.appendChild(tr);
            }

            openModal(restorePreviewModal);
        } catch (err) {
            helpers.showAlert('Preview failed: ' + err.message);
        }
    }

    getEl('restore-preview-confirm')?.addEventListener('click', async () => {
        closeModal(restorePreviewModal);

        const categories = [];
        if (getEl('sel-cat-dns').checked) categories.push('dns');
        if (getEl('sel-cat-filtering').checked) categories.push('filtering');
        if (getEl('sel-cat-lists').checked) categories.push('lists');
        if (getEl('sel-cat-clients').checked) categories.push('clients');
        if (getEl('sel-cat-abuse').checked) categories.push('abuse');
        if (getEl('sel-cat-system').checked) categories.push('system');
        if (getEl('sel-cat-auth').checked) categories.push('auth');
        if (getEl('sel-cat-data').checked) categories.push('data');

        if (categories.length === 0) {
            helpers.showAlert('Please select at least one category to import.');
            return;
        }

        const formData = new FormData();
        formData.append('config', uploadedFile);
        formData.append('action', 'apply');
        formData.append('selected_categories', JSON.stringify(categories));
        if (decryptionPassword) {
            formData.append('password', decryptionPassword);
        }

        helpers.showToast('Restoration in progress...', 'info');
        showActivityOverlay('System Restoration', 'Applying selected configurations...');
        try {
            await api.apiFetch(api.endpoints.restore, {
                method: 'POST',
                body: formData
            });
            helpers.showToast('Restoration completed successfully!');
            hideActivityOverlay(true);
            setTimeout(() => window.location.reload(), 2500);
        } catch (err) {
            hideActivityOverlay(false);
            helpers.showAlert('Restoration failed: ' + err.message);
        }
    });

    getEl('reset-system-btn')?.addEventListener('click', async () => {
        if (!await helpers.showConfirm('FACTORY RESET: This will wipe your configuration and password. The system will revert to setup mode. Are you absolutely sure?', 'Factory Reset', true)) return;
        
        showActivityOverlay('Factory Reset', 'Wiping all system data and configurations...');
        try {
            await api.apiFetch(api.endpoints.reset, { 
                method: 'POST', 
                body: JSON.stringify({ scope: 'all' }) 
            });
            helpers.showToast('Factory reset successful.');
            hideActivityOverlay(true);
            setTimeout(() => window.location.reload(), 2000);
        } catch (err) {
            hideActivityOverlay(false);
            helpers.showAlert('Factory reset failed: ' + err.message);
        }
    });
    
    getEl('clear-logs-btn')?.addEventListener('click', async () => {
        if (!await helpers.showConfirm('Are you sure you want to clear all query logs? This action is irreversible and will delete all historical query data.', 'Clear Logs', true)) return;
        
        const btn = getEl('clear-logs-btn');
        helpers.setBtnLoading(btn, true, 'Clearing...');
        try {
            await api.apiFetch(api.endpoints.clearLogs, { method: 'POST' });
            helpers.showToast('All query logs cleared', 'success');
            setTimeout(() => window.location.reload(), 1000);
        } catch (err) {
            helpers.showAlert('Failed to clear logs: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    });

    const renderSafeChangelog = (md) => {
        const panel = getEl('update-changelog-panel');
        if (!panel) return;
        const raw = md || '';
        let html = helpers.escapeHTML(raw).replace(/\n/g, '<br>');
        if (window.marked && typeof window.marked.parse === 'function') {
            const parsed = window.marked.parse(raw, { gfm: true });
            html = (window.DOMPurify && window.DOMPurify.isSupported)
                ? window.DOMPurify.sanitize(parsed, { ALLOW_UNKNOWN_PROTOCOLS: false })
                : helpers.escapeHTML(raw);
        }
        panel.innerHTML = html;
        panel.style.display = raw ? 'block' : 'none';
    };

    getEl('btn-view-changelog')?.addEventListener('click', (e) => {
        const panel = getEl('update-changelog-panel');
        if (!panel) return;
        if (panel.style.display === 'block') {
            panel.style.display = 'none';
            return;
        }
        renderSafeChangelog(e.currentTarget?.dataset?.changelog || '');
    });

    getEl('btn-check-updates')?.addEventListener('click', async (e) => {
        const btn = e.target;
        helpers.setBtnLoading(btn, true, 'Checking...');
        try {
            const res = await api.apiFetch(api.endpoints.checkVersion, { method: 'POST' });
            const latest = res && (res.latest || res.shielddns);
            if (latest) {
                helpers.showToast('Version check complete');
                const latestVer = getEl('update-latest-ver');
                if (latestVer) {
                    latestVer.textContent = latest + (res.stale ? ' (cached)' : '');
                }
                const btnUpdate = getEl('btn-update-now');
                if (btnUpdate) {
                    btnUpdate.style.display = res.update_available ? 'block' : 'none';
                }
                const btnLog = getEl('btn-view-changelog');
                if (btnLog) {
                    btnLog.style.display = res.changelog ? 'block' : 'none';
                    btnLog.dataset.changelog = res.changelog || '';
                }
                if (res.changelog) renderSafeChangelog(res.changelog);
            } else {
                helpers.showToast('No version info returned', 'info');
            }
        } catch (err) {
            helpers.showAlert('Failed to check versions: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    });

    getEl('btn-update-now')?.addEventListener('click', async (e) => {
        const btn = e.target;
        helpers.setBtnLoading(btn, true, 'Loading...');
        try {
            // Optional authenticated backup download via header (no ?token= query param)
            const token = localStorage.getItem('api_token') || '';
            const info = await api.apiFetch(api.endpoints.systemUpdate, { method: 'POST' });
            const msg = `${info.message || 'Updates are notify-only.'}\n\n${info.instructions || ''}`;
            const downloadBackup = await helpers.showConfirm(`${msg}\n\nDownload a full backup ZIP first?`, 'ShieldDNS Update Instructions', false);
            if (downloadBackup) {
                const headers = token ? { Authorization: `Bearer ${token}` } : {};
                const resp = await fetch(`${api.endpoints.backup}?type=full`, { headers, credentials: 'same-origin' });
                if (resp.ok) {
                    const blob = await resp.blob();
                    const objUrl = URL.createObjectURL(blob);
                    const link = document.createElement('a');
                    link.href = objUrl;
                    link.setAttribute('download', 'shielddns-backup.zip');
                    document.body.appendChild(link);
                    link.click();
                    document.body.removeChild(link);
                    URL.revokeObjectURL(objUrl);
                }
            }
        } catch (err) {
            helpers.showAlert('Failed to load update instructions: ' + err.message);
        } finally {
            helpers.setBtnLoading(btn, false);
        }
    });
}
