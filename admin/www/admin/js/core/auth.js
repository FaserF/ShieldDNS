/**
 * Auth & Setup Module
 */
import * as api from '../services/api.js';
import * as helpers from '../ui/helpers.js';
import { state, uiRefs, getEl } from './state.js';

export {
    toggleSetupMode,
    joinClusterSetup,
    nextSetupStep,
    applySetupPreset,
    finishSetup
} from './auth_setup.js';
export async function checkAuthStatus(onSuccess) {
    try {
        const data = await api.apiFetch(api.endpoints.authStatus).catch(e => {
            if (e.message === 'SETUP_REQUIRED') {
                return { need_setup: true, logged_in: false };
            }
            throw e;
        });

        const passkeyContainer = getEl('login-passkey-container');
        if (passkeyContainer) {
            // Show passkey container if server has registered passkeys or if unknown
            passkeyContainer.style.display = (data.has_passkey === false) ? 'none' : 'block';
        }

        if (data.need_setup) {
            showView('setup');
        } else if (!data.logged_in) {
            loadOIDCConfig();
            if (data.mfa_required) {
                showView('mfa');
            } else {
                showView('login');
            }
        } else {
            sessionStorage.removeItem('oidc_attempted');
            renderActiveSessionUser(data);
            uiRefs.authOverlay?.classList.add('hidden');
            onSuccess();
        }
    } catch (e) {
        // Fallback
        const data = await api.apiFetch(api.endpoints.authStatus);
        const passkeyContainer = getEl('login-passkey-container');
        if (passkeyContainer && data) {
            passkeyContainer.style.display = (data.has_passkey === false) ? 'none' : 'block';
        }
        if (data.need_setup) {
            uiRefs.authOverlay?.classList.remove('hidden');
            uiRefs.setupView?.classList.remove('hidden');
        } else if (!data.logged_in) {
            uiRefs.authOverlay?.classList.remove('hidden');
            if (data.mfa_required) {
                uiRefs.mfaView?.classList.remove('hidden');
            } else {
                uiRefs.loginView?.classList.remove('hidden');
            }
        } else {
            uiRefs.authOverlay?.classList.add('hidden');
            onSuccess();
        }
    }
}

export function showView(viewId) {
    if (!uiRefs.authOverlay) return;
    uiRefs.authOverlay.classList.remove('hidden');
    uiRefs.setupView?.classList.toggle('hidden', viewId !== 'setup');
    uiRefs.loginView?.classList.toggle('hidden', viewId !== 'login');
    uiRefs.mfaView?.classList.toggle('hidden', viewId !== 'mfa');

    if (viewId === 'setup') {
        const domainInput = getEl('setup-admin-domain');
        if (domainInput && !domainInput.value) {
            domainInput.value = window.location.hostname;
        }
    }
}

function renderActiveSessionUser(data) {
    const sidebar = document.querySelector('.sidebar');
    if (!sidebar || (!data?.username && !data?.auth_method)) return;
    let badge = document.getElementById('active-session-user');
    if (!badge) {
        badge = document.createElement('div');
        badge.id = 'active-session-user';
        badge.className = 'user-session-badge';
        const statusEl = sidebar.querySelector('.status-indicator');
        if (statusEl) statusEl.before(badge);
        else sidebar.appendChild(badge);
    }
    const label = data.username || (data.auth_method === 'oidc' ? 'SSO User' : data.auth_method === 'ingress' ? 'HA Ingress' : 'Admin');
    const methodLabel = data.auth_method ? data.auth_method.toUpperCase() : 'LOCAL';
    badge.innerHTML = `<i class="fas fa-user-circle"></i> <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${helpers.escapeHTML(label)}</span> <span class="badge secondary" style="font-size:0.65rem;padding:2px 6px;">${helpers.escapeHTML(methodLabel)}</span>`;
}

export async function loadOIDCConfig() {
    try {
        const res = await fetch(api.endpoints.oidcConfig);
        if (!res.ok) return;
        const cfg = await res.json();
        const container = getEl('login-oidc-container');
        const label = getEl('login-oidc-label');
        const localSection = getEl('login-local-section');
        const forceHint = getEl('login-force-sso-hint');
        const params = new URLSearchParams(window.location.search);
        const skipAuto = params.get('local') === '1' || params.get('breakglass') === '1' || !!params.get('oidc_error');

        if (cfg.enabled && container) {
            if (label) {
                label.textContent = cfg.provider_name || 'SSO via OIDC';
            }
            container.classList.remove('hidden');

            if (cfg.force_sso && !skipAuto) {
                localSection?.classList.add('hidden');
                forceHint?.classList.remove('hidden');
            } else {
                localSection?.classList.remove('hidden');
                forceHint?.classList.toggle('hidden', !cfg.force_sso);
            }

            if (params.get('oidc_error') === 'unauthorized_user') {
                helpers.showAlert('Your SSO account is not permitted to access ShieldDNS.');
            }

            if (!skipAuto && (cfg.force_sso || cfg.seamless_sso) && !sessionStorage.getItem('oidc_attempted')) {
                if (!cfg.force_sso && cfg.issuer_url) {
                    try {
                        await fetch(cfg.issuer_url.replace(/\/$/, '') + '/.well-known/openid-configuration', {
                            signal: AbortSignal.timeout(1500),
                        });
                    } catch (_) {
                        return; // HA unreachable; stay on local break-glass login
                    }
                }
                sessionStorage.setItem('oidc_attempted', '1');
                await handleOIDCLogin();
            }
        }
    } catch (e) {
        // Non-fatal: local password/passkey login remains available
    }
}

export async function handleOIDCLogin() {
    try {
        const res = await fetch(api.endpoints.oidcLogin);
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const data = await res.json();
        if (data.url) {
            window.location.href = data.url;
        }
    } catch (e) {
        helpers.showAlert('OIDC Login failed: ' + e.message);
    }
}

export async function handleLogin() {
    const pwd = getEl('login-password')?.value;
    if (!pwd) return;

    try {
        const res = await api.apiFetch(api.endpoints.login, {
            method: 'POST',
            body: JSON.stringify({ password: pwd })
        });
        
        if (res.mfa_required) {
            // Show method selector, hide TOTP input area
            getEl('mfa-method-selector')?.classList.remove('hidden');
            getEl('mfa-totp-input-area')?.classList.add('hidden');
            showView('mfa');
        } else {
            window.location.reload();
        }
    } catch (e) {
        helpers.showAlert('Login failed: ' + e.message);
    }
}

export async function handleMFAVerify() {
    const code = getEl('mfa-code')?.value;
    if (!code) return;

    const btn = getEl('mfa-confirm-btn');
    helpers.setBtnLoading(btn, true, 'Verifying...');
    try {
        await api.apiFetch('/api/mfa/challenge', {
            method: 'POST',
            body: JSON.stringify({ code })
        });
        window.location.reload();
    } catch (e) {
        helpers.showAlert('MFA verification failed: ' + e.message);
    } finally {
        helpers.setBtnLoading(btn, false);
    }
}

export async function handlePasskeyLogin(evt) {
    const btn = (evt && evt.currentTarget) || getEl('login-passkey-btn') || getEl('mfa-use-passkey-btn');
    if (btn) helpers.setBtnLoading(btn, true, 'Connecting...');
    try {
        const options = await api.apiFetch('/api/mfa/webauthn/login/start', { method: 'POST' });
        
        options.publicKey.challenge = helpers.bufferFromBase64(options.publicKey.challenge);
        if (options.publicKey.allowCredentials) {
            options.publicKey.allowCredentials.forEach(c => {
                c.id = helpers.bufferFromBase64(c.id);
            });
        }

        const credential = await navigator.credentials.get(options);
        
        const credentialJSON = {
            id: credential.id,
            rawId: helpers.base64FromBuffer(credential.rawId),
            type: credential.type,
            response: {
                authenticatorData: helpers.base64FromBuffer(credential.response.authenticatorData),
                clientDataJSON: helpers.base64FromBuffer(credential.response.clientDataJSON),
                signature: helpers.base64FromBuffer(credential.response.signature),
                userHandle: credential.response.userHandle ? helpers.base64FromBuffer(credential.response.userHandle) : null
            }
        };

        await api.apiFetch('/api/mfa/webauthn/login/finish', {
            method: 'POST',
            body: JSON.stringify(credentialJSON)
        });
        
        window.location.reload();
    } catch (err) {
        if (err.name !== 'NotAllowedError') {
            helpers.showAlert('Passkey login failed: ' + err.message);
        }
    } finally {
        helpers.setBtnLoading(btn, false);
    }
}
