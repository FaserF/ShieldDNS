/**
 * Auth & Setup Module
 */
import * as api from '../services/api.js';
import * as helpers from '../ui/helpers.js';
import { state, uiRefs, getEl } from './state.js';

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

/**
 * Setup Wizard
 */
export function toggleSetupMode(mode) {
    const pwdSection = getEl('setup-password-section');
    const replicaSection = getEl('setup-replica-section');
    if (mode === 'replica') {
        pwdSection?.classList.add('hidden');
        replicaSection?.classList.remove('hidden');
    } else {
        replicaSection?.classList.add('hidden');
        pwdSection?.classList.remove('hidden');
    }
}
window.toggleSetupMode = toggleSetupMode;

export async function joinClusterSetup() {
    const primaryURL = getEl('setup-primary-url')?.value?.trim();
    const apiToken = getEl('setup-primary-token')?.value?.trim();
    const instType = getEl('setup-instance-type')?.value || 'private';
    const nodeName = getEl('setup-replica-node-name')?.value?.trim() || '';
    const failover = getEl('setup-replica-failover')?.checked ?? true;

    if (!primaryURL || !apiToken) {
        helpers.showAlert('Please provide both Primary URL and an API Token.');
        return;
    }

    const btn = getEl('setup-join-cluster-btn');
    helpers.setBtnLoading(btn, true, 'Connecting to Primary...');

    try {
        const res = await api.apiFetch(api.endpoints.setup, {
            method: 'POST',
            body: JSON.stringify({
                mode: 'replica',
                primary_url: primaryURL,
                api_token: apiToken,
                instance_type: instType,
                name: nodeName,
                failover_mode: failover
            })
        });

        await helpers.showAlert(res.message || 'Successfully connected to Primary Node! You can now log in using the Primary admin password.', 'Cluster Connected');
        window.location.reload();
    } catch (err) {
        helpers.showAlert('Connection to Primary failed: ' + err.message);
    } finally {
        helpers.setBtnLoading(btn, false);
    }
}

export async function nextSetupStep(step) {
    document.querySelectorAll('.setup-pane').forEach(p => p.classList.add('hidden'));
    const targetPane = document.getElementById(`setup-pane-${step}`);
    if (targetPane) targetPane.classList.remove('hidden');
    
    document.querySelectorAll('.w-step').forEach(s => s.classList.remove('active'));
    document.getElementById(`w-step-${step}`)?.classList.add('active');

    if (step === 3) {
        await loadSetupPresets();
    }
}

export function applySetupPreset(presetName) {
    state.selectedSetupPreset = presetName;
    if (!presetName) return;
    
    const host = window.location.hostname || 'shielddns.local';
    
    if (presetName === 'shielddns') {
        getEl('setup-upstreams').value = "86.54.11.100, 1.1.1.1, 9.9.9.9, 8.8.8.8, 1.0.0.1";
        getEl('setup-dot-upstreams').value = "unfiltered.joindns4.eu, dns.quad9.net, one.one.one.one, dns.google";
        getEl('setup-admin-domain').value = host;
        if (getEl('setup-prefer-encrypted')) getEl('setup-prefer-encrypted').checked = true;
        if (getEl('setup-abuse-detection')) getEl('setup-abuse-detection').checked = true;
        if (getEl('setup-malicious-blocking')) getEl('setup-malicious-blocking').checked = true;
        if (getEl('setup-serve-stale')) getEl('setup-serve-stale').checked = true;
        if (getEl('setup-verify-tls')) getEl('setup-verify-tls').checked = true;
        if (getEl('setup-sign-profiles')) getEl('setup-sign-profiles').checked = true;
    } else if (presetName === 'minimal') {
        getEl('setup-upstreams').value = "86.54.11.100, 1.1.1.1, 9.9.9.9, 8.8.8.8, 1.0.0.1";
        getEl('setup-dot-upstreams').value = "unfiltered.joindns4.eu, dns.quad9.net, one.one.one.one, dns.google";
        getEl('setup-admin-domain').value = host;
        if (getEl('setup-prefer-encrypted')) getEl('setup-prefer-encrypted').checked = true;
        if (getEl('setup-abuse-detection')) getEl('setup-abuse-detection').checked = false;
        if (getEl('setup-malicious-blocking')) getEl('setup-malicious-blocking').checked = false;
        if (getEl('setup-serve-stale')) getEl('setup-serve-stale').checked = true;
        if (getEl('setup-verify-tls')) getEl('setup-verify-tls').checked = true;
        if (getEl('setup-sign-profiles')) getEl('setup-sign-profiles').checked = false;
    } else if (presetName === 'maxperf') {
        getEl('setup-upstreams').value = "86.54.11.100, 1.1.1.1, 9.9.9.9, 8.8.8.8, 1.0.0.1";
        getEl('setup-dot-upstreams').value = "unfiltered.joindns4.eu, dns.quad9.net, one.one.one.one, dns.google";
        getEl('setup-admin-domain').value = host;
        if (getEl('setup-prefer-encrypted')) getEl('setup-prefer-encrypted').checked = true;
        if (getEl('setup-abuse-detection')) getEl('setup-abuse-detection').checked = true;
        if (getEl('setup-malicious-blocking')) getEl('setup-malicious-blocking').checked = true;
        if (getEl('setup-serve-stale')) getEl('setup-serve-stale').checked = true;
        if (getEl('setup-verify-tls')) getEl('setup-verify-tls').checked = true;
        if (getEl('setup-sign-profiles')) getEl('setup-sign-profiles').checked = true;
    } else if (presetName === 'faserf') {
        getEl('setup-upstreams').value = "86.54.11.100, 9.9.9.9, 1.1.1.1, 8.8.8.8, 1.0.0.1";
        getEl('setup-dot-upstreams').value = "unfiltered.joindns4.eu, dns.quad9.net, one.one.one.one, dns.google";
        getEl('setup-admin-domain').value = "dns.fabiseitz.de";
        if (getEl('setup-prefer-encrypted')) getEl('setup-prefer-encrypted').checked = true;
        if (getEl('setup-abuse-detection')) getEl('setup-abuse-detection').checked = true;
        if (getEl('setup-malicious-blocking')) getEl('setup-malicious-blocking').checked = true;
        if (getEl('setup-serve-stale')) getEl('setup-serve-stale').checked = true;
        if (getEl('setup-verify-tls')) getEl('setup-verify-tls').checked = true;
        if (getEl('setup-sign-profiles')) getEl('setup-sign-profiles').checked = true;
    }
}

async function loadSetupPresets() {
    const container = getEl('setup-presets');
    if (!container) return;
    
    try {
        const presets = await api.apiFetch(api.endpoints.presets);
        container.innerHTML = '';
        const selectedPreset = getEl('setup-preset-selector')?.value || 'shielddns';
        
        presets.forEach(p => {
            let checked = false;
            if (selectedPreset === 'minimal') {
                checked = p.name.includes("ShieldDNS Official Blocklist");
            } else {
                checked = !!p.is_recommended;
            }
            const div = document.createElement('div');
            div.className = 'preset-item-minimal';
            div.style.display = 'flex';
            div.style.alignItems = 'center';
            div.style.gap = '10px';
            div.style.marginBottom = '8px';
            div.innerHTML = `
                <input type="checkbox" id="setup-preset-${p.name}" data-url="${p.url}" data-name="${p.name}" ${checked ? 'checked' : ''}>
                <label for="setup-preset-${p.name}" style="cursor:pointer;">${p.name} <span class="help" style="font-size:0.7rem; opacity:0.6;">(${p.category || 'General'})</span></label>
            `;
            container.appendChild(div);
        });
    } catch (e) {
        console.error('Failed to load setup presets', e);
    }
}

export async function finishSetup() {
    const pwd = getEl('setup-password')?.value;
    const confirm = getEl('setup-confirm')?.value;
    
    if (pwd.length < 12) {
        helpers.showAlert('Password must be at least 12 characters long');
        return;
    }
    if (pwd !== confirm) {
        helpers.showAlert('Passwords do not match');
        return;
    }
    
    const finishBtn = getEl('setup-finish-btn');
    const originalText = finishBtn.innerHTML;
    finishBtn.disabled = true;
    finishBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Finalizing...';
    
    try {
        await api.apiFetch(api.endpoints.setup, {
            method: 'POST',
            body: JSON.stringify({ password: pwd })
        });
        
        await api.apiFetch(api.endpoints.login, {
            method: 'POST',
            body: JSON.stringify({ password: pwd })
        });
        
        const upstreams = getEl('setup-upstreams').value.split(',').map(s => s.trim()).filter(s => s);
        const dotUpstreams = getEl('setup-dot-upstreams').value.split(',').map(s => s.trim()).filter(s => s);
        const adminDomain = getEl('setup-admin-domain').value.trim() || 'shielddns.local';
        const preferEncrypted = getEl('setup-prefer-encrypted')?.checked ?? true;
        
        const abuseDetection = getEl('setup-abuse-detection')?.checked ?? true;
        const maliciousBlocking = getEl('setup-malicious-blocking')?.checked ?? true;
        const serveStale = getEl('setup-serve-stale')?.checked ?? true;
        const verifyTls = getEl('setup-verify-tls')?.checked ?? true;
        const signProfiles = getEl('setup-sign-profiles')?.checked ?? true;
        
        const selectedLists = [];
        document.querySelectorAll('#setup-presets input:checked').forEach(input => {
            selectedLists.push({
                name: input.getAttribute('data-name'),
                url: input.getAttribute('data-url'),
                enabled: true
            });
        });

        let extraParams = {
            filtering_enabled: true
        };
        if (state.selectedSetupPreset === 'faserf') {
            Object.assign(extraParams, {
                block_page_ip: "89.168.74.120",
                trusted_host_domains: [".ts.net", ".fabiseitz.de", "fabiseitz.de"],
                dnssec_enabled: false,
                use_fastest_upstream: true,
                smart_selection_policy: "fastest",
                latency_test_interval: 15,
                diagnostics_refresh_interval: 300,
                retention_days: 90,
                malicious_ip_interval: 12,
                blocked_countries: ["CN", "RU", "IR", "KP", "VN", "BR", "BY", "IQ", "UA"],
                abuse_detection_enabled: true,
                abuse_dga_threshold: 0.65,
                abuse_dga_min_len: 8,
                malicious_ip_blocking_enabled: true,
                serve_stale: true,
                verify_upstream_tls: true,
                doh_rate_limit: 100,
                auto_update_enabled: true,
                auto_update_hour: 4,
                update_channel: "stable",
                server_country: "DE",
                youtube_adblock_enabled: true,
                twitch_adblock_enabled: true,
                reddit_adblock_enabled: true,
                spotify_adblock_enabled: true,
                social_adblock_enabled: true,
                smarttv_adblock_enabled: true,
                vpn_provider: "privado",
                vpn_default_country: "AL",
                vpn_proxy_url: "http://127.0.0.1:18888"
            });
        } else if (state.selectedSetupPreset === 'maxperf') {
            Object.assign(extraParams, {
                dnssec_enabled: true,
                use_fastest_upstream: true,
                smart_selection_policy: "fastest",
                latency_test_interval: 5,
                diagnostics_refresh_interval: 300,
                retention_days: 14,
                malicious_ip_interval: 12
            });
        } else if (state.selectedSetupPreset === 'minimal') {
            Object.assign(extraParams, {
                dnssec_enabled: true,
                use_fastest_upstream: true,
                smart_selection_policy: "fastest",
                latency_test_interval: 10,
                diagnostics_refresh_interval: 60,
                retention_days: 7,
                malicious_ip_interval: 24
            });
        } else if (state.selectedSetupPreset === 'shielddns') {
            Object.assign(extraParams, {
                dnssec_enabled: true,
                use_fastest_upstream: true,
                smart_selection_policy: "fastest",
                latency_test_interval: 10,
                diagnostics_refresh_interval: 30,
                retention_days: 30,
                malicious_ip_interval: 8
            });
        }

        await api.apiFetch(api.endpoints.config, {
            method: 'POST',
            body: JSON.stringify({
                upstreams,
                upstream_dot: dotUpstreams,
                admin_domain: adminDomain,
                prefer_encrypted: preferEncrypted,
                abuse_detection_enabled: abuseDetection,
                malicious_ip_blocking_enabled: maliciousBlocking,
                serve_stale: serveStale,
                verify_upstream_tls: verifyTls,
                sign_mobileconfig: signProfiles,
                lists: selectedLists,
                setup_done: true,
                ...extraParams
            })
        });
        
        await helpers.showAlert('Setup completed! ShieldDNS is now active and securing your devices.', 'Success');
        window.location.reload(); 
        
    } catch (e) {
        helpers.showAlert('Setup failed: ' + e.message);
        finishBtn.disabled = false;
        finishBtn.innerHTML = originalText;
    }
}
