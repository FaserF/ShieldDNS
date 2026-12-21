'use strict';

const PROTO_INFO = {
    doh:     { label: 'DNS-over-HTTPS',  cls: 'protocol-doh',  desc: 'Encrypted via HTTPS/443 — Browser-native, firewall-friendly.' },
    doh3:    { label: 'DoH3 / HTTP3',    cls: 'protocol-doh3', desc: 'Encrypted via HTTP/3 + QUIC/443 — Fastest browser protocol.' },
    dot:     { label: 'DNS-over-TLS',    cls: 'protocol-dot',  desc: 'Encrypted via TLS/853 — Standard for Android Private DNS & iOS profiles.' },
    doq:     { label: 'DNS-over-QUIC',   cls: 'protocol-doq',  desc: 'Encrypted via QUIC/853 — Fastest encrypted protocol, no head-of-line blocking.' },
    plain:   { label: 'Plain DNS',       cls: 'protocol-plain',desc: 'Unencrypted UDP/53 — Vulnerable to ISP inspection & hijacking.' },
    unknown: { label: 'Unknown',         cls: 'protocol-unknown', desc: 'Protocol could not be determined from this browser session.' },
};

function latencyRating(ms) {
    if (ms <= 0) return { label: '—', cls: '' };
    if (ms < 15)  return { label: 'Excellent', cls: 'rating-excellent' };
    if (ms < 40)  return { label: 'Good',      cls: 'rating-good' };
    if (ms < 100) return { label: 'Elevated',  cls: 'rating-elevated' };
    return          { label: 'Critical',  cls: 'rating-critical' };
}

function setCheck(id, state, detail) {
    const icon = document.getElementById('chk-' + id + '-icon');
    const det  = document.getElementById('chk-' + id + '-detail');
    if (!icon) return;
    icon.className = 'check-icon ' + state;
    const symbols = { pass: '✓', warn: '!', fail: '✕', skip: '–', pending: '●' };
    icon.textContent = symbols[state] || '●';
    if (det && detail !== undefined) det.textContent = detail;
}

function showWarn(id, show) {
    const el = document.getElementById('warn-' + id);
    if (el) el.classList.toggle('visible', show);
}

function setProtocol(proto) {
    const info = PROTO_INFO[proto] || PROTO_INFO.unknown;
    const pill = document.getElementById('protocol-pill');
    const desc = document.getElementById('protocol-desc');
    pill.textContent = info.label;
    pill.className = 'protocol-pill ' + info.cls;
    if (desc) desc.textContent = info.desc;
}

function setLatency(elemId, ratingId, ms) {
    const el = document.getElementById(elemId);
    const re = document.getElementById(ratingId);
    if (!el) return;
    if (ms > 0) {
        el.textContent = ms.toFixed(1) + ' ms';
        const r = latencyRating(ms);
        if (re) { re.textContent = r.label; re.className = 'metric-rating ' + r.cls; }
    } else {
        el.textContent = '—';
    }
}

async function measureDoH() {
    const start = performance.now();
    try {
        // Use a simple GET DoH request for google.com A record
        const resp = await fetch('/dns-query?name=google.com&type=A', {
            headers: { 'Accept': 'application/dns-json' },
            cache: 'no-store',
        });
        const ms = performance.now() - start;
        if (resp.ok) return ms;
    } catch (_) { /* ignore */ }
    return -1;
}

async function runTests() {
    // Reset UI
    const badge = document.getElementById('status-badge');
    badge.className = 'status-badge loading';
    document.getElementById('status-text').textContent = 'Running tests…';
    setProtocol('unknown');
    ['reachable', 'doh', 'filter', 'block', 'ecs'].forEach(id => setCheck(id, 'pending', ''));
    ['not-using', 'filter-off', 'block-fail', 'ecs-leak'].forEach(id => showWarn(id, false));

    // 1. Fetch server info
    let info = {};
    try {
        const r = await fetch('/api/public/test-info', { cache: 'no-store' });
        if (r.ok) info = await r.json();
    } catch (_) { /* ignore */ }

    // Show node info if available
    const nodeSection = document.getElementById('node-section');
    const nodeInfo    = document.getElementById('node-info');
    if (info.node_name || info.cluster_role) {
        nodeSection.style.display = '';
        const lines = [];
        if (info.node_name)    lines.push('<span><strong>Node:</strong> ' + escHtml(info.node_name) + '</span>');
        if (info.cluster_role) lines.push('<span><strong>Role:</strong> ' + escHtml(info.cluster_role) + '</span>');
        if (info.admin_domain) lines.push('<span><strong>Domain:</strong> ' + escHtml(info.admin_domain) + '</span>');
        const protos = (info.protocols || []).join(', ').toUpperCase().replace(/-/g, ' ');
        if (protos) lines.push('<span><strong>Protocols:</strong> ' + escHtml(protos) + '</span>');
        nodeInfo.innerHTML = lines.join('');
    }

    // 2. Get a probe token
    let probeId = '';
    try {
        const r = await fetch('/api/public/dns-probe-new', { cache: 'no-store' });
        if (r.ok) { const j = await r.json(); probeId = j.id || ''; }
    } catch (_) { /* ignore */ }

    // 3. Run probe (server-side DNS lookup + blocking test)
    let probe = {};
    if (probeId) {
        try {
            const r = await fetch('/api/public/dns-probe-run?id=' + encodeURIComponent(probeId), { cache: 'no-store' });
            if (r.ok) probe = await r.json();
        } catch (_) { /* ignore */ }
    }

    // 4. Measure DoH latency directly from browser
    const dohMs = await measureDoH();

    // --- Evaluate results ---

    const usingShield = probe.using_shield === true;
    const proto       = (probe.protocol && probe.protocol !== 'unknown') ? probe.protocol : (dohMs > 0 ? 'doh' : 'unknown');
    const dnsLatency  = probe.dns_latency_ms || 0;

    // Status badge
    badge.className = 'status-badge ' + (usingShield ? 'protected' : 'unprotected');
    document.getElementById('status-text').textContent = usingShield
        ? '✓ Protected by ShieldDNS'
        : '✕ Not using ShieldDNS';
    showWarn('not-using', !usingShield);

    // Protocol
    setProtocol(dohMs > 0 ? (proto === 'unknown' ? 'doh' : proto) : proto);

    // Latency
    setLatency('dns-latency', 'dns-rating', dnsLatency);
    setLatency('doh-latency', 'doh-rating', dohMs > 0 ? dohMs : 0);

    // Check: reachable
    if (usingShield) {
        setCheck('reachable', 'pass', 'DNS queries are routed through ShieldDNS.');
    } else {
        setCheck('reachable', usingShield ? 'pass' : 'fail', 'ShieldDNS could not verify your DNS traffic.');
    }

    // Check: DoH
    if (dohMs > 0) {
        setCheck('doh', 'pass', 'DoH endpoint reachable in ' + dohMs.toFixed(1) + ' ms.');
    } else {
        setCheck('doh', 'warn', 'DoH endpoint not reachable from this browser.');
    }

    // Check: filtering
    const filterActive  = probe.filter_active === true;
    const filterWorking = probe.filter_working === true;
    if (!filterActive) {
        setCheck('filter', 'warn', 'Filtering is disabled by the administrator.');
        showWarn('filter-off', true);
    } else {
        setCheck('filter', 'pass', 'DNS filtering is enabled.');
    }

    // Check: block effectiveness
    if (!filterActive) {
        setCheck('block', 'skip', 'Skipped – filtering disabled.');
    } else if (filterWorking) {
        setCheck('block', 'pass', 'Test malware domain (shielddns-malware.test) was blocked.');
    } else {
        setCheck('block', 'warn', 'Block test inconclusive – block lists may still be loading.');
        showWarn('block-fail', true);
    }

    // Check: ECS
    const stripECS = probe.strip_ecs === true || info.strip_ecs === true;
    if (stripECS) {
        setCheck('ecs', 'pass', 'EDNS Client Subnet is stripped – your IP is not forwarded upstream.');
    } else {
        setCheck('ecs', 'warn', 'ECS stripping is not enabled – upstream resolvers may see your IP subnet.');
        showWarn('ecs-leak', true);
    }
}

function escHtml(s) {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// Run automatically on page load
document.addEventListener('DOMContentLoaded', runTests);
