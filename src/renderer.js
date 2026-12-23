/* NetScope renderer. Talks to the main process through the preload bridge. */

const el = (id) => document.getElementById(id);

const demoApi = {
    async info() { return { version: '1.0.0', platform: 'demo', arch: 'x64' }; },
    async scan() {
        await new Promise((r) => setTimeout(r, 300));
        return {
            ok: true,
            data: {
                startedAt: new Date().toISOString(),
                finishedAt: new Date().toISOString(),
                durationMs: 8200,
                network: { interfaceName: 'Wi-Fi', localIp: '192.168.1.7', prefix: 24, subnet: '192.168.1.7/24', gateway: '192.168.1.1', hostsScanned: 254 },
                warnings: [],
                devices: [
                    { ip: '192.168.1.1', mac: 'a4:2b:b0:11:22:33', vendor: 'Huawei Technologies', vendorSource: 'mac-oui', hostname: 'Vodafone Router', hostnameSource: 'ssdp', model: 'HG8245H', modelSource: 'ssdp', type: 'Router', typeConfidence: 'read', typeEvidence: ['this is the default gateway'], isSelf: false, isRouter: true },
                    { ip: '192.168.1.7', mac: '3c:58:c2:aa:bb:cc', vendor: 'Intel Corporate', vendorSource: 'mac-oui', hostname: 'ADHAM-PC', hostnameSource: 'reverse-dns', model: null, modelSource: null, type: 'This PC', typeConfidence: 'read', typeEvidence: ['matched a network interface on this machine'], isSelf: true, isRouter: false },
                    { ip: '192.168.1.12', mac: 'f0:18:98:dd:ee:ff', vendor: 'Apple, Inc.', vendorSource: 'mac-oui', hostname: 'Adhams-iPhone', hostnameSource: 'mdns', model: null, modelSource: null, type: 'Phone', typeConfidence: 'name', typeEvidence: ['hostname "Adhams-iPhone"'], isSelf: false, isRouter: false },
                    { ip: '192.168.1.20', mac: '8c:79:f5:12:34:56', vendor: 'Samsung Electronics', vendorSource: 'mac-oui', hostname: '[TV] Samsung Q60 Series', hostnameSource: 'ssdp', model: 'QN55Q60', modelSource: 'ssdp', type: 'TV', typeConfidence: 'read', typeEvidence: ['SSDP device type MediaRenderer'], isSelf: false, isRouter: false },
                    { ip: '192.168.1.31', mac: '00:1b:a9:9a:8b:7c', vendor: 'Brother Industries', vendorSource: 'mac-oui', hostname: 'BRN001BA99A8B7C', hostnameSource: 'mdns', model: 'DCP-L2540DW', modelSource: 'mdns:_ipp._tcp.local', type: 'Printer', typeConfidence: 'read', typeEvidence: ['mDNS advertises a print service'], isSelf: false, isRouter: false },
                    { ip: '192.168.1.44', mac: '84:f3:eb:0a:0b:0c', vendor: 'Espressif Inc.', vendorSource: 'mac-oui', hostname: null, hostnameSource: null, model: null, modelSource: null, type: 'Smart device', typeConfidence: 'vendor', typeEvidence: ['MAC vendor Espressif Inc.'], isSelf: false, isRouter: false },
                    { ip: '192.168.1.55', mac: '02:11:22:33:44:55', vendor: 'Randomised address', vendorSource: 'mac-local-bit', hostname: null, hostnameSource: null, model: null, modelSource: null, type: 'Unknown', typeConfidence: 'none', typeEvidence: ['nothing on the network identified this device'], isSelf: false, isRouter: false },
                ],
            },
        };
    },
    onProgress() { return () => {}; },
    async routerStatus() {
        return {
            tried: false, connected: false, host: null, brand: null, vendor: null, model: null,
            adapterId: null, capabilities: { block: false }, blocked: [], lastError: null, notes: [], detectedAt: null,
            settings: { router: null },
        };
    },
    async routerConnect() {
        const base = await this.routerStatus();
        return {
            ...base,
            tried: true,
            host: '192.168.1.1',
            brand: 'Huawei',
            vendor: 'Huawei',
            model: 'DG8045',
            connected: false,
            lastError: 'Huawei ONT: the router rejected every sign-in shape this build knows.',
            loginDiagnostics: [
                {
                    id: 'hg-json-csrf-digest',
                    request: { method: 'POST', path: 'api/system/user_login', contentType: 'application/json', body: '{"csrf":{"csrf_param":"a1b2","csrf_token":"c3d4"},"data":{"UserName":"vodafone","Password":"[redacted]"}}' },
                    status: 200,
                    contentType: 'application/javascript',
                    body: '{"error":2001,"message":"Login failed: incorrect user name or password"}',
                },
                {
                    id: 'hg-json-plain',
                    request: { method: 'POST', path: 'api/system/user_login', contentType: 'application/json', body: '{"csrf":{"csrf_param":"a1b2","csrf_token":"c3d4"},"data":{"UserName":"vodafone","Password":"[redacted]"}}' },
                    status: 200,
                    contentType: 'application/javascript',
                    body: '{"error":2001,"message":"Login failed: incorrect user name or password"}',
                },
            ],
        };
    },
    async routerBlock() { return { ok: true, verified: true, blocked: [] }; },
    async routerUnblock() { return { ok: true, verified: true, blocked: [] }; },
    async routerForget() { return this.routerStatus(); },
    async settings() { return { router: null }; },
    async saveRouter() { return { router: null }; },
    async openExternal() { return true; },
};

const api = window.kashif || demoApi;
const state = {
    scan: null,
    selected: null,
    router: null,
    busy: false,
    pendingAction: null,
};

function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function confidenceTag(confidence) {
    if (confidence === 'read') return '<span class="tag read">read</span>';
    if (confidence === 'name') return '<span class="tag">from name</span>';
    if (confidence === 'vendor') return '<span class="tag">from vendor</span>';
    return '<span class="tag muted">guess</span>';
}

function blockedSet() {
    return new Set((state.router && state.router.blocked) || []);
}

function render() {
    const data = state.scan;
    const blocked = blockedSet();
    const rows = el('deviceRows');

    if (!data) {
        rows.innerHTML = '<tr class="empty-row"><td colspan="7">Press Scan network to look for devices.</td></tr>';
        el('counts').innerHTML = '';
        el('scanMeta').textContent = '—';
        return;
    }

    if (!data.devices.length) {
        rows.innerHTML = '<tr class="empty-row"><td colspan="7">No devices answered. Check that you are on the wifi you want to scan.</td></tr>';
    } else {
        rows.innerHTML = data.devices
            .map((d) => {
                const isBlocked = blocked.has(d.mac);
                let name = d.hostname || d.model;
                if (!name) {
                    if (d.isSelf) name = 'This PC';
                    else if (d.isRouter) name = 'Router';
                    else if (d.vendor && d.vendor !== 'Randomised address') name = `${d.vendor} device`;
                    else name = 'Unknown device';
                }
                const dotClass = d.isSelf ? 'self' : d.isRouter ? 'router' : '';
                const dotTitle = d.isSelf
                    ? 'This PC: the computer running NetScope'
                    : d.isRouter
                        ? 'Router: the gateway this network uses'
                        : 'Other device on the network. The dot is not a status: NetScope does not track online or offline.';
                const action = d.isRouter || d.isSelf
                    ? ''
                    : `<button class="btn btn-ghost btn-sm" data-act="${isBlocked ? 'unblock' : 'block'}" data-mac="${esc(d.mac || '')}" title="${routerReady() ? 'Change this on your router' : 'Sign in on the Router tab first'}">${isBlocked ? 'Unblock' : 'Block'}</button>`;
                return `<tr data-ip="${esc(d.ip)}" class="${state.selected === d.ip ? 'is-selected' : ''} ${isBlocked ? 'is-blocked' : ''}">
                    <td class="col-name"><div class="name-cell">
                        <span class="dot ${dotClass}" title="${esc(dotTitle)}"></span>
                        <span class="name-text">${esc(name)}</span>
                        ${d.isSelf ? '<span class="tag read">this pc</span>' : ''}
                        ${d.isRouter ? '<span class="tag">router</span>' : ''}
                        ${isBlocked ? '<span class="tag blocked">blocked</span>' : ''}
                    </div></td>
                    <td class="col-ip">${esc(d.ip)}</td>
                    <td class="col-mac">${d.mac ? esc(d.mac) : '<span class="muted">—</span>'}</td>
                    <td class="col-vendor">${d.vendor ? esc(d.vendor) : '<span class="muted">unknown</span>'}</td>
                    <td class="col-type">${esc(d.type)}</td>
                    <td class="col-model">${d.model ? esc(d.model) : '<span class="muted">—</span>'}</td>
                    <td class="col-actions">${action}</td>
                </tr>`;
            })
            .join('');
    }

    const phones = data.devices.filter((d) => d.type === 'Phone' || d.type === 'Tablet').length;
    el('counts').innerHTML = `<span><b>${data.devices.length}</b> devices</span><span><b>${phones}</b> phones</span><span><b>${blocked.size}</b> blocked</span>`;
    el('scanMeta').textContent = `${data.network.subnet} · ${data.network.hostsScanned} addresses · ${(data.durationMs / 1000).toFixed(1)}s · ${new Date(data.finishedAt).toLocaleTimeString()}`;
    el('warnings').textContent = (data.warnings || []).join(' ');
    el('netSubnet').textContent = data.network.subnet;
    el('netGateway').textContent = `gateway ${data.network.gateway || '—'}`;
    renderDetail();
}

function renderDetail() {
    const d = state.scan && state.selected ? state.scan.devices.find((x) => x.ip === state.selected) : null;
    el('deviceEmpty').hidden = Boolean(d);
    el('deviceDetail').hidden = !d;
    if (!d) return;

    const blocked = blockedSet().has(d.mac);
    el('detailName').textContent = d.hostname || d.model || (d.isRouter ? 'Router' : d.isSelf ? 'This PC' : 'Unknown device');
    el('detailIp').textContent = `${d.ip}${d.mac ? ` · ${d.mac}` : ''}`;

    const rows = [
        ['Type', `${esc(d.type)} ${confidenceTag(d.typeConfidence)}`],
        ['Vendor', d.vendor ? `${esc(d.vendor)} <span class="tag">${esc(d.vendorSource || 'mac-oui')}</span>` : '<span class="muted">not identified</span>'],
        ['Name from', d.hostname ? `${esc(d.hostnameSource)} ${confidenceTag(d.hostnameSource === 'ssdp' || d.hostnameSource === 'mdns' || d.hostnameSource === 'router' ? 'read' : 'name')}` : '<span class="muted">nothing reported a name</span>'],
        ['Model', d.model ? `${esc(d.model)} <span class="tag read">${esc(d.modelSource)}</span>` : '<span class="muted">not advertised by the device</span>'],
        ['State', blocked ? '<span class="tag blocked">blocked on the router</span>' : 'online'],
    ];
    if (d.discovery) {
        const tried = [
            d.discovery.reverseDns ? 'reverse DNS answered' : 'reverse DNS gave nothing',
            d.discovery.mdns ? 'mDNS answered' : 'no mDNS answer',
            d.discovery.ssdp ? 'SSDP answered' : 'no SSDP answer',
        ];
        rows.push(['Discovery', `<span class="dim">${esc(tried.join(' · '))}</span>`]);
    }
    if (d.reasons && d.reasons.length && !d.isSelf) {
        rows.push(['Why it stays unknown', `<span class="dim">${esc(d.reasons.join('; '))}</span>`]);
    }
    el('detailFacts').innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('');

    const evidence = (d.typeEvidence || []).slice();
    if (d.mdns && d.mdns.services && d.mdns.services.length) evidence.push(`mDNS services: ${d.mdns.services.join(', ')}`);
    if (d.ssdp && d.ssdp.description && d.ssdp.description.manufacturer) evidence.push(`SSDP says the maker is ${d.ssdp.description.manufacturer}`);
    el('detailEvidence').innerHTML = evidence.map((e) => `<li>${esc(e)}</li>`).join('');

    const actions = [];
    if (!d.isRouter && !d.isSelf && d.mac) {
        actions.push(`<button class="btn btn-sm ${blocked ? 'btn-ghost' : 'btn-danger'}" data-act="${blocked ? 'unblock' : 'block'}" data-mac="${esc(d.mac)}">${blocked ? 'Unblock this device' : 'Block this device'}</button>`);
    }
    if (d.isRouter) actions.push('<button class="btn btn-sm btn-ghost" data-act="router-tab">Router settings</button>');
    el('detailActions').innerHTML = actions.join('');
}

function renderRouter() {
    const r = state.router;
    const box = el('routerState');
    if (!r) { box.innerHTML = '<p class="empty">No router connected yet.</p>'; return; }

    const lines = [];
    if (!r.tried) {
        lines.push('<p class="empty">Enter the router address and its admin login once. NetScope keeps them on this PC.</p>');
    } else {
        const name = [r.brand, r.vendor, r.model].filter(Boolean).join(' ') || 'Router';
        lines.push(`<div class="state-line"><span class="dot ${r.connected ? 'self' : 'router'}"></span><strong>${esc(name)}</strong>${r.connected ? '<span class="tag read">signed in</span>' : ''}</div>`);
        if (r.host) lines.push(`<p class="mono dim">${esc(r.host)}</p>`);
        if (r.lastError) lines.push(`<p class="bad" style="margin-top:6px">${esc(r.lastError)}</p>`);
        if (r.loginDiagnostics && r.loginDiagnostics.length) {
            lines.push('<p class="dim" style="margin-top:8px">What the router answered to each sign-in attempt:</p>');
            lines.push(`<pre class="mono dim" style="margin-top:4px;white-space:pre-wrap;font-size:11px">${r.loginDiagnostics.map((a) => {
                const sent = a.request ? `POST ${a.request.path} (${a.request.contentType})\n  sent: ${a.request.body}` : 'sent: not recorded';
                return `${esc(a.id)}\n  ${esc(sent)}\n  answer: HTTP ${esc(String(a.status))} ${esc(a.contentType || 'no type')} · ${esc(a.body || '')}`;
            }).join('\n\n')}</pre>`);
        }
        if (r.connected) {
            lines.push(`<p style="margin-top:6px">${r.capabilities && r.capabilities.block ? 'Blocking is available.' : 'Blocking is not available on this router from this build.'}</p>`);
            if (r.macFilter) {
                const f = r.macFilter;
                const stateText = f.enabled === true
                    ? `MAC filtering is on, in ${f.mode || 'blacklist'} mode.`
                    : f.enabled === false
                        ? 'MAC filtering is switched off on the router, so a blocked address would not actually be cut off. Turn it on in the router page, in blacklist mode.'
                        : 'NetScope could not read whether MAC filtering is on.';
                lines.push(`<p class="dim" style="margin-top:4px">${esc(stateText)}</p>`);
            }
            lines.push(`<p class="mono dim" style="margin-top:4px">${(r.blocked || []).length} MAC address(es) in the router filter list</p>`);
        }
    }
    box.innerHTML = lines.join('');

    const notes = [];
    if (r.notes && r.notes.length) notes.push(`<ul>${r.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>`);
    el('routerNotes').innerHTML = notes.join('');
}

function setBusy(busy) {
    state.busy = busy;
    el('scanBtn').disabled = busy;
    el('scanBtn').textContent = busy ? 'Scanning…' : 'Scan network';
}

async function runScan() {
    if (state.busy) return;
    setBusy(true);
    el('progress').hidden = false;
    el('progressFill').style.width = '8%';
    el('progressText').textContent = 'starting';
    el('statusLeft').textContent = 'Scanning the local network…';

    const off = api.onProgress((p) => {
        if (p.phase === 'sweep' && p.total) {
            const pct = Math.min(96, Math.max(8, Math.round((p.done / p.total) * 90)));
            el('progressFill').style.width = `${pct}%`;
            el('progressText').textContent = `${p.done} / ${p.total} addresses`;
        } else if (p.message) {
            el('progressFill').style.width = '94%';
            el('progressText').textContent = p.message;
        }
    });

    const res = await api.scan();
    if (typeof off === 'function') off();
    setBusy(false);
    el('progress').hidden = true;
    if (!res || !res.ok) {
        el('statusLeft').textContent = `Scan failed: ${(res && res.error) || 'unknown error'}`;
        return;
    }
    state.scan = res.data;
    state.selected = null;
    el('statusLeft').textContent = `Scanned ${res.data.devices.length} devices on ${res.data.network.subnet}`;
    if (routerReady() && typeof api.routerClients === 'function') {
        try {
            const listing = await api.routerClients();
            if (listing && listing.ok && listing.clients && listing.clients.length) {
                let named = 0;
                for (const d of res.data.devices) {
                    if (d.hostname) continue;
                    const hit = listing.clients.find((c) => (d.mac && c.mac === d.mac) || c.ip === d.ip);
                    if (hit && hit.hostname) {
                        d.hostname = hit.hostname;
                        d.hostnameSource = 'router';
                        d.reasons = (d.reasons || []).filter((r) => !/no name came back/.test(r));
                        named += 1;
                    }
                }
                if (named) el('statusLeft').textContent = `Scanned ${res.data.devices.length} devices; ${named} named from the router's own client list`;
            }
        } catch {
            /* the router client list is a bonus, never a requirement */
        }
    }
    render();
}

function routerReady() {
    return Boolean(state.router && state.router.connected && state.router.capabilities && state.router.capabilities.block);
}

function signInNotice() {
    showNotice(
        'Sign in to your router first',
        'Blocking is done through your router\'s own admin page, so NetScope has to be signed in to it before it can block anything. Nothing was changed. Open the Router tab, enter the router address and its admin login once, then press Block again.',
        'Open Router settings',
        () => switchTab('router')
    );
}

function showNotice(title, body, label, action) {
    el('confirmTitle').textContent = title;
    el('confirmBody').textContent = body;
    el('confirmOk').textContent = label || 'Close';
    el('confirmOk').className = action ? 'btn' : 'btn btn-ghost';
    el('confirmCancel').textContent = action ? 'Cancel' : '';
    el('confirmCancel').hidden = !action;
    state.pendingAction = action || null;
    el('confirmModal').hidden = false;
}

function askConfirm(title, body, label, fn) {
    el('confirmTitle').textContent = title;
    el('confirmBody').textContent = body;
    el('confirmOk').textContent = label;
    el('confirmOk').className = 'btn btn-danger';
    el('confirmCancel').textContent = 'Cancel';
    el('confirmCancel').hidden = false;
    state.pendingAction = fn;
    el('confirmModal').hidden = false;
}

function closeConfirm() {
    el('confirmModal').hidden = true;
    state.pendingAction = null;
}

async function doBlock(mac, unblock) {
    const r = await (unblock ? api.routerUnblock(mac) : api.routerBlock(mac));
    if (r && r.ok) {
        state.router = await api.routerStatus();
        el('statusLeft').textContent = unblock ? 'Device unblocked on the router.' : 'Device blocked on the router.';
    } else {
        const message = (r && (r.error || r.reason)) || 'the change did not go through';
        el('statusLeft').textContent = `Router: ${message}`;
        const diag = (state.router && state.router.loginDiagnostics) || [];
        const diagText = diag.length
            ? `\n\nWhat was sent and what came back:\n${diag.map((a) => {
                const sent = a.request ? `POST ${a.request.path} (${a.request.contentType}) ${a.request.body}` : 'sent: not recorded';
                return `${a.id}\n${sent}\nanswer: HTTP ${a.status} ${a.contentType || 'no type'} ${a.body || ''}`;
            }).join('\n\n')}`
            : '';
        const needsSignIn = !routerReady();
        showNotice(
            unblock ? 'Unblock did not go through' : 'Block did not go through',
            `${message} Nothing was changed on the router.${diagText}`,
            needsSignIn ? 'Open Router settings' : 'Close',
            needsSignIn ? () => switchTab('router') : null
        );
    }
    render();
    renderRouter();
}

function deviceLabel(ip) {
    const d = state.scan && state.scan.devices.find((x) => x.ip === ip);
    if (!d) return ip;
    return d.hostname || d.model || d.ip;
}

el('scanBtn').addEventListener('click', runScan);

el('deviceRows').addEventListener('click', (event) => {
    const btn = event.target.closest('button[data-act]');
    if (btn) {
        event.stopPropagation();
        const mac = btn.dataset.mac;
        const unblock = btn.dataset.act === 'unblock';
        if (!mac) return;
        if (!routerReady()) {
            signInNotice();
            return;
        }
        askConfirm(
            unblock ? 'Unblock this device?' : 'Block this device?',
            unblock
                ? `NetScope will remove ${mac} from the router's block list. It rejoins the wifi the next time it connects.`
                : `NetScope will add ${mac} to the router's block list. That device loses wifi until you unblock it. Only your own router is touched.`,
            unblock ? 'Unblock' : 'Block',
            () => doBlock(mac, unblock)
        );
        return;
    }
    const row = event.target.closest('tr[data-ip]');
    if (!row) return;
    state.selected = row.dataset.ip;
    render();
});

el('deviceDetail').addEventListener('click', (event) => {
    const btn = event.target.closest('button[data-act]');
    if (!btn) return;
    if (btn.dataset.act === 'router-tab') {
        switchTab('router');
        return;
    }
    const mac = btn.dataset.mac;
    const unblock = btn.dataset.act === 'unblock';
    if (!routerReady()) {
        signInNotice();
        return;
    }
    askConfirm(
        unblock ? 'Unblock this device?' : 'Block this device?',
        unblock ? `Remove ${mac} from the router's block list?` : `Add ${mac} to the router's block list? That device loses wifi until you unblock it.`,
        unblock ? 'Unblock' : 'Block',
        () => doBlock(mac, unblock)
    );
});

el('confirmCancel').addEventListener('click', closeConfirm);
el('confirmOk').addEventListener('click', async () => {
    const fn = state.pendingAction;
    closeConfirm();
    if (fn) await fn();
});

function switchTab(which) {
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('is-active', t.dataset.tab === which));
    el('deviceTab').hidden = which !== 'device';
    el('routerTab').hidden = which !== 'router';
}

document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => switchTab(t.dataset.tab)));
el('routerToggle').addEventListener('click', () => switchTab('router'));

el('routerForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const host = el('routerHost').value.trim() || '192.168.1.1';
    const username = el('routerUser').value.trim();
    const password = el('routerPass').value;
    el('statusLeft').textContent = `Signing in to ${host}…`;
    await api.saveRouter({ host, username, password: password || undefined });
    const status = await api.routerConnect({ host, username, password });
    state.router = status;
    el('routerPass').value = '';
    renderRouter();
    render();
    el('statusLeft').textContent = status.connected
        ? `Connected to ${[status.brand, status.vendor, status.model].filter(Boolean).join(' ') || status.host}`
        : status.lastError || 'Router not connected';
});

el('routerForget').addEventListener('click', async () => {
    state.router = await api.routerForget();
    renderRouter();
    render();
});

(async function init() {
    const info = await api.info();
    el('statusRight').textContent = `NetScope ${info.version} · ${info.platform}`;
    state.router = await api.routerStatus();
    const settings = (state.router && state.router.settings && state.router.settings.router) || null;
    if (settings) {
        el('routerHost').value = settings.host || '';
        el('routerUser').value = settings.username || '';
        el('routerHint').textContent = settings.hasPassword
            ? `Password saved on this PC${settings.secretStorage === 'plain' ? ' (not encrypted: this system has no keystore)' : ''}. Leave blank to keep it.`
            : 'The password is kept on this computer only, in the app\'s own settings.';
    }
    renderRouter();
    render();
    if (settings && settings.host && settings.hasPassword) {
        el('statusLeft').textContent = `Signing in to ${settings.host}…`;
        state.router = await api.routerConnect();
        renderRouter();
        render();
        el('statusLeft').textContent = state.router.connected
            ? `Connected to ${[state.router.brand, state.router.vendor, state.router.model].filter(Boolean).join(' ') || state.router.host}`
            : `Not signed in to the router: ${state.router.lastError || 'open the Router tab'}`;
    } else if (!state.router || !state.router.connected) {
        el('statusLeft').textContent = 'Not signed in to the router yet. Open the Router tab before blocking a device.';
    }
    if (!window.kashif) await runScan();
})();
