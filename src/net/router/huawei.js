const crypto = require('crypto');
const { request, formEncode, parseInputs, macsIn, textOf } = require('./http');

// Huawei ONT / Vodafone Egypt HG8245H, HG8546M and relatives.
// Two firmware families show up on the same hardware:
//   bbsp  - the newer UI served from html/bbsp/...  (the Vodafone Egypt page)
//   ssmp  - the older UI served from html/ssmp/...
// Login for both: GET /, POST asp/GetRandCount.asp for a one-time token, then
// POST login.cgi with UserName, PassWord, Language, x.X_HW_Token.
// On the bbsp family the password is base64 of the plain password (no hashing);
// some firmware builds hash it, so both are tried and the one that works is kept.
const FILTER_PATHS = [
    'html/bbsp/macfilter/macfilter.asp',
    'html/ssmp/firewall/firewallmac.asp',
    'html/ssmp/macfilter/macfilter.asp',
    'html/amp/macfilter/macfilter.asp',
];
const DOMAIN = 'InternetGatewayDevice.X_HW_Security.MacFilter';
const ADD_PATH = 'html/bbsp/macfilter/add.cgi';
const DEL_PATH = 'html/bbsp/macfilter/del.cgi';
const REQUEST_FILE = 'html/bbsp/macfilter/macfilter.asp';

function b64(text) {
    return Buffer.from(String(text), 'utf8').toString('base64');
}
function sha256B64(text) {
    return crypto.createHash('sha256').update(String(text), 'utf8').digest('base64');
}
function decodeHexEscapes(text) {
    return String(text).replace(/\\x([0-9a-f]{2})/gi, (m, hex) => String.fromCharCode(parseInt(hex, 16)));
}
function loggedIn(body, url) {
    if (/txt_Username|txt_Password/i.test(body || '')) return false;
    if (/login\.asp\b/i.test(url || '')) return false;
    return true;
}

async function token(ctx) {
    const res = await request(`${ctx.baseUrl}asp/GetRandCount.asp`, {
        method: 'POST',
        jar: ctx.jar,
        headers: { Referer: ctx.baseUrl },
    });
    if (res.ok && res.body) {
        const raw = res.body.replace(/^\uFEFF/, '').trim();
        if (raw && raw.length <= 200 && !/<html|<body/i.test(raw)) return raw;
    }
    return '';
}

async function login(ctx, creds) {
    const attempts = [];
    const first = await request(ctx.baseUrl, { jar: ctx.jar });
    if (/name=["']csrf_param["']/i.test(first.body || '') || /\/api\//.test(first.body || '')) {
        const jsonLogin = await loginJson(ctx, creds);
        for (const a of jsonLogin.attempts || []) attempts.push(a);
        if (jsonLogin.ok) return { ok: true, variant: jsonLogin.variant, detail: jsonLogin.detail, attempts };
    }
    const tok = await token(ctx);
    const field = (first.body || '').match(/name=["']?(PassWord|Password|Frm_Password)["']?/i);
    const passField = field ? field[1] : 'PassWord';
    const variants = [
        { id: 'hg-bbsp-plain', pass: b64(creds.password), note: 'base64 password, the form Huawei ONT pages submit' },
        { id: 'hg-bbsp-hashed', pass: sha256B64(`${creds.password}${tok}`), note: 'sha-256 of password and token' },
    ];
    for (const variant of variants) {
        const body = formEncode({
            UserName: creds.username,
            [passField]: variant.pass,
            Language: 'english',
            'x.X_HW_Token': tok,
        });
        const res = await request(`${ctx.baseUrl}login.cgi`, {
            method: 'POST',
            jar: ctx.jar,
            body,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: ctx.baseUrl },
        });
        const ok = res.ok && loggedIn(res.body, res.url);
        attempts.push({ id: variant.id, ok, status: res.status });
        if (ok) {
            ctx.loginVariant = variant.id;
            return { ok: true, token: tok, variant: variant.id, detail: variant.note, attempts };
        }
    }
    // Last resort: post the page's own form with the password typed into it.
    const forms = parseInputs(first.body || '', ctx.baseUrl);
    const form = forms.find((f) => f.fields.some((x) => /pass/i.test(x.name)));
    if (form) {
        const fields = {};
        for (const f of form.fields) {
            if (/pass/i.test(f.name)) fields[f.name] = b64(creds.password);
            else if (/user|name/i.test(f.name)) fields[f.name] = creds.username;
            else if (/token|rand/i.test(f.name)) fields[f.name] = tok || f.value;
            else fields[f.name] = f.value;
        }
        const res = await request(form.action, {
            method: 'POST',
            jar: ctx.jar,
            body: formEncode(fields),
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: ctx.baseUrl },
        });
        const ok = res.ok && loggedIn(res.body, res.url);
        attempts.push({ id: 'page-form', ok, status: res.status });
        if (ok) {
            ctx.loginVariant = 'page-form';
            return { ok: true, token: tok, variant: 'page-form', detail: 'the login form on the page itself', attempts };
        }
    }
    return { ok: false, token: tok, detail: 'the router rejected the sign-in', attempts };
}

async function readFilterAsp(ctx) {
    for (const path of FILTER_PATHS) {
        const url = new URL(path, ctx.baseUrl).toString();
        const res = await request(url, { jar: ctx.jar });
        if (!res.ok || !res.body) continue;
        const body = res.body;
        if (!loggedIn(body, res.url)) continue;
        const enabledM = body.match(/var\s+enableFilter\s*=\s*['"]?(\d)/i);
        const modeM = body.match(/var\s+Mode\s*=\s*['"]?(\d)/i);
        const tokenM = body.match(/name=["']x\.X_HW_Token["']\s+value=["']([^"']+)/i);
        const entries = [];
        const re = /stMacFilter\(([^)]*)\)/g;
        let m;
        while ((m = re.exec(body))) {
            const args = (m[1].match(/'[^']*'|"[^"]*"/g) || []).map((a) => decodeHexEscapes(a.slice(1, -1)));
            if (args.length >= 2) entries.push({ domain: args[0], mac: args[1].toLowerCase(), alias: args[2] || '' });
        }
        const looksLikeFilter = Boolean(enabledM || modeM || entries.length || /mac\s*filter/i.test(textOf(body)));
        if (!looksLikeFilter) continue;
        return {
            url,
            path,
            family: path.startsWith('html/bbsp') ? 'bbsp' : 'ssmp',
            enabled: enabledM ? enabledM[1] === '1' : null,
            mode: modeM ? (modeM[1] === '1' ? 'whitelist' : 'blacklist') : null,
            token: tokenM ? tokenM[1] : ctx.huaweiToken || '',
            entries,
            macs: entries.map((e) => e.mac),
        };
    }
    return null;
}

async function applyBlockAsp(ctx, mac, alias, wantBlocked, filter) {
    const state = filter || (await readFilter(ctx));
    if (!state) return { ok: false, error: 'the router did not serve a MAC filter page this build can read' };
    if (state.family !== 'bbsp') return { unsupported: true, filter: state };
    if (wantBlocked) {
        if (state.enabled === false) {
            return {
                ok: false,
                filter: state,
                error:
                    'MAC filtering is switched off on this router, so adding the address would not block anything. NetScope will not switch it on by itself, because that is a network-wide setting: open the router page, Advanced > Security > MAC Filtering, set it to blacklist mode and enable it, then try again.',
            };
        }
        if (state.mode === 'whitelist') {
            return {
                ok: false,
                filter: state,
                error:
                    'This router is in whitelist mode, where only the listed addresses are allowed. Adding one there would cut off every other device, so NetScope will not do it. Switch the router to blacklist mode first.',
            };
        }
        if (state.macs.includes(mac)) return { ok: true, already: true, filter: state };
        const url = `${ctx.baseUrl}${ADD_PATH}?x=${DOMAIN}&RequestFile=${REQUEST_FILE}`;
        await request(url, {
            method: 'POST',
            jar: ctx.jar,
            body: formEncode({ 'x.SourceMACAddress': mac, 'x.DeviceAlias': alias || '', 'x.X_HW_Token': state.token }),
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: state.url },
        });
        return { ok: true, filter: state };
    }
    const entry = state.entries.find((e) => e.mac === mac);
    if (!entry) return { ok: true, already: true, filter: state };
    const url = `${ctx.baseUrl}${DEL_PATH}?x=${DOMAIN}&RequestFile=${REQUEST_FILE}`;
    await request(url, {
        method: 'POST',
        jar: ctx.jar,
        body: formEncode({ [entry.domain]: '', 'x.X_HW_Token': state.token }),
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: state.url },
    });
    return { ok: true, filter: state };
}


// --- Home Gateway JSON API (EchoLife DG8045, HG659 and relatives) ----------
// These serve a JSON web app instead of the .asp/.cgi pages. Sign-in is a POST
// to /api/system/user_login with a csrf envelope; the password field is
// sha256( UserName + base64(sha256hex(password)) + csrf_param + csrf_token ).
// Every JSON answer is wrapped in "while(1);/* ... */".
const JSON_FILTER_PATHS = [
    'api/ntwk/macfilter.json',
    'api/ntwk/macfilter',
    'api/ntwk/macfilter_host.json',
    'api/security/macfilter.json',
];

function unwrapJson(text) {
    const raw = String(text || '');
    const m = raw.match(/while\s*\(1\)\s*;\s*\/\*([\s\S]*?)\*\//);
    const body = m ? m[1] : raw;
    try {
        return JSON.parse(body);
    } catch {
        return null;
    }
}

function sha256Hex(text) {
    return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

function csrfFrom(html) {
    const param = (html.match(/<meta[^>]+name=["']csrf_param["'][^>]+content=["']([^"']+)/i) || [])[1] || '';
    const token = (html.match(/<meta[^>]+name=["']csrf_token["'][^>]+content=["']([^"']+)/i) || [])[1] || '';
    return { csrf_param: param, csrf_token: token };
}

function snippet(text, max = 200) {
    const flat = String(text || '').replace(/\s+/g, ' ').trim();
    return flat.length > max ? `${flat.slice(0, max)}…` : flat;
}

function redact(text, secrets) {
    let out = String(text || '');
    for (const secret of secrets) {
        if (!secret || String(secret).length < 3) continue;
        out = out.split(String(secret)).join('[redacted]');
    }
    return out;
}

function describeAnswer(res) {
    const json = unwrapJson(res.body);
    const type = String((res.headers && (res.headers['content-type'] || res.headers['Content-Type'])) || '');
    return {
        status: res.status || 0,
        contentType: type.split(';')[0] || 'none',
        body: json ? snippet(JSON.stringify(json), 200) : snippet(res.body, 200),
        error: res.ok ? '' : res.error || '',
        code: res.code || '',
    };
}

// The DG8045 / Home Gateway family is signed in by a JSON POST to
// /api/system/user_login. The exact password digest is the one the router's own
// user_login.js computes, but firmware revisions differ, so every plausible
// shape is tried in order and the one that worked is recorded. When all fail,
// what the router actually answered is kept, so the failure can be read rather
// than guessed at.
async function loginJson(ctx, creds) {
    const page = await request(ctx.baseUrl, { jar: ctx.jar });
    const csrf = csrfFrom(page.body || '');
    const attempts = [];
    const inner = Buffer.from(sha256Hex(creds.password), 'ascii').toString('base64');
    const digest = sha256Hex(`${creds.username}${inner}${csrf.csrf_param}${csrf.csrf_token}`);
    const variants = [
        { id: 'hg-json-csrf-digest', password: digest, asForm: false },
        { id: 'hg-json-plain', password: creds.password, asForm: false },
        { id: 'hg-json-b64-sha', password: inner, asForm: false },
        { id: 'hg-json-form-digest', password: digest, asForm: true },
        { id: 'hg-json-form-plain', password: creds.password, asForm: true },
    ];
    const secrets = [creds.password, digest, inner];
    for (const variant of variants) {
        const envelope = { csrf, data: { UserName: creds.username, Password: variant.password } };
        const contentType = variant.asForm ? 'application/x-www-form-urlencoded' : 'application/json';
        const res = await request(`${ctx.baseUrl}api/system/user_login`, {
            method: 'POST',
            jar: ctx.jar,
            body: variant.asForm
                ? formEncode({ UserName: creds.username, Password: variant.password, csrf_param: csrf.csrf_param, csrf_token: csrf.csrf_token })
                : JSON.stringify(envelope),
            headers: {
                'Content-Type': variant.asForm ? 'application/x-www-form-urlencoded' : 'application/json',
                Referer: ctx.baseUrl,
                Origin: ctx.baseUrl.replace(/\/$/, ''),
                'X-Requested-With': 'XMLHttpRequest',
                Accept: 'application/json, text/javascript, */*',
            },
        });
        const json = unwrapJson(res.body);
        const ok = Boolean(
            res.ok &&
                json &&
                (json.error === 0 || json.error === '0' || json.success === true || json.data === 'success' || (json.data && json.data.error === 0))
        );
        const answer = describeAnswer(res);
        const sentBody = variant.asForm
            ? formEncode({ UserName: creds.username, Password: variant.password, csrf_param: csrf.csrf_param, csrf_token: csrf.csrf_token })
            : JSON.stringify(envelope);
        attempts.push({
            id: variant.id,
            ok,
            request: {
                method: 'POST',
                path: 'api/system/user_login',
                contentType,
                body: snippet(redact(sentBody, secrets), 260),
            },
            ...answer,
        });
        if (ok) {
            ctx.csrf = csrf;
            ctx.jsonApi = true;
            ctx.loginVariant = variant.id;
            return { ok: true, variant: variant.id, detail: 'signed in through the router JSON API', attempts };
        }
        // A rejection that comes back as the login page means the request shape
        // reached the router but the credentials or digest did not match.
    }
    return {
        ok: false,
        detail: 'the router rejected every sign-in shape this build knows',
        csrf: { param: csrf.csrf_param ? 'found on the page' : 'not on the page', token: csrf.csrf_token ? 'found on the page' : 'not on the page' },
        attempts,
    };
}

function collectMacs(value, out) {
    if (value == null) return out;
    if (typeof value === 'string') {
        const m = value.match(/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i);
        if (m) out.add(value.toLowerCase().replace(/-/g, ':'));
        return out;
    }
    if (Array.isArray(value)) {
        value.forEach((v) => collectMacs(v, out));
        return out;
    }
    if (typeof value === 'object') Object.values(value).forEach((v) => collectMacs(v, out));
    return out;
}

async function readFilterJson(ctx) {
    for (const path of JSON_FILTER_PATHS) {
        const url = new URL(path, ctx.baseUrl);
        if (ctx.csrf) {
            url.searchParams.set('csrf_param', ctx.csrf.csrf_param);
            url.searchParams.set('csrf_token', ctx.csrf.csrf_token);
        }
        const res = await request(url.toString(), { jar: ctx.jar, headers: { 'X-Requested-With': 'XMLHttpRequest' } });
        const json = unwrapJson(res.body);
        if (!json) continue;
        const macs = Array.from(collectMacs(json, new Set()));
        if (json.error !== undefined && json.error !== 0 && json.error !== '0' && !macs.length) continue;
        return { url: url.toString(), path, family: 'json', enabled: null, mode: null, token: '', entries: macs.map((m) => ({ domain: null, mac: m, alias: '' })), macs, raw: json };
    }
    return null;
}

async function applyBlockJson(ctx, mac, alias, wantBlocked, filter) {
    const state = filter || (await readFilterJson(ctx));
    if (!state) return { ok: false, error: 'the router did not serve a MAC filter list this build can read' };
    const data = state.raw && state.raw.data ? JSON.parse(JSON.stringify(state.raw.data)) : null;
    if (!data) return { ok: false, error: 'the router MAC filter answer had no data this build can change' };
    // Find the array of entries inside the router's own payload and edit it in place,
    // so the shape stays exactly what the router expects.
    let listKey = null;
    for (const [key, value] of Object.entries(data)) {
        if (Array.isArray(value) && value.some((v) => v && typeof v === 'object' && collectMacs(v, new Set()).size)) {
            listKey = key;
            break;
        }
    }
    if (!listKey) return { ok: false, error: 'the router MAC filter answer has no list of addresses this build can edit' };
    const list = data[listKey];
    if (wantBlocked) {
        if (state.macs.includes(mac)) return { ok: true, already: true, filter: state };
        const template = list.find((v) => v && typeof v === 'object') || {};
        const entry = JSON.parse(JSON.stringify(template));
        for (const key of Object.keys(entry)) {
            if (/mac/i.test(key)) entry[key] = mac;
            else if (/alias|name|host|comment|desc/i.test(key)) entry[key] = alias || '';
            else if (/enable|active|on/i.test(key)) entry[key] = '1';
        }
        list.push(entry);
    } else {
        const idx = list.findIndex((v) => v && typeof v === 'object' && collectMacs(v, new Set()).has(mac));
        if (idx < 0) return { ok: true, already: true, filter: state };
        list.splice(idx, 1);
    }
    const url = state.url.split('?')[0];
    const payload = JSON.stringify({ csrf: ctx.csrf, data });
    await request(url, {
        method: 'POST',
        jar: ctx.jar,
        body: payload,
        headers: { 'Content-Type': 'application/json', Referer: ctx.baseUrl, 'X-Requested-With': 'XMLHttpRequest' },
    });
    return { ok: true, filter: state };
}

async function readFilter(ctx) {
    return ctx && ctx.jsonApi ? readFilterJson(ctx) : readFilterAsp(ctx);
}

async function applyBlock(ctx, mac, alias, wantBlocked, filter) {
    return ctx && ctx.jsonApi
        ? applyBlockJson(ctx, mac, alias, wantBlocked, filter)
        : applyBlockAsp(ctx, mac, alias, wantBlocked, filter);
}


// --- the router's own list of connected clients ----------------------------
// When the app is signed in, the router already knows every device it has
// leased an address to, often with the name the device gave it. That is a
// better name source than reverse DNS on a home network.
const CLIENT_PATHS = ['api/ntwk/lan_host.json', 'api/ntwk/hostinfo.json', 'api/system/HostInfo.json', 'api/ntwk/lan_host'];
const IP_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const MAC_RE = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;

function collectClients(value, out) {
    if (!value || typeof value !== 'object') return out;
    if (Array.isArray(value)) {
        value.forEach((v) => collectClients(v, out));
        return out;
    }
    const ip = Object.values(value).find((v) => typeof v === 'string' && IP_RE.test(v));
    const mac = Object.values(value).find((v) => typeof v === 'string' && MAC_RE.test(v));
    if (ip && mac) {
        const name = Object.entries(value).find(([k, v]) => typeof v === 'string' && !IP_RE.test(v) && !MAC_RE.test(v) && /name|host|alias|device/i.test(k));
        out.push({ ip, mac: mac.toLowerCase().replace(/-/g, ':'), hostname: name ? name[1] : null });
    }
    Object.values(value).forEach((v) => collectClients(v, out));
    return out;
}

async function listClientsJson(ctx) {
    for (const path of CLIENT_PATHS) {
        const url = new URL(path, ctx.baseUrl);
        if (ctx.csrf) {
            url.searchParams.set('csrf_param', ctx.csrf.csrf_param);
            url.searchParams.set('csrf_token', ctx.csrf.csrf_token);
        }
        const res = await request(url.toString(), { jar: ctx.jar, headers: { 'X-Requested-With': 'XMLHttpRequest' } });
        const json = unwrapJson(res.body);
        if (!json) continue;
        const clients = collectClients(json, []);
        if (clients.length) return clients;
    }
    return [];
}

async function listClientsAsp(ctx) {
    const res = await request(`${ctx.baseUrl}html/bbsp/userdevinfo/getuserdevinfo.asp`, {
        method: 'POST',
        jar: ctx.jar,
        headers: { Referer: ctx.baseUrl, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: '',
    });
    const body = res.body || '';
    const out = [];
    const re = /stUserDevInfo\w*\(([^)]*)\)/g;
    let m;
    while ((m = re.exec(body))) {
        const args = (m[1].match(/'[^']*'|"[^"]*"/g) || []).map((a) => decodeHexEscapes(a.slice(1, -1)));
        const ip = args.find((a) => IP_RE.test(a));
        const mac = args.find((a) => MAC_RE.test(a));
        if (!ip || !mac) continue;
        const name = args.find((a) => a && !IP_RE.test(a) && !MAC_RE.test(a) && !/^\d+$/.test(a));
        out.push({ ip, mac: mac.toLowerCase().replace(/-/g, ':'), hostname: name || null });
    }
    return out;
}

async function listClients(ctx) {
    const list = ctx && ctx.jsonApi ? await listClientsJson(ctx) : await listClientsAsp(ctx);
    const seen = new Set();
    return list.filter((c) => {
        const key = `${c.ip}|${c.mac}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

module.exports = {
    id: 'huawei',
    label: 'Huawei ONT',
    login,
    loginJson,
    readFilter,
    readFilterJson,
    applyBlock,
    applyBlockJson,
    listClients,
    pages: FILTER_PATHS,
    macField: /mac/i,
};
