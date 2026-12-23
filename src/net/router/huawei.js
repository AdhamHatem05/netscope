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

async function readFilter(ctx) {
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

async function applyBlock(ctx, mac, alias, wantBlocked, filter) {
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

module.exports = {
    id: 'huawei',
    label: 'Huawei ONT',
    login,
    readFilter,
    applyBlock,
    pages: FILTER_PATHS,
    macField: /mac/i,
};
