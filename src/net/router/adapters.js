const crypto = require('crypto');
const { request, formEncode, parseInputs, macsIn, textOf } = require('./http');

function b64(buf) {
    return Buffer.from(buf).toString('base64');
}

function sha256(buf) {
    return crypto.createHash('sha256').update(buf).digest();
}

// --- Huawei / Vodafone HG-series ONT -------------------------------------
const huawei = {
    id: 'huawei',
    label: 'Huawei ONT',
    async login(ctx, creds) {
        const tokenRes = await request(`${ctx.baseUrl}asp/GetRandCount.asp`, { jar: ctx.jar });
        let token = '';
        if (tokenRes.ok && tokenRes.body) {
            const m = tokenRes.body.match(/var\s+RandomCode\s*=\s*["']?([^"';]+)/i) || tokenRes.body.match(/^([A-Za-z0-9]{6,})$/);
            token = m ? m[1].trim() : tokenRes.body.trim().slice(0, 64);
        }
        const digest = b64(sha256(Buffer.from(`${creds.password}${token}`, 'utf8')));
        const body = formEncode({
            UserName: creds.username,
            PassWord: digest,
            Language: 'english',
            'x.X_HW_Token': token,
        });
        const res = await request(`${ctx.baseUrl}login.cgi`, {
            method: 'POST',
            jar: ctx.jar,
            body,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        });
        const text = textOf(res.body || '');
        const ok = res.ok && !/incorrect|invalid|error|failed|خطأ/i.test(text) && !/login\.asp/i.test(res.url || '');
        return { ok, token, detail: ok ? 'signed in' : 'the router rejected the sign-in' };
    },
    pages: ['html/bbsp/wlanmacfilter/wlanmacfilter.asp', 'html/ssmp/wlanmacfilter/wlanmacfilter.asp', 'html/bbsp/macfilter/macfilter.asp'],
    macField: /mac/i,
};

// --- ZTE ZXHN / F-series --------------------------------------------------
const zte = {
    id: 'zte',
    label: 'ZTE router',
    async login(ctx, creds) {
        const first = await request(ctx.baseUrl, { jar: ctx.jar });
        const forms = parseInputs(first.body || '', ctx.baseUrl);
        const loginForm = forms.find((f) => /password|passwd|Frm_Password/i.test(f.raw)) || forms[0];
        const tokenField = loginForm ? loginForm.fields.find((f) => /logintoken/i.test(f.name)) : null;
        let token = tokenField ? tokenField.value : '';
        if (!token) {
            const t = await request(`${ctx.baseUrl}function_module/login_module/login_post.asp`, { jar: ctx.jar });
            token = ((t.body || '').match(/Frm_Logintoken["'\s]+value=["']([^"']+)/i) || [])[1] || '';
        }
        const body = formEncode({
            Frm_Username: creds.username,
            Frm_Password: b64(Buffer.from(creds.password, 'utf8')),
            Frm_Logintoken: token,
            action: 'login',
        });
        const res = await request(`${ctx.baseUrl}function_module/login_module/login_post.asp`, {
            method: 'POST',
            jar: ctx.jar,
            body,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: ctx.baseUrl },
        });
        const text = textOf(res.body || '');
        const ok = res.ok && !/incorrect|invalid|failed|error|اسم المستخدم|كلمة/i.test(text);
        return { ok, token, detail: ok ? 'signed in' : 'the router rejected the sign-in' };
    },
    pages: [
        'function_module/security_module/wlan_mac_filter.asp',
        'function_module/net_module/wlan_mac_filter.asp',
        'getpage.gch?pid=1002&nextpage=net_wlan_mac_filter_t.gch',
        'function_module/security_module/mac_filter.asp',
    ],
    macField: /mac/i,
};

// --- TP-Link Archer (LUCI) -----------------------------------------------
function rsaEncrypt(text, keyHex, modHex) {
    const key = BigInt(`0x${keyHex}`);
    const mod = BigInt(`0x${modHex}`);
    const bytes = Buffer.from(text, 'utf8');
    const size = Math.floor(modHex.length / 2) - 1;
    const block = Buffer.alloc(size, 0);
    bytes.copy(block, Math.max(0, size - bytes.length), 0, Math.min(bytes.length, size));
    const msg = BigInt(`0x${block.toString('hex') || '00'}`);
    const powmod = (base, exp, m) => {
        let result = 1n;
        let b = base % m;
        let e = exp;
        while (e > 0n) {
            if (e & 1n) result = (result * b) % m;
            b = (b * b) % m;
            e >>= 1n;
        }
        return result;
    };
    const out = powmod(msg, key, mod);
    let hex = out.toString(16);
    if (hex.length % 2) hex = `0${hex}`;
    return Buffer.from(hex, 'hex').toString('base64');
}

const tplink = {
    id: 'tplink',
    label: 'TP-Link router',
    async login(ctx, creds) {
        const authRes = await request(`${ctx.baseUrl}cgi-bin/luci/;stok=/login?form=auth`, { jar: ctx.jar });
        let key = null;
        let modulus = null;
        try {
            const json = JSON.parse(authRes.body || '{}');
            const data = json.data || json;
            key = data.key || (data.password && data.password[0]);
            modulus = data.modulus || (data.password && data.password[1]);
        } catch {
            /* not a LUCI JSON answer */
        }
        if (!key || !modulus) return { ok: false, detail: 'this router does not answer the way TP-Link routers do' };
        const encrypted = rsaEncrypt(`${creds.username}:${creds.password}`, key, modulus);
        const body = formEncode({ password: encrypted });
        const res = await request(`${ctx.baseUrl}cgi-bin/luci/;stok=/login?form=login&operation=login`, {
            method: 'POST',
            jar: ctx.jar,
            body,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        });
        let stok = null;
        try {
            const json = JSON.parse(res.body || '{}');
            stok = (json.data && json.data.stok) || json.stok || null;
        } catch {
            /* fall through */
        }
        ctx.stok = stok;
        return { ok: Boolean(stok), detail: stok ? 'signed in' : 'the router rejected the sign-in' };
    },
    pages: ['cgi-bin/luci/;stok={stok}/admin/wireless?form=macfilter', 'cgi-bin/luci/;stok={stok}/admin/access_control?form=macfilter'],
    macField: /mac/i,
};

// --- D-Link DIR / DSL -----------------------------------------------------
const dlink = {
    id: 'dlink',
    label: 'D-Link router',
    async login(ctx, creds) {
        const first = await request(ctx.baseUrl, { jar: ctx.jar });
        const forms = parseInputs(first.body || '', ctx.baseUrl);
        const form = forms.find((f) => /user|pass/i.test(f.raw)) || forms[0];
        if (!form) return { ok: false, detail: 'no sign-in form on the router page' };
        const fields = {};
        for (const f of form.fields) {
            if (/user|name/i.test(f.name)) fields[f.name] = creds.username;
            else if (/pass|pwd/i.test(f.name)) fields[f.name] = creds.password;
            else fields[f.name] = f.value;
        }
        const body = formEncode(fields);
        const res = await request(form.action, {
            method: 'POST',
            jar: ctx.jar,
            body,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: ctx.baseUrl },
        });
        const text = textOf(res.body || '');
        const ok = res.ok && !/incorrect|invalid|failed|error/i.test(text);
        return { ok, detail: ok ? 'signed in' : 'the router rejected the sign-in' };
    },
    pages: ['macfilter.htm', 'cgi-bin/webproc?getpage=html/index.html&var:menu=setup&var:page=macfilter', 'adv_macfilter.htm'],
    macField: /mac/i,
};

const ADAPTERS = { huawei, zte, tplink, dlink };

module.exports = { ADAPTERS };
