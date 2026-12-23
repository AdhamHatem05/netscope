const { detectRouter } = require('./detect');
const { ADAPTERS } = require('./adapters');
const { request, formEncode, parseInputs, macsIn, textOf, Jar } = require('./http');
const store = require('../../store');

const state = {
    tried: false,
    connected: false,
    host: null,
    baseUrl: null,
    brand: null,
    vendor: null,
    model: null,
    adapterId: null,
    capabilities: { block: false },
    blocked: [],
    filterPage: null,
    lastError: null,
    notes: [],
    detectedAt: null,
};
let ctx = null;

function publicState() {
    return {
        tried: state.tried,
        connected: state.connected,
        host: state.host,
        brand: state.brand,
        vendor: state.vendor,
        model: state.model,
        adapterId: state.adapterId,
        capabilities: state.capabilities,
        blocked: state.blocked,
        lastError: state.lastError,
        notes: state.notes,
        detectedAt: state.detectedAt,
    };
}

async function fetchFilterPage() {
    if (!ctx || !ctx.adapter) return null;
    const pages = ctx.adapter.pages || [];
    for (const raw of pages) {
        const path = raw.replace('{stok}', ctx.stok || '');
        const url = new URL(path, ctx.baseUrl).toString();
        const res = await request(url, { jar: ctx.jar });
        if (!res.ok || !res.body) continue;
        const forms = parseInputs(res.body, url);
        const text = textOf(res.body);
        const hasMacField = forms.some((f) => f.fields.some((field) => ctx.adapter.macField.test(field.name)));
        const mentionsMac = /mac\s*(filter|address|addresses)/i.test(text) || macsIn(res.body).size > 0;
        if (hasMacField || mentionsMac) {
            return { url, body: res.body, forms, macs: Array.from(macsIn(res.body)) };
        }
    }
    return null;
}

function pickMacForm(page, adapter) {
    if (!page) return null;
    const withMacField = page.forms.filter((f) => f.fields.some((field) => adapter.macField.test(field.name)));
    if (withMacField.length) return withMacField[0];
    const withMacs = page.forms.filter((f) => macsIn(f.raw).size > 0);
    if (withMacs.length) return withMacs[0];
    return null;
}

async function refreshBlocked() {
    const page = await fetchFilterPage();
    if (!page) {
        state.capabilities = { block: false };
        state.filterPage = null;
        state.blocked = [];
        return { ok: false, reason: 'no MAC filter page found on this router' };
    }
    state.filterPage = page.url;
    const form = pickMacForm(page, ctx.adapter);
    state.capabilities = { block: Boolean(form), reason: form ? null : 'the filter page has no form this build can fill' };
    state.blocked = page.macs;
    return { ok: true, blocked: page.macs, canBlock: Boolean(form) };
}

async function connect(creds) {
    const settings = creds || store.routerCredentials();
    state.tried = true;
    state.lastError = null;
    state.notes = [];
    state.connected = false;
    state.capabilities = { block: false };
    state.blocked = [];
    if (!settings || !settings.host) {
        state.lastError = 'No router address saved yet.';
        return publicState();
    }
    state.host = settings.host;
    const detected = await detectRouter(settings.host);
    state.detectedAt = new Date().toISOString();
    state.brand = detected.brand || null;
    state.vendor = detected.vendor || null;
    state.model = detected.model || null;
    if (!detected.reachable) {
        state.lastError = `The router at ${settings.host} did not answer on port 80 or 443.`;
        return publicState();
    }
    state.baseUrl = detected.baseUrl;
    const adapter = detected.vendorId ? ADAPTERS[detected.vendorId] : null;
    if (!adapter) {
        state.adapterId = null;
        state.lastError = detected.brand
            ? `This is a ${detected.brand} router, but its admin page did not identify a vendor this build can sign in to.`
            : 'This router\'s admin page was not recognised, so NetScope cannot sign in to it.';
        state.notes.push(`Page title: ${detected.title || 'none'}`);
        state.notes.push('You can still block a device from the router\'s own page; the app will show the address to paste.');
        return publicState();
    }
    state.adapterId = adapter.id;
    ctx = { baseUrl: detected.baseUrl, jar: new Jar(), adapter, stok: null };
    const login = await adapter.login(ctx, settings);
    if (!login.ok) {
        state.lastError = `${adapter.label}: ${login.detail}.`;
        return publicState();
    }
    state.connected = true;
    const listed = await refreshBlocked();
    if (!listed.ok) state.lastError = `${adapter.label}: signed in, but ${listed.reason}.`;
    else if (!listed.canBlock) state.lastError = `${adapter.label}: signed in, but ${state.capabilities.reason}.`;
    return publicState();
}

async function applyBlocked(mac, wantBlocked) {
    const clean = String(mac || '').toLowerCase().replace(/-/g, ':');
    if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(clean)) return { ok: false, error: 'That is not a MAC address.' };
    if (!state.connected || !ctx || !state.capabilities.block) {
        return { ok: false, error: state.lastError || 'Not connected to a router that can block devices.' };
    }
    const page = await fetchFilterPage();
    const form = pickMacForm(page, ctx.adapter);
    if (!form) return { ok: false, error: 'The router filter page changed and no longer has a form this build can fill.' };

    if (wantBlocked) {
        const fields = {};
        let macField = null;
        for (const f of form.fields) {
            if (ctx.adapter.macField.test(f.name)) {
                macField = f.name;
                fields[f.name] = clean;
            } else if (f.type === 'checkbox' || f.type === 'radio') {
                if (/enable|active|on|apply|add/i.test(f.name)) fields[f.name] = f.value || 'on';
                else if (/disable|off|del|remove/i.test(f.name)) continue;
                else fields[f.name] = f.value || '';
            } else {
                fields[f.name] = f.value;
            }
        }
        if (!macField) return { ok: false, error: 'The router filter form has no MAC field.' };
        const body = formEncode(fields);
        await request(form.action, {
            method: form.method === 'get' ? 'GET' : 'POST',
            jar: ctx.jar,
            body: form.method === 'get' ? null : body,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: page.url },
        });
    } else {
        const link = (page.body.match(new RegExp(`href=["']([^"']*${clean.replace(/:/g, '[-:]')}[^"']*(?:del|remove|unblock)[^"']*)["']`, 'i')) || [])[1];
        if (!link) {
            return {
                ok: false,
                error: 'This router has no one-click way to remove an entry that this build can see. Open the router page and delete the entry by hand.',
            };
        }
        await request(new URL(link.replace(/&amp;/g, '&'), page.url).toString(), { jar: ctx.jar });
    }

    const after = await refreshBlocked();
    const present = (after.blocked || []).includes(clean);
    if (wantBlocked && !present) {
        return { ok: false, verified: false, error: 'The router accepted the form but the device is not in the blocked list, so nothing was changed.' };
    }
    if (!wantBlocked && present) {
        return { ok: false, verified: false, error: 'The router accepted the request but the device is still in the blocked list.' };
    }
    return { ok: true, verified: true, blocked: after.blocked };
}

async function block(mac) {
    const result = await applyBlocked(mac, true);
    if (result.ok) state.blocked = result.blocked;
    return result;
}

async function unblock(mac) {
    const result = await applyBlocked(mac, false);
    if (result.ok) state.blocked = result.blocked;
    return result;
}

async function status() {
    return { ...publicState(), settings: store.publicSettings() };
}

module.exports = { status, connect, block, unblock };
