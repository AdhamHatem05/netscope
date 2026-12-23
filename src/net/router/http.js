const http = require('http');
const https = require('https');
const { URL } = require('url');

class Jar {
    constructor() {
        this.cookies = new Map();
    }
    absorb(setCookie) {
        if (!setCookie) return;
        const list = Array.isArray(setCookie) ? setCookie : [setCookie];
        for (const raw of list) {
            const first = String(raw).split(';')[0];
            const i = first.indexOf('=');
            if (i > 0) this.cookies.set(first.slice(0, i).trim(), first.slice(i + 1).trim());
        }
    }
    header() {
        return Array.from(this.cookies.entries())
            .map(([k, v]) => `${k}=${v}`)
            .join('; ');
    }
}

function request(url, options = {}) {
    const {
        method = 'GET',
        headers = {},
        body = null,
        jar = null,
        timeout = 6000,
        follow = 3,
        agentOptions = {},
    } = options;

    return new Promise((resolve) => {
        let settled = false;
        const finish = (value) => {
            if (!settled) {
                settled = true;
                resolve(value);
            }
        };
        let parsed;
        try {
            parsed = new URL(url);
        } catch {
            finish({ ok: false, error: 'bad url', url });
            return;
        }
        const lib = parsed.protocol === 'https:' ? https : http;
        const payload = body == null ? null : Buffer.from(String(body), 'utf8');
        const reqHeaders = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetScope/1.0',
            Accept: 'text/html,application/json,*/*',
            ...headers,
        };
        if (payload) reqHeaders['Content-Length'] = payload.length;
        if (jar && jar.header()) reqHeaders.Cookie = jar.header();

        const req = lib.request(
            {
                protocol: parsed.protocol,
                hostname: parsed.hostname,
                port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
                path: parsed.pathname + parsed.search,
                method,
                headers: reqHeaders,
                timeout,
                rejectUnauthorized: false,
                ...agentOptions,
            },
            (res) => {
                if (jar) jar.absorb(res.headers['set-cookie']);
                if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && follow > 0) {
                    res.resume();
                    const next = new URL(res.headers.location, url).toString();
                    const nextMethod = res.statusCode === 303 ? 'GET' : method;
                    finish(request(next, { ...options, method: nextMethod, body: nextMethod === 'GET' ? null : body, follow: follow - 1 }));
                    return;
                }
                let data = '';
                res.setEncoding('utf8');
                res.on('data', (chunk) => {
                    data += chunk;
                    if (data.length > 2 * 1024 * 1024) res.destroy();
                });
                res.on('end', () =>
                    finish({
                        ok: res.statusCode >= 200 && res.statusCode < 400,
                        status: res.statusCode,
                        headers: res.headers,
                        body: data,
                        url,
                    })
                );
            }
        );
        req.on('timeout', () => {
            req.destroy();
            finish({ ok: false, error: 'timeout', url });
        });
        req.on('error', (err) => finish({ ok: false, error: String((err && err.message) || err), url }));
        if (payload) req.write(payload);
        req.end();
    });
}

function formEncode(obj) {
    return Object.entries(obj)
        .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v == null ? '' : String(v))}`)
        .join('&');
}

function parseInputs(html, baseUrl) {
    const inputs = [];
    const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
    let m;
    while ((m = formRe.exec(html))) {
        const attrs = m[1] || '';
        const inner = m[2] || '';
        const action = (attrs.match(/action\s*=\s*["']([^"']*)["']/i) || [])[1] || '';
        const method = ((attrs.match(/method\s*=\s*["']([^"']*)["']/i) || [])[1] || 'get').toLowerCase();
        const fields = [];
        const inputRe = /<input\b([^>]*)>/gi;
        let i;
        while ((i = inputRe.exec(inner))) {
            const a = i[1] || '';
            const name = (a.match(/name\s*=\s*["']([^"']*)["']/i) || [])[1];
            if (!name) continue;
            const type = ((a.match(/type\s*=\s*["']([^"']*)["']/i) || [])[1] || 'text').toLowerCase();
            const value = (a.match(/value\s*=\s*["']([^"']*)["']/i) || [])[1] || '';
            fields.push({ name, type, value });
        }
        let url = action;
        try {
            url = action ? new URL(action, baseUrl).toString() : baseUrl;
        } catch {
            url = baseUrl;
        }
        inputs.push({ action: url, method, fields, raw: m[0] });
    }
    return inputs;
}

function macsIn(text) {
    const set = new Set();
    const re = /\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b/g;
    let m;
    while ((m = re.exec(text))) set.add(m[1].toLowerCase().replace(/-/g, ':'));
    return set;
}

function textOf(html) {
    return String(html || '')
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;/gi, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

module.exports = { request, formEncode, parseInputs, macsIn, textOf, Jar };
