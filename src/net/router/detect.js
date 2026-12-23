const { request, textOf, allowInsecureHost } = require('./http');

const SIGNATURES = [
    { id: 'huawei', label: 'Huawei', re: /huawei|echolife|hg8245|hg8546|hg8145|eg8145|hg8045|hg630|hg633|dg8045|home gateway|ont/i },
    { id: 'zte', label: 'ZTE', re: /zte|zxhn|f660|f670|f609|h288/i },
    { id: 'tplink', label: 'TP-Link', re: /tp-?link|archer|tl-wr|deco|luci/i },
    { id: 'dlink', label: 'D-Link', re: /d-?link|dir-\d{3,4}|dsl-\d{3,4}/i },
];

function modelFromTitle(title) {
    if (!title) return null;
    const m = title.match(/\b(DG\d{4}[A-Z]?|HG\d{4}[A-Z]?|EG\d{4}[A-Z]?|HS\d{4}|ZXHN\s?[A-Z]?\d{3,4}[A-Z]?|F6\d{2}[A-Z]?|F7\d{2}[A-Z]?|Archer\s?[A-Z]?\d{2,5}|TL-[A-Z]{2}\d{2,5}|DIR-\d{3,4}|DSL-\d{3,4})\b/i);
    return m ? m[1] : null;
}

function unwrapJson(text) {
    const m = String(text || '').match(/while\s*\(1\)\s*;\s*\/\*([\s\S]*?)\*\//);
    try {
        return JSON.parse(m ? m[1] : text);
    } catch {
        return null;
    }
}

// The EchoLife DG8045 / HG659 family serves a JSON web app: the page title is
// just "Home Gateway", so ask the router's own device info endpoint who it is.
async function probeJsonApi(url) {
    try {
        const res = await request(new URL('api/system/deviceinfo', url).toString(), { timeout: 4000 });
        const json = unwrapJson(res.body);
        if (!json) return null;
        const name = json.DeviceName || json.deviceName || json.ModelName || null;
        const oui = json.ManufacturerOUI || '';
        return { deviceName: name, oui, serial: json.SerialNumber || null, hardware: json.HardwareVersion || null };
    } catch {
        return null;
    }
}

async function probeUrl(url) {
    const res = await request(url, { timeout: 4500, follow: 2 });
    if (!res.ok || !res.body) {
        return { url, failed: true, error: res.error || `HTTP ${res.status || 0}`, code: res.code || '', tls: Boolean(res.tls) };
    }
    const title = (res.body.match(/<title>([\s\S]*?)<\/title>/i) || [])[1] || '';
    const text = `${title} ${textOf(res.body).slice(0, 4000)}`;
    const server = String(res.headers.server || '');
    const brand = /vodafone/i.test(text) || /vodafone/i.test(server) ? 'Vodafone' : null;
    let hit = SIGNATURES.find((s) => s.re.test(`${text} ${server}`));
    let model = modelFromTitle(title);
    let apiFamily = null;
    const looksLikeJsonApp = /name=["']csrf_param["']/i.test(res.body || '') || /\/api\//.test(res.body || '') || /home gateway/i.test(title);
    if (!hit || looksLikeJsonApp) {
        const device = await probeJsonApi(url);
        if (device && (device.deviceName || device.oui)) {
            hit = SIGNATURES[0];
            apiFamily = 'json';
            model = device.deviceName || model;
        }
    }
    return {
        url: res.url || url,
        status: res.status,
        server,
        title: title.trim(),
        brand,
        vendor: hit ? hit.label : null,
        vendorId: hit ? hit.id : null,
        model,
        apiFamily,
        snippet: text.slice(0, 300),
        isLoginPage: /password|login|sign in|تسجيل/i.test(text),
    };
}

async function detectRouter(host) {
    const base = String(host || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    // The router's own certificate is self-signed; accept it for this host only.
    allowInsecureHost(base.split(':')[0]);
    const attempts = [`http://${base}/`, `https://${base}/`];
    const results = [];
    for (const url of attempts) {
        const info = await probeUrl(url);
        if (info) results.push(info);
    }
    const reachable = results.filter((r) => !r.failed);
    const failures = results.filter((r) => r.failed);
    if (!reachable.length) {
        return {
            reachable: false,
            host: base,
            attempts: attempts.length,
            failures: failures.map((f) => ({ url: f.url, error: f.error, code: f.code, tls: f.tls })),
            tlsProblem: failures.some((f) => f.tls),
        };
    }
    const best = reachable.find((r) => r.vendorId) || reachable[0];
    return {
        reachable: true,
        host: base,
        scheme: best.url.startsWith('https') ? 'https' : 'http',
        baseUrl: best.url,
        brand: best.brand,
        vendor: best.vendor,
        vendorId: best.vendorId,
        model: best.model,
        apiFamily: best.apiFamily || null,
        title: best.title,
        server: best.server,
        isLoginPage: best.isLoginPage,
        probes: results.map((r) => ({ url: r.url, status: r.status, title: r.title, vendor: r.vendor, failed: Boolean(r.failed), error: r.error || null })),
        failures: failures.map((f) => ({ url: f.url, error: f.error, code: f.code, tls: f.tls })),
    };
}

module.exports = { detectRouter };
