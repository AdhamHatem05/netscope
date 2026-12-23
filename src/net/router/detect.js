const { request, textOf } = require('./http');

const SIGNATURES = [
    { id: 'huawei', label: 'Huawei', re: /huawei|echolife|hg8245|hg8546|hg8145|eg8145|hg8045|ont/i },
    { id: 'zte', label: 'ZTE', re: /zte|zxhn|f660|f670|f609|h288/i },
    { id: 'tplink', label: 'TP-Link', re: /tp-?link|archer|tl-wr|deco|luci/i },
    { id: 'dlink', label: 'D-Link', re: /d-?link|dir-\d{3,4}|dsl-\d{3,4}/i },
];

function modelFromTitle(title) {
    if (!title) return null;
    const m = title.match(/\b(HG\d{4}[A-Z]?|EG\d{4}[A-Z]?|HS\d{4}|ZXHN\s?[A-Z]?\d{3,4}[A-Z]?|F6\d{2}[A-Z]?|F7\d{2}[A-Z]?|Archer\s?[A-Z]?\d{2,5}|TL-[A-Z]{2}\d{2,5}|DIR-\d{3,4}|DSL-\d{3,4})\b/i);
    return m ? m[1] : null;
}

async function probeUrl(url) {
    const res = await request(url, { timeout: 4500, follow: 2 });
    if (!res.ok || !res.body) return null;
    const title = (res.body.match(/<title>([\s\S]*?)<\/title>/i) || [])[1] || '';
    const text = `${title} ${textOf(res.body).slice(0, 4000)}`;
    const server = String(res.headers.server || '');
    const brand = /vodafone/i.test(text) || /vodafone/i.test(server) ? 'Vodafone' : null;
    const hit = SIGNATURES.find((s) => s.re.test(`${text} ${server}`));
    return {
        url,
        status: res.status,
        server,
        title: title.trim(),
        brand,
        vendor: hit ? hit.label : null,
        vendorId: hit ? hit.id : null,
        model: modelFromTitle(title),
        snippet: text.slice(0, 300),
        isLoginPage: /password|login|sign in|تسجيل/i.test(text),
    };
}

async function detectRouter(host) {
    const base = String(host || '').replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    const attempts = [`http://${base}/`, `https://${base}/`];
    const results = [];
    for (const url of attempts) {
        const info = await probeUrl(url);
        if (info) results.push(info);
    }
    if (!results.length) return { reachable: false, host: base, attempts: attempts.length };
    const best = results.find((r) => r.vendorId) || results[0];
    return {
        reachable: true,
        host: base,
        scheme: best.url.startsWith('https') ? 'https' : 'http',
        baseUrl: best.url,
        brand: best.brand,
        vendor: best.vendor,
        vendorId: best.vendorId,
        model: best.model,
        title: best.title,
        server: best.server,
        isLoginPage: best.isLoginPage,
        probes: results.map((r) => ({ url: r.url, status: r.status, title: r.title, vendor: r.vendor })),
    };
}

module.exports = { detectRouter };
