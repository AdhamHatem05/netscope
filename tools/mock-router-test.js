// Stands up a fake router admin page and runs NetScope's detection + sign-in against it.
// This proves the plumbing; it says nothing about a real Vodafone box.
const http = require('http');
const { detectRouter } = require('../src/net/router/detect');
const { ADAPTERS } = require('../src/net/router/adapters');
const { Jar } = require('../src/net/router/http');

const PAGE = `<!doctype html><html><head><title>HG8245H</title></head><body>
<form action="login.cgi" method="post"><input name="UserName"><input name="PassWord" type="password"><input name="x.X_HW_Token" type="hidden" value="tok123"></form>
<div>MAC Filter</div></body></html>`;

(async () => {
    const server = http.createServer((req, res) => {
        if (req.url.includes('GetRandCount')) {
            res.writeHead(200, { 'Content-Type': 'text/plain', Server: 'HW_WEB' });
            res.end('randTokenABC123');
            return;
        }
        if (req.url.includes('login.cgi')) {
            let body = '';
            req.on('data', (c) => (body += c));
            req.on('end', () => {
                res.writeHead(200, { 'Content-Type': 'text/html' });
                res.end(`<html><body>${/PassWord=[^&]+/.test(body) ? 'login failed' : 'no credentials'}</body></html>`);
            });
            return;
        }
        res.writeHead(200, { 'Content-Type': 'text/html', Server: 'HW_WEB' });
        res.end(PAGE);
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    const host = `127.0.0.1:${port}`;

    const detected = await detectRouter(host);
    console.log('detected:', JSON.stringify({ reachable: detected.reachable, vendor: detected.vendor, model: detected.model, title: detected.title }, null, 0));

    const adapter = detected.vendorId ? ADAPTERS[detected.vendorId] : null;
    if (!adapter) {
        console.log('no adapter matched');
        server.close();
        return;
    }
    const ctx = { baseUrl: detected.baseUrl, jar: new Jar(), adapter, stok: null };
    const login = await adapter.login(ctx, { username: 'admin', password: 'wrong-on-purpose' });
    console.log('login attempt:', JSON.stringify(login));

    const pages = [];
    for (const raw of adapter.pages) {
        const url = new URL(raw, detected.baseUrl).toString();
        const res = await require('../src/net/router/http').request(url, { jar: ctx.jar });
        pages.push({ url, status: res.status, hasMac: /mac/i.test(res.body || '') });
    }
    console.log('filter page probe:', JSON.stringify(pages));
    server.close();
})();
