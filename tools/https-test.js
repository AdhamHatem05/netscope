const fs = require('fs');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { Jar, request, allowInsecureHost } = require('../src/net/router/http');
const { detectRouter } = require('../src/net/router/detect');
const huawei = require('../src/net/router/huawei');

const cert = fs.readFileSync('/tmp/cert.pem');
const key = fs.readFileSync('/tmp/key.pem');
const CSRF_PARAM = 'p1';
const CSRF_TOKEN = 't1';
const USER = 'vodafone';
const PASS = 'savedpass';
const sha = (t) => crypto.createHash('sha256').update(String(t), 'utf8').digest('hex');
const wrap = (o) => `while(1); /*${JSON.stringify(o)}*/`;

function app() {
    const state = { entries: [{ MacAddress: 'aa:bb:cc:dd:ee:ff', DeviceName: 'Existing', Enable: '1' }] };
    return https.createServer({ cert, key }, (req, res) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
            const send = (t, type = 'application/javascript') => { res.writeHead(200, { 'Content-Type': type }); res.end(t); };
            if (req.url === '/') return send(`<html><head><title>Home Gateway</title><meta name="csrf_param" content="${CSRF_PARAM}"><meta name="csrf_token" content="${CSRF_TOKEN}"></head></html>`, 'text/html');
            if (req.url === '/api/system/deviceinfo') return send(wrap({ DeviceName: 'DG8045', ManufacturerOUI: '00E0FC' }));
            if (req.url === '/api/system/user_login') {
                const inner = Buffer.from(sha(PASS), 'ascii').toString('base64');
                const expected = sha(`${USER}${inner}${CSRF_PARAM}${CSRF_TOKEN}`);
                let p = null; try { p = JSON.parse(body); } catch (e) { p = null; }
                if (p && p.data && p.data.UserName === USER && p.data.Password === expected) return send(wrap({ error: 0 }));
                return send(wrap({ error: 2001, message: 'Login failed: incorrect user name or password' }));
            }
            if (req.url.split('?')[0] === '/api/ntwk/macfilter.json') {
                if (req.method === 'POST') {
                    let p = null; try { p = JSON.parse(body); } catch (e) { p = null; }
                    if (p && p.data) { state.entries = p.data.MacFilterList; return send(wrap({ error: 0 })); }
                }
                return send(wrap({ error: 0, data: { MacFilterList: state.entries } }));
            }
            res.writeHead(404); res.end('no');
        });
    });
}

(async () => {
    const httpsServer = app();
    await new Promise((r) => httpsServer.listen(0, '127.0.0.1', r));
    const httpsPort = httpsServer.address().port;
    const redirect = http.createServer((req, res) => {
        res.writeHead(302, { Location: `https://127.0.0.1:${httpsPort}${req.url}` });
        res.end();
    });
    await new Promise((r) => redirect.listen(0, '127.0.0.1', r));
    const httpPort = redirect.address().port;
    const other = https.createServer({ cert, key }, (req, res) => { res.writeHead(200); res.end('reachable'); });
    await new Promise((r) => other.listen(0, 'localhost', r));
    const otherPort = other.address().port;

    const detected = await detectRouter(`127.0.0.1:${httpPort}`);
    const ctx = { baseUrl: detected.baseUrl, jar: new Jar(), adapter: huawei };
    const login = await huawei.login(ctx, { username: USER, password: PASS });
    const filter = await huawei.readFilter(ctx);
    const block = await huawei.applyBlock(ctx, 'aa:bb:cc:dd:ee:01', 'Phone', true, filter);
    const after = await huawei.readFilter(ctx);
    const otherHost = await request(`https://localhost:${otherPort}/`);

    console.log(JSON.stringify({
        detection: { baseUrl: detected.baseUrl, vendorId: detected.vendorId, model: detected.model, apiFamily: detected.apiFamily },
        login: { ok: login.ok, variant: login.variant },
        block: { ok: block.ok, present: Boolean(after && after.macs.includes('aa:bb:cc:dd:ee:01')) },
        otherHostRefused: { ok: otherHost.ok, code: otherHost.code || '', error: (otherHost.error || '').slice(0, 80) },
    }, null, 1));
    httpsServer.close(); redirect.close(); other.close();
})();
