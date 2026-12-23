// Exercises the DG8045 / Home Gateway JSON path: detection, csrf sign-in,
// MAC filter read, block, unblock, against a mock that follows the documented
// request shapes.
const http = require('http');
const crypto = require('crypto');
const { Jar } = require('../src/net/router/http');
const { detectRouter } = require('../src/net/router/detect');
const huawei = require('../src/net/router/huawei');

const CSRF_PARAM = 'csrfparam123';
const CSRF_TOKEN = 'csrftoken456';
const USER = 'admin';
const PASS = 'serial1234';

const sha = (t) => crypto.createHash('sha256').update(String(t), 'utf8').digest('hex');
const wrap = (obj) => `while(1); /*${JSON.stringify(obj)}*/`;

function start(mode = 'digest') {
    const state = { mode, entries: [{ MacAddress: 'aa:bb:cc:dd:ee:ff', DeviceName: 'Existing', Enable: '1' }], loggedIn: false, logins: [], posts: [] };
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
            const send = (code, text, type = 'application/javascript', cookie) => {
                res.writeHead(code, { 'Content-Type': type, ...(cookie ? { 'Set-Cookie': cookie } : {}) });
                res.end(text);
            };
            const authed = /SessionID=abc/.test(req.headers.cookie || '');
            if (req.url === '/') {
                return send(200, `<html><head><title>Home Gateway</title>
<meta name="csrf_param" content="${CSRF_PARAM}"><meta name="csrf_token" content="${CSRF_TOKEN}">
</head><body><script src="/html/js/user_login.js"></script></body></html>`, 'text/html', 'SessionID=anon; path=/');
            }
            if (req.url === '/api/system/deviceinfo') {
                return send(200, wrap({ DeviceName: 'DG8045', SerialNumber: '21530369847SK9252081', ManufacturerOUI: '00E0FC', HardwareVersion: 'VER.A' }));
            }
            if (req.url === '/api/system/user_login') {
                let payload = null;
                try { payload = JSON.parse(body); } catch { /* ignore */ }
                const inner = Buffer.from(sha(PASS), 'ascii').toString('base64');
                const expected = sha(`${USER}${inner}${CSRF_PARAM}${CSRF_TOKEN}`);
                const wanted = state.mode === 'plain' ? PASS : state.mode === 'reject' ? 'never-matches' : expected;
                const ok = payload && payload.data && payload.data.UserName === USER && payload.data.Password === wanted
                    && payload.csrf && payload.csrf.csrf_param === CSRF_PARAM && payload.csrf.csrf_token === CSRF_TOKEN;
                state.logins.push(ok ? 'ok' : 'rejected');
                if (ok) {
                    state.loggedIn = true;
                    return send(200, wrap({ error: 0 }), 'application/javascript', 'SessionID=abc; path=/');
                }
                return send(200, wrap({ error: 2001, message: state.mode === 'reject' ? 'Login failed: incorrect user name or password' : 'bad request' }));
            }
            if (req.url.split('?')[0] === '/api/ntwk/lan_host.json') {
                if (!authed) return send(200, wrap({ error: 3 }));
                return send(200, wrap({ error: 0, data: { LanHostList: [
                    { HostName: 'Adhams-iPhone', IPAddress: '192.168.1.7', MACAddress: 'aa:bb:cc:dd:ee:07' },
                    { HostName: 'Smart-TV', IPAddress: '192.168.1.9', MACAddress: 'aa:bb:cc:dd:ee:09' },
                ] } }));
            }
            if (req.url.split('?')[0] === '/api/ntwk/macfilter.json') {
                if (!authed) return send(200, wrap({ error: 3 }));
                if (req.method === 'POST') {
                    let payload = null;
                    try { payload = JSON.parse(body); } catch { /* ignore */ }
                    if (payload && payload.data && Array.isArray(payload.data.MacFilterList)) {
                        state.entries = payload.data.MacFilterList;
                        state.posts.push({ count: state.entries.length });
                        return send(200, wrap({ error: 0 }));
                    }
                    return send(200, wrap({ error: 2001, message: state.mode === 'reject' ? 'Login failed: incorrect user name or password' : 'bad request' }));
                }
                return send(200, wrap({ error: 0, data: { MacFilterList: state.entries } }));
            }
            send(404, 'nope', 'text/plain');
        });
    });
    return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, state })));
}

async function scenario(mode) {
    const { server, state } = await start(mode);
    const port = server.address().port;
    const host = `127.0.0.1:${port}`;
    const detected = await detectRouter(host);
    const ctx = { baseUrl: `http://${host}/`, jar: new Jar(), adapter: huawei };
    const login = await huawei.login(ctx, { username: USER, password: PASS });
    const filter = await huawei.readFilter(ctx);
    const block = await huawei.applyBlock(ctx, 'aa:bb:cc:dd:ee:01', 'Phone', true, filter);
    const afterBlock = await huawei.readFilter(ctx);
    const unblock = await huawei.applyBlock(ctx, 'aa:bb:cc:dd:ee:01', 'Phone', false, afterBlock);
    const afterUnblock = await huawei.readFilter(ctx);
    const clients = await huawei.listClients(ctx);
    const out = {
        mode,
        clients,
        detection: { vendorId: detected.vendorId, vendor: detected.vendor, model: detected.model, apiFamily: detected.apiFamily, title: detected.title },
        login: { ok: login.ok, variant: login.variant, attempts: (login.attempts || []).map((a) => `${a.id}:${a.status}:${(a.body || '').slice(0, 60)}`) },
        filter: filter ? { family: filter.family, macs: filter.macs } : null,
        block: { ok: block.ok },
        presentAfterBlock: Boolean(afterBlock && afterBlock.macs.includes('aa:bb:cc:dd:ee:01')),
        unblock: { ok: unblock.ok },
        presentAfterUnblock: Boolean(afterUnblock && afterUnblock.macs.includes('aa:bb:cc:dd:ee:01')),
        logins: state.logins,
    };
    server.close();
    return out;
}

(async () => {
    const results = [];
    for (const mode of ['digest', 'plain', 'reject']) results.push(await scenario(mode));
    console.log(JSON.stringify(results, null, 1));
})();
