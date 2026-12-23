// Exercises the Huawei/Vodafone ONT adapter against mock firmware pages that
// reproduce the request sequence Huawei ONT web UIs use.
const http = require('http');
const crypto = require('crypto');
const { Jar } = require('../src/net/router/http');
const huawei = require('../src/net/router/huawei');

const TOKEN = 'A1B2C3D4';
const USER = 'admin';
const PASS = 'Vodafone#1234';

function page(opts) {
    const entries = opts.entries.map((e, i) => `stMacFilter('InternetGatewayDevice.X_HW_Security.MacFilter.${i + 1}', '${e.mac}', '${e.alias}');`).join('\n');
    return `<!DOCTYPE html><html><head><title>HG8245H</title></head><body>
<input type="hidden" name="x.X_HW_Token" value="${TOKEN}">
<script>
var enableFilter = '${opts.enabled ? 1 : 0}';
var Mode = '${opts.whitelist ? 1 : 0}';
${entries}
</script>
<h2>MAC Filter</h2>
</body></html>`;
}

function loginPage() {
    return `<!DOCTYPE html><html><head><title>HG8245H</title></head><body>
<form name="frm" action="/login.cgi" method="post">
<input type="text" name="UserName" id="txt_Username">
<input type="password" name="PassWord" id="txt_Password">
</form></body></html>`;
}

function startServer(state) {
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://x');
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
            const form = Object.fromEntries(new URLSearchParams(body));
            const authed = /sid=1/.test(req.headers.cookie || '');
            const send = (code, text, cookie) => {
                res.writeHead(code, { 'Content-Type': 'text/html', ...(cookie ? { 'Set-Cookie': cookie } : {}) });
                res.end(text);
            };
            if (url.pathname === '/') return send(200, loginPage());
            if (url.pathname === '/asp/GetRandCount.asp') return send(200, TOKEN);
            if (url.pathname === '/login.cgi') {
                const plain = Buffer.from(PASS, 'utf8').toString('base64');
                const hashed = crypto.createHash('sha256').update(PASS + TOKEN).digest('base64');
                const accepted = state.hashOnly ? form.PassWord === hashed : form.PassWord === plain;
                if (form.UserName === USER && accepted && form['x.X_HW_Token'] === TOKEN) {
                    state.logins.push('ok');
                    return send(200, page(state), 'sid=1; path=/');
                }
                state.logins.push('rejected');
                return send(200, loginPage());
            }
            if (url.pathname === '/html/bbsp/macfilter/macfilter.asp') {
                if (!authed) return send(200, loginPage());
                return send(200, page(state));
            }
            if (url.pathname === '/html/bbsp/macfilter/add.cgi') {
                if (!authed) return send(200, loginPage());
                if (!/RequestFile=html\/bbsp\/macfilter\/macfilter\.asp/.test(req.url)) return send(404, 'not found');
                if (form['x.X_HW_Token'] !== TOKEN) return send(403, 'bad token');
                state.entries.push({ mac: String(form['x.SourceMACAddress'] || '').toLowerCase(), alias: form['x.DeviceAlias'] || '' });
                state.writes.push({ op: 'add', mac: form['x.SourceMACAddress'] });
                return send(200, '');
            }
            if (url.pathname === '/html/bbsp/macfilter/del.cgi') {
                if (!authed) return send(200, loginPage());
                const key = Object.keys(form).find((k) => k.startsWith('InternetGatewayDevice'));
                const idx = key ? state.entries.findIndex((e, i) => `InternetGatewayDevice.X_HW_Security.MacFilter.${i + 1}` === key) : -1;
                if (idx >= 0) {
                    state.writes.push({ op: 'del', mac: state.entries[idx].mac });
                    state.entries.splice(idx, 1);
                }
                return send(200, '');
            }
            send(404, 'nope');
        });
    });
    return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

function makeState(extra = {}) {
    return {
        enabled: true,
        whitelist: false,
        hashOnly: false,
        entries: [{ mac: 'aa:bb:cc:dd:ee:ff', alias: 'Existing' }],
        logins: [],
        writes: [],
        ...extra,
    };
}

async function run(label, state, fn) {
    const server = await startServer(state);
    const port = server.address().port;
    const ctx = { baseUrl: `http://127.0.0.1:${port}/`, jar: new Jar(), adapter: huawei };
    const out = { label };
    try {
        out.result = await fn(ctx, state);
    } catch (err) {
        out.error = String(err && err.message ? err.message : err);
    } finally {
        server.close();
    }
    return out;
}

(async () => {
    const results = [];

    results.push(await run('login + block + unblock (base64 firmware)', makeState(), async (ctx, state) => {
        const login = await huawei.login(ctx, { username: USER, password: PASS });
        const filter = await huawei.readFilter(ctx);
        const block = await huawei.applyBlock(ctx, 'aa:bb:cc:dd:ee:01', 'Phone', true, filter);
        const afterBlock = await huawei.readFilter(ctx);
        const unblock = await huawei.applyBlock(ctx, 'aa:bb:cc:dd:ee:01', 'Phone', false, afterBlock);
        const afterUnblock = await huawei.readFilter(ctx);
        return {
            login: { ok: login.ok, variant: login.variant },
            filter: { enabled: filter && filter.enabled, mode: filter && filter.mode, macs: filter && filter.macs },
            block: { ok: block.ok },
            presentAfterBlock: afterBlock.macs.includes('aa:bb:cc:dd:ee:01'),
            unblock: { ok: unblock.ok },
            presentAfterUnblock: afterUnblock.macs.includes('aa:bb:cc:dd:ee:01'),
            writes: state.writes,
        };
    }));

    results.push(await run('wrong password', makeState(), async (ctx) => {
        const login = await huawei.login(ctx, { username: USER, password: 'nope' });
        return { ok: login.ok, detail: login.detail, attempts: login.attempts };
    }));

    results.push(await run('firmware that hashes the password', makeState({ hashOnly: true }), async (ctx) => {
        const login = await huawei.login(ctx, { username: USER, password: PASS });
        return { ok: login.ok, variant: login.variant, attempts: login.attempts };
    }));

    results.push(await run('MAC filtering switched off', makeState({ enabled: false }), async (ctx) => {
        const login = await huawei.login(ctx, { username: USER, password: PASS });
        const filter = await huawei.readFilter(ctx);
        const block = await huawei.applyBlock(ctx, 'aa:bb:cc:dd:ee:02', 'TV', true, filter);
        return { login: login.ok, enabled: filter.enabled, block: { ok: block.ok, error: block.error } };
    }));

    results.push(await run('whitelist mode', makeState({ whitelist: true }), async (ctx) => {
        const login = await huawei.login(ctx, { username: USER, password: PASS });
        const filter = await huawei.readFilter(ctx);
        const block = await huawei.applyBlock(ctx, 'aa:bb:cc:dd:ee:03', 'TV', true, filter);
        return { login: login.ok, mode: filter.mode, block: { ok: block.ok, error: block.error } };
    }));

    console.log(JSON.stringify(results, null, 1));
})();
