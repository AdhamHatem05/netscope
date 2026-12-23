const dgram = require('dgram');
const http = require('http');
const os = require('os');

const SEARCH_TARGETS = ['ssdp:all'];

function search(durationMs = 3500) {
    return new Promise((resolve) => {
        const responses = new Map();
        let socket;
        try {
            socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
        } catch (err) {
            resolve({ devices: new Map(), error: String((err && err.message) || err) });
            return;
        }
        socket.on('message', (msg, rinfo) => {
            const text = msg.toString('utf8');
            if (!/^HTTP\/1\.1 200/i.test(text)) return;
            const headers = {};
            for (const line of text.split(/\r?\n/).slice(1)) {
                const i = line.indexOf(':');
                if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
            }
            const prev = responses.get(rinfo.address) || { headers: {}, st: new Set() };
            prev.headers = { ...prev.headers, ...headers };
            if (headers.st) prev.st.add(headers.st);
            responses.set(rinfo.address, prev);
        });
        socket.on('error', () => {});
        socket.bind(() => {
            try {
                socket.setBroadcast(true);
            } catch {
                /* not fatal */
            }
            for (const st of SEARCH_TARGETS) {
                const msg = Buffer.from(
                    ['M-SEARCH * HTTP/1.1', 'HOST: 239.255.255.250:1900', 'MAN: "ssdp:discover"', 'MX: 2', `ST: ${st}`, '', ''].join('\r\n')
                );
                try {
                    socket.send(msg, 0, msg.length, 1900, '239.255.255.250');
                } catch {
                    /* keep going */
                }
            }
        });
        setTimeout(() => {
            try {
                socket.close();
            } catch {
                /* already closed */
            }
            resolve({ devices: responses, error: null });
        }, durationMs);
    });
}

function fetchDescription(url, timeoutMs = 1800) {
    return new Promise((resolve) => {
        let done = false;
        const finish = (value) => {
            if (done) return;
            done = true;
            resolve(value);
        };
        try {
            const req = http.get(url, { timeout: timeoutMs, headers: { 'User-Agent': 'Kashif/1.0 UPnP/1.1' } }, (res) => {
                if (res.statusCode !== 200) {
                    res.resume();
                    finish(null);
                    return;
                }
                let body = '';
                res.setEncoding('utf8');
                res.on('data', (c) => {
                    body += c;
                    if (body.length > 64 * 1024) {
                        res.destroy();
                        finish(body);
                    }
                });
                res.on('end', () => finish(body));
            });
            req.on('timeout', () => {
                req.destroy();
                finish(null);
            });
            req.on('error', () => finish(null));
        } catch {
            finish(null);
        }
    });
}

function tag(xml, name) {
    const m = xml.match(new RegExp(`<${name}>([\\s\\S]*?)</${name}>`, 'i'));
    return m ? m[1].trim() : null;
}

async function describe(devices) {
    const out = new Map();
    const entries = Array.from(devices.entries()).slice(0, 32);
    await Promise.all(
        entries.map(async ([ip, info]) => {
            const entry = { st: Array.from(info.st), server: info.headers.server || null, description: null };
            const location = info.headers.location;
            if (location && /^https?:\/\//i.test(location)) {
                const xml = await fetchDescription(location);
                if (xml) {
                    entry.description = {
                        friendlyName: tag(xml, 'friendlyName'),
                        manufacturer: tag(xml, 'manufacturer'),
                        modelName: tag(xml, 'modelName'),
                        modelNumber: tag(xml, 'modelNumber'),
                        deviceType: tag(xml, 'deviceType'),
                        url: location,
                    };
                }
            }
            out.set(ip, entry);
        })
    );
    return out;
}

function localAddresses() {
    const list = [];
    for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
        for (const a of addrs || []) if (a.family === 'IPv4') list.push({ name, address: a.address });
    }
    return list;
}

module.exports = { search, describe, localAddresses };
