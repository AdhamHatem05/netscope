const mdns = require('multicast-dns');

const SERVICES = [
    '_services._dns-sd._udp.local',
    '_device-info._tcp.local',
    '_airplay._tcp.local',
    '_raop._tcp.local',
    '_googlecast._tcp.local',
    '_ipp._tcp.local',
    '_ipps._tcp.local',
    '_printer._tcp.local',
    '_workstation._tcp.local',
    '_smb._tcp.local',
    '_http._tcp.local',
    '_hap._tcp.local',
    '_companion-link._tcp.local',
    '_androidtvremote2._tcp.local',
    '_amzn-wplay._tcp.local',
    '_spotify-connect._tcp.local',
    '_rfb._tcp.local',
    '_ssh._tcp.local',
];

function txtToObject(data) {
    const out = {};
    if (!Array.isArray(data)) return out;
    for (const chunk of data) {
        const s = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
        const i = s.indexOf('=');
        if (i > 0) out[s.slice(0, i).toLowerCase()] = s.slice(i + 1);
        else if (s) out[s.toLowerCase()] = '';
    }
    return out;
}

function browse(durationMs = 4000) {
    return new Promise((resolve) => {
        const found = { a: new Map(), ptr: new Map(), srv: new Map(), txt: new Map(), services: new Set() };
        let browser;
        try {
            browser = mdns({ ttl: 255 });
        } catch (err) {
            resolve({ devices: new Map(), error: String((err && err.message) || err) });
            return;
        }

        const ingest = (rec) => {
            if (!rec || !rec.name) return;
            const name = String(rec.name).toLowerCase();
            if (rec.type === 'A' && typeof rec.data === 'string') {
                found.a.set(name, rec.data);
            } else if (rec.type === 'PTR' && typeof rec.data === 'string') {
                const service = name;
                const instance = rec.data.toLowerCase();
                if (!found.ptr.has(service)) found.ptr.set(service, new Set());
                found.ptr.get(service).add(instance);
                found.services.add(service);
            } else if (rec.type === 'SRV' && rec.data) {
                found.srv.set(name, { target: String(rec.data.target || '').toLowerCase(), port: rec.data.port });
            } else if (rec.type === 'TXT') {
                found.txt.set(name, txtToObject(rec.data));
            }
        };

        browser.on('response', (res) => {
            for (const rec of res.answers || []) ingest(rec);
            for (const rec of res.additionals || []) ingest(rec);
            for (const rec of res.authorities || []) ingest(rec);
        });
        browser.on('error', () => {});

        for (const service of SERVICES) {
            try {
                browser.query({ questions: [{ name: service, type: 'PTR' }] });
            } catch {
                /* a single failed query must not stop the browse */
            }
        }

        setTimeout(() => {
            const devices = new Map();
            for (const [service, instances] of found.ptr.entries()) {
                for (const instance of instances) {
                    const srv = found.srv.get(instance);
                    const txt = found.txt.get(instance) || {};
                    const ip = srv ? found.a.get(srv.target) : null;
                    if (!ip) continue;
                    if (!devices.has(ip)) devices.set(ip, { services: new Set(), instances: new Set(), txt: {}, model: null, modelSource: null });
                    const entry = devices.get(ip);
                    entry.services.add(service.replace(/^_/, '').replace(/\._(tcp|udp)\.local$/, ''));
                    entry.instances.add(instance.replace(/\._(tcp|udp)\.local$/, ''));
                    Object.assign(entry.txt, txt);
                    const model = txt.model || txt.md || txt.mo || txt.ty || txt.usb_mfg || null;
                    if (model && !entry.model) {
                        entry.model = String(model);
                        entry.modelSource = `mdns:${service}`;
                    }
                }
            }
            try {
                browser.destroy();
            } catch {
                /* already gone */
            }
            resolve({ devices, error: null });
        }, durationMs);
    });
}

module.exports = { browse, SERVICES };
