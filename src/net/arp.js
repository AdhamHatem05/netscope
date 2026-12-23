const { exec } = require('child_process');

function run(cmd, timeout = 8000) {
    return new Promise((resolve) => {
        exec(cmd, { timeout, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => resolve(String(stdout || '')));
    });
}

const MULTICAST_MAC = /^(ff:ff:ff:ff:ff:ff|01:00:5e|33:33)/i;

function cleanMac(raw) {
    if (!raw) return null;
    const mac = String(raw).trim().toLowerCase().replace(/-/g, ':');
    if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) return null;
    if (MULTICAST_MAC.test(mac)) return null;
    return mac;
}

async function readArpTable() {
    const map = new Map();
    if (process.platform === 'win32') {
        const out = await run('arp -a');
        for (const line of out.split(/\r?\n/)) {
            const m = line.match(/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)/);
            if (!m) continue;
            const mac = cleanMac(m[2]);
            if (!mac) continue;
            map.set(m[1], { ip: m[1], mac, state: m[3].toLowerCase() });
        }
        return map;
    }
    let out = await run('ip neigh show');
    if (!out.trim()) out = await run('arp -an');
    for (const line of out.split(/\r?\n/)) {
        const v4 = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+(\S+)(?:\s+lladdr\s+([0-9a-fA-F:]{17}))?/);
        if (v4) {
            const mac = cleanMac(v4[3]);
            const state = (line.match(/\s([A-Z]{2,})\s*$/) || [])[1] || '';
            if (mac) map.set(v4[1], { ip: v4[1], mac, state: state.toLowerCase(), iface: v4[2] });
            continue;
        }
        const v4b = line.match(/\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]{17})/);
        if (v4b) {
            const mac = cleanMac(v4b[2]);
            if (mac) map.set(v4b[1], { ip: v4b[1], mac, state: '' });
        }
    }
    return map;
}

async function pingSweep(ips, { concurrency = 64, timeoutMs = 900 } = {}) {
    const queue = ips.slice();
    const live = new Set();
    const workers = [];
    const win = process.platform === 'win32';
    const n = Math.min(concurrency, queue.length || 1);
    for (let i = 0; i < n; i += 1) {
        workers.push(
            (async () => {
                while (queue.length) {
                    const ip = queue.shift();
                    if (!ip) break;
                    const cmd = win ? `ping -n 1 -w ${timeoutMs} ${ip}` : `ping -c 1 -W 1 ${ip}`;
                    const out = await run(cmd, timeoutMs + 2000);
                    if (win ? /TTL=/i.test(out) : /\s1 (received|packets received)/i.test(out) || /bytes from/i.test(out)) live.add(ip);
                }
            })()
        );
    }
    await Promise.all(workers);
    return live;
}

async function readNeighbours() {
    if (process.platform === 'win32') return [];
    const out = await run('ip neigh show');
    return out
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
}

module.exports = { readArpTable, pingSweep, cleanMac, readNeighbours };
