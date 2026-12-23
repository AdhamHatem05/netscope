const os = require('os');
const dns = require('dns').promises;
const { exec } = require('child_process');
const { readArpTable, pingSweep } = require('./arp');
const { lookup } = require('./oui');
const mdns = require('./mdns');
const ssdp = require('./ssdp');
const { classify } = require('./classify');

function run(cmd, timeout = 6000) {
    return new Promise((resolve) => exec(cmd, { timeout, windowsHide: true }, (err, stdout) => resolve(String(stdout || ''))));
}

function ipToInt(ip) {
    return ip.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0;
}

function intToIp(int) {
    return [24, 16, 8, 0].map((shift) => (int >>> shift) & 255).join('.');
}

function pickInterface() {
    const ifaces = os.networkInterfaces();
    const candidates = [];
    for (const [name, addrs] of Object.entries(ifaces)) {
        for (const a of addrs || []) {
            if (a.family !== 'IPv4' || a.internal) continue;
            candidates.push({ name, address: a.address, netmask: a.netmask, cidr: a.cidr });
        }
    }
    if (!candidates.length) return null;
    // Prefer a private range, then the first one.
    const priv = candidates.find((c) => /^10\./.test(c.address) || /^192\.168\./.test(c.address) || /^172\.(1[6-9]|2\d|3[01])\./.test(c.address));
    return priv || candidates[0];
}

async function defaultGateway() {
    if (process.platform === 'win32') {
        const out = await run('route print -4');
        for (const line of out.split(/\r?\n/)) {
            const m = line.match(/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})/);
            if (m && m[1] !== '0.0.0.0') return { gateway: m[1], localIp: m[2] };
        }
        return null;
    }
    const out = await run('ip route show default');
    const m = out.match(/default via (\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+(\S+)/);
    if (!m) return null;
    const addr = await run(`ip -4 addr show dev ${m[2]}`);
    const a = addr.match(/inet\s+(\d{1,3}(?:\.\d{1,3}){3})/);
    return { gateway: m[1], iface: m[2], localIp: a ? a[1] : null };
}

function hostsIn(cidrAddress, netmask) {
    const maskInt = ipToInt(netmask);
    const prefix = maskInt.toString(2).replace(/0/g, '').length;
    const net = (ipToInt(cidrAddress) & maskInt) >>> 0;
    const broadcast = (net | (~maskInt >>> 0)) >>> 0;
    let first = net + 1;
    let last = broadcast - 1;
    if (prefix < 24) {
        // A /16 is 65k pings: stay on the local /24 and say so.
        const local = ipToInt(cidrAddress);
        first = (local & ipToInt('255.255.255.0')) + 1;
        last = (local | ipToInt('0.0.0.255')) - 1;
    }
    const hosts = [];
    for (let i = first; i <= last && hosts.length < 512; i += 1) hosts.push(intToIp(i));
    return { hosts, prefix, narrowed: prefix < 24 };
}

async function reverseName(ip) {
    try {
        const names = await Promise.race([
            dns.reverse(ip),
            new Promise((resolve) => setTimeout(() => resolve([]), 900)),
        ]);
        return names && names.length ? String(names[0]).replace(/\.$/, '') : null;
    } catch {
        return null;
    }
}

async function scanNetwork(onProgress = () => {}) {
    const startedAt = new Date();
    const warnings = [];
    const iface = pickInterface();
    if (!iface) throw new Error('No network connection found. Connect to wifi and try again.');

    const route = await defaultGateway();
    const gateway = route && route.gateway ? route.gateway : null;
    const localIp = iface.address;
    const { hosts, prefix, narrowed } = hostsIn(iface.address, iface.netmask);
    if (narrowed) warnings.push(`This network is larger than a /24, so only ${hosts[0]} to ${hosts[hosts.length - 1]} was scanned.`);

    onProgress({ phase: 'sweep', done: 0, total: hosts.length, message: `Pinging ${hosts.length} addresses` });
    let done = 0;
    const tick = setInterval(() => onProgress({ phase: 'sweep', done, total: hosts.length }), 400);
    await pingSweep(hosts, {
        concurrency: 64,
        timeoutMs: 900,
    });
    done = hosts.length;
    clearInterval(tick);
    onProgress({ phase: 'sweep', done, total: hosts.length });

    onProgress({ phase: 'discovery', message: 'Reading the address table, mDNS and SSDP' });
    const [arp, mdnsResult, ssdpResult] = await Promise.all([
        readArpTable(),
        mdns.browse(4000).catch((err) => ({ devices: new Map(), error: String(err) })),
        ssdp.search(3500).catch((err) => ({ devices: new Map(), error: String(err) })),
    ]);
    if (mdnsResult.error) warnings.push(`mDNS browse problem: ${mdnsResult.error}`);
    if (ssdpResult.error) warnings.push(`SSDP search problem: ${ssdpResult.error}`);
    const ssdpInfo = await ssdp.describe(ssdpResult.devices || new Map()).catch(() => new Map());

    const localMacs = new Set();
    for (const addrs of Object.values(os.networkInterfaces())) {
        for (const a of addrs || []) if (a.mac && a.mac !== '00:00:00:00:00:00') localMacs.add(a.mac.toLowerCase());
    }

    onProgress({ phase: 'names', message: 'Looking up device names' });
    const localNet = ipToInt(localIp) & ipToInt(iface.netmask);
    const broadcast = (localNet | (~ipToInt(iface.netmask) >>> 0)) >>> 0;
    const onLocalSubnet = (ip) => {
        const v = ipToInt(ip);
        return v > localNet && v < broadcast;
    };
    const ips = new Set([...arp.keys()].filter(onLocalSubnet));
    if (gateway) ips.add(gateway);
    ips.add(localIp);

    const devices = [];
    for (const ip of ips) {
        const row = arp.get(ip) || { ip, mac: null };
        const m = mdnsResult.devices.get(ip) || null;
        const s = ssdpInfo.get(ip) || null;
        const vendorInfo = row.mac ? lookup(row.mac) : { vendor: null, source: null };

        let hostname = null;
        let hostnameSource = null;
        if (s && s.description && s.description.friendlyName) {
            hostname = s.description.friendlyName;
            hostnameSource = 'ssdp';
        }
        if (!hostname && m && m.instances && m.instances.size) {
            hostname = Array.from(m.instances)[0];
            hostnameSource = 'mdns';
        }
        if (!hostname) {
            const rev = await reverseName(ip);
            if (rev) {
                hostname = rev;
                hostnameSource = 'reverse-dns';
            }
        }

        let model = null;
        let modelSource = null;
        if (s && s.description && (s.description.modelName || s.description.modelNumber)) {
            model = [s.description.modelName, s.description.modelNumber].filter(Boolean).join(' ');
            modelSource = 'ssdp';
        }
        if (!model && m && m.model) {
            model = m.model;
            modelSource = m.modelSource || 'mdns';
        }

        const device = {
            ip,
            mac: row.mac || null,
            vendor: vendorInfo.vendor,
            vendorSource: vendorInfo.source,
            hostname,
            hostnameSource,
            model,
            modelSource,
            isSelf: ip === localIp || (row.mac ? localMacs.has(row.mac) : false),
            isRouter: Boolean(gateway && ip === gateway),
            mdns: m ? { services: Array.from(m.services), instances: Array.from(m.instances) } : null,
            ssdp: s ? { st: s.st, server: s.server, description: s.description } : null,
        };
        const reasons = [];
        if (!device.mac) {
            reasons.push('no MAC address came back for this address, so the maker cannot be looked up');
        } else if (device.vendorSource === 'mac-local-bit') {
            reasons.push('this device uses a randomised MAC, so the hardware address does not name the maker');
        } else if (!device.vendor || device.vendor === 'Unknown') {
            reasons.push('the MAC prefix is not in the bundled vendor list');
        }
        if (!device.hostname) reasons.push('no name came back: reverse DNS returned nothing and the device did not answer mDNS or SSDP');
        if (!device.model) reasons.push('the device did not advertise a model over mDNS or SSDP');
        device.reasons = reasons;
        device.discovery = {
            reverseDns: hostnameSource === 'reverse-dns',
            mdns: Boolean(m && m.instances && m.instances.size),
            ssdp: Boolean(s),
        };
        const verdict = classify(device);
        device.type = verdict.type;
        device.typeConfidence = verdict.confidence;
        device.typeEvidence = verdict.evidence;
        devices.push(device);
    }

    devices.sort((a, b) => ipToInt(a.ip) - ipToInt(b.ip));

    return {
        startedAt: startedAt.toISOString(),
        finishedAt: new Date().toISOString(),
        durationMs: Date.now() - startedAt.getTime(),
        network: {
            interfaceName: iface.name,
            localIp,
            prefix,
            subnet: `${iface.address}/${prefix}`,
            gateway,
            hostsScanned: hosts.length,
        },
        devices,
        warnings,
    };
}

module.exports = { scanNetwork };
