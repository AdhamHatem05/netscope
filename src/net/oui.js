const fs = require('fs');
const path = require('path');

let table = null;
let loadedFrom = null;

function candidates() {
    return [
        path.join(__dirname, '..', '..', 'data', 'oui.csv'),
        path.join(process.resourcesPath || '', 'app', 'data', 'oui.csv'),
    ].filter(Boolean);
}

function load() {
    if (table) return table;
    table = new Map();
    for (const file of candidates()) {
        try {
            const csv = fs.readFileSync(file, 'utf8');
            const lines = csv.split(/\r?\n/);
            for (let i = 1; i < lines.length; i += 1) {
                const line = lines[i];
                if (!line) continue;
                const parts = line.split(',');
                if (parts.length < 3) continue;
                const assignment = parts[1].replace(/"/g, '').trim().toUpperCase();
                const org = parts.slice(2).join(',').replace(/"/g, '').trim();
                if (assignment.length >= 6 && org) table.set(assignment.slice(0, 6), org);
            }
            loadedFrom = file;
            break;
        } catch {
            /* try the next location */
        }
    }
    return table;
}

function normalize(mac) {
    if (!mac) return '';
    return String(mac).toLowerCase().replace(/[^0-9a-f]/g, '').slice(0, 12).toUpperCase();
}

function lookup(mac) {
    const hex = normalize(mac);
    if (hex.length < 6) return { vendor: null, source: null };
    const t = load();
    const org = t.get(hex.slice(0, 6));
    if (org) return { vendor: org, source: 'mac-oui' };
    // Locally administered addresses (second nibble 2, 6, A, E) are randomised by the device.
    const second = parseInt(hex[1], 16);
    if ((second & 0x2) !== 0) return { vendor: 'Randomised address', source: 'mac-local-bit' };
    return { vendor: null, source: null };
}

module.exports = { lookup, normalize, count: () => load().size, loadedFrom: () => loadedFrom };
