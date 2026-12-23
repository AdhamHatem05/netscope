const { app, safeStorage } = require('electron');
const fs = require('fs');
const path = require('path');

function file() {
    return path.join(app.getPath('userData'), 'kashif-settings.json');
}

function read() {
    try {
        return JSON.parse(fs.readFileSync(file(), 'utf8'));
    } catch {
        return {};
    }
}

function write(data) {
    const p = file();
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, JSON.stringify(data, null, 2), { mode: 0o600 });
}

function encryptSecret(plain) {
    if (!plain) return null;
    if (safeStorage && safeStorage.isEncryptionAvailable()) {
        return { enc: 'os', value: safeStorage.encryptString(String(plain)).toString('base64') };
    }
    // Last resort on a machine without an OS keystore: stored as-is, and the UI says so.
    return { enc: 'plain', value: Buffer.from(String(plain), 'utf8').toString('base64') };
}

function decryptSecret(box) {
    if (!box || !box.value) return '';
    try {
        if (box.enc === 'os' && safeStorage && safeStorage.isEncryptionAvailable()) {
            return safeStorage.decryptString(Buffer.from(box.value, 'base64'));
        }
        return Buffer.from(box.value, 'base64').toString('utf8');
    } catch {
        return '';
    }
}

function publicSettings() {
    const data = read();
    const r = data.router || null;
    return {
        router: r
            ? {
                  host: r.host || '',
                  username: r.username || '',
                  vendor: r.vendor || '',
                  model: r.model || '',
                  hasPassword: Boolean(r.password && r.password.value),
                  secretStorage: r.password ? r.password.enc : null,
              }
            : null,
    };
}

function saveRouter(cfg) {
    const data = read();
    const prev = data.router || {};
    data.router = {
        host: String(cfg.host || prev.host || '').trim(),
        username: String(cfg.username || '').trim(),
        vendor: cfg.vendor || prev.vendor || '',
        model: cfg.model || prev.model || '',
        password: cfg.password ? encryptSecret(cfg.password) : prev.password || null,
        savedAt: new Date().toISOString(),
    };
    write(data);
    return publicSettings();
}

function forgetRouter() {
    const data = read();
    delete data.router;
    write(data);
    return publicSettings();
}

function routerCredentials() {
    const data = read();
    const r = data.router;
    if (!r) return null;
    return {
        host: r.host,
        username: r.username,
        password: decryptSecret(r.password),
        vendor: r.vendor,
        model: r.model,
        secretStorage: r.password ? r.password.enc : null,
    };
}

module.exports = { publicSettings, saveRouter, forgetRouter, routerCredentials };
