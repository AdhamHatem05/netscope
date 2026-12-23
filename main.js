const { app, BrowserWindow, ipcMain, shell } = require('electron');
const path = require('path');
const { scanNetwork } = require('./src/net/scan');
const router = require('./src/net/router');
const store = require('./src/store');

let win = null;

function createWindow() {
    win = new BrowserWindow({
        width: 1280,
        height: 840,
        minWidth: 1020,
        minHeight: 660,
        backgroundColor: '#0b0f15',
        title: 'NetScope',
        icon: path.join(__dirname, 'build', 'icon.png'),
        show: false,
        webPreferences: {
            preload: path.join(__dirname, 'preload.js'),
            contextIsolation: true,
            nodeIntegration: false,
        },
    });
    win.setMenuBarVisibility(false);
    win.once('ready-to-show', () => win.show());
    win.loadFile(path.join(__dirname, 'src', 'index.html'));
}

app.whenReady().then(() => {
    createWindow();
    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
});

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
});

ipcMain.handle('app:info', () => ({
    version: app.getVersion(),
    platform: process.platform,
    arch: process.arch,
    electron: process.versions.electron,
}));

ipcMain.handle('scan:start', async () => {
    try {
        const data = await scanNetwork((progress) => {
            if (win && !win.isDestroyed()) win.webContents.send('scan:progress', progress);
        });
        return { ok: true, data };
    } catch (err) {
        return { ok: false, error: String((err && err.message) || err) };
    }
});

ipcMain.handle('router:status', async () => router.status());
ipcMain.handle('router:connect', async (_e, creds) => router.connect(creds));
ipcMain.handle('router:block', async (_e, mac) => router.block(mac));
ipcMain.handle('router:unblock', async (_e, mac) => router.unblock(mac));
ipcMain.handle('router:clients', async () => router.clients());
ipcMain.handle('router:forget', async () => store.forgetRouter());
ipcMain.handle('settings:get', async () => store.publicSettings());
ipcMain.handle('settings:saveRouter', async (_e, cfg) => store.saveRouter(cfg));
ipcMain.handle('shell:open', async (_e, url) => {
    if (/^https?:\/\//i.test(String(url))) await shell.openExternal(url);
    return true;
});
