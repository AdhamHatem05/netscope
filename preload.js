const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('kashif', {
    info: () => ipcRenderer.invoke('app:info'),
    scan: () => ipcRenderer.invoke('scan:start'),
    onProgress: (cb) => {
        const handler = (_e, payload) => cb(payload);
        ipcRenderer.on('scan:progress', handler);
        return () => ipcRenderer.removeListener('scan:progress', handler);
    },
    routerStatus: () => ipcRenderer.invoke('router:status'),
    routerConnect: (creds) => ipcRenderer.invoke('router:connect', creds),
    routerBlock: (mac) => ipcRenderer.invoke('router:block', mac),
    routerUnblock: (mac) => ipcRenderer.invoke('router:unblock', mac),
    routerClients: () => ipcRenderer.invoke('router:clients'),
    routerForget: () => ipcRenderer.invoke('router:forget'),
    settings: () => ipcRenderer.invoke('settings:get'),
    saveRouter: (cfg) => ipcRenderer.invoke('settings:saveRouter', cfg),
    openExternal: (url) => ipcRenderer.invoke('shell:open', url),
});
