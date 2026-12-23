// Runs the same scanner the app uses, outside Electron, for testing on any machine.
const { scanNetwork } = require('../src/net/scan');

(async () => {
    const started = Date.now();
    const result = await scanNetwork((p) => {
        if (p.message) process.stderr.write(`[${p.phase}] ${p.message}\n`);
    });
    console.log(JSON.stringify(result, null, 2));
    process.stderr.write(`done in ${Date.now() - started}ms\n`);
})();
