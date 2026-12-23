// Sets the Windows icon and version strings on a built exe without wine.
const fs = require('fs');
const ResEdit = require('resedit');

const [, , exePath, icoPath] = process.argv;
if (!exePath || !icoPath) {
    console.error('usage: node tools/set-exe-meta.js <exe> <ico>');
    process.exit(1);
}

const exeData = fs.readFileSync(exePath);
const exe = ResEdit.NtExecutable.from(exeData);
const res = ResEdit.NtExecutableResource.from(exe);

const ico = ResEdit.Data.IconFile.from(fs.readFileSync(icoPath));
ResEdit.Resource.IconGroupEntry.replaceIconsForResource(
    res.entries,
    1,
    1033,
    ico.icons.map((i) => i.data)
);

const vis = ResEdit.Resource.VersionInfo.fromEntries(res.entries);
if (vis.length) {
    const vi = vis[0];
    vi.setStringValues(
        { lang: 1033, codepage: 1200 },
        {
            ProductName: 'NetScope',
            FileDescription: 'NetScope - home network devices',
            InternalName: 'NetScope',
            OriginalFilename: 'NetScope.exe',
            FileVersion: '1.0.0',
            ProductVersion: '1.0.0',
        }
    );
    vi.setFileVersion(1, 0, 0, 0);
    vi.setProductVersion(1, 0, 0, 0);
    vi.outputToResourceEntries(res.entries);
}

res.outputResource(exe);
fs.writeFileSync(exePath, Buffer.from(exe.generate()));
console.log(`patched ${exePath}`);
