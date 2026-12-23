# NetScope

See every device on your home wifi, and cut one off.

Windows desktop app (Electron). Dark, flat, dense, the same visual language as SnipForge.

## What it actually does

**Discovery.** NetScope pings the local subnet, reads the ARP/neighbour table, browses mDNS and searches SSDP, then reads reverse DNS names. From that it lists every device it can see with:

- IP and MAC
- vendor, looked up from the bundled IEEE OUI database (every registered prefix)
- hostname, when the device or the router reports one
- model, only when the device itself advertises it over mDNS (Apple device-info, printers) or SSDP (TVs, routers)
- device type, only when the evidence supports it, with the evidence shown

Every field in the device panel says where it came from: `read` means the device said it, `from name` means it was inferred from a hostname, `guess` means it was inferred from the vendor prefix. Your own machine and the router are marked.

**Router.** The router panel signs in to the router's own admin page, finds its MAC filter, and adds or removes an address there. Nothing else is touched: no ARP spoofing, no deauthentication, no traffic interception. Blocking only ever happens through the router's own controls.

The router is identified at runtime from its login page (title, headers, page text), not from a list of addresses. Supported adapters:

| Router | Sign-in | Blocking |
| --- | --- | --- |
| Huawei ONT (HG8245, HG8546, EG8145, Vodafone-branded) | token + SHA-256 login | best effort, verified by reading the filter list back |
| ZTE (ZXHN, F660, F670) | form login | best effort, verified by reading the filter list back |
| TP-Link (Archer, LUCI) | RSA-encrypted login | only if the MAC filter page is a plain form |
| D-Link (DIR, DSL) | form login | only if the MAC filter page is a plain form |

Every change is verified: after submitting, NetScope re-reads the router's filter list and only reports success if the address is really there (or really gone). If it cannot verify, it says so and changes nothing further.

If the router is not recognised, or its filter page is not something this build can drive, the panel says that in plain words and offers the address to paste into the router's own page. It does not pretend.

## What it cannot do

- **The phone model is usually not visible.** A phone shows up as its hostname (often "Ahmeds-iPhone" or "android-xxxx") and its vendor from the MAC. Android phones generally advertise nothing else, so the model stays unknown. Apple devices sometimes publish a model over mDNS; TVs, printers and routers usually do over SSDP.
- **Blocking depends on the router.** No router exposes a standard API for this. The adapters are written against the documented admin flows of those four families and cannot be tested without the hardware.
- **It only sees the subnet it is on.** Devices on a guest network or another VLAN are invisible.

## Run it

```
npm install
npm start
```

## Build the Windows app

```
npm run pack:win
```

That produces `dist/NetScope-win32-x64/` containing `NetScope.exe`. There is no installer: the folder is portable, copy it anywhere and run the exe.

## Where the password goes

The router username and password are stored in the app's own settings file under `%APPDATA%/NetScope/`, with the password encrypted through the Windows keystore (DPAPI) via Electron's `safeStorage`. If a machine has no keystore, the app says so in the panel instead of silently storing it in the clear. Nothing is sent anywhere except to the router on your own network.

## Layout

```
main.js               Electron main process, IPC
preload.js            the bridge exposed to the page
src/index.html        the window
src/styles.css        all styling
src/renderer.js       the UI
src/store.js          settings and the encrypted router password
src/net/scan.js       the scan: interfaces, sweep, merge
src/net/arp.js        ARP table + ping sweep, Windows and Linux
src/net/oui.js        IEEE OUI vendor lookup
src/net/mdns.js       mDNS browse
src/net/ssdp.js       SSDP search and device descriptions
src/net/classify.js   device type, with evidence
src/net/router/       detection, HTTP session, vendor adapters
data/oui.csv          the IEEE OUI database
tools/                command line scanner and a mock-router test
```

## Huawei / Vodafone Egypt ONT support (1.0.1)

The Huawei adapter is written against the request sequence Huawei ONT web UIs
actually use, including the Vodafone Egypt HG8245H / HG8546M pages:

- Sign-in: `GET /`, `POST /asp/GetRandCount.asp` for a one-time token, then
  `POST /login.cgi` with `UserName`, `PassWord`, `Language` and `x.X_HW_Token`.
  The bbsp (Vodafone/newer) firmware takes the password base64-encoded and does
  not hash it; some firmware hashes it with SHA-256 of password and token, so
  both are tried and the variant that worked is reported.
- Block list: read from `html/bbsp/macfilter/macfilter.asp` (entries appear as
  `stMacFilter(domain, mac, alias)` calls, with `enableFilter` and `Mode` flags),
  written through `html/bbsp/macfilter/add.cgi` and `del.cgi` with the
  `RequestFile=html/bbsp/macfilter/macfilter.asp` query parameter kept literal.
- NetScope refuses to block when MAC filtering is switched off, or when the
  router is in whitelist mode, because either case would change what happens to
  every other device. It says so instead of pretending the block worked.
- The older ssmp UI (`html/ssmp/...`) is still tried, using the generic form fill.

Tested against mock firmware that reproduces these pages and calls
(`tools/hg-test.js`), not against a real Vodafone box.

## The dots and badges

- teal dot: this PC. amber dot: the router. grey dot: any other device. The dot
  is a role, not a status; NetScope does not track online or offline.
- `read`: the value came from the device or the network itself. `from name` /
  `from vendor`: the type was inferred. `guess`: nothing supports a type.
  `blocked`: the address is in the router's block list.
