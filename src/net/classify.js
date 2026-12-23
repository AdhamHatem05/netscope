// Device type is only assigned when something on the network actually says so.
// Every verdict carries the evidence that produced it.

const PHONE_HINTS = /iphone|android|galaxy|pixel|redmi|oneplus|oppo|vivo|realme|infinix|tecno|nokia|poco|honor|huawei-?mate|moto ?g|sm-[a-z]\d/i;
const TABLET_HINTS = /ipad|tab-?[a-z]?\d|sm-t\d/i;
const LAPTOP_HINTS = /desktop|laptop|notebook|macbook|thinkpad|ideapad|elitebook|probook|surface|imac|pc-|workstation/i;
const TV_HINTS = /bravia|webos|tizen|smart-?tv|appletv|apple-tv|chromecast|fire-?tv|shield|roku|tv\b|hisense|lg-?tv/i;
const PRINTER_HINTS = /print|epson|canon|brother|hp-?officejet|deskjet|laserjet/i;
const CONSOLE_HINTS = /playstation|ps4|ps5|xbox|nintendo|switch/i;
const IOT_VENDORS = /espressif|tuya|sonoff|shelly|signify|philips|hue|lifx|raspberry|shenzhen (esp|tuya)|itead|tuya smart/i;
const IOT_HINTS = /esp[-_]|tuya|sonoff|tasmota|shelly|hue|plug|bulb|camera|doorbell|thermostat/i;
const PHONE_VENDORS = /apple|samsung|xiaomi|oppo|vivo|oneplus|realme|infinix|tecno|huawei|honor|motorola|nokia|google/i;
const TV_VENDORS = /samsung|lg electronics|sony|hisense|tcl|philips|vestel|skyworth/i;

function classify(device) {
    const evidence = [];
    const host = (device.hostname || '').toLowerCase();
    const vendor = (device.vendor || '').toLowerCase();
    const mdnsServices = device.mdns && device.mdns.services ? device.mdns.services.map((s) => s.toLowerCase()) : [];
    const ssdp = device.ssdp || null;
    const deviceType = ssdp && ssdp.description && ssdp.description.deviceType ? ssdp.description.deviceType.toLowerCase() : '';
    const ssdpVendor = ssdp && ssdp.description && ssdp.description.manufacturer ? ssdp.description.manufacturer.toLowerCase() : '';

    if (device.isSelf) return { type: 'This PC', confidence: 'read', evidence: ['matched a network interface on this machine'] };
    if (device.isRouter) return { type: 'Router', confidence: 'read', evidence: ['this is the default gateway'] };

    if (/internetgatewaydevice|wanconnectiondevice/.test(deviceType)) {
        evidence.push('SSDP reports an internet gateway device');
        return { type: 'Router', confidence: 'read', evidence };
    }
    if (/printer|scanner/.test(deviceType) || mdnsServices.some((s) => /ipp|printer/.test(s))) {
        if (/printer|scanner/.test(deviceType)) evidence.push(`SSDP device type ${deviceType.split(':').pop()}`);
        if (mdnsServices.some((s) => /ipp|printer/.test(s))) evidence.push('mDNS advertises a print service');
        return { type: 'Printer', confidence: 'read', evidence };
    }
    if (/mediarenderer|tv/.test(deviceType) || TV_HINTS.test(host)) {
        if (/mediarenderer|tv/.test(deviceType)) evidence.push(`SSDP device type ${deviceType.split(':').pop()}`);
        if (TV_HINTS.test(host)) evidence.push(`hostname "${device.hostname}"`);
        return { type: 'TV', confidence: deviceType ? 'read' : 'name', evidence };
    }
    if (mdnsServices.some((s) => /googlecast|airplay|raop|spotify-connect/.test(s))) {
        evidence.push(`mDNS advertises ${mdnsServices.filter((s) => /googlecast|airplay|raop|spotify-connect/.test(s)).join(', ')}`);
        return { type: /googlecast|airplay|raop/.test(mdnsServices.join(' ')) && TV_HINTS.test(host) ? 'TV' : 'Speaker or media device', confidence: 'read', evidence };
    }
    if (CONSOLE_HINTS.test(host)) {
        evidence.push(`hostname "${device.hostname}"`);
        return { type: 'Console', confidence: 'name', evidence };
    }
    if (TABLET_HINTS.test(host)) {
        evidence.push(`hostname "${device.hostname}"`);
        return { type: 'Tablet', confidence: 'name', evidence };
    }
    if (PHONE_HINTS.test(host)) {
        evidence.push(`hostname "${device.hostname}"`);
        return { type: 'Phone', confidence: 'name', evidence };
    }
    if (mdnsServices.some((s) => /companion-link/.test(s)) && PHONE_VENDORS.test(vendor)) {
        evidence.push('mDNS advertises Apple continuity, vendor is Apple');
        return { type: 'Phone or Mac', confidence: 'read', evidence };
    }
    if (PRINTER_HINTS.test(host)) {
        evidence.push(`hostname "${device.hostname}"`);
        return { type: 'Printer', confidence: 'name', evidence };
    }
    if (LAPTOP_HINTS.test(host)) {
        evidence.push(`hostname "${device.hostname}"`);
        return { type: 'Computer', confidence: 'name', evidence };
    }
    if (IOT_VENDORS.test(vendor) || IOT_HINTS.test(host)) {
        if (IOT_VENDORS.test(vendor)) evidence.push(`MAC vendor ${device.vendor}`);
        if (IOT_HINTS.test(host)) evidence.push(`hostname "${device.hostname}"`);
        return { type: 'Smart device', confidence: IOT_VENDORS.test(vendor) ? 'vendor' : 'name', evidence };
    }
    if (TV_VENDORS.test(vendor) && /tv/.test(host)) {
        evidence.push(`MAC vendor ${device.vendor} and hostname "${device.hostname}"`);
        return { type: 'TV', confidence: 'vendor', evidence };
    }
    if (PHONE_VENDORS.test(vendor) && !host) {
        evidence.push(`MAC vendor ${device.vendor} only`);
        return { type: 'Unknown', confidence: 'none', evidence: ['vendor is a phone maker but nothing on the network says which device it is'] };
    }
    return { type: 'Unknown', confidence: 'none', evidence: evidence.length ? evidence : ['nothing on the network identified this device'] };
}

module.exports = { classify };
