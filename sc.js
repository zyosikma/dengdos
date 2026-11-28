#!/usr/bin/env node
// sc.js — tiered proxy scraper (T1 verified/checked, T2 frequently-updated, T3 API-filtered, T4 bulk)
// Usage: node sc.js [--out proxy.txt] [--tier1-only]

const fs = require('fs');
const https = require('https');
const http = require('http');

const OUT = (() => {
    const i = process.argv.indexOf('--out');
    return i >= 0 && process.argv[i+1] ? process.argv[i+1] : 'proxy.txt';
})();
const TIER1_ONLY = process.argv.includes('--tier1-only');

const SOURCES = [
    // ═══ TIER 1: verified / CI-checked / 5-15min update (small, high alive 25-45%) ═══
    { name: 'monosans-http-5min',  tier: 1, url: 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt' },
    { name: 'proxifly-http-15min', tier: 1, url: 'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt' },
    { name: 'proxifly-https',      tier: 1, url: 'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.txt' },
    { name: 'roosterkid-https',    tier: 1, url: 'https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt' },
    { name: 'jetkai-checked',      tier: 1, url: 'https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt' },
    { name: 'proxyscan-uptime',    tier: 1, url: 'https://proxyscan.io/api/proxy?format=txt&limit=500&type=http&uptime=50&last_response=10' },
    { name: 'prxchk-verified',     tier: 1, url: 'https://raw.githubusercontent.com/prxchk/proxy-list/main/http.txt' },
    { name: 'iplocate-verified',   tier: 1, url: 'https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/http.txt' },
    { name: 'proxyscrape-elite',   tier: 1, url: 'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=yes&anonymity=elite' },
    { name: 'proxyscrape-alive',   tier: 1, url: 'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000&country=all&ssl=all&anonymity=all' },

    // ═══ TIER 2: frequently updated, checked (medium, alive 15-30%) ═══
    { name: 'vakhov-30min',        tier: 2, url: 'https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt' },
    { name: 'mmpx12-checked',      tier: 2, url: 'https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt' },
    { name: 'vakhov-https',        tier: 2, url: 'https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt' },
    { name: 'monosans-anon',       tier: 1, url: 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies_anonymous/http.txt' },
    { name: 'proxy4parsing',       tier: 2, url: 'https://raw.githubusercontent.com/proxy4parsing/proxy-list/main/http.txt' },
    { name: 'sunny9577-multi',     tier: 2, url: 'https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/proxies.txt' },
    { name: 'geonode-p4',          tier: 3, url: 'https://proxylist.geonode.com/api/proxy-list?limit=500&page=4&sort_by=lastChecked&sort_type=desc&protocols=http,https', json: 'geonode' },
    { name: 'proxifly-all',        tier: 1, url: 'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt' },
    { name: 'aliilapro',           tier: 2, url: 'https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt' },
    { name: 'hendrikbgr-daily',    tier: 2, url: 'https://raw.githubusercontent.com/hendrikbgr/Free-Proxy-Repo/master/proxy_list.txt' },
    { name: 'clarketm-full',       tier: 2, url: 'https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list.txt' },
    { name: 'geonode-p5',          tier: 3, url: 'https://proxylist.geonode.com/api/proxy-list?limit=500&page=5&sort_by=lastChecked&sort_type=desc&protocols=http,https', json: 'geonode' },
    { name: 'skovtunenko',         tier: 2, url: 'https://raw.githubusercontent.com/skovtunenko/proxy-list/master/proxies.txt' },
    { name: 'proxy-list-dl-v2',    tier: 2, url: 'https://www.proxy-list.download/api/v2/get?type=http' },
    { name: 'b4rc0de-http',        tier: 2, url: 'https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/HTTP.txt' },

    // ═══ TIER 3: API with server-side filter (last-checked sort, uptime verified) ═══
    { name: 'geonode-p1',          tier: 3, url: 'https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=http,https', json: 'geonode' },
    { name: 'geonode-p2',          tier: 3, url: 'https://proxylist.geonode.com/api/proxy-list?limit=500&page=2&sort_by=lastChecked&sort_type=desc&protocols=http,https', json: 'geonode' },
    { name: 'geonode-p3',          tier: 3, url: 'https://proxylist.geonode.com/api/proxy-list?limit=500&page=3&sort_by=lastChecked&sort_type=desc&protocols=http,https', json: 'geonode' },

    // ═══ TIER 4: bulk backup (large, alive 3-8%) ═══
    { name: 'thespeedx-bulk',      tier: 4, url: 'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt' },
    { name: 'shiftytr-bulk',       tier: 4, url: 'https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt' },
    { name: 'clarketm-bulk',       tier: 4, url: 'https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt' },
];

function fetchUrl(url, timeout = 20000) {
    return new Promise((resolve) => {
        const client = url.startsWith('https') ? https : http;
        const req = client.get(url, { timeout }, (res) => {
            if (res.statusCode !== 200) { res.resume(); resolve(null); return; }
            let data = '';
            res.on('data', (c) => { data += c.toString(); });
            res.on('end', () => resolve(data));
        });
        req.on('error', () => resolve(null));
        req.on('timeout', () => { req.destroy(); resolve(null); });
    });
}

function isPrivate(a, b) {
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
}

function parseRaw(raw) {
    if (!raw) return [];
    const out = [];
    const seen = new Set();
    for (const line of raw.split('\n')) {
        let t = line.trim();
        if (!t || t.startsWith('#') || t.startsWith('//')) continue;
        if (t.startsWith('http://')) t = t.slice(7);
        else if (t.startsWith('https://')) t = t.slice(8);
        else if (t.includes('://')) continue;
        t = t.split('/')[0].split(' ')[0].split(',')[0].split('\t')[0].split(';')[0];
        const m = t.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})$/);
        if (!m) continue;
        const parts = m[1].split('.').map(Number);
        if (parts.some(p => p > 255)) continue;
        if (isPrivate(parts[0], parts[1])) continue;
        const port = parseInt(m[2]);
        if (port < 1 || port > 65535) continue;
        const hp = m[1] + ':' + port;
        if (seen.has(hp)) continue;
        seen.add(hp);
        out.push(hp);
    }
    return out;
}

function parseGeonode(raw) {
    if (!raw) return [];
    const out = [];
    const seen = new Set();
    try {
        const j = JSON.parse(raw);
        if (!j || !j.data) return [];
        for (const p of j.data) {
            if (!p.ip || !p.port) continue;
            const ip = String(p.ip).trim();
            const port = String(p.port).trim();
            if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) continue;
            const parts = ip.split('.').map(Number);
            if (parts.some(x => x > 255)) continue;
            if (isPrivate(parts[0], parts[1])) continue;
            const hp = ip + ':' + port;
            if (seen.has(hp)) continue;
            seen.add(hp);
            out.push(hp);
        }
    } catch (e) {}
    return out;
}

(async () => {
    const filtered = TIER1_ONLY ? SOURCES.filter(s => s.tier === 1) : SOURCES;
    console.log('[scrape] ' + filtered.length + ' sources' + (TIER1_ONLY ? ' (tier1-only)' : ''));

    const results = await Promise.all(filtered.map(async (s) => {
        const t0 = Date.now();
        const data = await fetchUrl(s.url);
        const list = s.json === 'geonode' ? parseGeonode(data) : parseRaw(data);
        console.log('  [T' + s.tier + '] ' + s.name.padEnd(20) + ' ' + String(list.length).padStart(6) + ' (' + (Date.now()-t0) + 'ms)');
        return { tier: s.tier, list };
    }));

    const globalSeen = new Set();
    const byTier = { 1: [], 2: [], 3: [], 4: [] };
    for (const r of results) {
        for (const hp of r.list) {
            if (globalSeen.has(hp)) continue;
            globalSeen.add(hp);
            byTier[r.tier].push(hp);
        }
    }
    for (const t of [1, 2, 3, 4]) {
        for (let i = byTier[t].length - 1; i > 0; i--) {
            const j = Math.floor(Math.random() * (i + 1));
            [byTier[t][i], byTier[t][j]] = [byTier[t][j], byTier[t][i]];
        }
    }

    const merged = [...byTier[1], ...byTier[2], ...byTier[3], ...byTier[4]];

    console.log('');
    console.log('[scrape] T1=' + byTier[1].length + ' T2=' + byTier[2].length + ' T3=' + byTier[3].length + ' T4=' + byTier[4].length);
    console.log('[scrape] total ' + merged.length + ' unique → ' + OUT);
    fs.writeFileSync(OUT, merged.join('\n') + '\n');
})();
