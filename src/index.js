const DEFAULT_TDS_BASE = 'https://cloakingflow.com';
const DEFAULT_TDS_SECRET = '6b18f8b850dcd604fc93c26de741122ad1c9e2b4b3a9a47f1fe4a4bda2ac546a';
const UV_COOKIE_NAME = '_tdsv';

const FALLBACK_WHITE_HTML =
  '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
  '<meta name="viewport" content="width=device-width,initial-scale=1">' +
  '<title>Welcome</title></head><body><h1>Welcome</h1></body></html>';

export default {
  async fetch(request, env) {
    const tdsBase = (env.TDS_BASE || DEFAULT_TDS_BASE).replace(/\/+$/, '');
    const tdsSecret = env.TDS_SECRET || DEFAULT_TDS_SECRET;

    // Коренева глобальна папка у вигляді URL, наприклад:
    // https://files.example.com/global-domains -> .../global-domains/<domain>/white.html та .../keitaro_id.txt
    const domainsRoot = (env.DOMAINS_ROOT_URL || '').replace(/\/+$/, '');

    // Домен, по якому прийшов клік
    const domain = normalizeDomain(
      request.headers.get('X-Forwarded-Host') ||
      request.headers.get('Host') ||
      new URL(request.url).hostname
    );

    const url = new URL(request.url);
    const params = url.searchParams;

    // 1. Перевірка з кабінету (__tdscheck)
    if (params.has('__tdscheck')) {
      const provided = String(params.get('__tdscheck') || '');
      const expected = (await hmacSha256Hex(tdsSecret, 'check')).slice(0, 32);

      if (timingSafeEqualStr(provided, expected)) {
        let routerOk = false;
        try {
          const probe = await fetchWithTimeout(`${tdsBase}/health`, {
            method: 'GET',
            headers: { 'User-Agent': 'TDS-Worker/1.0' },
          }, 4000);
          routerOk = probe.status === 200;
        } catch (_) {
          routerOk = false;
        }

        return jsonResponse({
          tds: 'ok',
          ver: 3,
          domain,
          campaign: extractCampaignHash(url),
          router: routerOk,
          domains_root_configured: Boolean(domainsRoot),
          runtime: 'cloudflare-worker',
        }, 200, { 'Cache-Control': 'no-store' });
      }
    }

    // 2. Проксі фінгерпринтингу (__tdsfp=js та __tdsfp=in)
    if (params.has('__tdsfp')) {
      const mode = params.get('__tdsfp');

      if (mode === 'js') {
        return new Response(fingerprintScript(), {
          status: 200,
          headers: {
            'Content-Type': 'application/javascript; charset=UTF-8',
            'Cache-Control': 'public, max-age=86400',
          },
        });
      }

      if (mode === 'in' && request.method.toUpperCase() === 'POST') {
        const rawBuf = await request.arrayBuffer();
        const rawText = new TextDecoder().decode(rawBuf.slice(0, 4096));

        const fpIp = getClientIp(request);
        const fpUa = request.headers.get('User-Agent') || '';
        const fpTs = Math.floor(Date.now() / 1000);

        const fpSign = await hmacSha256Hex(
          tdsSecret,
          [fpIp, fpUa, '', '', String(fpTs)].join('\n')
        );

        try {
          const fpRes = await fetchWithTimeout(`${tdsBase}/fp`, {
            method: 'POST',
            body: rawText,
            headers: {
              'Content-Type': 'text/plain',
              'X-TDS-Client': '1',
              'X-TDS-Ip': fpIp,
              'X-TDS-Ua': utf8ToBase64(fpUa),
              'X-TDS-Referer': '',
              'X-TDS-Lang': '',
              'X-TDS-Ts': String(fpTs),
              'X-TDS-Sign': fpSign,
            },
          }, 4000);

          const fpBody = await fpRes.text();
          return new Response(fpBody || '{"ok":false}', {
            status: 200,
            headers: {
              'Content-Type': 'application/json; charset=UTF-8',
              'Cache-Control': 'no-store',
            },
          });
        } catch (_) {
          return new Response('{"ok":false}', {
            status: 200,
            headers: {
              'Content-Type': 'application/json; charset=UTF-8',
              'Cache-Control': 'no-store',
            },
          });
        }
      }

      return new Response('Not Found', {
        status: 404,
        headers: { 'Content-Type': 'text/plain; charset=UTF-8' },
      });
    }

    // 3. Читаємо конфіг підпапки домену: <DOMAINS_ROOT_URL>/<domain>/
    const domainFolderConfig = await loadDomainFolderConfig(domainsRoot, domain);

    // 4. Визначаємо, чи це бот / чи дозволений перехід на людину
    const ip = getClientIp(request);
    const userAgent = request.headers.get('User-Agent') || '';
    const referer = request.headers.get('Referer') || '';
    const language = request.headers.get('Accept-Language') || '';
    const timestamp = Math.floor(Date.now() / 1000);

    const cookies = parseCookies(request.headers.get('Cookie') || '');
    let uv = cookies[UV_COOKIE_NAME] || '';
    if (uv && !/^[0-9]{1,10}(?:,[0-9]{1,10}){0,49}$/.test(uv)) {
      uv = '';
    }

    // Хеш кампанії в CloakingFlow: береться з URL, або з config.json папки домену, або як домен
    const campaignHash = extractCampaignHash(url) || domainFolderConfig.cloakingflowHash || domain;

    const signature = await hmacSha256Hex(
      tdsSecret,
      [ip, userAgent, referer, language, String(timestamp)].join('\n')
    );

    const forwardHeaders = {
      'X-TDS-Client': '1',
      'X-TDS-Ip': ip,
      'X-TDS-Ua': utf8ToBase64(userAgent),
      'X-TDS-Referer': utf8ToBase64(referer),
      'X-TDS-Lang': utf8ToBase64(language),
      'X-TDS-Ts': String(timestamp),
      'X-TDS-Sign': signature,
      'X-TDS-Domain': domain,
      'User-Agent': 'TDS-Snippet/1.0',
    };

    if (uv) {
      forwardHeaders['X-TDS-Uv'] = uv;
    }

    const passParams = new URLSearchParams(params);
    passParams.delete('c');
    passParams.delete(campaignHash);
    const passQuery = passParams.toString();

    const routerUrl = `${tdsBase}/go/${encodeURIComponent(campaignHash)}${passQuery ? `?${passQuery}` : ''}`;

    let isHuman = false;
    let decision = null;

    try {
      const routerRes = await fetchWithTimeout(routerUrl, {
        method: 'GET',
        headers: forwardHeaders,
        redirect: 'manual',
      }, 4000);

      if (routerRes.status === 200) {
        decision = JSON.parse(await routerRes.text());
        isHuman = Boolean(decision && decision.route === 'target');
      }
    } catch (_) {
      isHuman = false;
    }

    if (isObviouslyBot(request, userAgent)) {
      isHuman = false;
    }

    const extraHeaders = new Headers();
    if (
      decision &&
      typeof decision.uv === 'string' &&
      /^[0-9]{1,10}(?:,[0-9]{1,10}){0,49}$/.test(decision.uv)
    ) {
      const rawTtl = Number.isFinite(Number(decision.uv_ttl)) ? parseInt(decision.uv_ttl, 10) : 2592000;
      const uvTtl = Math.max(60, Math.min(rawTtl, 31536000));
      const isHttps = url.protocol === 'https:' ||
        (request.headers.get('X-Forwarded-Proto') || '').toLowerCase() === 'https';

      extraHeaders.set('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
      extraHeaders.set('Pragma', 'no-cache');

      const cookieParts = [
        `${UV_COOKIE_NAME}=${decision.uv}`,
        `Max-Age=${uvTtl}`,
        'Path=/',
        'HttpOnly',
        'SameSite=Lax',
      ];
      if (isHttps) cookieParts.push('Secure');
      extraHeaders.append('Set-Cookie', cookieParts.join('; '));
    }

    const fpTag = buildFpTag(
      url.pathname,
      campaignHash,
      decision && decision.click_id ? String(decision.click_id) : '',
      decision && decision.fp_token ? String(decision.fp_token) : ''
    );

    // 5. Якщо БОТ -> віддаємо вайт із папки <DOMAINS_ROOT_URL>/<domain>/
    if (!isHuman) {
      return await serveWhiteFromFolder({
        domainsRoot,
        domain,
        whiteHtml: domainFolderConfig.whiteHtml,
        baseHref: computeBaseHref(url.pathname),
        fpTag,
        extraHeaders,
      });
    }

    // 6. Якщо ЛЮДИНА -> беремо ID кампанії Keitaro з папки домену і проксируємо в Keitaro + ID
    const keitaroDomain = (env.KEITARO_DOMAIN || '').replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    const keitaroCampaignId = domainFolderConfig.keitaroId;

    if (!keitaroDomain || !keitaroCampaignId) {
      return await serveWhiteFromFolder({
        domainsRoot,
        domain,
        whiteHtml: domainFolderConfig.whiteHtml,
        baseHref: computeBaseHref(url.pathname),
        fpTag,
        extraHeaders,
      });
    }

    const keitaroUrl = buildKeitaroUrl(keitaroDomain, keitaroCampaignId, passParams);
    return await proxyToKeitaro(request, keitaroUrl, ip, userAgent, referer, language, extraHeaders);
  },
};

async function loadDomainFolderConfig(domainsRoot, domain) {
  const result = {
    keitaroId: '',
    cloakingflowHash: '',
    whiteHtml: '',
  };

  if (!domainsRoot || !domain) {
    return result;
  }

  const folderUrl = `${domainsRoot}/${encodeURIComponent(domain)}`;

  try {
    const cfgRes = await fetchWithTimeout(`${folderUrl}/config.json`, { method: 'GET' }, 3000);
    if (cfgRes.status === 200) {
      const cfg = await cfgRes.json();
      if (cfg && (cfg.keitaro_id || cfg.keitaro_campaign_id || cfg.campaign_id)) {
        result.keitaroId = String(cfg.keitaro_id || cfg.keitaro_campaign_id || cfg.campaign_id).trim();
      }
      if (cfg && (cfg.cloakingflow_hash || cfg.tds_campaign)) {
        result.cloakingflowHash = String(cfg.cloakingflow_hash || cfg.tds_campaign).trim();
      }
      if (cfg && typeof cfg.white_html === 'string') {
        result.whiteHtml = cfg.white_html;
      }
    }
  } catch (_) {}

  if (!result.keitaroId) {
    try {
      const idRes = await fetchWithTimeout(`${folderUrl}/keitaro_id.txt`, { method: 'GET' }, 3000);
      if (idRes.status === 200) {
        result.keitaroId = (await idRes.text()).trim();
      }
    } catch (_) {}
  }

  if (!result.whiteHtml) {
    for (const fileName of ['white.html', 'index.html']) {
      try {
        const wRes = await fetchWithTimeout(`${folderUrl}/${fileName}`, { method: 'GET' }, 3000);
        if (wRes.status === 200) {
          result.whiteHtml = await wRes.text();
          break;
        }
      } catch (_) {}
    }
  }

  return result;
}

function buildKeitaroUrl(keitaroDomain, campaignId, passParams) {
  const cleanId = encodeURIComponent(String(campaignId).trim().replace(/^\/+|\/+$/g, ''));
  const query = passParams.toString();
  return `https://${keitaroDomain}/${cleanId}${query ? `?${query}` : ''}`;
}

async function proxyToKeitaro(request, keitaroUrl, clientIp, userAgent, referer, language, extraHeaders) {
  const headers = new Headers();
  if (userAgent) headers.set('User-Agent', userAgent);
  if (referer) headers.set('Referer', referer);
  if (language) headers.set('Accept-Language', language);
  headers.set('X-Forwarded-For', clientIp);
  headers.set('CF-Connecting-IP', clientIp);
  headers.set('X-Real-IP', clientIp);

  const accept = request.headers.get('Accept');
  if (accept) headers.set('Accept', accept);

  const init = {
    method: request.method,
    headers,
    redirect: 'follow',
  };

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    init.body = request.body;
  }

  try {
    const res = await fetchWithTimeout(keitaroUrl, init, 8000);
    const outHeaders = new Headers(extraHeaders);

    const contentType = res.headers.get('Content-Type') || 'text/html; charset=UTF-8';
    outHeaders.set('Content-Type', contentType);

    const cacheControl = res.headers.get('Cache-Control');
    if (cacheControl && !outHeaders.has('Cache-Control')) {
      outHeaders.set('Cache-Control', cacheControl);
    }

    return new Response(res.body, {
      status: res.status,
      headers: outHeaders,
    });
  } catch (_) {
    return new Response(FALLBACK_WHITE_HTML, {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=UTF-8' },
    });
  }
}

async function serveWhiteFromFolder({ domainsRoot, domain, whiteHtml, baseHref, fpTag = '', extraHeaders }) {
  let html = whiteHtml;

  if (!html && domainsRoot && domain) {
    try {
      const res = await fetchWithTimeout(`${domainsRoot}/${encodeURIComponent(domain)}/white.html`, {
        method: 'GET',
      }, 3000);
      if (res.status === 200) {
        html = await res.text();
      }
    } catch (_) {}
  }

  if (!html) {
    html = FALLBACK_WHITE_HTML;
  }

  const baseTag = `<base href="${escapeAttr(baseHref)}">`;
  if (!/<base\b/i.test(html)) {
    if (/<head\b[^>]*>/i.test(html)) {
      html = html.replace(/<head\b[^>]*>/i, (m) => `${m}${baseTag}`);
    } else {
      html = `${baseTag}${html}`;
    }
  }

  const h = new Headers(extraHeaders);
  h.set('Content-Type', 'text/html; charset=UTF-8');
  return new Response(html + fpTag, { status: 200, headers: h });
}

function buildFpTag(selfPath, campaign, clickId, token) {
  if (!selfPath || !token || !clickId) return '';
  const jsSrc = `${selfPath}?__tdsfp=js`;
  const endpoint = `${selfPath}?__tdsfp=in`;
  return `<script src="${escapeAttr(jsSrc)}"` +
    ` data-fp-endpoint="${escapeAttr(endpoint)}"` +
    ` data-fp-campaign="${escapeAttr(campaign)}"` +
    ` data-fp-click="${escapeAttr(clickId)}"` +
    ` data-fp-token="${escapeAttr(token)}" async></script>`;
}

function isObviouslyBot(request, ua) {
  if (!ua) return true;
  const botRe = /(bot|crawler|spider|headless|phantom|selenium|playwright|puppeteer|curl|wget|python-requests|go-http-client|facebookexternalhit|facebot|googlebot|bingbot|yandex)/i;
  if (botRe.test(ua)) return true;

  const cfBotScore = request.headers.get('cf-bot-score');
  if (cfBotScore !== null && Number(cfBotScore) < 30) {
    return true;
  }
  return false;
}

function normalizeDomain(rawHost) {
  return String(rawHost || '')
    .toLowerCase()
    .split(':')[0]
    .replace(/^www\./, '')
    .trim();
}

function extractCampaignHash(url) {
  const candidates = [];
  if (url.searchParams.has('c')) {
    candidates.push(String(url.searchParams.get('c') || ''));
  }
  const rawSearch = url.search.startsWith('?') ? url.search.slice(1) : '';
  if (rawSearch) {
    const first = rawSearch.split('&')[0];
    const firstKey = first.split('=')[0];
    try {
      candidates.push(decodeURIComponent(firstKey));
    } catch (_) {
      candidates.push(firstKey);
    }
  }
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length > 0) {
    candidates.push(parts[parts.length - 1]);
  }
  for (const val of candidates) {
    if (/^[A-Za-z0-9]{6,32}$/.test(val)) {
      return val;
    }
  }
  return '';
}

function computeBaseHref(pathname) {
  if (!pathname || pathname === '/') return '/';
  if (pathname.endsWith('/')) return pathname;
  const idx = pathname.lastIndexOf('/');
  return idx >= 0 ? pathname.slice(0, idx + 1) : '/';
}

function fingerprintScript() {
  return `(function () {
    'use strict';
    var self = document.currentScript;
    if (!self) { return; }
    var endpoint = self.getAttribute('data-fp-endpoint') || '';
    var campaign = self.getAttribute('data-fp-campaign') || '';
    var clickId  = self.getAttribute('data-fp-click') || '';
    var token    = self.getAttribute('data-fp-token') || '';
    if (!endpoint || !campaign || !clickId || !token) { return; }
    function timezone() {
      try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { return ''; }
    }
    function renderer() {
      try {
        var canvas = document.createElement('canvas');
        var gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
        if (!gl) { return ''; }
        var info = gl.getExtension('WEBGL_debug_renderer_info');
        return info ? String(gl.getParameter(info.UNMASKED_RENDERER_WEBGL) || '') : '';
      } catch (e) { return ''; }
    }
    function touchPoints() {
      if (typeof navigator.maxTouchPoints === 'number') { return navigator.maxTouchPoints; }
      return ('ontouchstart' in window) ? 1 : 0;
    }
    var body = {
      c: campaign, id: clickId, t: token,
      wd: navigator.webdriver === true ? 1 : 0,
      tz: timezone(),
      ch: (typeof window.chrome === 'object' && window.chrome !== null) ? 1 : 0,
      gl: renderer().slice(0, 120),
      sw: (screen && screen.width) || 0,
      sh: (screen && screen.height) || 0,
      dpr: window.devicePixelRatio || 0,
      lg: (navigator.languages && navigator.languages.length) || 0,
      tp: touchPoints(),
      cpu: navigator.hardwareConcurrency || 0
    };
    var json = JSON.stringify(body);
    function send() {
      try {
        if (navigator.sendBeacon) {
          navigator.sendBeacon(endpoint, new Blob([json], { type: 'text/plain' }));
          return;
        }
      } catch (e) {}
      try {
        var xhr = new XMLHttpRequest();
        xhr.open('POST', endpoint, true);
        xhr.setRequestHeader('Content-Type', 'text/plain');
        xhr.send(json);
      } catch (e) {}
    }
    if (document.readyState === 'complete') { send(); }
    else { window.addEventListener('load', send, { once: true }); }
  })();`;
}

function getClientIp(request) {
  const cfIp = request.headers.get('CF-Connecting-IP');
  if (cfIp) return cfIp.trim();
  const xff = request.headers.get('X-Forwarded-For');
  if (xff) return xff.split(',')[0].trim();
  return '0.0.0.0';
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  return out;
}

function utf8ToBase64(str) {
  const bytes = new TextEncoder().encode(str || '');
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function escapeAttr(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function jsonResponse(obj, status = 200, headersObj = {}) {
  const h = new Headers(headersObj);
  h.set('Content-Type', 'application/json; charset=UTF-8');
  return new Response(JSON.stringify(obj), { status, headers: h });
}

async function fetchWithTimeout(input, init = {}, timeoutMs = 4000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}
