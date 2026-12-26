'use strict';

const DEFAULT_GATEWAYS = ['http://127.0.0.1:4002', 'http://127.0.0.1:4001'];
const CHAIN_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.chain$/;
const HASH64_RE = /^[a-f0-9]{64}$/;

const domainInput = document.getElementById('domainInput');
const navForm = document.getElementById('navForm');
const retryBtn = document.getElementById('retryBtn');
const metaDomain = document.getElementById('metaDomain');
const metaBlock = document.getElementById('metaBlock');
const metaGateway = document.getElementById('metaGateway');
const metaHash = document.getElementById('metaHash');
const statusBox = document.getElementById('statusBox');
const statusText = document.getElementById('statusText');
const keyForm = document.getElementById('keyForm');
const keyInput = document.getElementById('keyInput');
const sandboxFrame = document.getElementById('sandboxFrame');
const plainView = document.getElementById('plainView');

let currentDomain = '';
let gatewayOffset = 0;

function normalizeDomain(raw) {
  let d = String(raw || '').trim().toLowerCase();
  if (d.includes('://')) {
    try {
      d = new URL(d).hostname.toLowerCase();
    } catch (_err) {
      return null;
    }
  }
  d = d.replace(/\.+$/, '');
  if (d && !d.endsWith('.chain') && !d.includes(' ')) {
    d = `${d}.chain`;
  }
  if (!d || d.length > 253 || d.includes('..') || !CHAIN_DOMAIN_RE.test(d)) {
    return null;
  }
  return d;
}

function isLoopbackGateway(urlStr) {
  try {
    const u = new URL(urlStr);
    return u.hostname === '127.0.0.1' || u.hostname === 'localhost';
  } catch (_err) {
    return false;
  }
}

function isValidGatewayUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) return true;
    return false;
  } catch (_err) {
    return false;
  }
}

function loadGateways() {
  return new Promise((resolve) => {
    chrome.storage.local.get({ gateways: DEFAULT_GATEWAYS }, (data) => {
      const list = Array.isArray(data.gateways)
        ? data.gateways.map((g) => String(g).trim().replace(/\/+$/, '')).filter(isValidGatewayUrl)
        : [];
      resolve(list.length > 0 ? list : DEFAULT_GATEWAYS);
    });
  });
}

function showStatus(msg, isError = false, showKeyPrompt = false) {
  sandboxFrame.classList.remove('visible');
  sandboxFrame.removeAttribute('srcdoc');
  plainView.classList.remove('visible');
  plainView.textContent = '';
  statusBox.style.display = 'block';
  statusText.textContent = msg;
  statusText.className = isError ? 'err' : '';
  if (showKeyPrompt) {
    keyForm.classList.add('visible');
  } else {
    keyForm.classList.remove('visible');
  }
}

async function fetchWithTimeout(url, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      method: 'GET',
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

async function loadDomain(domain, privateKeyHex = null) {
  const safe = normalizeDomain(domain);
  if (!safe) {
    showStatus('Dominio .chain invalido. Ejemplo: web.chain o blog.web.chain', true);
    return;
  }
  currentDomain = safe;
  domainInput.value = safe;
  metaDomain.textContent = safe;
  metaBlock.textContent = '-';
  metaGateway.textContent = '-';
  metaHash.textContent = '-';
  document.title = `${safe} · Mi-Chain`;

  showStatus(`Resolviendo ${safe} en los gateways...`);

  const rawGateways = await loadGateways();
  const ordered = [];
  for (let i = 0; i < rawGateways.length; i += 1) {
    ordered.push(rawGateways[(i + gatewayOffset) % rawGateways.length]);
  }

  let sawNotFound = false;
  let sawPrivate = false;
  const errors = [];

  for (const gw of ordered) {
    const isLocal = isLoopbackGateway(gw);
    if (privateKeyHex && !isLocal) {
      errors.push(`${gw}: clave privada solo permitida en gateway local`);
      continue;
    }

    try {
      const dnsResp = await fetchWithTimeout(`${gw}/dns/${encodeURIComponent(safe)}`);
      if (dnsResp.status === 404) {
        // Check direct /ver/ on local control API (which does not have /dns/:name)
        if (isLocal) {
          const verUrl = privateKeyHex
            ? `${gw}/ver/${encodeURIComponent(safe)}?key=${encodeURIComponent(privateKeyHex)}`
            : `${gw}/ver/${encodeURIComponent(safe)}`;
          const verResp = await fetchWithTimeout(verUrl);
          if (verResp.status === 200) {
            renderResponse(verResp, gw, null);
            return;
          }
          if (verResp.status === 404) {
            sawNotFound = true;
            continue;
          }
          if (verResp.status === 400 || verResp.status === 403) {
            sawPrivate = true;
            metaGateway.textContent = gw;
            continue;
          }
        }
        sawNotFound = true;
        continue;
      }

      if (dnsResp.ok) {
        const meta = await dnsResp.json();
        metaBlock.textContent = meta.blockIndex !== undefined ? `#${meta.blockIndex}` : '-';
        metaHash.textContent = meta.contentHash ? `${String(meta.contentHash).slice(0, 16)}...` : '-';
        if (meta.isPublic === false && !privateKeyHex) {
          sawPrivate = true;
          metaGateway.textContent = gw;
          continue;
        }
      }

      const verUrl = privateKeyHex && isLocal
        ? `${gw}/ver/${encodeURIComponent(safe)}?key=${encodeURIComponent(privateKeyHex)}`
        : `${gw}/ver/${encodeURIComponent(safe)}`;
      const verResp = await fetchWithTimeout(verUrl);
      if (verResp.status === 403) {
        sawPrivate = true;
        metaGateway.textContent = gw;
        continue;
      }
      if (verResp.status === 404) {
        sawNotFound = true;
        continue;
      }
      if (!verResp.ok) {
        errors.push(`${gw}: HTTP ${verResp.status}`);
        continue;
      }

      await renderResponse(verResp, gw, null);
      return;
    } catch (err) {
      errors.push(`${gw}: ${err && err.name === 'AbortError' ? 'timeout' : 'sin conexion'}`);
    }
  }

  if (sawPrivate) {
    showStatus('Esta pagina .chain es privada. Si tienes un nodo local encendido, ingresa la clave de 64 hex:', true, true);
    return;
  }
  if (sawNotFound && errors.length === 0) {
    showStatus(`No se encontro el dominio "${safe}" registrado en la blockchain.`, true);
    return;
  }
  showStatus(`No se pudo cargar "${safe}". Gateways probados: ${errors.join(' | ') || 'ninguno disponible'}`, true);
}

async function renderResponse(resp, gw) {
  const ct = String(resp.headers.get('content-type') || '').toLowerCase();
  const cHash = resp.headers.get('x-content-hash');
  if (cHash) metaHash.textContent = `${cHash.slice(0, 16)}...`;
  metaGateway.textContent = gw;

  const text = await resp.text();
  statusBox.style.display = 'none';
  keyForm.classList.remove('visible');

  if (ct.includes('text/html')) {
    plainView.classList.remove('visible');
    sandboxFrame.setAttribute('srcdoc', text);
    sandboxFrame.classList.add('visible');
  } else {
    sandboxFrame.classList.remove('visible');
    sandboxFrame.removeAttribute('srcdoc');
    plainView.textContent = text;
    plainView.classList.add('visible');
  }
}

navForm.addEventListener('submit', (e) => {
  e.preventDefault();
  gatewayOffset = 0;
  loadDomain(domainInput.value);
});

retryBtn.addEventListener('click', () => {
  gatewayOffset += 1;
  loadDomain(currentDomain || domainInput.value);
});

keyForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const keyHex = String(keyInput.value || '').trim().toLowerCase();
  if (!HASH64_RE.test(keyHex)) {
    showStatus('La clave debe ser exactamente de 64 caracteres hexadecimales.', true, true);
    return;
  }
  loadDomain(currentDomain, keyHex);
});

const params = new URLSearchParams(window.location.search);
const initialDomain = params.get('domain') || 'web.chain';
loadDomain(initialDomain);
