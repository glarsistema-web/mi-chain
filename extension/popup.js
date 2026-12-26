'use strict';

const DEFAULT_GATEWAYS = ['http://127.0.0.1:4002', 'http://127.0.0.1:4001'];
const CHAIN_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.chain$/;

const openForm = document.getElementById('openForm');
const openInput = document.getElementById('openInput');
const gwList = document.getElementById('gwList');
const addGwForm = document.getElementById('addGwForm');
const gwInput = document.getElementById('gwInput');
const msgEl = document.getElementById('msg');

function setMsg(text, isErr = false) {
  msgEl.textContent = text;
  msgEl.className = isErr ? 'msg err' : 'msg';
}

function normalizeGateway(raw) {
  try {
    const u = new URL(String(raw || '').trim());
    if (u.username || u.password || u.search || u.hash) return null;
    if (u.protocol === 'https:') return u.origin;
    if (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) return u.origin;
    return null;
  } catch (_err) {
    return null;
  }
}

function normalizeDomain(raw) {
  let d = String(raw || '').trim().toLowerCase().replace(/\.+$/, '');
  if (d && !d.endsWith('.chain') && !d.includes(' ')) d = `${d}.chain`;
  if (!d || d.length > 253 || d.includes('..') || !CHAIN_DOMAIN_RE.test(d)) return null;
  return d;
}

function getGateways() {
  return new Promise((resolve) => {
    chrome.storage.local.get({ gateways: DEFAULT_GATEWAYS }, (data) => {
      const list = Array.isArray(data.gateways) ? data.gateways : DEFAULT_GATEWAYS;
      resolve(list.length > 0 ? list : [...DEFAULT_GATEWAYS]);
    });
  });
}

function saveGateways(list) {
  return new Promise((resolve) => {
    chrome.storage.local.set({ gateways: list }, resolve);
  });
}

async function render() {
  const list = await getGateways();
  gwList.textContent = '';
  for (const gw of list) {
    const li = document.createElement('li');
    const span = document.createElement('span');
    span.textContent = gw;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'del';
    btn.textContent = 'Quitar';
    btn.addEventListener('click', async () => {
      const current = await getGateways();
      const next = current.filter((x) => x !== gw);
      await saveGateways(next.length > 0 ? next : [...DEFAULT_GATEWAYS]);
      setMsg('Lista de gateways actualizada.');
      render();
    });
    li.appendChild(span);
    li.appendChild(btn);
    gwList.appendChild(li);
  }
}

openForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const domain = normalizeDomain(openInput.value);
  if (!domain) {
    setMsg('Dominio .chain invalido (ej. web.chain).', true);
    return;
  }
  const url = chrome.runtime.getURL(`viewer.html?domain=${encodeURIComponent(domain)}`);
  chrome.tabs.create({ url });
});

addGwForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const norm = normalizeGateway(gwInput.value);
  if (!norm) {
    setMsg('Usa https://... (o http://127.0.0.1:puerto).', true);
    return;
  }
  if (norm.startsWith('https://')) {
    const originPattern = `${norm}/*`;
    const granted = await chrome.permissions.request({ origins: [originPattern] });
    if (!granted) {
      setMsg('Permiso rechazado para ese gateway HTTPS.', true);
      return;
    }
  }
  const current = await getGateways();
  if (!current.includes(norm)) {
    current.push(norm);
    await saveGateways(current);
  }
  gwInput.value = '';
  setMsg(`Gateway agregado: ${norm}`);
  render();
});

render();
