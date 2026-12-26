'use strict';

const CHAIN_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.chain$/;

function extractSafeChainDomain(input) {
  if (typeof input !== 'string') return null;
  let cleaned = input.trim().toLowerCase();
  if (!cleaned) return null;

  try {
    if (cleaned.includes('://')) {
      const parsed = new URL(cleaned);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
      cleaned = parsed.hostname.toLowerCase();
    } else {
      cleaned = cleaned.split('/')[0].split('?')[0].split('#')[0].replace(/:\d+$/, '');
    }
  } catch (_err) {
    return null;
  }

  cleaned = cleaned.replace(/\.+$/, '');
  if (!cleaned.endsWith('.chain') && !cleaned.includes(' ')) {
    cleaned = `${cleaned}.chain`;
  }
  if (cleaned.length > 253 || cleaned.includes('..') || !CHAIN_DOMAIN_RE.test(cleaned)) {
    return null;
  }
  return cleaned;
}

function viewerUrlFor(domain) {
  return chrome.runtime.getURL(`viewer.html?domain=${encodeURIComponent(domain)}`);
}

chrome.webNavigation.onBeforeNavigate.addListener(
  (details) => {
    if (details.frameId !== 0) return;
    const domain = extractSafeChainDomain(details.url);
    if (!domain) return;
    chrome.tabs.update(details.tabId, { url: viewerUrlFor(domain) });
  },
  { url: [{ hostSuffix: '.chain' }] }
);

chrome.omnibox.onInputEntered.addListener((text, disposition) => {
  const domain = extractSafeChainDomain(text);
  if (!domain) return;
  const targetUrl = viewerUrlFor(domain);
  if (disposition === 'newForegroundTab') {
    chrome.tabs.create({ url: targetUrl });
  } else if (disposition === 'newBackgroundTab') {
    chrome.tabs.create({ url: targetUrl, active: false });
  } else {
    chrome.tabs.update({ url: targetUrl });
  }
});
