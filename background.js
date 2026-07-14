/**
 * Russia Blocked GeoIP & Whitelist Checker
 * Background Service Worker (Manifest V3)
 */

// Synchronously load the IP Lookup Engine
importScripts('ip-lookup.js');

// Global States
const DB_KEYS = ['blocked', 'community', 'whitelist'];
const compiledDatabases = {
  blocked: null,
  community: null,
  whitelist: null
};
const rawTextDatabases = {
  blocked: '',
  community: '',
  whitelist: ''
};
const metadata = {
  blocked: { lines: 0, lastUpdated: null },
  community: { lines: 0, lastUpdated: null },
  whitelist: { lines: 0, lastUpdated: null }
};

// Store active tab IP and classification state
// Key: tabId, Value: { domain, ip, category, matchedCidr, source, allIps }
const tabStates = new Map();

// Helper to load and compile databases
async function loadDatabases() {
  console.log('Loading databases in background service worker...');
  const data = await chrome.storage.local.get(DB_KEYS);
  
  for (const key of DB_KEYS) {
    let text = '';
    let updatedAt = '';
    
    if (data[key] && data[key].text) {
      text = data[key].text;
      updatedAt = data[key].updatedAt;
      console.log(`Database [${key}] loaded from chrome.storage.local`);
    } else {
      // Fetch bundled file in extension package
      try {
        const fileBasename = key === 'community' ? 'ru-blocked-community' : `ru-${key}`;
        const url = chrome.runtime.getURL(`data/${fileBasename}.txt`);
        console.log(`Fetching bundled file: ${url}`);
        const res = await fetch(url);
        if (res.ok) {
          text = await res.text();
          updatedAt = new Date().toISOString();
          // Store it in cache for faster startup next time
          await chrome.storage.local.set({ [key]: { text, updatedAt } });
          console.log(`Database [${key}] loaded from bundle and cached in storage`);
        } else {
          console.error(`Bundled file not found: data/${fileBasename}.txt`);
        }
      } catch (e) {
        console.error(`Failed to load bundled list for ${key}:`, e);
      }
    }
    
    rawTextDatabases[key] = text;
    if (text && typeof IpLookupEngine !== 'undefined') {
      const compiled = IpLookupEngine.compileCidrList(text);
      compiledDatabases[key] = compiled;
      metadata[key] = {
        lines: compiled.ip4Ranges.length + compiled.ip6Ranges.length,
        lastUpdated: updatedAt
      };
      console.log(`Database [${key}] compiled. Total ranges: ${metadata[key].lines}`);
    } else {
      console.warn(`Engine undefined or no text for [${key}]`);
    }
  }
}

// Perform RKN Whitelist/Blacklist matching
function checkIpAndGetState(ip) {
  if (!ip) return { category: 'direct', matchedCidr: null, source: null };
  
  // Clean IPv6 brackets if any
  const cleanIp = ip.replace(/^\[/, '').replace(/\]$/, '');
  
  if (typeof IpLookupEngine === 'undefined') {
    console.error('IpLookupEngine is not available in background worker!');
    return { category: 'direct', matchedCidr: null, source: null };
  }
  
  const check = IpLookupEngine.checkIP(cleanIp, compiledDatabases);
  return {
    category: check.category,
    matchedCidr: check.matchedCidr,
    source: check.source
  };
}

// Intercept web requests to capture the exact IP address the browser connected to
chrome.webRequest.onResponseStarted.addListener(
  (details) => {
    // Only capture main_frame (primary page loads) inside normal tabs
    if (details.tabId > 0 && details.type === 'main_frame') {
      const ip = details.ip;
      if (!ip) return;
      
      try {
        const url = new URL(details.url);
        const domain = url.hostname;
        
        console.log(`Captured IP via WebRequest: ${domain} -> ${ip}`);
        const lookup = checkIpAndGetState(ip);
        
        tabStates.set(details.tabId, {
          domain,
          ip,
          category: lookup.category,
          matchedCidr: lookup.matchedCidr,
          source: lookup.source,
          allIps: [{ ip, type: ip.includes(':') ? 'IPv6' : 'IPv4' }]
        });
        
        updateTabBadge(details.tabId);
      } catch (e) {
        console.error('Error parsing webRequest URL:', e);
      }
    }
  },
  { urls: ['<all_urls>'], types: ['main_frame'] }
);

// Dynamic Badge Updates
function updateTabBadge(tabId) {
  const state = tabStates.get(tabId);
  if (!state) {
    chrome.action.setBadgeText({ tabId, text: '' });
    return;
  }
  
  let badgeText = '';
  let color = '#7f8c8d'; // Gray default
  
  if (state.category === 'whitelist') {
    badgeText = 'WL';
    color = '#10b981'; // Emerald Green
  } else if (state.category === 'blocked') {
    badgeText = 'RKN';
    color = '#ef4444'; // Red
  } else if (state.category === 'blocked-community') {
    badgeText = 'COM';
    color = '#eab308'; // Yellow/Amber
  }
  
  chrome.action.setBadgeText({ tabId, text: badgeText });
  if (badgeText) {
    chrome.action.setBadgeBackgroundColor({ tabId, color });
    // Support text color if available
    try {
      chrome.action.setBadgeTextColor({ tabId, color: '#ffffff' });
    } catch(e) {}
  }
}

// Fallback: Resolve domains via background DNS-over-HTTPS if WebRequest didn't catch the IP
async function resolveDomainBackground(domain) {
  let cleanDomain = domain.trim().toLowerCase();
  cleanDomain = cleanDomain.replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0].split(':')[0];
  
  if (!cleanDomain || cleanDomain === 'newtab' || cleanDomain === 'extensions') return [];
  
  const providers = [
    {
      name: 'Google DNS',
      getUrl: (d, t) => `https://dns.google/resolve?name=${encodeURIComponent(d)}&type=${t}`
    },
    {
      name: 'AdGuard DNS',
      getUrl: (d, t) => `https://dns.adguard-dns.com/resolve?name=${encodeURIComponent(d)}&type=${t}`
    },
    {
      name: 'Cloudflare DNS',
      getUrl: (d, t) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(d)}&type=${t}`,
      headers: { 'Accept': 'application/dns-json' }
    }
  ];
  
  for (const provider of providers) {
    try {
      const [aRes, aaaaRes] = await Promise.all([
        fetch(provider.getUrl(cleanDomain, 'A'), { headers: provider.headers || {} }),
        fetch(provider.getUrl(cleanDomain, 'AAAA'), { headers: provider.headers || {} })
      ]);
      
      if (!aRes.ok || !aaaaRes.ok) continue;
      
      const aData = await aRes.json();
      const aaaaData = await aaaaRes.json();
      const ips = [];
      
      if (aData.Answer) {
        aData.Answer.forEach(ans => {
          if (ans.type === 1) ips.push({ ip: ans.data, type: 'IPv4' });
        });
      }
      if (aaaaData.Answer) {
        aaaaData.Answer.forEach(ans => {
          if (ans.type === 28) ips.push({ ip: ans.data, type: 'IPv6' });
        });
      }
      
      if (ips.length > 0) return ips;
    } catch (e) {
      console.warn(`Background DoH resolve failed for ${provider.name}:`, e);
    }
  }
  return [];
}

// Background tab listener: triggers checks when selecting tabs
async function updateTabStateForTabId(tabId) {
  try {
    chrome.tabs.get(tabId, async (tab) => {
      if (chrome.runtime.lastError || !tab || !tab.url) return;
      
      if (!tab.url.startsWith('http')) {
        chrome.action.setBadgeText({ tabId, text: '' });
        return;
      }
      
      const url = new URL(tab.url);
      const domain = url.hostname;
      
      // If we already captured via WebRequest, just update the badge
      const existingState = tabStates.get(tabId);
      if (existingState && existingState.domain === domain) {
        updateTabBadge(tabId);
        return;
      }
      
      // Fallback: Resolve using public DNS-over-HTTPS
      console.log(`DoH fallback triggered for active tab domain: ${domain}`);
      const ips = await resolveDomainBackground(domain);
      if (ips && ips.length > 0) {
        const ip = ips[0].ip;
        const lookup = checkIpAndGetState(ip);
        
        tabStates.set(tabId, {
          domain,
          ip,
          category: lookup.category,
          matchedCidr: lookup.matchedCidr,
          source: lookup.source,
          allIps: ips
        });
        updateTabBadge(tabId);
      } else {
        // Direct traffic status as neutral fallback
        chrome.action.setBadgeText({ tabId, text: '' });
      }
    });
  } catch (e) {
    console.error('Error updating active tab state:', e);
  }
}

// Tabs Events Listeners
chrome.tabs.onActivated.addListener((activeInfo) => {
  updateTabStateForTabId(activeInfo.tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' || changeInfo.url) {
    updateTabStateForTabId(tabId);
  }
});

// Clean up states when tabs are closed
chrome.tabs.onRemoved.addListener((tabId) => {
  tabStates.delete(tabId);
});

// Messages Handler
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === 'getTabState') {
    const tabId = message.tabId;
    const state = tabStates.get(tabId);
    sendResponse(state || null);
  } else if (message.action === 'reloadDatabases') {
    console.log('Reload message received. Reloading databases...');
    loadDatabases().then(() => {
      tabStates.clear();
      // Re-evaluate all active tabs
      chrome.tabs.query({ active: true }, (tabs) => {
        for (const tab of tabs) {
          updateTabStateForTabId(tab.id);
        }
      });
      sendResponse({ success: true, metadata });
    });
    return true; // async support
  } else if (message.action === 'getMetadata') {
    sendResponse({ metadata });
  } else if (message.action === 'checkIP') {
    if (typeof IpLookupEngine !== 'undefined') {
      const res = IpLookupEngine.checkIP(message.ip, compiledDatabases);
      sendResponse(res);
    } else {
      sendResponse({ error: 'Engine not loaded' });
    }
  }
});

// Service Worker Bootstrap
chrome.runtime.onInstalled.addListener(() => {
  loadDatabases().then(() => {
    console.log('RKN & Whitelist РФ extension successfully installed.');
  });
});

chrome.runtime.onStartup.addListener(() => {
  loadDatabases().then(() => {
    console.log('RKN & Whitelist РФ extension started.');
  });
});

// Self executing load
loadDatabases().then(() => {
  console.log('Background Service Worker initialized.');
});
