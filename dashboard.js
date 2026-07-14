/**
 * Russia Blocked GeoIP & Whitelist Checker — Extension Dashboard Controller
 */

// Keys for extension storage
const DB_KEYS = ['blocked', 'community', 'whitelist'];

// Global state
const state = {
  isLoaded: false,
  databases: {
    blocked: null,
    community: null,
    whitelist: null
  },
  metadata: {
    blocked: { lines: 0, lastUpdated: null, source: 'local' },
    community: { lines: 0, lastUpdated: null, source: 'local' },
    whitelist: { lines: 0, lastUpdated: null, source: 'local' }
  },
  userIpInfo: null,
  lastBulkResults: []
};

// DNS Resolution Providers
const DOH_PROVIDERS = [
  {
    name: 'Google DNS',
    getUrl: (domain, type) => `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${type}`,
    headers: {}
  },
  {
    name: 'AdGuard DNS',
    getUrl: (domain, type) => `https://dns.adguard-dns.com/resolve?name=${encodeURIComponent(domain)}&type=${type}`,
    headers: {}
  },
  {
    name: 'Cloudflare DNS',
    getUrl: (domain, type) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`,
    headers: { 'Accept': 'application/dns-json' }
  }
];

// Helper: Read cache from chrome.storage.local
async function getCache(key) {
  const res = await chrome.storage.local.get(key);
  return res[key] || null;
}

// Helper: Save cache to chrome.storage.local
async function setCache(key, val) {
  await chrome.storage.local.set({ [key]: val });
}

// High-Reliability Domain Resolver via DoH
async function resolveDomain(domain) {
  let cleanDomain = domain.trim().toLowerCase();
  
  // Safe extraction of host
  if (!/^https?:\/\//i.test(cleanDomain) && (cleanDomain.includes('/') || cleanDomain.includes(':'))) {
    cleanDomain = 'http://' + cleanDomain;
  }
  try {
    const url = new URL(cleanDomain);
    cleanDomain = url.hostname;
  } catch (e) {
    cleanDomain = cleanDomain.replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0].split(':')[0];
  }
  
  if (!cleanDomain) return [];
  
  for (const provider of DOH_PROVIDERS) {
    try {
      console.log(`Resolving domain ${cleanDomain} via ${provider.name}...`);
      const [aResponse, aaaaResponse] = await Promise.all([
        fetch(provider.getUrl(cleanDomain, 'A'), { headers: provider.headers }),
        fetch(provider.getUrl(cleanDomain, 'AAAA'), { headers: provider.headers })
      ]);
      
      if (!aResponse.ok || !aaaaResponse.ok) {
        throw new Error(`Response error for ${provider.name}`);
      }
      
      const aData = await aResponse.json();
      const aaaaData = await aaaaResponse.json();
      const ips = [];
      
      if (aData.Answer) {
        aData.Answer.forEach(ans => {
          if (ans.type === 1) { // A
            ips.push({ ip: ans.data, type: 'IPv4' });
          }
        });
      }
      
      if (aaaaData.Answer) {
        aaaaData.Answer.forEach(ans => {
          if (ans.type === 28) { // AAAA
            ips.push({ ip: ans.data, type: 'IPv6' });
          }
        });
      }
      
      return ips;
    } catch (e) {
      console.warn(`DoH resolver ${provider.name} failed:`, e);
    }
  }
  return [];
}

// UI Loader Progress
function updateLoadingStatus(message, progress) {
  const progressBar = document.getElementById('loading-bar-fill');
  const progressText = document.getElementById('loading-status-text');
  
  if (progressBar) progressBar.style.width = `${progress}%`;
  if (progressText) progressText.innerText = message;
}

// Database Compilation
function compileAndStoreDatabase(key, text, source, timestamp) {
  if (typeof IpLookupEngine === 'undefined') {
    console.error('IpLookupEngine not loaded in options page context!');
    return;
  }
  const compiled = IpLookupEngine.compileCidrList(text);
  state.databases[key] = compiled;
  state.metadata[key] = {
    lines: compiled.ip4Ranges.length + compiled.ip6Ranges.length,
    lastUpdated: timestamp || new Date().toISOString(),
    source: source
  };
}

// Load databases on start
async function initDatabases(forceUpdate = false) {
  state.isLoaded = false;
  document.getElementById('loading-overlay').classList.add('active');
  
  try {
    const keys = DB_KEYS;
    const localPaths = {
      blocked: 'data/ru-blocked.txt',
      community: 'data/ru-blocked-community.txt',
      whitelist: 'data/ru-whitelist.txt'
    };
    
    const labelMapping = {
      blocked: 'Реестр РКН (ru-blocked)',
      community: 'Комьюнити (ru-blocked-community)',
      whitelist: 'Вайтлист РФ (ru-whitelist)'
    };
    
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      const percent = Math.floor((i / keys.length) * 100);
      updateLoadingStatus(`Загрузка ${labelMapping[key]}...`, percent);
      
      let cache = forceUpdate ? null : await getCache(key);
      
      if (cache && cache.text) {
        compileAndStoreDatabase(key, cache.text, 'cache', cache.updatedAt);
      } else {
        const url = chrome.runtime.getURL(localPaths[key]);
        const response = await fetch(url);
        if (!response.ok) throw new Error(`Не удалось загрузить bundled file ${localPaths[key]}`);
        
        const text = await response.text();
        const updatedAt = new Date().toISOString();
        
        await setCache(key, { text, updatedAt });
        compileAndStoreDatabase(key, text, 'local', updatedAt);
      }
    }
    
    updateLoadingStatus('Списков баз подготовлены!', 100);
    setTimeout(() => {
      document.getElementById('loading-overlay').classList.remove('active');
    }, 500);
    
    state.isLoaded = true;
    updateStatsDashboard();
    detectUserIP();
  } catch (err) {
    console.error('Database initialization failed:', err);
    updateLoadingStatus(`Ошибка инициализации: ${err.message}`, 100);
    alert(`Ошибка загрузки баз данных: ${err.message}`);
  }
}

// Synchronize all databases from GitHub repository
async function syncLatestFromGithub() {
  const syncBtn = document.getElementById('sync-github-btn');
  if (!syncBtn) return;
  
  syncBtn.disabled = true;
  syncBtn.innerText = 'Синхронизация...';
  
  document.getElementById('loading-overlay').classList.add('active');
  updateLoadingStatus('Подключение к GitHub...', 10);
  
  const urls = {
    blocked: 'https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/text/ru-blocked.txt',
    community: 'https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/text/ru-blocked-community.txt',
    whitelist: 'https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/text/ru-whitelist.txt'
  };
  
  const labelMapping = {
    blocked: 'Реестр РКН (GitHub)',
    community: 'Комьюнити (GitHub)',
    whitelist: 'Вайтлист РФ (GitHub)'
  };
  
  try {
    const keys = DB_KEYS;
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      const percent = 10 + Math.floor((i / keys.length) * 80);
      updateLoadingStatus(`Загрузка ${labelMapping[key]}...`, percent);
      
      const res = await fetch(urls[key]);
      if (!res.ok) throw new Error(`Ошибка загрузки ${labelMapping[key]} (${res.status})`);
      
      const text = await res.text();
      const updatedAt = new Date().toISOString();
      
      await setCache(key, { text, updatedAt });
      compileAndStoreDatabase(key, text, 'github', updatedAt);
    }
    
    updateLoadingStatus('Обновление фонового скрипта...', 95);
    
    // Command the background worker to reload compiled databases immediately
    chrome.runtime.sendMessage({ action: 'reloadDatabases' }, (response) => {
      if (chrome.runtime.lastError || !response || !response.success) {
        console.warn('Фоновый скрипт не ответил на перезагрузку баз. Они обновятся при следующем старте.');
      } else {
        console.log('Фоновые базы успешно синхронизированы!');
      }
      
      updateLoadingStatus('Синхронизация завершена!', 100);
      setTimeout(() => {
        document.getElementById('loading-overlay').classList.remove('active');
      }, 500);
      
      alert('Базы данных расширения успешно обновлены с GitHub и синхронизированы с фоновым скриптом!');
      updateStatsDashboard();
      detectUserIP();
    });
    
  } catch (err) {
    console.error('Sync failed:', err);
    updateLoadingStatus(`Ошибка синхронизации: ${err.message}`, 100);
    setTimeout(() => {
      document.getElementById('loading-overlay').classList.remove('active');
    }, 1500);
    alert(`Не удалось синхронизировать базы с GitHub: ${err.message}. Возможно, нет интернет-соединения.`);
  } finally {
    syncBtn.disabled = false;
    syncBtn.innerHTML = '<svg class="btn-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/></svg> Обновить базы с GitHub';
  }
}

// Clear browser cache and reset to extension bundle defaults
async function clearLocalCache() {
  if (!confirm('Вы уверены, что хотите сбросить кэш баз данных? Базы будут сброшены до стандартных файлов, поставляемых с расширением.')) {
    return;
  }
  
  try {
    for (const key of DB_KEYS) {
      await setCache(key, null);
    }
    
    // Command database initialization with forceUpdate
    await initDatabases(true);
    
    // Notify background worker to reload
    chrome.runtime.sendMessage({ action: 'reloadDatabases' }, () => {
      alert('Кэш успешно очищен, базы сброшены к дефолтным значениям пакета расширения.');
    });
  } catch (e) {
    alert(`Ошибка при очистке кэша: ${e.message}`);
  }
}

// Detect and verify user's public IP status
async function detectUserIP() {
  const badgeEl = document.getElementById('user-ip-badge');
  if (!badgeEl) return;
  
  badgeEl.innerHTML = '<span class="spinner-small"></span> Определение IP...';
  
  try {
    const res = await fetch('https://api.ipify.org?format=json');
    if (!res.ok) throw new Error('API Error');
    const data = await res.json();
    const userIp = data.ip;
    
    if (typeof IpLookupEngine === 'undefined') return;
    
    const check = IpLookupEngine.checkIP(userIp, state.databases);
    state.userIpInfo = check;
    
    let statusClass = 'status-direct';
    let statusText = '🟢 Direct (Не заблокирован)';
    
    if (check.category === 'whitelist') {
      statusClass = 'status-whitelist';
      statusText = '🟢 Разрешен (Вайтлист)';
    } else if (check.category === 'blocked') {
      statusClass = 'status-blocked';
      statusText = '🔴 Заблокирован (РКН)';
    } else if (check.category === 'blocked-community') {
      statusClass = 'status-community';
      statusText = '🟡 Заблокирован (Комьюнити)';
    }
    
    badgeEl.className = `user-ip-badge ${statusClass}`;
    badgeEl.innerHTML = `Ваш IP: <strong>${userIp}</strong> — <span class="badge-status-val">${statusText}</span>`;
  } catch (e) {
    badgeEl.className = 'user-ip-badge status-unknown';
    badgeEl.innerHTML = 'Не удалось автоматически определить ваш IP';
  }
}

// Update settings UI statistics cards
function updateStatsDashboard() {
  const updateCard = (idPrefix, key) => {
    const countEl = document.getElementById(`${idPrefix}-count`);
    const dateEl = document.getElementById(`${idPrefix}-date`);
    const meta = state.metadata[key];
    
    if (countEl && meta) countEl.innerText = meta.lines.toLocaleString();
    if (dateEl && meta) {
      const date = new Date(meta.lastUpdated);
      dateEl.innerText = `${date.toLocaleDateString()} ${date.toLocaleTimeString()}`;
    }
  };
  
  updateCard('stats-blocked', 'blocked');
  updateCard('stats-community', 'community');
  updateCard('stats-whitelist', 'whitelist');
}

// Single IP / Domain Lookup Handler
async function handleSingleCheck(e) {
  if (e) e.preventDefault();
  
  const inputEl = document.getElementById('single-ip-input');
  const resultsContainer = document.getElementById('single-check-results');
  
  if (!inputEl || !resultsContainer) return;
  
  const query = inputEl.value.trim();
  if (!query) return;
  
  resultsContainer.innerHTML = `
    <div class="checking-placeholder animate-pulse">
      <span class="spinner-medium"></span> Проверка хоста <strong>${query}</strong>...
    </div>
  `;
  
  if (typeof IpLookupEngine === 'undefined') return;
  const isIp = IpLookupEngine.isIPv4(query) || IpLookupEngine.isIPv6(query);
  
  if (isIp) {
    const res = IpLookupEngine.checkIP(query, state.databases);
    setTimeout(() => {
      resultsContainer.innerHTML = '';
      renderSingleCheckResult(res);
    }, 200);
  } else {
    const resolved = await resolveDomain(query);
    
    if (resolved.length === 0) {
      resultsContainer.innerHTML = `
        <div class="result-card result-card-error animate-fade-in">
          <div class="result-header">
            <span class="result-icon">⚠️</span>
            <div>
              <h3 class="result-title">Ошибка разрешения</h3>
              <p class="result-ip-label">${query}</p>
            </div>
          </div>
          <p class="result-desc">Не удалось преобразовать доменное имя в IP-адрес. Проверьте правильность домена или подключение к интернету.</p>
        </div>
      `;
      return;
    }
    
    resultsContainer.innerHTML = `<h4 class="domain-resolution-title">Разрешено адресов для <strong>${query}</strong>: ${resolved.length}</h4>`;
    
    for (let item of resolved) {
      const res = IpLookupEngine.checkIP(item.ip, state.databases);
      renderSingleCheckResult(res, true, { domain: query });
    }
  }
}

// Render dynamic card results
function renderSingleCheckResult(result, isDomain = false, resolvedIp = null) {
  const resultsContainer = document.getElementById('single-check-results');
  if (!resultsContainer) return;
  
  let cardClass = 'result-card-direct';
  let statusTitle = 'Свободный доступ';
  let statusDescription = 'Этот IP-адрес не обнаружен в базах ограничений. Трафик идет напрямую.';
  let icon = '🟢';
  
  if (result.category === 'whitelist') {
    cardClass = 'result-card-whitelist';
    statusTitle = 'Официальный Вайтлист';
    statusDescription = 'IP находится в списке исключений (ru-whitelist). Доступ разрешен гарантированно.';
    icon = '🛡️';
  } else if (result.category === 'blocked') {
    cardClass = 'result-card-blocked';
    statusTitle = 'Блокировка РКН';
    statusDescription = 'IP-адрес внесен в официальный выгрузочный реестр Роскомнадзора (ru-blocked).';
    icon = '🔴';
  } else if (result.category === 'blocked-community') {
    cardClass = 'result-card-community';
    statusTitle = 'Блокировка Комьюнити';
    statusDescription = 'Адрес заблокирован согласно народным спискам блокировок (Antifilter Community).';
    icon = '🟡';
  }
  
  const card = document.createElement('div');
  card.className = `result-card ${cardClass} animate-fade-in`;
  
  let headerHtml = `
    <div class="result-header">
      <span class="result-icon">${icon}</span>
      <div>
        <h3 class="result-title">${statusTitle}</h3>
        <p class="result-ip-label">${result.ip}</p>
      </div>
    </div>
  `;
  
  let detailsHtml = `
    <div class="result-details">
      <div class="detail-item">
        <span class="detail-label">Статус проверки</span>
        <span class="detail-value status-badge-${result.category}">${result.category.toUpperCase()}</span>
      </div>
      <div class="detail-item">
        <span class="detail-label">Тип протокола</span>
        <span class="detail-value">IPv${result.version}</span>
      </div>
  `;
  
  if (result.matchedCidr) {
    detailsHtml += `
      <div class="detail-item">
        <span class="detail-label">Совпавшая подсеть (CIDR)</span>
        <span class="detail-value highlight-cidr">${result.matchedCidr}</span>
      </div>
      <div class="detail-item">
        <span class="detail-label">Источник базы данных</span>
        <span class="detail-value">${result.source}</span>
      </div>
    `;
  } else {
    detailsHtml += `
      <div class="detail-item">
        <span class="detail-label">Совпадения</span>
        <span class="detail-value">Нет (Маршрут Direct)</span>
      </div>
    `;
  }
  
  if (isDomain && resolvedIp) {
    detailsHtml += `
      <div class="detail-item">
        <span class="detail-label">Проверяемый хост</span>
        <span class="detail-value">${resolvedIp.domain}</span>
      </div>
    `;
  }
  
  detailsHtml += `</div>`;
  
  card.innerHTML = headerHtml + `<p class="result-desc">${statusDescription}</p>` + detailsHtml;
  resultsContainer.appendChild(card);
}

// Bulk scan
async function handleBulkCheck() {
  const textarea = document.getElementById('bulk-input');
  const tbody = document.getElementById('bulk-results-body');
  const countEl = document.getElementById('bulk-checked-count');
  
  if (!textarea || !tbody) return;
  if (typeof IpLookupEngine === 'undefined') return;
  
  const lines = textarea.value.split('\n').map(l => l.trim()).filter(l => l.length > 0);
  if (lines.length === 0) {
    alert('Пожалуйста, введите хотя бы один IP-адрес или домен.');
    return;
  }
  
  tbody.innerHTML = `<tr><td colspan="5" class="text-center py-4"><span class="spinner-small"></span> Запуск пакетной проверки...</td></tr>`;
  countEl.innerText = `0 / ${lines.length}`;
  
  const results = [];
  let checkedCount = 0;
  
  for (let line of lines) {
    const isIp = IpLookupEngine.isIPv4(line) || IpLookupEngine.isIPv6(line);
    
    if (isIp) {
      const res = IpLookupEngine.checkIP(line, state.databases);
      results.push({
        input: line,
        ip: line,
        category: res.category,
        matchedCidr: res.matchedCidr || '-',
        source: res.source || 'Direct трафик'
      });
    } else {
      const ips = await resolveDomain(line);
      if (ips.length === 0) {
        results.push({
          input: line,
          ip: 'DNS Fail',
          category: 'error',
          matchedCidr: '-',
          source: 'Домен не разрешен'
        });
      } else {
        for (let item of ips) {
          const res = IpLookupEngine.checkIP(item.ip, state.databases);
          results.push({
            input: line,
            ip: item.ip,
            category: res.category,
            matchedCidr: res.matchedCidr || '-',
            source: res.source || 'Direct трафик'
          });
        }
      }
    }
    
    checkedCount++;
    countEl.innerText = `${checkedCount} / ${lines.length}`;
  }
  
  tbody.innerHTML = '';
  
  const categoryLabels = {
    direct: '🟢 Direct',
    whitelist: '🛡️ Вайтлист',
    blocked: '🔴 Блокирован (РКН)',
    'blocked-community': '🟡 Блокирован (Комьюнити)',
    error: '⚠️ Ошибка DNS'
  };
  
  results.forEach((row, index) => {
    const tr = document.createElement('tr');
    tr.className = `bulk-row-${row.category}`;
    tr.innerHTML = `
      <td>${index + 1}</td>
      <td><strong>${row.input}</strong></td>
      <td><code class="text-xs">${row.ip}</code></td>
      <td><span class="status-badge-${row.category} text-xs font-semibold">${categoryLabels[row.category]}</span></td>
      <td><code class="text-xs text-gray-400">${row.matchedCidr}</code></td>
    `;
    tbody.appendChild(tr);
  });
  
  state.lastBulkResults = results;
}

// Bulk results export
function exportBulkResults(format) {
  if (!state.lastBulkResults || state.lastBulkResults.length === 0) {
    alert('Нет данных для экспорта. Сначала проведите пакетную проверку.');
    return;
  }
  
  let content = '';
  let filename = `geoip_check_results_${new Date().toISOString().slice(0, 10)}`;
  let mimeType = 'text/plain';
  
  if (format === 'csv') {
    content = '№,Запрос,IP,Категория,CIDR,Источник\n';
    state.lastBulkResults.forEach((row, i) => {
      content += `${i + 1},"${row.input}","${row.ip}","${row.category}","${row.matchedCidr}","${row.source}"\n`;
    });
    filename += '.csv';
    mimeType = 'text/csv';
  } else if (format === 'json') {
    content = JSON.stringify(state.lastBulkResults, null, 2);
    filename += '.json';
    mimeType = 'application/json';
  }
  
  const blob = new Blob([content], { type: mimeType });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

// Subnet explorer search
let explorerTimeout = null;
function handleExplorerSearch() {
  clearTimeout(explorerTimeout);
  explorerTimeout = setTimeout(() => {
    const input = document.getElementById('explorer-search-input');
    const select = document.getElementById('explorer-category-select');
    const tbody = document.getElementById('explorer-results-body');
    
    if (!input || !select || !tbody) return;
    
    const query = input.value.trim().toLowerCase();
    const category = select.value;
    
    tbody.innerHTML = `<tr><td colspan="4" class="text-center py-4"><span class="spinner-small"></span> Поиск...</td></tr>`;
    
    const db = state.databases[category];
    if (!db) {
      tbody.innerHTML = `<tr><td colspan="4" class="text-center py-4 text-gray-500">База данных не загружена</td></tr>`;
      return;
    }
    
    const allRanges = [
      ...db.ip4Ranges.map(r => ({ ...r, type: 'IPv4' })),
      ...db.ip6Ranges.map(r => ({ ...r, type: 'IPv6' }))
    ];
    
    let filtered = allRanges;
    if (query) {
      filtered = allRanges.filter(r => r.cidr.toLowerCase().includes(query));
    }
    
    const limit = 100;
    const items = filtered.slice(0, limit);
    
    tbody.innerHTML = '';
    
    if (items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" class="text-center py-4 text-gray-500">Совпадений в базе не найдено</td></tr>`;
      return;
    }
    
    items.forEach((item, index) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${index + 1}</td>
        <td><span class="badge-${item.type === 'IPv4' ? 'ipv4' : 'ipv6'}">${item.type}</span></td>
        <td><strong class="text-sm highlight-cidr">${item.cidr}</strong></td>
        <td><code class="text-xs text-gray-400">${item.start.toString()} - ${item.end.toString()}</code></td>
      `;
      tbody.appendChild(tr);
    });
    
    const counter = document.getElementById('explorer-results-count');
    if (counter) {
      counter.innerText = `Показано ${items.length} из ${filtered.length.toLocaleString()} правил`;
    }
  }, 300);
}

// Navigation Tabs Switcher
function setupTabs() {
  const tabs = document.querySelectorAll('.tab-btn');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      tabs.forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
      
      tab.classList.add('active');
      const targetId = tab.dataset.tab;
      const content = document.getElementById(targetId);
      if (content) content.classList.add('active');
      
      if (targetId === 'explorer') {
        handleExplorerSearch();
      }
    });
  });
}

// Bootstrap Initialization
document.addEventListener('DOMContentLoaded', () => {
  setupTabs();
  
  // Forms submit handlers
  const singleForm = document.getElementById('single-check-form');
  if (singleForm) {
    singleForm.addEventListener('submit', handleSingleCheck);
  }
  
  const bulkBtn = document.getElementById('bulk-check-btn');
  if (bulkBtn) {
    bulkBtn.addEventListener('click', handleBulkCheck);
  }
  
  // Exports
  const expCsv = document.getElementById('export-csv-btn');
  if (expCsv) expCsv.addEventListener('click', () => exportBulkResults('csv'));
  const expJson = document.getElementById('export-json-btn');
  if (expJson) expJson.addEventListener('click', () => exportBulkResults('json'));
  
  // Explorer searches
  const expInput = document.getElementById('explorer-search-input');
  const expSelect = document.getElementById('explorer-category-select');
  if (expInput) expInput.addEventListener('input', handleExplorerSearch);
  if (expSelect) expSelect.addEventListener('change', handleExplorerSearch);
  
  // Synchronization / Reset
  const syncBtn = document.getElementById('sync-github-btn');
  if (syncBtn) syncBtn.addEventListener('click', syncLatestFromGithub);
  const clearBtn = document.getElementById('clear-cache-btn');
  if (clearBtn) clearBtn.addEventListener('click', clearLocalCache);
  
  // Start up
  initDatabases();
});
