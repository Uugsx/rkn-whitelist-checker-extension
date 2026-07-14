/**
 * Russia Blocked GeoIP & Whitelist Checker — Popup Controller
 */

document.addEventListener('DOMContentLoaded', () => {
  initPopup();
  setupManualLookup();
  setupOptionsShortcut();
});

// Primary Popup Bootstrap
function initPopup() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs[0];
    if (!tab) {
      renderErrorCard('Unknown', 'Не удалось определить активную вкладку.');
      return;
    }

    // Skip Chrome System URLs, extensions page, etc.
    if (!tab.url || !tab.url.startsWith('http')) {
      renderSystemPageCard(tab);
      return;
    }

    // Request current tab routing status from the background script
    chrome.runtime.sendMessage({ action: 'getTabState', tabId: tab.id }, (response) => {
      const container = document.querySelector('.active-tab-section');
      const title = container ? container.querySelector('.section-title') : null;

      if (response && response.ip) {
        console.log('Tab state fetched from background service worker:', response);
        if (container) {
          container.innerHTML = '';
          if (title) container.appendChild(title);
        }
        
        if (response.allIps && response.allIps.length > 1) {
          for (const item of response.allIps) {
            chrome.runtime.sendMessage({ action: 'checkIP', ip: item.ip }, (checkResult) => {
              if (!chrome.runtime.lastError && checkResult) {
                renderActiveTabCard({
                  domain: response.domain,
                  ip: item.ip,
                  category: checkResult.category,
                  matchedCidr: checkResult.matchedCidr || '-',
                  source: checkResult.source || 'Direct трафик'
                }, container);
              }
            });
          }
        } else {
          renderActiveTabCard(response, container);
        }
      } else {
        console.log('Tab state not captured yet by background. Running DoH fallback lookup...');
        resolveAndRenderActiveTab(tab);
      }
    });
  });
}

// Fallback: Resolve active tab domain IP and perform lookup
async function resolveAndRenderActiveTab(tab) {
  try {
    const url = new URL(tab.url);
    const domain = url.hostname;
    
    const ips = await resolveDomainPopup(domain);
    if (ips && ips.length > 0) {
      const container = document.querySelector('.active-tab-section');
      const title = container ? container.querySelector('.section-title') : null;
      if (container) {
        container.innerHTML = '';
        if (title) container.appendChild(title);
      }
      
      for (const item of ips) {
        chrome.runtime.sendMessage({ action: 'checkIP', ip: item.ip }, (checkResult) => {
          if (!chrome.runtime.lastError && checkResult) {
            renderActiveTabCard({
              domain: domain,
              ip: item.ip,
              category: checkResult.category,
              matchedCidr: checkResult.matchedCidr || '-',
              source: checkResult.source || 'Direct трафик'
            }, container);
          }
        });
      }
    } else {
      renderErrorCard(domain, 'Не удалось разрешить доменное имя в IP-адрес. Проверьте подключение к сети.');
    }
  } catch (e) {
    console.error('DoH fallback failed in popup:', e);
    renderErrorCard('Ошибка', 'Не удалось проанализировать адрес страницы.');
  }
}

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

// Helper to resolve domains via public DoH endpoints inside the popup script
async function resolveDomainPopup(domain) {
  let cleanDomain = domain.trim().toLowerCase();
  cleanDomain = cleanDomain.replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0].split(':')[0];
  
  if (!cleanDomain || cleanDomain === 'newtab' || cleanDomain === 'extensions') return [];
  
  for (const provider of DOH_PROVIDERS) {
    try {
      const [aResponse, aaaaResponse] = await Promise.all([
        fetch(provider.getUrl(cleanDomain, 'A'), { headers: provider.headers || {} }),
        fetch(provider.getUrl(cleanDomain, 'AAAA'), { headers: provider.headers || {} })
      ]);
      
      if (!aResponse.ok || !aaaaResponse.ok) continue;
      
      const aData = await aResponse.json();
      const aaaaData = await aaaaResponse.json();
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
      console.warn(`DoH resolution failed in popup for ${provider.name}:`, e);
    }
  }
  return [];
}

// Render dynamic card showing active tab network status
function renderActiveTabCard(state, targetContainer = null) {
  const container = targetContainer || document.querySelector('.active-tab-section');
  if (!container) return;
  
  let cardClass = 'result-card-direct';
  let statusTitle = 'Свободный доступ';
  let statusDescription = 'Этот IP-адрес не обнаружен в базах блокировок. Трафик идет напрямую.';
  let icon = '🟢';
  
  if (state.category === 'whitelist') {
    cardClass = 'result-card-whitelist';
    statusTitle = 'Официальный Вайтлист';
    statusDescription = 'IP находится в официальном российском списке исключений (ru-whitelist).';
    icon = '🛡️';
  } else if (state.category === 'blocked') {
    cardClass = 'result-card-blocked';
    statusTitle = 'Блокировка РКН';
    statusDescription = 'IP-адрес внесен в официальный выгрузочный реестр Роскомнадзора (ru-blocked).';
    icon = '🔴';
  } else if (state.category === 'blocked-community') {
    cardClass = 'result-card-community';
    statusTitle = 'Блокировка Комьюнити';
    statusDescription = 'Адрес заблокирован согласно народным спискам блокировок (Antifilter Community).';
    icon = '🟡';
  }
  
  const card = document.createElement('div');
  card.className = `result-card ${cardClass} animate-fade-in`;
  card.style.marginTop = '0.5rem';
  
  let detailsHtml = `
    <div class="result-details">
      <div class="detail-item">
        <span class="detail-label">Статус проверки</span>
        <span class="detail-value status-badge-${state.category}">${state.category.toUpperCase()}</span>
      </div>
      <div class="detail-item">
        <span class="detail-label">Доменное имя</span>
        <span class="detail-value">${state.domain}</span>
      </div>
      <div class="detail-item">
        <span class="detail-label">Связанный IP</span>
        <span class="detail-value font-mono">${state.ip}</span>
      </div>
  `;
  
  if (state.matchedCidr && state.matchedCidr !== '-') {
    detailsHtml += `
      <div class="detail-item">
        <span class="detail-label">Подсеть (CIDR)</span>
        <span class="detail-value highlight-cidr">${state.matchedCidr}</span>
      </div>
      <div class="detail-item">
        <span class="detail-label">Источник правила</span>
        <span class="detail-value">${state.source || 'Неизвестно'}</span>
      </div>
    `;
  }
  
  detailsHtml += `</div>`;
  
  card.innerHTML = `
    <div class="result-header">
      <span class="result-icon">${icon}</span>
      <div>
        <h3 class="result-title">${statusTitle}</h3>
        <p class="result-ip-label">${state.domain}</p>
      </div>
    </div>
    <p class="result-desc">${statusDescription}</p>
    ${detailsHtml}
  `;
  
  container.appendChild(card);
}

// Render System Pages status
function renderSystemPageCard(tab) {
  const container = document.querySelector('.active-tab-section');
  if (!container) return;
  
  const title = container.querySelector('.section-title');
  container.innerHTML = '';
  if (title) container.appendChild(title);

  const card = document.createElement('div');
  card.className = `result-card result-card-direct animate-fade-in`;
  card.style.marginTop = '0.5rem';
  
  card.innerHTML = `
    <div class="result-header">
      <span class="result-icon">⚙️</span>
      <div>
        <h3 class="result-title">Системная страница</h3>
        <p class="result-ip-label">Браузерная вкладка</p>
      </div>
    </div>
    <p class="result-desc">Внутренние страницы браузера (например, настройки, расширения или пустые вкладки) обрабатываются Chrome локально и не направляются в сеть.</p>
    <div class="result-details">
      <div class="detail-item">
        <span class="detail-label">Адрес страницы</span>
        <span class="detail-value">${tab.url ? tab.url.split('//')[0] + '//...' : 'Local'}</span>
      </div>
      <div class="detail-item">
        <span class="detail-label">Статус проверки</span>
        <span class="detail-value status-badge-direct">ИГНОРИРОВАНО</span>
      </div>
    </div>
  `;
  container.appendChild(card);
}

// Render Error status card
function renderErrorCard(host, errorText) {
  const container = document.querySelector('.active-tab-section');
  if (!container) return;
  
  const title = container.querySelector('.section-title');
  container.innerHTML = '';
  if (title) container.appendChild(title);

  const card = document.createElement('div');
  card.className = `result-card result-card-error animate-fade-in`;
  card.style.marginTop = '0.5rem';
  
  card.innerHTML = `
    <div class="result-header">
      <span class="result-icon">⚠️</span>
      <div>
        <h3 class="result-title">Ошибка проверки</h3>
        <p class="result-ip-label">${host}</p>
      </div>
    </div>
    <p class="result-desc">${errorText}</p>
  `;
  container.appendChild(card);
}

// Manual Check UI Handler
function setupManualLookup() {
  const form = document.getElementById('popup-lookup-form');
  const resultsContainer = document.getElementById('manual-lookup-results');
  
  if (!form || !resultsContainer) return;
  
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const inputEl = document.getElementById('manual-ip-input');
    const query = inputEl.value.trim();
    if (!query) return;
    
    resultsContainer.innerHTML = `
      <div class="checking-placeholder animate-pulse">
        <span class="spinner-small"></span> Анализ узла <strong>${query}</strong>...
      </div>
    `;
    
    // Check if input is IPv4 or IPv6
    const ipv4Regex = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    const ipv6Regex = /:/;
    const isIp = ipv4Regex.test(query) || ipv6Regex.test(query);
    
    if (isIp) {
      chrome.runtime.sendMessage({ action: 'checkIP', ip: query }, (res) => {
        resultsContainer.innerHTML = '';
        if (chrome.runtime.lastError || !res || !res.isValid) {
          resultsContainer.innerHTML = `
            <div class="result-card result-card-error animate-fade-in mt-2">
              <p class="result-desc">Ошибка: Неверный формат IP-адреса или сбой проверки.</p>
            </div>
          `;
          return;
        }
        renderManualResult(res, query);
      });
    } else {
      const ips = await resolveDomainPopup(query);
      resultsContainer.innerHTML = '';
      if (ips.length === 0) {
        resultsContainer.innerHTML = `
          <div class="result-card result-card-error animate-fade-in mt-2">
            <p class="result-desc">Ошибка: Не удалось разрешить доменное имя <strong>${query}</strong> в IP.</p>
          </div>
        `;
        return;
      }
      
      const titleEl = document.createElement('h4');
      titleEl.className = 'domain-resolution-title';
      titleEl.style.fontSize = '0.75rem';
      titleEl.style.fontWeight = '700';
      titleEl.style.margin = '0.5rem 0 0.25rem 0.25rem';
      titleEl.style.color = 'var(--text-secondary)';
      titleEl.innerHTML = `Разрешено адресов для <strong>${query}</strong>: ${ips.length}`;
      resultsContainer.appendChild(titleEl);
      
      for (const item of ips) {
        chrome.runtime.sendMessage({ action: 'checkIP', ip: item.ip }, (res) => {
          if (!chrome.runtime.lastError && res && res.isValid) {
            renderManualResult({
              ...res,
              domain: query,
              ip: item.ip
            }, query, true);
          }
        });
      }
    }
  });
}

// Render the manual search result below the lookup field
function renderManualResult(result, originalQuery, isDomain = false) {
  const container = document.getElementById('manual-lookup-results');
  if (!container) return;
  
  let cardClass = 'result-card-direct';
  let statusTitle = 'Прямой доступ';
  let icon = '🟢';
  
  if (result.category === 'whitelist') {
    cardClass = 'result-card-whitelist';
    statusTitle = 'Вайтлист РФ';
    icon = '🛡️';
  } else if (result.category === 'blocked') {
    cardClass = 'result-card-blocked';
    statusTitle = 'Блокировка РКН';
    icon = '🔴';
  } else if (result.category === 'blocked-community') {
    cardClass = 'result-card-community';
    statusTitle = 'Блокирован (Комьюнити)';
    icon = '🟡';
  }
  
  let subText = isDomain ? `Домен разрешен в IP: <strong>${result.ip}</strong>` : `Тип: IPv${result.version}`;
  let matchedHtml = '';
  
  if (result.matchedCidr && result.matchedCidr !== '-') {
    matchedHtml = `
      <div class="detail-item" style="margin-top: 0.25rem;">
        <span class="detail-label">Подсеть:</span>
        <span class="detail-value highlight-cidr">${result.matchedCidr}</span>
      </div>
      <div class="detail-item" style="margin-top: 0.25rem;">
        <span class="detail-label">База данных:</span>
        <span class="detail-value" style="font-size:0.7rem; color:var(--text-secondary);">${result.source}</span>
      </div>
    `;
  }
  
  const card = document.createElement('div');
  card.className = `result-card ${cardClass} animate-fade-in`;
  card.style.marginTop = '0.5rem';
  card.style.padding = '0.75rem 1rem';
  
  card.innerHTML = `
    <div class="result-header" style="margin-bottom: 0.35rem; gap: 0.5rem;">
      <span style="font-size:1.2rem;">${icon}</span>
      <div>
        <h4 style="font-family:var(--font-logo); font-weight:700; font-size:0.85rem; color:#fff;">${statusTitle}</h4>
        <p style="font-size:0.7rem; color:var(--text-muted); font-family:monospace;">${result.ip}</p>
      </div>
    </div>
    <p style="font-size:0.75rem; color:var(--text-secondary); margin-bottom: 0.5rem;">${subText}</p>
    
    <div class="result-details" style="padding: 0.5rem; gap: 0.25rem;">
      <div class="detail-item">
        <span class="detail-label">Результат:</span>
        <span class="detail-value status-badge-${result.category}" style="font-size:0.65rem; padding:0.05rem 0.25rem;">${result.category.toUpperCase()}</span>
      </div>
      ${matchedHtml}
    </div>
  `;
  container.appendChild(card);
}

// Redirect shortcut to dashboard options panel
function setupOptionsShortcut() {
  const btn = document.getElementById('open-dashboard-btn');
  if (!btn) return;
  
  btn.addEventListener('click', () => {
    chrome.runtime.openOptionsPage(() => {
      if (chrome.runtime.lastError) {
        chrome.tabs.create({ url: chrome.runtime.getURL('dashboard.html') });
      }
    });
  });
}
