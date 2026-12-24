'use strict';

const state = {
  proxies: [],
  countryExits: {},
  lines: [],
  readers: [],
  messages: [],
  logs: [],
  sipExtensions: [],
  sipInfo: { advertise_ip: '', port: 5068, rtp_range: '' },
  health: null,
  esimLoadedPort: null,
  esimOverview: null,
  editingNicknameICCID: null,
  editingLineId: null,
  selectedThreadKey: null,
  isNewSMSMode: false,
  logLevel: 'all',
  revealedPasswords: new Map(),
  evtSource: null,
};

const COUNTRIES = [
  ['us', '🇺🇸', '美国 (US)'],
  ['gb', '🇬🇧', '英国 (GB)'],
  ['hk', '🇭🇰', '香港 (HK)'],
  ['nz', '🇳🇿', '新西兰 (NZ)'],
  ['ph', '🇵🇭', '菲律宾 (PH)'],
  ['ca', '🇨🇦', '加拿大 (CA)'],
  ['sg', '🇸🇬', '新加坡 (SG)'],
  ['jp', '🇯🇵', '日本 (JP)'],
];

const COUNTRY_FLAG = Object.fromEntries(COUNTRIES.map(([c, f]) => [c, f]));
const MONOGRAM_COLORS = ['#2563eb', '#7c3aed', '#0891b2', '#059669', '#d97706', '#db2777', '#4f46e5', '#0d9488'];
const UA_PRESET_LABELS = {
  'iOS/26.6 iPhone18,4': 'iPhone Air',
  'Apple iPhone18,4/26.6 (18,4; iOS 26.6) Boot/3.0.0 VoIP/1.0': 'iPhone Air (VoIP)',
  'iOS/26.6 iPhone18,2': 'iPhone 17 Pro Max',
  'iOS/26.6 iPhone18,1': 'iPhone 17 Pro',
  'iOS/26.6 iPhone18,3': 'iPhone 17',
  'iOS/26.6 iPhone17,2': 'iPhone 16 Pro Max',
  'iOS/26.6 iPhone17,1': 'iPhone 16 Pro',
  'iOS/26.6 iPhone16,2': 'iPhone 15 Pro Max',
  'iOS/18.6.2 iPhone': 'iPhone (iOS 18.6.2)',
};

function generateValidIMEI() {
  const digits = [3, 5, 4, 9, 1, 2];
  for (let i = 6; i < 14; i++) digits.push(Math.floor(Math.random() * 10));
  let sum = 0;
  for (let i = 0; i < 14; i++) {
    let d = digits[i];
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  digits.push((10 - (sum % 10)) % 10);
  return digits.join('');
}

function syncUAPresetFromInput() {
  const sel = document.getElementById('l-ua-preset');
  const inp = document.getElementById('l-ua');
  if (!sel || !inp) return;
  const val = inp.value.trim();
  if (!val) {
    sel.value = '';
    return;
  }
  const hasMatch = Array.from(sel.options).some((o) => o.value === val && o.value !== '__custom__');
  sel.value = hasMatch ? val : '__custom__';
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !url.includes('/api/auth/')) {
    showLogin();
    throw new Error('需要登录');
  }
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function toast(msg, kind = 'info', duration = 3500) {
  const box = document.getElementById('toast-container');
  if (!box) return;
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.2s';
    setTimeout(() => el.remove(), 220);
  }, duration);
}

async function copyText(txt, label) {
  try {
    await navigator.clipboard.writeText(txt);
    toast(`已复制${label ? ' ' + label : ''}`, 'ok', 2200);
  } catch (_) {
    const ta = document.createElement('textarea');
    ta.value = txt;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      toast(`已复制${label ? ' ' + label : ''}`, 'ok', 2200);
    } catch (__) {
      toast('复制失败，请手动选中复制', 'warn');
    }
    ta.remove();
  }
}
window.copyText = copyText;

function formatRelTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 60) return '刚刚';
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  const today = new Date();
  if (d.toDateString() === today.toDateString()) {
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  return d.toLocaleDateString([], { month: '2-digit', day: '2-digit' });
}

function monogramColor(seed) {
  let h = 0;
  const s = String(seed || 'SIM');
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return MONOGRAM_COLORS[h % MONOGRAM_COLORS.length];
}

function monogramText(name) {
  const clean = String(name || 'ES').trim();
  const letters = clean.replace(/[^A-Za-z0-9\u4e00-\u9fa5]/g, '');
  if (!letters) return 'ES';
  if (/^[\u4e00-\u9fa5]/.test(letters)) return letters.slice(0, 1);
  return letters.slice(0, 2).toUpperCase();
}

/* ===== Theme ===== */
function applyTheme(mode) {
  const m = (mode === 'light' || mode === 'dark') ? mode : 'auto';
  document.documentElement.dataset.theme = m;
  try { localStorage.setItem('vgw_theme', m); } catch (_) {}
  document.querySelectorAll('#theme-switcher button').forEach((b) => {
    b.classList.toggle('active', b.dataset.themeOpt === m);
  });
}

/* ===== Auth / Shell ===== */
function showLogin() {
  document.getElementById('login-screen').classList.remove('hidden');
  document.getElementById('app').classList.add('hidden');
}

function showApp(authRequired) {
  document.getElementById('login-screen').classList.add('hidden');
  document.getElementById('app').classList.remove('hidden');
  document.getElementById('logout-btn').classList.toggle('hidden', !authRequired);
}

function closeMobileSidebar() {
  document.getElementById('sidebar').classList.remove('open');
  document.getElementById('sidebar-backdrop').classList.add('hidden');
}

function switchTab(tabName) {
  document.querySelectorAll('#sidebar-nav .nav-item').forEach((b) => {
    b.classList.toggle('active', b.dataset.tab === tabName);
  });
  document.querySelectorAll('main .panel').forEach((p) => {
    p.classList.toggle('hidden', p.id !== 'tab-' + tabName);
  });
  closeMobileSidebar();
  if (tabName === 'esim' && !state.esimLoadedPort) {
    const t = selectedESIMTarget();
    if (t.reader_port || t.reader_name) loadESIMOverview();
  }
}

function openInfoModal(title, bodyHTML, footHTML = '') {
  document.getElementById('info-modal-title').textContent = title;
  document.getElementById('info-modal-body').innerHTML = bodyHTML;
  const foot = document.getElementById('info-modal-foot');
  if (footHTML) {
    foot.innerHTML = footHTML;
    foot.classList.remove('hidden');
  } else {
    foot.innerHTML = '';
    foot.classList.add('hidden');
  }
  document.getElementById('info-modal').classList.remove('hidden');
}

function closeInfoModal() {
  document.getElementById('info-modal').classList.add('hidden');
}

/* ===== 5-Stage VoWiFi Pipeline ===== */
const PIPE_LABELS = ['SIM', 'ePDG', 'IKEv2', 'IMS', '就绪'];

function computePipeline(st) {
  const phase = String(st.phase || 'stopped').toLowerCase();
  const states = ['idle', 'idle', 'idle', 'idle', 'idle'];
  if (st.registered || phase === 'ready') {
    return ['done', 'done', 'done', 'done', 'done'];
  }
  if (phase === 'ims') {
    return ['done', 'done', 'done', 'active', 'idle'];
  }
  if (phase === 'ike') {
    return ['done', st.epdg ? 'done' : 'active', st.epdg ? 'active' : 'idle', 'idle', 'idle'];
  }
  if (phase === 'starting' || phase === 'sim') {
    return ['active', 'idle', 'idle', 'idle', 'idle'];
  }
  if (phase === 'failed') {
    if (st.carrier && st.epdg) {
      return ['done', 'done', 'error', 'idle', 'idle'];
    }
    if (st.carrier) {
      return ['done', 'error', 'idle', 'idle', 'idle'];
    }
    return ['error', 'idle', 'idle', 'idle', 'idle'];
  }
  return states;
}

function renderPipeline(st) {
  const steps = computePipeline(st);
  return `<div class="pipeline">${steps.map((cls, i) => `
    <div class="pipe-step ${cls}">
      <div class="pipe-bar"></div>
      <div class="pipe-label">${PIPE_LABELS[i]}</div>
    </div>`).join('')}</div>`;
}

function flagForResolved(proxyResolved) {
  if (!proxyResolved || !proxyResolved.startsWith('country:')) return '';
  const code = proxyResolved.slice('country:'.length).toLowerCase();
  return COUNTRY_FLAG[code] ? COUNTRY_FLAG[code] + ' ' : '';
}

/* ===== Data Loaders ===== */
async function init() {
  applyTheme(localStorage.getItem('vgw_theme') || 'auto');
  const auth = await api('/api/auth/status');
  if (auth.required && !auth.authenticated) {
    showLogin();
    return;
  }
  showApp(auth.required);
  await refreshAll();
  connectSSE();
}

async function refreshAll() {
  await Promise.allSettled([
    loadHealth(),
    loadReaders(),
    loadProxies(),
    loadLines(),
    loadCountryExits(),
    loadMessages(),
    loadSIP(),
    loadCalls(),
    loadSettings(),
    loadLogs(),
  ]);
}

async function loadHealth() {
  const h = await api('/api/health');
  state.health = h;
  document.getElementById('health-summary').innerHTML = [
    `<span class="mini-chip">v${esc(h.version)}</span>`,
    `<span class="mini-chip ${h.pcsc_available ? 'ok' : 'err'}">PC/SC</span>`,
    `<span class="mini-chip ${h.amr_nb ? 'ok' : 'err'}">AMR-NB</span>`,
    `<span class="mini-chip ${h.amr_wb ? 'ok' : 'err'}">AMR-WB 16k</span>`,
    `<span class="mini-chip ${h.lpac_available ? 'ok' : 'err'}">lpac</span>`,
    `<span class="mini-chip">SIP:${esc(h.sip_port)}</span>`,
  ].join('');

  const lpacBadge = document.getElementById('esim-lpac-badge');
  if (lpacBadge) {
    lpacBadge.textContent = h.lpac_available ? `lpac: ${h.lpac_version || '可用'}` : 'lpac 不可用';
    lpacBadge.className = 'badge ' + (h.lpac_available ? 'ok' : 'err');
  }

  const smsBadge = document.getElementById('nav-badge-sms');
  if (smsBadge) {
    const n = Number(h.unread_sms || 0);
    smsBadge.textContent = String(n);
    smsBadge.classList.toggle('hidden', n <= 0);
  }

  const onlineLines = state.lines.filter((x) => (x.status || {}).registered).length;
  document.getElementById('stats-grid').innerHTML = [
    ['物理读卡器', `${state.readers.filter((r) => r.card_present).length}/${state.readers.length}`, '已插卡 / 总数'],
    ['VoWiFi 在线', `${onlineLines}/${h.lines_count}`, '已注册 IMS 线路'],
    ['sing-box 代理', `${h.sing_box_active}/${h.proxies_count}`, h.sing_box_running ? '运行中' : '待机'],
    ['SIP 在线分机', h.sip_registrations, `端口 ${h.sip_port}`],
  ].map(([label, val, sub]) => `
    <div class="stat">
      <div class="stat-label">${esc(label)}</div>
      <div class="stat-val">${esc(val)}</div>
      <div class="stat-sub">${esc(sub)}</div>
    </div>`).join('');
}

async function loadReaders() {
  const el = document.getElementById('readers-list');
  const data = await api('/api/readers');
  const list = data.readers || [];
  state.readers = list;
  populateESIMReaderDropdown();
  if (!list.length) {
    el.innerHTML = `<div class="empty-state">${esc(data.error || '未检测到 PC/SC 读卡器')}</div>`;
    return;
  }
  el.innerHTML = list.map((r) => `
    <div class="reader-card">
      <div class="reader-title">${esc(r.name)}</div>
      <div class="actions">
        <span class="badge">USB ${esc(r.usb_path || '未知')}</span>
        ${r.card_present ? '<span class="badge ok">已插卡</span>' : '<span class="badge">空槽</span>'}
      </div>
      ${r.card_present ? `<div class="actions mt-8">
        <button class="btn sm" onclick="probeReader('${esc(r.usb_path)}','${esc(r.name)}')">读取卡信息</button>
        <button class="btn sm primary" onclick="openESIMForReader('${esc(r.usb_path)}','${esc(r.name)}')">管理 eSIM</button>
      </div>` : ''}
    </div>
  `).join('');
  if (state.health) loadHealth().catch(() => {});
}

window.probeReader = async (usbPath, name) => {
  try {
    toast('正在读取卡内 USIM / ISIM 信息…', 'info', 2000);
    const info = await api('/api/readers/probe', { method: 'POST', body: JSON.stringify({ usb_path: usbPath, name }) });
    const kv = [
      ['USB 端口', esc(info.usb_path || usbPath || '-')],
      ['ICCID', info.iccid ? `<code>${esc(info.iccid)}</code>` : '-'],
      ['IMSI', info.imsi ? `<code>${esc(info.imsi)}</code>` : '-'],
      ['PLMN', esc(info.mcc && info.mnc ? `${info.mcc}-${info.mnc}` : '-')],
      ['运营商 (SPN)', esc(info.spn || '-')],
      ['号码 (MSISDN)', esc(info.msisdn || '-')],
      ['ISIM 支持', info.has_isim ? `<span class="badge ok">有</span> ${esc(info.isim_domain || '')}` : '<span class="badge">无</span>'],
      ['ISIM IMPI', info.isim_impi ? `<code>${esc(info.isim_impi)}</code>` : '-'],
    ];
    const body = `<div class="kv-grid">${kv.map(([k, v]) => `<div class="kv"><div class="k">${k}</div><div class="v"><span>${v}</span></div></div>`).join('')}</div>`;
    const encoded = esc(JSON.stringify({
      name: info.spn || '',
      reader_port: info.usb_path || usbPath || '',
      mcc: info.mcc || '',
      mnc: info.mnc || '',
    }));
    const foot = `<button class="btn" onclick="closeInfoModal()">关闭</button>
      <button class="btn primary" onclick='prefillLineFromProbe(${encoded})'>用此卡创建线路</button>`;
    openInfoModal(`读卡器信息 · ${usbPath || name}`, body, foot);
  } catch (e) {
    toast('读取失败: ' + e.message, 'err');
  }
};

window.prefillLineFromProbe = (info) => {
  closeInfoModal();
  openLineModal(null, info);
};

async function loadLines() {
  const data = await api('/api/lines');
  state.lines = data.items || [];
  document.getElementById('lines-count-hint').textContent = `${state.lines.length} 条`;

  const linesBadge = document.getElementById('nav-badge-lines');
  if (linesBadge) {
    const online = state.lines.filter((x) => (x.status || {}).registered).length;
    linesBadge.textContent = `${online}/${state.lines.length}`;
    linesBadge.classList.toggle('hidden', state.lines.length === 0);
  }

  populateSMSLineSelects();
  const wrap = document.getElementById('lines-list');
  if (!state.lines.length) {
    wrap.innerHTML = `<div class="empty-state">暂无线路配置，点击右上角「+ 添加线路」，或在下方读卡器 / eSIM 管理页一键创建。</div>`;
    return;
  }

  wrap.innerHTML = state.lines.map(({ line, status }) => {
    const st = status || {};
    const phase = String(st.phase || 'stopped').toLowerCase();
    const isActive = st.registered || phase === 'starting' || phase === 'sim' || phase === 'ike' || phase === 'ims' || phase === 'ready';
    const cardCls = st.registered ? 'is-ready' : (phase === 'failed' ? 'is-failed' : '');
    const badgeCls = st.registered ? 'ok' : (phase === 'failed' ? 'err' : (isActive ? 'warn' : ''));
    const badgeText = st.registered ? '已注册' : (phase === 'failed' ? '异常' : (phase === 'stopped' ? '已停用' : phase.toUpperCase()));
    const proxyLabel = `${flagForResolved(st.proxy_resolved)}${st.proxy_name || st.proxy_resolved || line.proxy_mode}`;
    const extOnline = state.sipExtensions.find((e) => e.line_id === line.id);
    const uaText = String(line.user_agent || '').trim();
    const uaBadge = uaText ? (UA_PRESET_LABELS[uaText] || uaText) : '';
    const deviceBadges = [
      uaBadge ? `<span class="badge" title="${esc(uaText)}">${esc(uaBadge)}</span>` : '',
      line.imei ? `<span class="badge mono" title="IMEI: ${esc(line.imei)}">IMEI ·${esc(String(line.imei).slice(-4))}</span>` : '',
      line.epdg_skip_cert_verify ? `<span class="badge warn">忽略证书</span>` : '',
    ].filter(Boolean).join('');

    return `
      <div class="line-card ${cardCls}">
        <div class="line-card-head">
          <div style="min-width:0">
            <div class="line-title">
              <span>${esc(line.name)}</span>
              <span class="badge ${badgeCls}">${esc(badgeText)}</span>
              ${deviceBadges}
            </div>
            <div class="line-sub">
              ${esc(line.msisdn || line.iccid || '未绑定号码')} · USB <code>${esc(line.reader_port || line.reader_name || '-')}</code>
            </div>
          </div>
          <label class="switch" title="${isActive ? '点击停止' : '点击启动'}">
            <input type="checkbox" ${isActive ? 'checked' : ''} onchange="toggleLine('${esc(line.id)}', this.checked)" />
            <span class="slider"></span>
          </label>
        </div>

        ${renderPipeline(st)}

        <div class="line-kv">
          <div class="line-kv-item"><div class="k">运营商</div><div class="v">${esc(st.carrier || `${line.mcc || '?'}-${line.mnc || '?'}`)}</div></div>
          <div class="line-kv-item"><div class="k">出口代理</div><div class="v">${esc(proxyLabel)}</div></div>
          <div class="line-kv-item"><div class="k">ePDG 网关</div><div class="v mono">${esc(st.epdg || line.epdg_override || '自动')}</div></div>
          <div class="line-kv-item"><div class="k">SIP 分机</div><div class="v mono">${esc(line.sip_username)}${extOnline && extOnline._onlineCount ? ` · <span style="color:var(--ok)">在线</span>` : ''}</div></div>
        </div>

        ${st.last_error ? `<div class="line-error">${esc(st.last_error)}</div>` : ''}

        <div class="line-foot">
          <div class="actions">
            <button class="btn sm" onclick="jumpLineSMS('${esc(line.id)}')">短信</button>
            <button class="btn sm" onclick="showLineSIP('${esc(line.id)}')">SIP 凭证</button>
            <button class="btn sm" onclick="lineAction('${esc(line.id)}','reconnect')">重连</button>
          </div>
          <div class="actions">
            <button class="btn sm ghost" onclick="editLine('${esc(line.id)}')">编辑</button>
            <button class="btn sm danger" onclick="deleteLine('${esc(line.id)}')">删除</button>
          </div>
        </div>
      </div>`;
  }).join('');
}

window.toggleLine = async (id, checked) => {
  await lineAction(id, checked ? 'start' : 'stop');
};

window.lineAction = async (id, act) => {
  try {
    await api(`/api/lines/${id}/${act}`, { method: 'POST' });
    const label = { start: '线路已启动', stop: '线路已停止', reconnect: '正在重新注册…' }[act] || '操作成功';
    toast(label, 'ok');
    await Promise.all([loadLines(), loadHealth()]);
  } catch (e) {
    toast('操作失败: ' + e.message, 'err');
    await loadLines();
  }
};

window.deleteLine = async (id) => {
  if (!confirm('确认删除此线路及其短信/通话记录？')) return;
  try {
    await api(`/api/lines/${id}`, { method: 'DELETE' });
    toast('线路已删除', 'ok');
    await Promise.all([loadLines(), loadSIP(), loadHealth()]);
  } catch (e) {
    toast('删除失败: ' + e.message, 'err');
  }
};

window.jumpLineSMS = (lineId) => {
  document.getElementById('sms-filter-line').value = lineId;
  document.getElementById('sms-line').value = lineId;
  renderSMSThreads();
  switchTab('sms');
};

async function fetchSIPSecret(lineId) {
  if (state.revealedPasswords.has(lineId)) return state.revealedPasswords.get(lineId);
  const data = await api(`/api/lines/${encodeURIComponent(lineId)}/sip-secret`);
  const pw = data.sip_password || '';
  state.revealedPasswords.set(lineId, pw);
  return pw;
}

window.copySIPPwd = async (lineId) => {
  try {
    const pw = await fetchSIPSecret(lineId);
    copyText(pw, '密码');
  } catch (e) {
    toast('获取密码失败: ' + e.message, 'err');
  }
};

window.showLineSIP = async (lineId) => {
  const found = state.lines.find((x) => x.line.id === lineId);
  if (!found) return;
  const l = found.line;
  const addr = state.sipInfo.advertise_ip || '请到「日志与设置」填写 NAS IP';
  const pwId = `modal-sip-pw-${l.id}`;
  const body = `<div class="kv-grid">
    <div class="kv"><div class="k">SIP 服务器</div><div class="v"><code class="mono">${esc(addr)}:${esc(state.sipInfo.port)}</code><button class="btn sm ghost" onclick="copyText('${esc(addr + ':' + state.sipInfo.port)}','服务器地址')">复制</button></div></div>
    <div class="kv"><div class="k">传输协议 / 编码</div><div class="v"><span>UDP/TCP · G.722/PCMA/PCMU</span></div></div>
    <div class="kv"><div class="k">用户名</div><div class="v"><code class="mono">${esc(l.sip_username)}</code><button class="btn sm ghost" onclick="copyText('${esc(l.sip_username)}','用户名')">复制</button></div></div>
    <div class="kv"><div class="k">密码</div><div class="v"><code class="mono" id="${esc(pwId)}">••••••••</code><button class="btn sm ghost" onclick="revealModalSIPPwd('${esc(l.id)}','${esc(pwId)}',this)">显示</button><button class="btn sm ghost" onclick="copySIPPwd('${esc(l.id)}')">复制</button></div></div>
  </div>
  <p class="muted mt-12">在 Linphone / Groundwire / Zoiper 中添加 SIP 账号，填入上述信息即可通过手机接打电话。</p>`;
  openInfoModal(`SIP 分机凭证 · ${l.name}`, body);
};

window.revealModalSIPPwd = async (lineId, elId, btn) => {
  const el = document.getElementById(elId);
  if (!el) return;
  if (el.dataset.shown === '1') {
    el.textContent = '••••••••';
    el.dataset.shown = '0';
    if (btn) btn.textContent = '显示';
    return;
  }
  try {
    const pw = await fetchSIPSecret(lineId);
    el.textContent = pw;
    el.dataset.shown = '1';
    if (btn) btn.textContent = '隐藏';
  } catch (e) {
    toast('获取密码失败: ' + e.message, 'err');
  }
};

function populateProxyDropdown() {
  const sel = document.getElementById('l-proxy-id');
  sel.innerHTML = `<option value="">-- 请选择 --</option>` +
    state.proxies.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.protocol)}:${esc(p.local_port)})</option>`).join('');
}

function syncLineProxyIDState() {
  const modeSel = document.getElementById('l-proxy-mode');
  const pxSel = document.getElementById('l-proxy-id');
  if (!modeSel || !pxSel) return;
  pxSel.disabled = modeSel.value !== 'proxy';
}

function openLineModal(existingLine, prefill) {
  populateProxyDropdown();
  if (existingLine) {
    state.editingLineId = existingLine.id;
    document.getElementById('line-modal-title').textContent = '编辑 SIM 线路';
    document.getElementById('l-name').value = existingLine.name || '';
    document.getElementById('l-port').value = existingLine.reader_port || '';
    document.getElementById('l-mcc').value = existingLine.mcc || '';
    document.getElementById('l-mnc').value = existingLine.mnc || '';
    document.getElementById('l-pin').value = '';
    document.getElementById('l-epdg').value = existingLine.epdg_override || '';
    document.getElementById('l-imei').value = existingLine.imei || '';
    document.getElementById('l-ua').value = existingLine.user_agent || '';
    syncUAPresetFromInput();
    document.getElementById('l-skip-cert').checked = Boolean(existingLine.epdg_skip_cert_verify);
    document.getElementById('l-proxy-mode').value = existingLine.proxy_mode || 'auto';
    document.getElementById('l-proxy-id').value = existingLine.proxy_id || '';
    syncLineProxyIDState();
    document.getElementById('l-overrides').value = existingLine.carrier_overrides_yaml || '';
  } else {
    state.editingLineId = null;
    const p = prefill || {};
    document.getElementById('line-modal-title').textContent = '添加 SIM 线路';
    document.getElementById('l-name').value = p.name || '';
    document.getElementById('l-port').value = p.reader_port || '';
    document.getElementById('l-mcc').value = p.mcc || '';
    document.getElementById('l-mnc').value = p.mnc || '';
    document.getElementById('l-pin').value = '';
    document.getElementById('l-epdg').value = '';
    document.getElementById('l-imei').value = '';
    document.getElementById('l-ua').value = '';
    syncUAPresetFromInput();
    document.getElementById('l-skip-cert').checked = false;
    document.getElementById('l-proxy-mode').value = 'auto';
    document.getElementById('l-proxy-id').value = '';
    syncLineProxyIDState();
    document.getElementById('l-overrides').value = '';
  }
  document.getElementById('line-modal').classList.remove('hidden');
}

window.editLine = (id) => {
  const found = state.lines.find((x) => x.line.id === id);
  if (found) openLineModal(found.line);
};

/* ===== eSIM Manager ===== */
function populateESIMReaderDropdown() {
  const sel = document.getElementById('esim-reader');
  if (!sel) return;
  const prev = sel.value;
  if (!state.readers.length) {
    sel.innerHTML = `<option value="">未检测到读卡器</option>`;
    return;
  }
  sel.innerHTML = state.readers.map((r) => {
    const val = JSON.stringify({ port: r.usb_path || '', name: r.name || '' });
    const label = `${r.usb_path || '?'} · ${r.name}${r.card_present ? ' (已插卡)' : ' (空)'}`;
    return `<option value="${esc(val)}">${esc(label)}</option>`;
  }).join('');
  if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
    sel.value = prev;
  }
}

function populateESIMProxyDropdowns() {
  const opts = `<option value="">直连（不走代理）</option>` +
    state.proxies.filter((p) => p.enabled !== false).map((p) =>
      `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.protocol)}:${esc(p.local_port)})</option>`
    ).join('');
  ['esim-proxy', 'esim-dl-proxy'].forEach((id) => {
    const sel = document.getElementById(id);
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = opts;
    if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
  });
}

function selectedESIMTarget() {
  const sel = document.getElementById('esim-reader');
  if (!sel || !sel.value) return { reader_port: '', reader_name: '' };
  try {
    const parsed = JSON.parse(sel.value);
    return { reader_port: parsed.port || '', reader_name: parsed.name || '' };
  } catch (_) {
    return { reader_port: '', reader_name: '' };
  }
}

function selectedESIMProxy(preferDownload = false) {
  const el = document.getElementById(preferDownload ? 'esim-dl-proxy' : 'esim-proxy');
  return el ? el.value : '';
}

function setESIMFeedback(msg, isErr = false, progress = [], discoveryItems = null) {
  const el = document.getElementById('esim-feedback');
  if (!el) return;
  let html = `<div class="${isErr ? 'error-text' : 'muted'}">${esc(msg)}</div>`;
  if (discoveryItems && discoveryItems.length) {
    html += discoveryItems.map((it) => {
      const smdp = it.rspServerAddress || it.smdp || '';
      const eventId = it.eventId || it.matchingId || '';
      return `<div class="discovery-item">
        <div><b>${esc(smdp)}</b><div class="muted mono">${esc(eventId)}</div></div>
        <button class="btn sm primary" onclick="useDiscoveryItem('${esc(smdp)}','${esc(eventId)}')">填入下载</button>
      </div>`;
    }).join('');
  }
  if (progress && progress.length) {
    html += `<pre class="esim-progress">${esc(progress.join('\n'))}</pre>`;
  }
  el.innerHTML = html;
}

window.useDiscoveryItem = (smdp, eventId) => {
  document.getElementById('esim-smdp').value = smdp;
  document.getElementById('esim-matching').value = eventId;
  document.getElementById('esim-lpa').value = '';
  toast('已填入 SM-DP+ 与 Event ID', 'ok', 2200);
};

window.openESIMForReader = (usbPath, name) => {
  const targetVal = JSON.stringify({ port: usbPath || '', name: name || '' });
  const sel = document.getElementById('esim-reader');
  if (sel && Array.from(sel.options).some((o) => o.value === targetVal)) {
    sel.value = targetVal;
  }
  switchTab('esim');
  loadESIMOverview();
};

function renderESIMProfiles(profiles) {
  const profEl = document.getElementById('esim-profiles-list');
  document.getElementById('esim-profiles-count').textContent = String(profiles.length);
  if (!profiles.length) {
    profEl.innerHTML = '<div class="empty-state">卡内暂无 Profile，点击右上角「+ 下载新 eSIM」写入。</div>';
    return;
  }
  profEl.innerHTML = profiles.map((p) => {
    const enabled = String(p.profileState || '').toLowerCase() === 'enabled';
    const iconSrc = (p.icon && (p.iconType === 'png' || p.iconType === 'jpg' || p.iconType === 'jpeg'))
      ? `data:image/${p.iconType === 'jpg' ? 'jpeg' : p.iconType};base64,${p.icon}` : '';
    const title = p.profileNickname || p.profileName || p.serviceProviderName || '未命名 Profile';
    const idForOp = p.iccid || p.isdpAid;
    const isEditing = state.editingNicknameICCID === p.iccid;

    return `
      <div class="profile-card ${enabled ? 'is-enabled' : ''}">
        <div class="profile-top">
          ${iconSrc
            ? `<img class="profile-icon" src="${esc(iconSrc)}" alt="" />`
            : `<div class="profile-monogram" style="background:${monogramColor(title)}">${esc(monogramText(title))}</div>`}
          <div class="profile-meta">
            <div class="profile-name" title="${esc(title)}">${esc(title)}</div>
            <div class="profile-provider">${esc(p.serviceProviderName || '')}${p.profileName && p.profileNickname ? ' · ' + esc(p.profileName) : ''}</div>
          </div>
          <span class="badge ${enabled ? 'ok' : ''}">${enabled ? '已启用' : '已停用'}</span>
        </div>

        <div class="profile-iccid">
          <code class="mono">${esc(p.iccid || p.isdpAid || '-')}</code>
          ${p.iccid ? `<button class="btn sm ghost" onclick="copyText('${esc(p.iccid)}','ICCID')">复制</button>` : ''}
        </div>

        ${isEditing ? `
          <div class="inline-edit-row">
            <input id="nick-input-${esc(p.iccid)}" value="${esc(p.profileNickname || '')}" placeholder="输入备注别名（留空清除）" />
            <button class="btn sm primary" onclick="saveProfileNick('${esc(p.iccid)}')">保存</button>
            <button class="btn sm ghost" onclick="cancelProfileNick()">取消</button>
          </div>` : `
          <div class="profile-tags">
            <span class="badge">${esc(p.profileClass || 'operational')}</span>
            <button class="btn sm ghost" onclick="startProfileNick('${esc(p.iccid)}')">修改备注</button>
          </div>`}

        <div class="profile-actions">
          ${enabled
            ? `<button class="btn sm" onclick="esimDisable('${esc(idForOp)}')">停用</button>
               <button class="btn sm primary" onclick="provisionLineFromESIM()">创建 VoWiFi 线路</button>`
            : `<button class="btn sm primary" onclick="esimEnable('${esc(idForOp)}')">启用</button>`}
          <button class="btn sm danger" onclick="esimDelete('${esc(idForOp)}')">删除</button>
        </div>
      </div>`;
  }).join('');
}

window.startProfileNick = (iccid) => {
  state.editingNicknameICCID = iccid;
  renderESIMProfiles((state.esimOverview || {}).profiles || []);
  const inp = document.getElementById('nick-input-' + iccid);
  if (inp) { inp.focus(); inp.select(); }
};
window.cancelProfileNick = () => {
  state.editingNicknameICCID = null;
  renderESIMProfiles((state.esimOverview || {}).profiles || []);
};
window.saveProfileNick = async (iccid) => {
  const inp = document.getElementById('nick-input-' + iccid);
  const nickname = inp ? inp.value.trim() : '';
  try {
    await api('/api/esim/profiles/nickname', {
      method: 'POST',
      body: JSON.stringify({ ...selectedESIMTarget(), iccid, nickname }),
    });
    state.editingNicknameICCID = null;
    toast('备注已更新', 'ok');
    await loadESIMOverview();
  } catch (e) {
    toast('更新备注失败: ' + e.message, 'err');
  }
};

window.provisionLineFromESIM = async () => {
  const t = selectedESIMTarget();
  toast('正在探测当前启用 Profile 的运营商信息…', 'info', 2000);
  try {
    const info = await api('/api/readers/probe', {
      method: 'POST',
      body: JSON.stringify({ usb_path: t.reader_port, name: t.reader_name }),
    });
    openLineModal(null, {
      name: info.spn || '',
      reader_port: info.usb_path || t.reader_port,
      mcc: info.mcc || '',
      mnc: info.mnc || '',
    });
  } catch (e) {
    openLineModal(null, { reader_port: t.reader_port });
    toast('自动探测未完全成功，已带入端口信息: ' + e.message, 'warn');
  }
};

async function loadESIMOverview() {
  const target = selectedESIMTarget();
  const chipEl = document.getElementById('esim-chip-info');
  const profEl = document.getElementById('esim-profiles-list');
  const notifEl = document.getElementById('esim-notifications-list');
  const noticeEl = document.getElementById('esim-active-notice');
  if (!target.reader_port && !target.reader_name) {
    chipEl.innerHTML = '<div class="muted">请先选择读卡器。</div>';
    return;
  }
  state.esimLoadedPort = target.reader_port || target.reader_name;
  chipEl.innerHTML = '<div class="muted">正在读取 eUICC 芯片信息…</div>';
  noticeEl.classList.add('hidden');
  try {
    const q = new URLSearchParams({ port: target.reader_port, name: target.reader_name });
    const ov = await api(`/api/esim/overview?${q.toString()}`);
    state.esimOverview = ov;
    if (ov.active_lines && ov.active_lines.length) {
      noticeEl.textContent = `当前读卡器有运行中的 VoWiFi 线路 (${ov.active_lines.join(', ')})：写卡/切卡/删除/处理通知时将自动暂停，完成后自动恢复（停用/删除 Profile 除外）。`;
      noticeEl.classList.remove('hidden');
    }
    const c = ov.chip || {};
    const freeKB = c.free_non_volatile ? (c.free_non_volatile / 1024).toFixed(1) + ' KB' : '-';
    const ramKB = c.free_volatile ? (c.free_volatile / 1024).toFixed(1) + ' KB' : '-';
    chipEl.innerHTML = [
      ['EID', c.eid ? `<code class="mono">${esc(c.eid)}</code><button class="btn sm ghost" onclick="copyText('${esc(c.eid)}','EID')">复制</button>` : '-'],
      ['剩余非易失存储 (ROM)', esc(freeKB)],
      ['剩余易失内存 (RAM)', esc(ramKB)],
      ['固件 / SVN / Profile', esc(`${c.firmware_version || '-'} / ${c.svn || '-'} / ${c.profile_version || '-'}`)],
      ['默认 SM-DP+', esc(c.default_smdp || '-')],
      ['根 SM-DS', esc(c.root_smds || '-')],
    ].map(([k, v]) => `<div class="kv"><div class="k">${esc(k)}</div><div class="v">${v}</div></div>`).join('');

    renderESIMProfiles(ov.profiles || []);

    const notifs = ov.notifications || [];
    document.getElementById('esim-notifs-count').textContent = String(notifs.length);
    if (!notifs.length) {
      notifEl.innerHTML = '<div class="muted" style="padding:12px 0">暂无待处理通知</div>';
    } else {
      notifEl.innerHTML = `<table><thead><tr><th>Seq#</th><th>操作类型</th><th>ICCID</th><th>通知地址</th><th>操作</th></tr></thead><tbody>
        ${notifs.map((n) => `<tr>
          <td><code>${esc(n.seqNumber)}</code></td>
          <td><span class="badge">${esc(n.profileManagementOperation || '-')}</span></td>
          <td><code>${esc(n.iccid || '-')}</code></td>
          <td class="muted">${esc(n.notificationAddress || '-')}</td>
          <td class="actions">
            <button class="btn sm primary" onclick="esimProcessNotif(${Number(n.seqNumber)})">发送并清理</button>
            <button class="btn sm danger" onclick="esimRemoveNotif(${Number(n.seqNumber)})">删除</button>
          </td>
        </tr>`).join('')}
      </tbody></table>`;
    }
  } catch (e) {
    chipEl.innerHTML = `<div class="error-text">读取失败: ${esc(e.message)}</div>`;
    profEl.innerHTML = '';
    notifEl.innerHTML = '';
    document.getElementById('esim-profiles-count').textContent = '0';
    document.getElementById('esim-notifs-count').textContent = '0';
  }
}

async function handleQRFile(blob) {
  if (!blob) return;
  setESIMFeedback('正在识别二维码…');
  try {
    const imgURL = URL.createObjectURL(blob);
    const img = await new Promise((resolve, reject) => {
      const i = new Image();
      i.onload = () => resolve(i);
      i.onerror = () => reject(new Error('无法解析图片'));
      i.src = imgURL;
    });
    const canvas = document.createElement('canvas');
    canvas.width = img.naturalWidth || img.width;
    canvas.height = img.naturalHeight || img.height;
    canvas.getContext('2d').drawImage(img, 0, 0);
    URL.revokeObjectURL(imgURL);
    const dataUrl = canvas.toDataURL('image/png');
    const ac = await api('/api/esim/decode-qr', {
      method: 'POST',
      body: JSON.stringify({ image_base64: dataUrl }),
    });
    document.getElementById('esim-lpa').value = ac.activation_code || '';
    document.getElementById('esim-smdp').value = ac.smdp || '';
    document.getElementById('esim-matching').value = ac.matching_id || '';
    const msg = `二维码识别成功: ${ac.smdp}${ac.matching_id ? ' / ' + ac.matching_id : ''}${ac.confirmation_code_required ? '（需确认码）' : ''}`;
    setESIMFeedback(msg);
    toast(msg, 'ok');
  } catch (e) {
    setESIMFeedback('二维码解析失败: ' + e.message, true);
    toast('二维码解析失败: ' + e.message, 'err');
  }
}

window.esimEnable = async (id) => {
  if (!confirm(`确认启用 Profile ${id}？这会切换当前活跃号码。`)) return;
  toast('正在启用 Profile…', 'info', 2500);
  try {
    const res = await api('/api/esim/profiles/enable', {
      method: 'POST',
      body: JSON.stringify({ ...selectedESIMTarget(), id, refresh: true }),
    });
    toast(res.message || 'Profile 已启用', 'ok');
    await loadESIMOverview();
  } catch (e) {
    toast('启用失败: ' + e.message, 'err');
  }
};

window.esimDisable = async (id) => {
  if (!confirm(`确认停用 Profile ${id}？`)) return;
  try {
    const res = await api('/api/esim/profiles/disable', {
      method: 'POST',
      body: JSON.stringify({ ...selectedESIMTarget(), id, refresh: true }),
    });
    toast(res.message || 'Profile 已停用', 'ok');
    await loadESIMOverview();
  } catch (e) {
    toast('停用失败: ' + e.message, 'err');
  }
};

window.esimDelete = async (id) => {
  if (!confirm(`高危操作：确认永久删除 Profile ${id}？`)) return;
  const sendNotif = confirm('删除后是否立即向运营商发送删除通知（使用当前出口代理）？\n点击“确定”自动发送并清理；点击“取消”仅删除 Profile。');
  try {
    const res = await api('/api/esim/profiles/delete', {
      method: 'POST',
      body: JSON.stringify({
        ...selectedESIMTarget(),
        id,
        proxy_id: selectedESIMProxy(false),
        auto_process_notification: sendNotif,
      }),
    });
    if (res.notification_warning) {
      toast(`${res.message}（通知警告: ${res.notification_warning}）`, 'warn', 5000);
    } else {
      toast(res.message || 'Profile 已删除', 'ok');
    }
    await loadESIMOverview();
  } catch (e) {
    toast('删除失败: ' + e.message, 'err');
  }
};

window.esimProcessNotif = async (seq) => {
  toast(`正在发送通知 #${seq}…`, 'info', 2500);
  try {
    const res = await api('/api/esim/notifications/process', {
      method: 'POST',
      body: JSON.stringify({ ...selectedESIMTarget(), seq, remove: true, proxy_id: selectedESIMProxy(false) }),
    });
    toast(res.message || '通知已发送并清理', 'ok');
    await loadESIMOverview();
  } catch (e) {
    toast('通知发送失败: ' + e.message, 'err');
  }
};

window.esimRemoveNotif = async (seq) => {
  if (!confirm(`确认删除本地通知 #${seq}（不会上报给运营商）？`)) return;
  try {
    const res = await api('/api/esim/notifications/remove', {
      method: 'POST',
      body: JSON.stringify({ ...selectedESIMTarget(), seq }),
    });
    toast(res.message || '通知已删除', 'ok');
    await loadESIMOverview();
  } catch (e) {
    toast('删除通知失败: ' + e.message, 'err');
  }
};

/* ===== 2-Pane SMS Chat ===== */
function populateSMSLineSelects() {
  const filterSel = document.getElementById('sms-filter-line');
  const sendSel = document.getElementById('sms-line');
  const prevFilter = filterSel.value;
  const prevSend = sendSel.value;
  const lineOpts = state.lines.map((it) =>
    `<option value="${esc(it.line.id)}">${esc(it.line.name)}${it.line.msisdn ? ' (' + esc(it.line.msisdn) + ')' : ''}</option>`
  ).join('');
  filterSel.innerHTML = `<option value="">全部线路</option>` + lineOpts;
  sendSel.innerHTML = lineOpts || `<option value="">暂无线路</option>`;
  if (prevFilter && Array.from(filterSel.options).some((o) => o.value === prevFilter)) filterSel.value = prevFilter;
  if (prevSend && Array.from(sendSel.options).some((o) => o.value === prevSend)) sendSel.value = prevSend;
}

function lineNameByID(id) {
  const f = state.lines.find((x) => x.line.id === id);
  return f ? f.line.name : (id || '未知线路');
}

function extractOTP(body) {
  const txt = String(body || '');
  if (!/(code|otp|pin|verif|auth|password|passcode|确认码|验证码|动态码|校验码|安全码)/i.test(txt)) {
    return null;
  }
  const m = txt.match(/(?<![\d+-])\b(\d{4,8})\b(?!\s*[-]\s*\d)/);
  if (!m) return null;
  const num = m[1];
  if (/^(19|20)\d{2}$/.test(num)) return null;
  return num;
}

function buildThreads() {
  const filterLine = document.getElementById('sms-filter-line').value;
  const q = document.getElementById('sms-search').value.trim().toLowerCase();
  const map = new Map();
  for (const m of state.messages) {
    if (filterLine && m.line_id !== filterLine) continue;
    if (q && !String(m.peer || '').toLowerCase().includes(q) && !String(m.body || '').toLowerCase().includes(q)) continue;
    const key = `${m.line_id}::${m.peer}`;
    if (!map.has(key)) {
      map.set(key, { key, line_id: m.line_id, peer: m.peer, messages: [], unread: false, latestAt: m.created_at });
    }
    const t = map.get(key);
    t.messages.push(m);
    if (m.direction === 'in' && !m.read) t.unread = true;
    if (new Date(m.created_at) > new Date(t.latestAt)) t.latestAt = m.created_at;
  }
  const threads = Array.from(map.values()).sort((a, b) => new Date(b.latestAt) - new Date(a.latestAt));
  threads.forEach((t) => t.messages.sort((a, b) => new Date(a.created_at) - new Date(b.created_at)));
  return threads;
}

function renderSMSThreads() {
  const el = document.getElementById('sms-threads');
  const threads = buildThreads();
  if (!threads.length) {
    el.innerHTML = `<div class="muted" style="padding:18px;text-align:center">暂无短信会话</div>`;
    if (!state.isNewSMSMode) {
      document.getElementById('sms-chat-head').innerHTML = `<div class="muted">点击右上角「+ 新建短信」发送消息</div>`;
      document.getElementById('sms-chat-body').innerHTML = `<div class="empty-state">暂无短信记录</div>`;
    }
    return;
  }
  if (!state.isNewSMSMode && (!state.selectedThreadKey || !threads.some((t) => t.key === state.selectedThreadKey))) {
    state.selectedThreadKey = threads[0].key;
  }
  el.innerHTML = threads.map((t) => {
    const last = t.messages[t.messages.length - 1];
    const active = !state.isNewSMSMode && t.key === state.selectedThreadKey;
    return `
      <button type="button" class="sms-thread ${active ? 'active' : ''}" onclick="selectSMSThread('${esc(t.key)}')">
        <div class="sms-thread-top">
          <span class="sms-thread-peer">${esc(t.peer)}</span>
          <span class="muted" style="font-size:11px">${esc(formatRelTime(t.latestAt))}</span>
        </div>
        <div class="sms-thread-top">
          <span class="sms-thread-preview">${esc(last ? last.body : '')}</span>
          ${t.unread ? '<span class="sms-unread-dot"></span>' : ''}
        </div>
        <div class="muted" style="font-size:11px">${esc(lineNameByID(t.line_id))}</div>
      </button>`;
  }).join('');
  if (!state.isNewSMSMode) renderSMSChat(threads);
}

window.selectSMSThread = (key) => {
  state.isNewSMSMode = false;
  state.selectedThreadKey = key;
  renderSMSThreads();
};

function renderSMSChat(threads) {
  const t = threads.find((x) => x.key === state.selectedThreadKey);
  const head = document.getElementById('sms-chat-head');
  const body = document.getElementById('sms-chat-body');
  if (!t) return;
  head.innerHTML = `
    <div>
      <div style="font-weight:700;font-size:15px">${esc(t.peer)}</div>
      <div class="muted">线路: ${esc(lineNameByID(t.line_id))} · 共 ${t.messages.length} 条</div>
    </div>
    <button class="btn sm ghost" onclick="copyText('${esc(t.peer)}','号码')">复制号码</button>`;
  document.getElementById('sms-line').value = t.line_id;
  document.getElementById('sms-to').value = t.peer;
  body.innerHTML = t.messages.map((m) => {
    const dir = m.direction === 'in' ? 'in' : 'out';
    const otp = dir === 'in' ? extractOTP(m.body) : null;
    return `
      <div class="bubble-wrap ${dir}">
        <div class="bubble ${dir}">${esc(m.body)}</div>
        ${otp ? `<button type="button" class="otp-chip" onclick="copyText('${esc(otp)}','验证码 ${esc(otp)}')">复制验证码 ${esc(otp)}</button>` : ''}
        <div class="bubble-meta">${esc(new Date(m.created_at).toLocaleString())}${dir === 'out' && m.status ? ' · ' + esc(m.status) : ''}</div>
      </div>`;
  }).join('');
  body.scrollTop = body.scrollHeight;
}

async function loadMessages() {
  const data = await api('/api/messages?limit=200');
  state.messages = data.items || [];
  renderSMSThreads();
}

/* ===== Proxies & Country Exits ===== */
async function loadProxies() {
  const data = await api('/api/proxies');
  state.proxies = data.items || [];
  const ps = data.status || {};
  const sbBadge = document.getElementById('singbox-status');
  sbBadge.textContent = ps.available ? `${ps.version} · ${ps.running ? `运行中 (${ps.active_count} 端口)` : '待机'}` : 'sing-box 不可用';
  sbBadge.className = 'badge ' + (ps.running ? 'ok' : (ps.available ? '' : 'err'));
  document.getElementById('proxies-count-hint').textContent = `${state.proxies.length} 个`;

  populateProxyDropdown();
  populateESIMProxyDropdowns();
  renderCountryExits();

  const wrap = document.getElementById('proxies-list');
  if (!state.proxies.length) {
    wrap.innerHTML = '<div class="empty-state">暂无代理节点，可在上方粘贴链接批量导入。</div>';
    return;
  }
  wrap.innerHTML = `<table><thead><tr><th>节点</th><th>协议 / 地址</th><th>国家</th><th>本地 SOCKS5</th><th>健康检查</th><th>操作</th></tr></thead><tbody>
    ${state.proxies.map((p) => {
      const flag = p.country && COUNTRY_FLAG[String(p.country).toLowerCase()] ? COUNTRY_FLAG[String(p.country).toLowerCase()] + ' ' : '';
      return `<tr>
        <td><b>${esc(p.name)}</b></td>
        <td><span class="badge">${esc(p.protocol)}</span><div class="muted mono">${esc(p.server_display)}</div></td>
        <td>${esc(flag + (p.country || '-'))}</td>
        <td><code>127.0.0.1:${esc(p.local_port || '-')}</code></td>
        <td>${p.last_exit_ip
          ? `<span class="badge ok">${esc(p.last_exit_ip)} (${esc(p.last_latency_ms)}ms)</span>`
          : (p.last_error ? `<span class="badge err">${esc(p.last_error)}</span>` : '<span class="muted">未测速</span>')}</td>
        <td class="actions">
          <button class="btn sm" onclick="probeProxy('${esc(p.id)}', this)">测速</button>
          <button class="btn sm danger" onclick="deleteProxy('${esc(p.id)}')">删除</button>
        </td>
      </tr>`;
    }).join('')}
  </tbody></table>`;
}

window.probeProxy = async (id, btn) => {
  if (btn) { btn.disabled = true; btn.textContent = '测速中…'; }
  try {
    const res = await api(`/api/proxies/${id}/probe`, { method: 'POST' });
    if (res.ok) {
      toast(`出口 IP: ${res.exit_ip} · ${res.latency_ms}ms · UDP ${res.udp_ok ? '支持' : '失败'}`, 'ok', 4500);
    } else {
      toast('探测失败: ' + res.error, 'err', 4500);
    }
    await loadProxies();
  } catch (e) {
    toast('探测失败: ' + e.message, 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '测速'; }
  }
};

window.deleteProxy = async (id) => {
  if (!confirm('确认删除此代理节点？')) return;
  try {
    await api(`/api/proxies/${id}`, { method: 'DELETE' });
    toast('代理节点已删除', 'ok');
    await Promise.all([loadProxies(), loadCountryExits(), loadHealth()]);
  } catch (e) {
    toast('删除失败: ' + e.message, 'err');
  }
};

function renderCountryExits() {
  const box = document.getElementById('country-exits-form');
  if (!box) return;
  const exits = state.countryExits || {};
  box.innerHTML = COUNTRIES.map(([code, flag, label]) => {
    const autoMatch = state.proxies.find((p) => p.enabled !== false && String(p.country || '').toLowerCase() === code);
    const defaultLabel = autoMatch ? `自动匹配 (${autoMatch.name})` : '自动匹配（无同国节点，直连）';
    return `
      <label class="field">
        <span>${flag} ${esc(label)}</span>
        <select data-country="${esc(code)}">
          <option value="">${esc(defaultLabel)}</option>
          ${state.proxies.map((p) => `<option value="${esc(p.id)}" ${exits[code] === p.id ? 'selected' : ''}>${esc(p.name)} (${esc(p.protocol)})</option>`).join('')}
        </select>
      </label>
    `;
  }).join('');
}

async function loadCountryExits() {
  const data = await api('/api/country-exits');
  state.countryExits = data.exits || {};
  renderCountryExits();
}

/* ===== SIP & Calls ===== */
async function loadSIP() {
  const data = await api('/api/sip/status');
  state.sipInfo = { advertise_ip: data.advertise_ip || '', port: data.port || 5068, rtp_range: data.rtp_range || '' };
  const regsByLine = {};
  (data.registrations || []).forEach((r) => { (regsByLine[r.line_id] ||= []).push(r); });
  state.sipExtensions = (data.extensions || []).map((e) => ({ ...e, _onlineCount: (regsByLine[e.line_id] || []).length }));

  const srvAddr = data.advertise_ip || '请到「日志与设置」填写 NAS IP';
  document.getElementById('sip-server-info').innerHTML = [
    ['SIP 服务器地址', `<code class="mono">${esc(srvAddr)}</code>`, data.advertise_ip ? `<button class="btn sm ghost" onclick="copyText('${esc(data.advertise_ip)}','服务器 IP')">复制</button>` : ''],
    ['SIP 端口 (UDP/TCP)', `<code class="mono">${esc(data.port)}</code>`, `<button class="btn sm ghost" onclick="copyText('${esc(data.port)}','SIP 端口')">复制</button>`],
    ['RTP 端口范围 (UDP)', `<code class="mono">${esc(data.rtp_range)}</code>`, ''],
    ['音频编码', '<span>G.711 PCMA / PCMU + RFC4733</span>', ''],
  ].map(([k, v, act]) => `<div class="kv"><div class="k">${esc(k)}</div><div class="v">${v}${act}</div></div>`).join('');

  renderSIPExtensions(regsByLine);
}

function renderSIPExtensions(regsByLine = {}) {
  const el = document.getElementById('sip-extensions-list');
  if (!state.sipExtensions.length) {
    el.innerHTML = '<div class="muted">暂无线路分机，先在「概览与线路」添加 SIM 线路。</div>';
    return;
  }
  el.innerHTML = state.sipExtensions.map((e) => {
    const shown = state.revealedPasswords.has(e.line_id);
    const pwdVal = shown ? state.revealedPasswords.get(e.line_id) : '••••••••';
    const rs = regsByLine[e.line_id] || [];
    const online = rs.length > 0 || e._onlineCount > 0;
    return `
      <div class="ext-card">
        <div class="ext-row">
          <b>${esc(e.name)}</b>
          <span class="badge ${online ? 'ok' : ''}">${online ? '客户端在线' : '离线'}</span>
        </div>
        <div class="muted">${esc(e.msisdn || '未绑定号码')}</div>
        <div class="ext-row">
          <span class="muted">用户名</span>
          <span class="actions"><code class="mono">${esc(e.sip_username)}</code><button class="btn sm ghost" onclick="copyText('${esc(e.sip_username)}','用户名')">复制</button></span>
        </div>
        <div class="ext-row">
          <span class="muted">密码</span>
          <span class="actions">
            <code class="mono">${esc(pwdVal)}</code>
            <button class="btn sm ghost" onclick="toggleSIPPwd('${esc(e.line_id)}')">${shown ? '隐藏' : '显示'}</button>
            <button class="btn sm ghost" onclick="copySIPPwd('${esc(e.line_id)}')">复制</button>
          </span>
        </div>
        ${rs.length ? `<div class="muted">客户端: ${rs.map((r) => esc(r.user_agent || r.source_addr)).join(', ')}</div>` : ''}
      </div>`;
  }).join('');
}

window.toggleSIPPwd = async (lineId) => {
  if (state.revealedPasswords.has(lineId)) {
    state.revealedPasswords.delete(lineId);
    loadSIP();
    return;
  }
  try {
    await fetchSIPSecret(lineId);
    loadSIP();
  } catch (e) {
    toast('获取密码失败: ' + e.message, 'err');
  }
};

async function loadCalls() {
  const data = await api('/api/calls?limit=80');
  const items = data.items || [];
  document.getElementById('calls-list').innerHTML = items.length ? `<table><thead><tr><th>时间</th><th>方向</th><th>号码</th><th>状态</th><th>编码</th><th>时长</th></tr></thead><tbody>
    ${items.map((c) => `<tr>
      <td class="muted">${esc(new Date(c.started_at).toLocaleString())}</td>
      <td><span class="badge">${c.direction === 'incoming' || c.direction === 'in' ? '呼入' : '呼出'}</span></td>
      <td><code>${esc(c.peer)}</code></td>
      <td>${esc(c.state)} ${c.reason ? `<span class="muted">(${esc(c.reason)})</span>` : ''}</td>
      <td>${esc(c.codec || '-')}</td>
      <td>${esc(c.duration_sec || 0)}s</td>
    </tr>`).join('')}
  </tbody></table>` : '<div class="muted">暂无通话记录</div>';
}

/* ===== Settings & Logs ===== */
async function loadSettings() {
  const data = await api('/api/settings');
  document.getElementById('setting-adv-ip').value = (data.settings || {}).sip_advertise_ip || '';
}

function renderLogs() {
  const q = document.getElementById('log-search').value.trim().toLowerCase();
  const lvl = state.logLevel;
  const filtered = state.logs.filter((l) => {
    if (lvl !== 'all' && String(l.level || '').toLowerCase() !== lvl) return false;
    if (q && !String(l.message || '').toLowerCase().includes(q) && !String(l.line_id || '').toLowerCase().includes(q)) return false;
    return true;
  });
  const pre = document.getElementById('logs-view');
  pre.textContent = filtered.map((l) =>
    `[${new Date(l.time).toLocaleTimeString()}] [${String(l.level || 'info').toUpperCase()}] ${l.line_id ? `(${l.line_id}) ` : ''}${l.message}`
  ).join('\n') || '暂无匹配日志';
  if (document.getElementById('log-autoscroll').checked) {
    pre.scrollTop = pre.scrollHeight;
  }
}

async function loadLogs() {
  const data = await api('/api/logs?limit=200');
  state.logs = data.items || [];
  renderLogs();
}

/* ===== SSE ===== */
function setSSEState(live) {
  const pill = document.getElementById('sse-pill');
  const mobDot = document.getElementById('mobile-sse-dot');
  if (pill) {
    pill.innerHTML = `<span class="status-dot ${live ? 'live' : 'off'}"></span><span>${live ? '实时同步' : '重连中'}</span>`;
  }
  if (mobDot) mobDot.className = `status-dot ${live ? 'live' : 'off'}`;
}

function connectSSE() {
  if (state.evtSource) state.evtSource.close();
  const es = new EventSource('/api/events');
  es.onopen = () => setSSEState(true);
  es.onerror = () => setSSEState(false);
  es.addEventListener('line_status', () => { loadLines(); loadHealth(); });
  es.addEventListener('sms', () => { loadMessages(); loadHealth(); });
  es.addEventListener('call', () => loadCalls());
  es.addEventListener('log', (e) => {
    try {
      const ev = JSON.parse(e.data);
      if (ev && ev.payload) {
        state.logs.push(ev.payload);
        if (state.logs.length > 300) state.logs.shift();
        renderLogs();
      }
    } catch (_) {}
  });
  state.evtSource = es;
}

/* ===== Event Bindings ===== */
document.querySelectorAll('#theme-switcher button').forEach((btn) => {
  btn.onclick = () => applyTheme(btn.dataset.themeOpt);
});

document.querySelectorAll('#sidebar-nav .nav-item').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

document.getElementById('mobile-menu-btn').onclick = () => {
  document.getElementById('sidebar').classList.add('open');
  document.getElementById('sidebar-backdrop').classList.remove('hidden');
};
document.getElementById('sidebar-backdrop').onclick = closeMobileSidebar;

const doLogin = async () => {
  try {
    await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ password: document.getElementById('login-password').value }),
    });
    document.getElementById('login-error').textContent = '';
    init();
  } catch (e) {
    document.getElementById('login-error').textContent = e.message;
  }
};
document.getElementById('login-btn').onclick = doLogin;
document.getElementById('login-password').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') doLogin();
});
document.getElementById('logout-btn').onclick = async () => {
  await api('/api/auth/logout', { method: 'POST' });
  showLogin();
};

document.getElementById('refresh-overview').onclick = () => Promise.all([loadHealth(), loadReaders(), loadLines(), loadSIP()]);
document.getElementById('refresh-readers').onclick = loadReaders;
document.getElementById('refresh-sms').onclick = loadMessages;
document.getElementById('refresh-proxies').onclick = () => Promise.all([loadProxies(), loadCountryExits()]);
document.getElementById('refresh-calls').onclick = () => Promise.all([loadSIP(), loadCalls()]);
document.getElementById('refresh-logs').onclick = loadLogs;

/* Modals */
document.getElementById('open-add-line').onclick = () => openLineModal(null);
document.getElementById('close-line-modal').onclick = () => document.getElementById('line-modal').classList.add('hidden');
document.getElementById('cancel-line-btn').onclick = () => document.getElementById('line-modal').classList.add('hidden');
document.getElementById('close-info-modal').onclick = closeInfoModal;

document.getElementById('open-esim-download').onclick = () => {
  populateESIMProxyDropdowns();
  document.getElementById('esim-dl-proxy').value = document.getElementById('esim-proxy').value;
  document.getElementById('esim-download-modal').classList.remove('hidden');
};
document.getElementById('close-esim-download').onclick = () => {
  document.getElementById('esim-download-modal').classList.add('hidden');
};

document.getElementById('l-imei-gen').onclick = () => {
  document.getElementById('l-imei').value = generateValidIMEI();
  toast('已生成通过 Luhn 校验的 IMEI', 'ok', 2000);
};
document.getElementById('l-ua-preset').onchange = (e) => {
  const v = e.target.value;
  if (v === '__custom__') {
    document.getElementById('l-ua').focus();
    return;
  }
  document.getElementById('l-ua').value = v;
};
document.getElementById('l-ua').oninput = syncUAPresetFromInput;
document.getElementById('l-proxy-mode').onchange = syncLineProxyIDState;

document.getElementById('save-line-btn').onclick = async () => {
  const payload = {
    name: document.getElementById('l-name').value.trim(),
    reader_port: document.getElementById('l-port').value.trim(),
    mcc: document.getElementById('l-mcc').value.trim(),
    mnc: document.getElementById('l-mnc').value.trim(),
    epdg_override: document.getElementById('l-epdg').value.trim(),
    imei: document.getElementById('l-imei').value.trim(),
    user_agent: document.getElementById('l-ua').value.trim(),
    epdg_skip_cert_verify: document.getElementById('l-skip-cert').checked,
    proxy_mode: document.getElementById('l-proxy-mode').value,
    proxy_id: document.getElementById('l-proxy-id').value,
    carrier_overrides_yaml: document.getElementById('l-overrides').value,
  };
  const pin = document.getElementById('l-pin').value;
  if (pin) payload.pin = pin;
  try {
    if (state.editingLineId) {
      await api(`/api/lines/${state.editingLineId}`, { method: 'PUT', body: JSON.stringify(payload) });
      toast('线路已更新', 'ok');
    } else {
      await api('/api/lines', { method: 'POST', body: JSON.stringify(payload) });
      toast('线路已添加', 'ok');
    }
    document.getElementById('line-modal').classList.add('hidden');
    await Promise.all([loadLines(), loadSIP(), loadHealth()]);
  } catch (e) {
    toast('保存线路失败: ' + e.message, 'err');
  }
};

/* eSIM Sub-tabs & Actions */
document.querySelectorAll('#esim-subtabs .seg-btn').forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll('#esim-subtabs .seg-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const pane = btn.dataset.esimPane;
    document.getElementById('esim-pane-profiles').classList.toggle('hidden', pane !== 'profiles');
    document.getElementById('esim-pane-notifs').classList.toggle('hidden', pane !== 'notifs');
  };
});
document.getElementById('esim-refresh-btn').onclick = loadESIMOverview;
document.getElementById('esim-reader').onchange = loadESIMOverview;

const qrDrop = document.getElementById('esim-qr-drop');
qrDrop.addEventListener('dragover', (e) => { e.preventDefault(); qrDrop.classList.add('dragover'); });
qrDrop.addEventListener('dragleave', () => qrDrop.classList.remove('dragover'));
qrDrop.addEventListener('drop', (e) => {
  e.preventDefault();
  qrDrop.classList.remove('dragover');
  if (e.dataTransfer.files && e.dataTransfer.files[0]) handleQRFile(e.dataTransfer.files[0]);
});
document.getElementById('esim-qr-file').onchange = (e) => {
  if (e.target.files && e.target.files[0]) handleQRFile(e.target.files[0]);
  e.target.value = '';
};
document.addEventListener('paste', (e) => {
  const modalOpen = !document.getElementById('esim-download-modal').classList.contains('hidden');
  if (!modalOpen) return;
  const items = (e.clipboardData && e.clipboardData.items) || [];
  for (const it of items) {
    if (it.type && it.type.startsWith('image/')) {
      e.preventDefault();
      handleQRFile(it.getAsFile());
      return;
    }
  }
});

document.getElementById('esim-download-btn').onclick = async () => {
  const payload = {
    ...selectedESIMTarget(),
    activation_code: document.getElementById('esim-lpa').value.trim(),
    smdp: document.getElementById('esim-smdp').value.trim(),
    matching_id: document.getElementById('esim-matching').value.trim(),
    confirmation_code: document.getElementById('esim-confirm').value.trim(),
    imei: document.getElementById('esim-imei').value.trim(),
    proxy_id: selectedESIMProxy(true),
    auto_process_notification: document.getElementById('esim-auto-notify').checked,
  };
  if (!payload.activation_code && !payload.smdp) {
    setESIMFeedback('请先填写激活码或 SM-DP+ 地址（也可上传/粘贴二维码）', true);
    return;
  }
  const btn = document.getElementById('esim-download-btn');
  btn.disabled = true;
  setESIMFeedback('正在连接 SM-DP+ 下载并写入 eSIM（可能需要 15–60 秒）…');
  try {
    const res = await api('/api/esim/download', { method: 'POST', body: JSON.stringify(payload) });
    const msg = res.notification_warning ? `${res.message}（通知警告: ${res.notification_warning}）` : (res.message || '下载完成');
    setESIMFeedback(msg, Boolean(res.notification_warning), res.progress);
    toast(msg, res.notification_warning ? 'warn' : 'ok', 4500);
    document.getElementById('esim-lpa').value = '';
    await loadESIMOverview();
  } catch (e) {
    setESIMFeedback('写卡下载失败: ' + e.message, true);
    toast('写卡失败: ' + e.message, 'err', 4500);
  } finally {
    btn.disabled = false;
  }
};

document.getElementById('esim-discover-btn').onclick = async () => {
  setESIMFeedback('正在查询 SM-DS 服务器…');
  try {
    const res = await api('/api/esim/discovery', {
      method: 'POST',
      body: JSON.stringify({
        ...selectedESIMTarget(),
        imei: document.getElementById('esim-imei').value.trim(),
        proxy_id: selectedESIMProxy(true),
      }),
    });
    const list = Array.isArray(res.data) ? res.data : [];
    setESIMFeedback(list.length ? `发现 ${list.length} 个待下载 Profile` : '未发现待下载 Profile', false, [], list);
  } catch (e) {
    setESIMFeedback('SM-DS 查询失败: ' + e.message, true);
  }
};

document.getElementById('esim-notif-process-all').onclick = async () => {
  toast('正在发送全部通知并清理…', 'info', 2500);
  try {
    const res = await api('/api/esim/notifications/process', {
      method: 'POST',
      body: JSON.stringify({ ...selectedESIMTarget(), all: true, remove: true, proxy_id: selectedESIMProxy(false) }),
    });
    toast(res.message || '已发送全部通知', 'ok');
    await loadESIMOverview();
  } catch (e) {
    toast('批量发送失败: ' + e.message, 'err');
  }
};

document.getElementById('esim-notif-remove-all').onclick = async () => {
  if (!confirm('确认清空卡内全部本地通知（不会上报给运营商）？')) return;
  try {
    const res = await api('/api/esim/notifications/remove', {
      method: 'POST',
      body: JSON.stringify({ ...selectedESIMTarget(), all: true }),
    });
    toast(res.message || '已清空全部通知', 'ok');
    await loadESIMOverview();
  } catch (e) {
    toast('清空通知失败: ' + e.message, 'err');
  }
};

/* SMS Events */
document.getElementById('sms-filter-line').onchange = renderSMSThreads;
document.getElementById('sms-search').oninput = renderSMSThreads;
document.getElementById('sms-new-btn').onclick = () => {
  state.isNewSMSMode = true;
  state.selectedThreadKey = null;
  document.getElementById('sms-chat-head').innerHTML = `<div style="font-weight:700">新建短信</div>`;
  document.getElementById('sms-chat-body').innerHTML = `<div class="empty-state">在下方选择发送线路、输入目标号码与内容</div>`;
  document.getElementById('sms-to').value = '';
  document.getElementById('sms-to').focus();
  renderSMSThreads();
};

const sendSMS = async () => {
  const lineId = document.getElementById('sms-line').value;
  const to = document.getElementById('sms-to').value.trim();
  const text = document.getElementById('sms-text').value;
  if (!lineId || !to || !text.trim()) {
    toast('请选择线路并填写号码和内容', 'warn');
    return;
  }
  const btn = document.getElementById('sms-send-btn');
  btn.disabled = true;
  try {
    await api(`/api/lines/${lineId}/sms`, { method: 'POST', body: JSON.stringify({ to, text }) });
    document.getElementById('sms-text').value = '';
    state.isNewSMSMode = false;
    state.selectedThreadKey = `${lineId}::${to}`;
    toast('短信已发送', 'ok');
    await loadMessages();
  } catch (e) {
    toast('发送失败: ' + e.message, 'err');
  } finally {
    btn.disabled = false;
  }
};
document.getElementById('sms-send-btn').onclick = sendSMS;
document.getElementById('sms-text').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    sendSMS();
  }
});
document.getElementById('mark-read-btn').onclick = async () => {
  await api('/api/messages/mark-read', { method: 'POST', body: '{}' });
  toast('已全部标为已读', 'ok');
  await Promise.all([loadMessages(), loadHealth()]);
};

/* Proxies */
document.getElementById('toggle-import-card').onclick = () => {
  document.getElementById('proxy-import-card').classList.toggle('hidden');
};
document.getElementById('close-import-card').onclick = () => {
  document.getElementById('proxy-import-card').classList.add('hidden');
};
document.getElementById('proxy-import-btn').onclick = async () => {
  const text = document.getElementById('proxy-import-text').value;
  if (!text.trim()) return;
  try {
    const res = await api('/api/proxies/import', { method: 'POST', body: JSON.stringify({ text }) });
    document.getElementById('proxy-import-text').value = '';
    if (res.errors && res.errors.length) {
      toast(`已导入 ${res.imported} 个节点，${res.errors.length} 条有误`, 'warn', 5000);
    } else {
      toast(`已导入 ${res.imported} 个节点并重载 sing-box`, 'ok');
    }
    await Promise.all([loadProxies(), loadCountryExits(), loadHealth()]);
  } catch (e) {
    toast('导入失败: ' + e.message, 'err');
  }
};
document.getElementById('save-country-exits').onclick = async () => {
  const exits = {};
  document.querySelectorAll('#country-exits-form select').forEach((sel) => {
    if (sel.value) exits[sel.dataset.country] = sel.value;
  });
  const res = await api('/api/country-exits', { method: 'PUT', body: JSON.stringify({ exits }) });
  state.countryExits = exits;
  renderCountryExits();
  const n = (res.reconnected_lines || []).length;
  toast(n ? `已保存国家出口映射，已自动重连 ${n} 条线路` : '已保存国家出口映射', 'ok');
  await loadLines();
};

/* Settings & Logs */
document.getElementById('save-settings-btn').onclick = async () => {
  await api('/api/settings', {
    method: 'PUT',
    body: JSON.stringify({ settings: { sip_advertise_ip: document.getElementById('setting-adv-ip').value.trim() } }),
  });
  toast('设置已保存', 'ok');
  await loadSIP();
};
document.querySelectorAll('#log-level-filter .seg-btn').forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll('#log-level-filter .seg-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    state.logLevel = btn.dataset.level;
    renderLogs();
  };
});
document.getElementById('log-search').oninput = renderLogs;

/* Close modals on backdrop click or Escape */
document.querySelectorAll('.modal').forEach((m) => {
  m.addEventListener('click', (e) => {
    if (e.target === m) m.classList.add('hidden');
  });
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    document.querySelectorAll('.modal').forEach((m) => m.classList.add('hidden'));
    closeMobileSidebar();
  }
});

init().catch((e) => {
  toast('初始化失败: ' + e.message, 'err', 6000);
});
