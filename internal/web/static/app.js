const state = {
  proxies: [],
  lines: [],
  editingLineId: null,
  evtSource: null,
};

const COUNTRIES = [
  ['us', '美国 (US)'],
  ['gb', '英国 (GB)'],
  ['hk', '香港 (HK)'],
  ['nz', '新西兰 (NZ)'],
  ['ph', '菲律宾 (PH)'],
  ['ca', '加拿大 (CA)'],
  ['sg', '新加坡 (SG)'],
  ['jp', '日本 (JP)'],
];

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
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function showLogin() {
  document.getElementById('login-screen').classList.remove('hidden');
  document.getElementById('app').classList.add('hidden');
}

function showApp(authRequired) {
  document.getElementById('login-screen').classList.add('hidden');
  document.getElementById('app').classList.remove('hidden');
  document.getElementById('logout-btn').classList.toggle('hidden', !authRequired);
}

async function init() {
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
  document.getElementById('health-summary').textContent =
    `v${h.version} · AMR-NB: ${h.amr_nb ? '已启用' : '未启用'} · PC/SC: ${h.pcsc_available ? '可用' : '不可用'} · SIP:${h.sip_port}`;
  document.getElementById('stats-grid').innerHTML = [
    ['SIM 线路', h.lines_count],
    ['代理节点', `${h.sing_box_active}/${h.proxies_count}`],
    ['SIP 在线分机', h.sip_registrations],
    ['未读短信', h.unread_sms],
  ].map(([k, v]) => `<div class="stat"><div class="stat-label">${esc(k)}</div><div class="stat-val">${esc(v)}</div></div>`).join('');
}

async function loadReaders() {
  const el = document.getElementById('readers-list');
  const data = await api('/api/readers');
  const list = data.readers || [];
  if (!list.length) {
    el.innerHTML = `<div class="muted">${esc(data.error || '未检测到 PC/SC 读卡器')}</div>`;
    return;
  }
  el.innerHTML = list.map(r => `
    <div class="reader-box">
      <div class="reader-title">${esc(r.name)}</div>
      <div class="muted">USB 端口: <code>${esc(r.usb_path || '未知')}</code> · 卡片: ${r.card_present ? '<span class="badge ok">已插卡</span>' : '<span class="badge">空</span>'}</div>
      ${r.card_present ? `<button class="btn mt-8" onclick="probeReader('${esc(r.usb_path)}','${esc(r.name)}')">读取卡信息 (ISIM/USIM)</button>` : ''}
    </div>
  `).join('');
}

window.probeReader = async (usbPath, name) => {
  try {
    const info = await api('/api/readers/probe', { method: 'POST', body: JSON.stringify({ usb_path: usbPath, name }) });
    alert(`ICCID: ${info.iccid || '-'}\nIMSI: ${info.imsi || '-'}\nPLMN: ${info.mcc || '-'}-${info.mnc || '-'}\nISIM: ${info.has_isim ? `${info.isim_domain} / ${info.isim_impi}` : '无'}\n号码: ${info.msisdn || '-'}`);
  } catch (e) { alert('读取失败: ' + e.message); }
};

async function loadLines() {
  const data = await api('/api/lines');
  state.lines = data.items || [];
  const wrap = document.getElementById('lines-list');
  const smsSel = document.getElementById('sms-line');
  smsSel.innerHTML = state.lines.map(it => `<option value="${esc(it.line.id)}">${esc(it.line.name)} (${esc(it.line.msisdn || it.line.mcc + '-' + it.line.mnc)})</option>`).join('');
  if (!state.lines.length) {
    wrap.innerHTML = '<div class="muted">暂无线路，点击右上角「+ 添加线路」。</div>';
    return;
  }
  wrap.innerHTML = `<table><thead><tr><th>名称 / 端口</th><th>状态 / 运营商</th><th>代理出口</th><th>SIP 分机</th><th>操作</th></tr></thead><tbody>
    ${state.lines.map(({ line, status }) => {
      const st = status || {};
      const badge = st.registered ? 'ok' : (st.phase === 'failed' ? 'err' : 'warn');
      return `<tr>
        <td><b>${esc(line.name)}</b><div class="muted">${esc(line.reader_port || line.reader_name || '-')} · ${esc(line.msisdn || line.iccid || '-')}</div></td>
        <td><span class="badge ${badge}">${esc(st.registered ? '已注册' : (st.phase || 'stopped'))}</span><div class="muted">${esc(st.carrier || `${line.mcc}-${line.mnc}`)} ${st.last_error ? '· ' + esc(st.last_error) : ''}</div></td>
        <td>${esc(st.proxy_resolved || line.proxy_mode)}<div class="muted">${esc(st.proxy_name || '')}</div></td>
        <td><code>${esc(line.sip_username)}</code></td>
        <td class="actions">
          <button class="btn" onclick="lineAction('${esc(line.id)}','start')">启动</button>
          <button class="btn" onclick="lineAction('${esc(line.id)}','stop')">停止</button>
          <button class="btn" onclick="editLine('${esc(line.id)}')">编辑</button>
          <button class="btn danger" onclick="deleteLine('${esc(line.id)}')">删除</button>
        </td>
      </tr>`;
    }).join('')}
  </tbody></table>`;
}

window.lineAction = async (id, act) => {
  try {
    await api(`/api/lines/${id}/${act}`, { method: 'POST' });
    await loadLines();
    await loadHealth();
  } catch (e) { alert(e.message); }
};

window.deleteLine = async (id) => {
  if (!confirm('确认删除此线路及其短信/通话记录？')) return;
  await api(`/api/lines/${id}`, { method: 'DELETE' });
  await loadLines();
  await loadHealth();
};

function populateProxyDropdown() {
  const sel = document.getElementById('l-proxy-id');
  sel.innerHTML = `<option value="">-- 请选择 --</option>` +
    state.proxies.map(p => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.protocol)}:${esc(p.local_port)})</option>`).join('');
}

window.editLine = (id) => {
  const found = state.lines.find(x => x.line.id === id);
  if (!found) return;
  const l = found.line;
  state.editingLineId = id;
  populateProxyDropdown();
  document.getElementById('line-modal-title').textContent = '编辑 SIM 线路';
  document.getElementById('l-name').value = l.name || '';
  document.getElementById('l-port').value = l.reader_port || '';
  document.getElementById('l-mcc').value = l.mcc || '';
  document.getElementById('l-mnc').value = l.mnc || '';
  document.getElementById('l-pin').value = '';
  document.getElementById('l-epdg').value = l.epdg_override || '';
  document.getElementById('l-proxy-mode').value = l.proxy_mode || 'auto';
  document.getElementById('l-proxy-id').value = l.proxy_id || '';
  document.getElementById('l-overrides').value = l.carrier_overrides_yaml || '';
  document.getElementById('line-modal').classList.remove('hidden');
};

async function loadProxies() {
  const data = await api('/api/proxies');
  state.proxies = data.items || [];
  const ps = data.status || {};
  document.getElementById('singbox-status').textContent =
    ps.available ? `${ps.version} · ${ps.running ? `运行中 (${ps.active_count} 端口)` : '待机'}` : 'sing-box 不可用';
  populateProxyDropdown();
  const wrap = document.getElementById('proxies-list');
  if (!state.proxies.length) {
    wrap.innerHTML = '<div class="muted">暂无代理节点，可在上方批量导入。</div>';
    return;
  }
  wrap.innerHTML = `<table><thead><tr><th>节点</th><th>协议 / 地址</th><th>国家</th><th>本地 SOCKS5</th><th>健康检查</th><th>操作</th></tr></thead><tbody>
    ${state.proxies.map(p => `<tr>
      <td><b>${esc(p.name)}</b></td>
      <td>${esc(p.protocol)}<div class="muted">${esc(p.server_display)}</div></td>
      <td>${esc(p.country || '-')}</td>
      <td><code>127.0.0.1:${esc(p.local_port || '-')}</code></td>
      <td>${p.last_exit_ip ? `<span class="badge ok">${esc(p.last_exit_ip)} (${esc(p.last_latency_ms)}ms)</span>` : (p.last_error ? `<span class="badge err">${esc(p.last_error)}</span>` : '<span class="muted">未测速</span>')}</td>
      <td class="actions">
        <button class="btn" onclick="probeProxy('${esc(p.id)}')">测速</button>
        <button class="btn danger" onclick="deleteProxy('${esc(p.id)}')">删除</button>
      </td>
    </tr>`).join('')}
  </tbody></table>`;
}

window.probeProxy = async (id) => {
  const res = await api(`/api/proxies/${id}/probe`, { method: 'POST' });
  alert(res.ok ? `OK\n出口 IP: ${res.exit_ip}\n延迟: ${res.latency_ms}ms\nUDP ASSOCIATE: ${res.udp_ok ? '支持' : '失败'}` : `探测失败: ${res.error}`);
  await loadProxies();
};

window.deleteProxy = async (id) => {
  if (!confirm('确认删除此代理节点？')) return;
  await api(`/api/proxies/${id}`, { method: 'DELETE' });
  await loadProxies();
  await loadCountryExits();
};

async function loadCountryExits() {
  const data = await api('/api/country-exits');
  const exits = data.exits || {};
  document.getElementById('country-exits-form').innerHTML = COUNTRIES.map(([code, label]) => `
    <label class="field">
      <span>${esc(label)}</span>
      <select data-country="${esc(code)}">
        <option value="">直连</option>
        ${state.proxies.map(p => `<option value="${esc(p.id)}" ${exits[code] === p.id ? 'selected' : ''}>${esc(p.name)} (${esc(p.protocol)})</option>`).join('')}
      </select>
    </label>
  `).join('');
}

async function loadMessages() {
  const data = await api('/api/messages?limit=100');
  const items = data.items || [];
  const wrap = document.getElementById('sms-list');
  if (!items.length) { wrap.innerHTML = '<div class="muted">暂无短信记录</div>'; return; }
  wrap.innerHTML = `<table><thead><tr><th>时间</th><th>方向</th><th>对方</th><th>内容</th><th>状态</th></tr></thead><tbody>
    ${items.map(m => `<tr>
      <td class="muted">${esc(new Date(m.created_at).toLocaleString())}</td>
      <td><span class="badge ${m.direction === 'in' ? 'ok' : 'warn'}">${m.direction === 'in' ? '收' : '发'}</span></td>
      <td><code>${esc(m.peer)}</code></td>
      <td>${esc(m.body)}</td>
      <td class="muted">${esc(m.status)}</td>
    </tr>`).join('')}
  </tbody></table>`;
}

async function loadSIP() {
  const data = await api('/api/sip/status');
  document.getElementById('sip-server-info').innerHTML = [
    ['SIP 服务器地址', data.advertise_ip || '请到设置中填写 NAS IP'],
    ['SIP 端口 (UDP/TCP)', data.port],
    ['RTP 端口范围 (UDP)', data.rtp_range],
    ['推荐音频编码', 'PCMA / PCMU + RFC4733'],
  ].map(([k, v]) => `<div class="kv"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`).join('');
  const regsByLine = {};
  (data.registrations || []).forEach(r => { (regsByLine[r.line_id] ||= []).push(r); });
  const exts = data.extensions || [];
  document.getElementById('sip-extensions-list').innerHTML = exts.length ? `<table><thead><tr><th>线路</th><th>用户名</th><th>密码</th><th>在线客户端</th></tr></thead><tbody>
    ${exts.map(e => {
      const rs = regsByLine[e.line_id] || [];
      return `<tr>
        <td><b>${esc(e.name)}</b><div class="muted">${esc(e.msisdn || '-')}</div></td>
        <td><code>${esc(e.sip_username)}</code></td>
        <td><code>${esc(e.sip_password)}</code></td>
        <td>${rs.length ? rs.map(r => `<span class="badge ok">${esc(r.user_agent || r.source_addr)}</span>`).join(' ') : '<span class="muted">离线</span>'}</td>
      </tr>`;
    }).join('')}
  </tbody></table>` : '<div class="muted">暂无线路分机</div>';
}

async function loadCalls() {
  const data = await api('/api/calls?limit=80');
  const items = data.items || [];
  document.getElementById('calls-list').innerHTML = items.length ? `<table><thead><tr><th>时间</th><th>方向</th><th>号码</th><th>状态</th><th>编码</th><th>时长</th></tr></thead><tbody>
    ${items.map(c => `<tr>
      <td class="muted">${esc(new Date(c.started_at).toLocaleString())}</td>
      <td>${c.direction === 'incoming' || c.direction === 'in' ? '呼入' : '呼出'}</td>
      <td><code>${esc(c.peer)}</code></td>
      <td>${esc(c.state)} ${c.reason ? `<span class="muted">(${esc(c.reason)})</span>` : ''}</td>
      <td>${esc(c.codec || '-')}</td>
      <td>${esc(c.duration_sec || 0)}s</td>
    </tr>`).join('')}
  </tbody></table>` : '<div class="muted">暂无通话记录</div>';
}

async function loadSettings() {
  const data = await api('/api/settings');
  document.getElementById('setting-adv-ip').value = (data.settings || {}).sip_advertise_ip || '';
}

async function loadLogs() {
  const data = await api('/api/logs?limit=150');
  const lines = (data.items || []).map(l => `[${new Date(l.time).toLocaleTimeString()}] [${l.level}] ${l.line_id ? `(${l.line_id}) ` : ''}${l.message}`);
  const pre = document.getElementById('logs-view');
  pre.textContent = lines.join('\n') || '暂无日志';
  pre.scrollTop = pre.scrollHeight;
}

function connectSSE() {
  if (state.evtSource) state.evtSource.close();
  const es = new EventSource('/api/events');
  es.addEventListener('line_status', () => loadLines());
  es.addEventListener('sms', () => { loadMessages(); loadHealth(); });
  es.addEventListener('call', () => loadCalls());
  es.addEventListener('log', (e) => {
    try {
      const ev = JSON.parse(e.data);
      const l = ev.payload;
      const pre = document.getElementById('logs-view');
      pre.textContent += `\n[${new Date(l.time).toLocaleTimeString()}] [${l.level}] ${l.line_id ? `(${l.line_id}) ` : ''}${l.message}`;
      pre.scrollTop = pre.scrollHeight;
    } catch (_) {}
  });
  state.evtSource = es;
}

document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.add('hidden'));
    btn.classList.add('active');
    document.getElementById('tab-' + btn.dataset.tab).classList.remove('hidden');
  });
});

document.getElementById('login-btn').onclick = async () => {
  try {
    await api('/api/auth/login', { method: 'POST', body: JSON.stringify({ password: document.getElementById('login-password').value }) });
    init();
  } catch (e) { document.getElementById('login-error').textContent = e.message; }
};
document.getElementById('logout-btn').onclick = async () => {
  await api('/api/auth/logout', { method: 'POST' });
  showLogin();
};
document.getElementById('refresh-readers').onclick = loadReaders;
document.getElementById('refresh-sms').onclick = loadMessages;
document.getElementById('refresh-proxies').onclick = loadProxies;
document.getElementById('refresh-calls').onclick = loadCalls;
document.getElementById('refresh-logs').onclick = loadLogs;

document.getElementById('open-add-line').onclick = () => {
  state.editingLineId = null;
  populateProxyDropdown();
  document.getElementById('line-modal-title').textContent = '添加 SIM 线路';
  ['l-name', 'l-port', 'l-mcc', 'l-mnc', 'l-pin', 'l-epdg', 'l-overrides'].forEach(id => document.getElementById(id).value = '');
  document.getElementById('l-proxy-mode').value = 'auto';
  document.getElementById('l-proxy-id').value = '';
  document.getElementById('line-modal').classList.remove('hidden');
};
document.getElementById('close-line-modal').onclick = () => document.getElementById('line-modal').classList.add('hidden');
document.getElementById('save-line-btn').onclick = async () => {
  const payload = {
    name: document.getElementById('l-name').value,
    reader_port: document.getElementById('l-port').value,
    mcc: document.getElementById('l-mcc').value,
    mnc: document.getElementById('l-mnc').value,
    epdg_override: document.getElementById('l-epdg').value,
    proxy_mode: document.getElementById('l-proxy-mode').value,
    proxy_id: document.getElementById('l-proxy-id').value,
    carrier_overrides_yaml: document.getElementById('l-overrides').value,
  };
  const pin = document.getElementById('l-pin').value;
  if (pin) payload.pin = pin;
  try {
    if (state.editingLineId) {
      await api(`/api/lines/${state.editingLineId}`, { method: 'PUT', body: JSON.stringify(payload) });
    } else {
      await api('/api/lines', { method: 'POST', body: JSON.stringify(payload) });
    }
    document.getElementById('line-modal').classList.add('hidden');
    await Promise.all([loadLines(), loadSIP(), loadHealth()]);
  } catch (e) { alert(e.message); }
};

document.getElementById('proxy-import-btn').onclick = async () => {
  const text = document.getElementById('proxy-import-text').value;
  if (!text.trim()) return;
  try {
    const res = await api('/api/proxies/import', { method: 'POST', body: JSON.stringify({ text }) });
    document.getElementById('proxy-import-text').value = '';
    alert(`已导入 ${res.imported} 个节点` + (res.errors && res.errors.length ? `\n错误:\n${res.errors.join('\n')}` : ''));
    await Promise.all([loadProxies(), loadCountryExits(), loadHealth()]);
  } catch (e) { alert(e.message); }
};

document.getElementById('save-country-exits').onclick = async () => {
  const exits = {};
  document.querySelectorAll('#country-exits-form select').forEach(sel => {
    if (sel.value) exits[sel.dataset.country] = sel.value;
  });
  await api('/api/country-exits', { method: 'PUT', body: JSON.stringify({ exits }) });
  alert('已保存国家出口映射');
  await loadLines();
};

document.getElementById('sms-send-btn').onclick = async () => {
  const lineId = document.getElementById('sms-line').value;
  const to = document.getElementById('sms-to').value;
  const text = document.getElementById('sms-text').value;
  const fb = document.getElementById('sms-feedback');
  fb.textContent = '发送中…';
  try {
    await api(`/api/lines/${lineId}/sms`, { method: 'POST', body: JSON.stringify({ to, text }) });
    fb.textContent = '发送成功';
    document.getElementById('sms-text').value = '';
    await loadMessages();
  } catch (e) { fb.textContent = '发送失败: ' + e.message; }
};

document.getElementById('mark-read-btn').onclick = async () => {
  await api('/api/messages/mark-read', { method: 'POST', body: '{}' });
  await Promise.all([loadMessages(), loadHealth()]);
};

document.getElementById('save-settings-btn').onclick = async () => {
  await api('/api/settings', { method: 'PUT', body: JSON.stringify({ settings: { sip_advertise_ip: document.getElementById('setting-adv-ip').value } }) });
  alert('设置已保存');
  await loadSIP();
};

init().catch(e => {
  document.getElementById('health-summary').textContent = '加载失败: ' + e.message;
});
