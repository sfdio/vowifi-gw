'use strict';

(function () {
  const I = window.VGW_ICONS;
  const NAVS = ['设备管理', 'eSIM 管理', '短信中心', 'SIP 与通话', '代理与出口', '日志与设置'];
  const NAV_ICONS = ['grid', 'chip', 'msg', 'phone', 'globe', 'history'];

  const STATE_META = {
    ready: { label: '已注册', tone: 'green', led: 'ready' },
    standby: { label: '待机', tone: 'amber', led: 'idle' },
    euicc_no_profile: { label: '芯片在线', tone: 'purple', led: 'chip' },
    empty: { label: '空槽', tone: 'blue', led: 'empty' },
    disconnected: { label: '离线', tone: 'gray', led: 'off' },
    probing: { label: '识别中', tone: 'blue', led: 'empty' },
    starting: { label: '启动中', tone: 'blue', led: 'empty' },
    registering: { label: '注册中', tone: 'blue', led: 'empty' },
    waiting_proxy: { label: '等待代理', tone: 'amber', led: 'idle' },
    needs_review: { label: '迁移冲突', tone: 'red', led: 'err' },
    duplicate_iccid_conflict: { label: '重复卡冲突', tone: 'red', led: 'err' },
    esim_busy: { label: 'eSIM 忙', tone: 'amber', led: 'idle' },
    teardown_pending: { label: '回收中', tone: 'amber', led: 'idle' },
    card_identity_unknown: { label: '身份不明', tone: 'amber', led: 'idle' },
    error: { label: '异常', tone: 'red', led: 'err' }
  };

  const state = {
    authRequired: false,
    authenticated: false,
    page: 0,
    tab: 0,
    mode: 0,
    query: '',
    health: null,
    readers: [],
    summary: { total: 0, online: 0, offline: 0, ready: 0, needs_review: 0, euicc_online: 0 },
    cards: [],
    unassignedCards: 0,
    euiccs: [],
    messages: [],
    msgFilter: 'all', // 'all' | 'unassigned' | <iccid>
    calls: [],
    callFilter: 'all', // 'all' | 'unassigned'
    sipExtensions: [],
    sipSMS: null,
    proxies: [],
    proxyStatus: null,
    countryExits: {},
    proxyImportText: '',
    newExitCountry: '',
    newExitProxyID: '',
    scenarios: [],
    currentScenario: 0,
    lastSyncLabel: '—',
    loadError: '',
    sseConnected: false,
    sessionEvents: [],
    prevSignatures: null,
    inFlight: false,
    dirty: false,
    reqSeq: 0,
    appliedSeq: 0,
    es: null,
    sseDebounce: null,
    pollTimer: null,
    snackTimer: null,
    drawerOpenRef: null,
    composer: null,
    policyDraft: null,
    lastStopNotice: null
  };

  const $ = (sel) => document.querySelector(sel);

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        const v = attrs[k];
        if (v === undefined || v === null || v === false) return;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'onClick') node.addEventListener('click', v);
        else if (k === 'onInput') node.addEventListener('input', v);
        else if (k === 'onChange') node.addEventListener('change', v);
        else if (k === 'onSubmit') node.addEventListener('submit', v);
        else if (k === 'value') node.value = String(v);
        else if (k === 'checked') node.checked = Boolean(v);
        else if (v === true) node.setAttribute(k, '');
        else node.setAttribute(k, String(v));
      });
    }
    if (children) {
      (Array.isArray(children) ? children : [children]).forEach((c) => {
        if (c === null || c === undefined || c === false) return;
        if (typeof c === 'string' || typeof c === 'number') {
          node.appendChild(document.createTextNode(String(c)));
        } else {
          node.appendChild(c);
        }
      });
    }
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function metaForState(s) {
    return STATE_META[s] || { label: s || '未知', tone: 'gray', led: 'off' };
  }

  function maskTail(val) {
    const s = String(val || '').trim();
    if (!s) return '—';
    return s.length <= 4 ? s : '•••• ' + s.slice(-4);
  }

  function maskPhone(val) {
    const s = String(val || '').trim();
    if (!s) return '';
    if (s.length <= 4) return s;
    const prefix = s.startsWith('+') ? s.slice(0, s.startsWith('+44') ? 3 : 2) : '';
    return (prefix ? prefix + '  ' : '') + '••••  ' + s.slice(-4);
  }

  function fmtTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function cardSlabStyle(card) {
    if (!card) return '';
    const mcc = String(card.mcc || '');
    if (mcc === '234' || mcc === '235') return 'coral';
    if (mcc === '310' || mcc === '311' || mcc === '312') return '';
    return 'coral';
  }

  function snack(msg) {
    const node = $('#snack');
    clearTimeout(state.snackTimer);
    node.textContent = msg;
    node.classList.add('visible');
    state.snackTimer = setTimeout(() => node.classList.remove('visible'), 2300);
  }

  function statusPill(label, tone) {
    const cls = 'status' + (tone && tone !== 'green' ? ' ' + tone : '');
    return el('span', { class: cls }, [el('i', { class: 'bullet' }), label]);
  }

  function toneIcon(iconName, tone) {
    return el('span', { class: 'tone-icon ' + (tone || 'blue') }, I.icon(iconName));
  }

  function kvRow(label, value, iconName) {
    const dt = el('dt', null, [iconName ? I.icon(iconName) : null, label]);
    const dd = el('dd');
    if (value instanceof Node) dd.appendChild(value);
    else dd.textContent = value === undefined || value === null || value === '' ? '—' : String(value);
    return el('div', { class: 'row' }, [dt, dd]);
  }

  function linkButton(label, onClick, extraClass) {
    return el('button', { type: 'button', class: 'textbtn' + (extraClass ? ' ' + extraClass : ''), onClick }, [label, I.icon('right')]);
  }

  function genClientMsgID() {
    if (window.crypto && window.crypto.randomUUID) return window.crypto.randomUUID();
    return 'cm-' + Date.now() + '-' + Math.random().toString(16).slice(2, 10);
  }

  function msgStatusMeta(status) {
    switch (String(status || '').toLowerCase()) {
      case 'received': return { label: '已收到', tone: 'blue' };
      case 'delivered': return { label: '对端已送达', tone: 'green' };
      case 'accepted': return { label: '已受理（待送达回执）', tone: 'green' };
      case 'sent': return { label: '已受理', tone: 'green' };
      case 'unknown': return { label: '结果未知 · 勿重发', tone: 'amber' };
      case 'failed': return { label: '发送失败', tone: 'red' };
      case 'history_save_failed': return { label: '历史保存失败 · 勿重发', tone: 'red' };
      default: return { label: status || '未知', tone: 'gray' };
    }
  }

  function sipDeliveryStateMeta(d) {
    if (d.display_state === 'outcome_unknown' || d.needs_reconciliation || (d.state === 'failed' && d.last_error === 'outcome_unknown')) {
      return {
        label: '结果未知 · 待核对',
        tone: 'amber',
        detail: '未收到分机确认或结果写回失败，已暂停自动补发。请先核对分机是否收到。'
      };
    }
    switch (String(d.display_state || d.state || '').toLowerCase()) {
      case 'delivered': return { label: '已投递', tone: 'green', detail: '分机已确认' };
      case 'pending': return { label: '待投递', tone: 'blue', detail: d.last_error || '等待投递' };
      case 'failed': return { label: '明确失败', tone: 'red', detail: d.last_error || '投递失败' };
      case 'expired': return { label: '已过期', tone: 'gray', detail: d.last_error || '已过期或已抑制' };
      case 'revoked': return { label: '已撤销', tone: 'gray', detail: d.last_error || '授权已撤销' };
      default: return { label: d.state || '未知', tone: 'gray', detail: d.last_error || '—' };
    }
  }

  function applyTheme(dark) {
    document.documentElement.classList.toggle('dark', dark);
    try { localStorage.setItem('vgw_v2_theme', dark ? 'dark' : 'light'); } catch (_) {}
    const btn = $('#theme-btn');
    if (btn) {
      clear(btn);
      btn.appendChild(I.icon(dark ? 'sun' : 'moon'));
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', dark ? '#101522' : '#f5f7fb');
  }

  function initTheme() {
    let dark = false;
    try {
      const saved = localStorage.getItem('vgw_v2_theme');
      if (saved === 'dark') dark = true;
      else if (saved === 'light') dark = false;
      else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) dark = true;
    } catch (_) {}
    applyTheme(dark);
  }

  async function apiFetch(url, opts) {
    const res = await fetch(url, Object.assign({ credentials: 'same-origin' }, opts));
    if (res.status === 401 && !url.startsWith('/api/auth/')) {
      stopRealtime();
      state.authenticated = false;
      showLogin();
      throw new Error('auth_required');
    }
    const data = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok, data };
  }

  async function apiJSON(url, opts) {
    const r = await apiFetch(url, opts);
    if (!r.ok) {
      const msg = (r.data && r.data.error && (r.data.error.message || r.data.error)) || ('HTTP ' + r.status);
      const err = new Error(msg);
      err.status = r.status;
      err.data = r.data;
      throw err;
    }
    return r.data;
  }

  function showLogin() {
    $('#app-shell').classList.add('hidden');
    $('#login-screen').classList.remove('hidden');
    const err = $('#login-error');
    if (err) err.textContent = '';
    const pwd = $('#login-password');
    if (pwd) pwd.focus();
  }

  function showApp() {
    $('#login-screen').classList.add('hidden');
    $('#app-shell').classList.remove('hidden');
    $('#logout-btn').classList.toggle('hidden', !state.authRequired);
  }

  function stopRealtime() {
    if (state.es) {
      state.es.close();
      state.es = null;
    }
    if (state.sseDebounce) {
      clearTimeout(state.sseDebounce);
      state.sseDebounce = null;
    }
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    state.sseConnected = false;
  }

  function connectSSE() {
    if (state.es) state.es.close();
    const es = new EventSource('/api/v2/events', { withCredentials: true });
    state.es = es;
    es.onopen = () => {
      const reconnected = !state.sseConnected;
      state.sseConnected = true;
      if (reconnected) scheduleRefresh();
    };
    es.addEventListener('refresh', () => {
      if (state.sseDebounce) clearTimeout(state.sseDebounce);
      state.sseDebounce = setTimeout(() => {
        state.sseDebounce = null;
        scheduleRefresh();
      }, 120);
    });
    es.onerror = () => {
      state.sseConnected = false;
    };
  }

  function startRealtime() {
    stopRealtime();
    connectSSE();
    // Low-frequency periodic calibration guarantees eventual consistency even if SSE drops hints silently.
    state.pollTimer = setInterval(() => {
      if (!document.hidden && state.authenticated) scheduleRefresh();
    }, 15000);
  }

  function recordSessionDiffs(readers) {
    const nextSig = new Map();
    const nowLabel = fmtTime(new Date().toISOString());
    readers.forEach((r) => {
      const curKey = [
        r.state,
        r.iccid_status,
        r.current_card ? r.current_card.iccid : '',
        r.eid_status,
        r.current_eid || ''
      ].join('|');
      nextSig.set(r.reader_id, { sig: curKey, reader: r });
      if (!state.prevSignatures) return;
      const prev = state.prevSignatures.get(r.reader_id);
      if (prev && prev.sig === curKey) return;

      let what = '状态更新：' + metaForState(r.state).label;
      let ico = 'ok';
      let tone = metaForState(r.state).tone;
      if (r.state === 'disconnected') {
        what = '设备已断开，当前身份已清除';
        ico = 'unplug';
        tone = 'gray';
      } else if (r.state === 'empty') {
        what = '卡片已拔出，槽位为空';
        ico = 'empty';
        tone = 'blue';
      } else if (r.state === 'euicc_no_profile' && r.eid_status === 'verified') {
        what = '已识别 eUICC 芯片（尾号 ' + maskTail(r.current_eid).replace('•••• ', '') + '），暂无启用的 Profile';
        ico = 'chip';
        tone = 'purple';
      } else if (r.state === 'ready' && r.current_card) {
        what = (r.current_card.name || 'SIM 卡') + ' 已注册，短信与通话可用';
        ico = 'ok';
        tone = 'green';
      } else if (r.state === 'standby' && r.current_card) {
        what = '已识别 ' + (r.current_card.name || 'SIM 卡') + '（ICCID ' + maskTail(r.current_card.iccid) + '），当前待机';
        ico = 'swap';
        tone = 'amber';
      } else if (r.state === 'duplicate_iccid_conflict') {
        what = '检测到重复 ICCID 冲突，已禁止当前槽位操作';
        ico = 'warn';
        tone = 'red';
      } else if (r.state === 'needs_review') {
        what = '当前卡片存在迁移冲突，等待人工确认';
        ico = 'warn';
        tone = 'red';
      }
      state.sessionEvents.unshift({
        reader: r.display_name,
        what: what,
        icon: ico,
        tone: tone,
        time: nowLabel
      });
    });
    if (state.sessionEvents.length > 20) state.sessionEvents.length = 20;
    state.prevSignatures = nextSig;
  }

  // Single-flight + dirty flag + monotonic sequence guard against stale overwrites.
  function scheduleRefresh() {
    if (!state.authenticated && state.authRequired) return;
    if (state.inFlight) {
      state.dirty = true;
      return;
    }
    state.inFlight = true;
    const seq = ++state.reqSeq;
    const reqPage = state.page;
    const reqMsgFilter = state.msgFilter;
    const reqCallFilter = state.callFilter;
    const jobs = [
      apiJSON('/api/v2/health'),
      apiJSON('/api/v2/readers'),
      apiJSON('/api/v2/cards'),
      apiJSON('/api/v2/euiccs')
    ];
    if (reqPage === 2) {
      const q = reqMsgFilter === 'unassigned' ? '?scope=unassigned' : (reqMsgFilter !== 'all' ? '?iccid=' + encodeURIComponent(reqMsgFilter) : '');
      jobs.push(apiJSON('/api/v2/messages' + q));
    } else if (reqPage === 3) {
      const cq = reqCallFilter === 'unassigned' ? '?scope=unassigned' : '';
      jobs.push(apiJSON('/api/v2/calls' + cq));
      jobs.push(apiJSON('/api/v2/sip/extensions'));
      jobs.push(apiJSON('/api/v2/sip/sms/status'));
    } else if (reqPage === 4) {
      jobs.push(apiJSON('/api/v2/proxies'));
      jobs.push(apiJSON('/api/v2/country-exits'));
    } else if (reqPage === 0) {
      jobs.push(apiJSON('/api/v2/proxies'));
    }
    Promise.all(jobs).then((results) => {
      if (seq < state.appliedSeq) return;
      state.appliedSeq = seq;
      const health = results[0];
      const readersRes = results[1];
      const cardsRes = results[2];
      const euiccsRes = results[3];
      state.health = health;
      state.readers = Array.isArray(readersRes.items) ? readersRes.items : [];
      state.summary = readersRes.summary || state.summary;
      state.cards = Array.isArray(cardsRes.items) ? cardsRes.items : [];
      state.unassignedCards = cardsRes.unassigned_count || 0;
      state.euiccs = Array.isArray(euiccsRes.items) ? euiccsRes.items : [];
      if (reqPage === 2 && state.page === 2 && reqMsgFilter === state.msgFilter && results[4]) {
        state.messages = Array.isArray(results[4].items) ? results[4].items : [];
      } else if (reqPage === 3 && state.page === 3 && reqCallFilter === state.callFilter && results[4] && results[5]) {
        state.calls = Array.isArray(results[4].items) ? results[4].items : [];
        state.sipExtensions = Array.isArray(results[5].items) ? results[5].items : [];
        state.sipSMS = results[6] || null;
      } else if (reqPage === 4 && state.page === 4 && results[4] && results[5]) {
        state.proxyStatus = results[4].status || null;
        state.proxies = Array.isArray(results[4].items) ? results[4].items : [];
        state.countryExits = (results[5].exits && typeof results[5].exits === 'object') ? results[5].exits : {};
      } else if (reqPage === 0 && results[4]) {
        state.proxyStatus = results[4].status || null;
        state.proxies = Array.isArray(results[4].items) ? results[4].items : [];
      }
      state.lastSyncLabel = fmtTime(readersRes.generated_at || health.generated_at);
      state.loadError = '';
      recordSessionDiffs(state.readers);

      const simVisible = Boolean(health.sim_mode);
      $('#sim-badge').classList.toggle('hidden', !simVisible);
      $('#sim-vline').classList.toggle('hidden', !simVisible);
      render();
      if (state.drawerOpenRef && $('#drawer').open) {
        refreshOpenDrawer();
      }
    }).catch((err) => {
      if (err && err.message === 'auth_required') return;
      state.loadError = '无法连接后端服务或加载最新状态：' + (err && err.message ? err.message : '网络错误');
      render();
    }).finally(() => {
      state.inFlight = false;
      if (state.dirty) {
        state.dirty = false;
        scheduleRefresh();
      }
    });
  }

  function renderSlabReader(r) {
    if (!r.online) {
      return el('div', { class: 'slab blank' }, [
        I.icon('unplug'),
        el('strong', { text: '设备未连接' }),
        el('small', { text: '当前身份未知，仅显示历史记录' })
      ]);
    }
    if (r.state === 'empty') {
      return el('div', { class: 'slab blank' }, [
        I.icon('empty'),
        el('strong', { text: '槽位为空' }),
        el('small', { text: '读卡器在线，等待插入卡片' })
      ]);
    }
    if (r.state === 'euicc_no_profile' && r.eid_status === 'verified' && r.current_eid) {
      return el('div', { class: 'slab violet' }, [
        I.art(true),
        I.chip(true),
        el('div', { class: 'name', text: 'eUICC 芯片' }),
        el('div', { class: 'flavor', text: '可编程 SIM' }),
        el('div', { class: 'primary sm', text: '暂无启用的 Profile' }),
        el('div', { class: 'ident', text: 'EID  ' + maskTail(r.current_eid) })
      ]);
    }
    if (r.iccid_status === 'verified' && r.current_card) {
      const c = r.current_card;
      const phone = maskPhone((r.runtime && r.runtime.msisdn) || c.msisdn);
      return el('div', { class: 'slab ' + cardSlabStyle(c) }, [
        I.art(false),
        I.chip(false),
        el('div', { class: 'name', text: c.name || 'SIM 卡' }),
        el('div', { class: 'flavor', text: 'SIM 卡' }),
        el('div', { class: 'primary', text: phone || ('尾号 ' + maskTail(c.iccid).replace('•••• ', '')) }),
        el('div', { class: 'ident', text: 'ICCID  ' + maskTail(c.iccid) })
      ]);
    }
    if (r.state === 'duplicate_iccid_conflict') {
      return el('div', { class: 'slab blank' }, [
        I.icon('warn'),
        el('strong', { text: '重复 ICCID 冲突' }),
        el('small', { text: r.conflict_iccid ? '尾号 ' + r.conflict_iccid + ' 已在其他槽位激活' : '已禁止当前槽位操作' })
      ]);
    }
    return el('div', { class: 'slab blank' }, [
      I.icon('warn'),
      el('strong', { text: metaForState(r.state).label }),
      el('small', { text: r.last_error || r.waiting_reason || '当前身份尚未核验' })
    ]);
  }

  function renderSlabCardArchive(card) {
    const offline = !card.active_reader_id;
    const cls = 'slab' + (offline ? ' cached' : '') + (cardSlabStyle(card) ? ' ' + cardSlabStyle(card) : '');
    const phone = maskPhone(card.msisdn);
    return el('div', { class: cls }, [
      I.art(false),
      I.chip(false),
      el('div', { class: 'name', text: card.name || 'SIM 卡' }),
      el('div', { class: 'flavor', text: offline ? '离线档案' : 'SIM 卡' }),
      el('div', { class: 'primary', text: phone || ('尾号 ' + maskTail(card.iccid).replace('•••• ', '')) }),
      el('div', { class: 'ident', text: 'ICCID  ' + maskTail(card.iccid) })
    ]);
  }

  function renderSlabEUICC(e) {
    const cls = 'slab violet' + (!e.online ? ' cached' : '');
    return el('div', { class: cls }, [
      I.art(true),
      I.chip(true),
      el('div', { class: 'name', text: 'eUICC 芯片' }),
      el('div', { class: 'flavor', text: e.online ? '可编程 SIM' : '历史缓存' }),
      el('div', { class: 'primary sm', text: e.online ? (e.enabled_count > 0 ? '已启用 ' + e.enabled_count + ' 个 Profile' : '暂无启用的 Profile') : '当前未连接' }),
      el('div', { class: 'ident', text: 'EID  ' + maskTail(e.eid) })
    ]);
  }

  function readerFacts(r) {
    const wrap = el('div', { class: 'facts' });
    const item = (ic, txt, cls) => el('span', { class: cls || '' }, [I.icon(ic), txt]);
    if (!r.online) {
      wrap.appendChild(item('history', '仅历史记录'));
      return wrap;
    }
    if (r.capabilities && (r.capabilities.sms || r.capabilities.call)) {
      if (r.capabilities.sms) wrap.appendChild(item('msg', '短信可用', 'ok'));
      if (r.capabilities.call) wrap.appendChild(item('phone', '通话可用', 'ok'));
      return wrap;
    }
    if (r.eid_status === 'verified') {
      wrap.appendChild(item('shield', '芯片已核验', 'ok'));
      return wrap;
    }
    if (r.state === 'standby') {
      wrap.appendChild(item('clock', r.current_card && r.current_card.auto_start ? '等待启动' : '自动启动已关闭'));
      return wrap;
    }
    if (r.state === 'empty') {
      wrap.appendChild(item('plug', '设备已连接', 'ok'));
      return wrap;
    }
    if (r.state === 'duplicate_iccid_conflict' || r.state === 'needs_review' || r.state === 'error') {
      wrap.appendChild(item('warn', metaForState(r.state).label, 'bad'));
      return wrap;
    }
    wrap.appendChild(item('clock', r.waiting_reason || '不可用', 'warn'));
    return wrap;
  }

  function readerMetaRows(r) {
    const dl = el('dl', { class: 'meta' });
    if (!r.online) {
      const last = r.last_known
        ? (r.last_known.iccid
            ? ((r.last_known.card_name ? r.last_known.card_name + ' · ' : '') + '尾号 ' + maskTail(r.last_known.iccid).replace('•••• ', ''))
            : ('EID ' + maskTail(r.last_known.eid)))
        : '暂无记录';
      dl.appendChild(kvRow('上次使用', last, 'history'));
      dl.appendChild(kvRow('最后观测', fmtTime(r.last_known && r.last_known.seen_at ? r.last_known.seen_at : r.last_observed_at), 'clock'));
      return dl;
    }
    if (r.iccid_status === 'verified' && r.current_card) {
      const carrier = (r.runtime && r.runtime.carrier) || r.current_card.spn || (r.current_card.mcc ? 'MCC ' + r.current_card.mcc : '未知');
      const route = (r.runtime && r.runtime.proxy_name) || (r.state === 'ready' ? '已就绪' : '未启用');
      dl.appendChild(kvRow('运营商', carrier, 'signal'));
      dl.appendChild(kvRow('代理出口', route, 'globe'));
      return dl;
    }
    if (r.eid_status === 'verified') {
      const inst = r.euicc_cache ? r.euicc_cache.installed_count + ' 个' : '—';
      const enab = r.euicc_cache ? r.euicc_cache.enabled_count + ' 个' : '—';
      dl.appendChild(kvRow('已安装 Profile', inst, 'layers'));
      dl.appendChild(kvRow('已启用 Profile', enab, 'ok'));
      return dl;
    }
    dl.appendChild(kvRow('当前卡片', r.card_present ? '未核验' : '无', 'sim'));
    dl.appendChild(kvRow('读卡器型号', r.reader_name || '—', 'chip'));
    return dl;
  }

  function readerHeader(r, showStatus) {
    const m = metaForState(r.state);
    const sub = 'USB ' + (r.usb_path || '未知') + ' · 槽位 ' + (r.slot_no || 0);
    return el('div', { class: 'flex device' }, [
      I.reader(m.led),
      el('div', { class: 'device-meta' }, [
        el('h3', { text: r.display_name }),
        el('div', { class: 'model', text: sub })
      ]),
      showStatus ? statusPill(m.label, m.tone) : null
    ]);
  }

  function renderReaderTile(r) {
    const m = metaForState(r.state);
    const open = () => openReaderDrawer(r.reader_id);
    if (state.mode === 1) {
      const title = r.current_card ? (r.current_card.name || 'SIM 卡')
        : (r.eid_status === 'verified' ? ('eUICC · ' + maskTail(r.current_eid).replace('•••• ', ''))
          : (r.state === 'empty' ? '等待插卡' : '当前身份未知'));
      const sub = r.current_card ? ('ICCID ' + maskTail(r.current_card.iccid))
        : (r.eid_status === 'verified' ? '暂无启用的 Profile'
          : (r.state === 'empty' ? '空槽' : (r.last_known && r.last_known.card_name ? '上次使用 ' + r.last_known.card_name : '暂无记录')));
      return el('article', { class: 'item', 'data-reader-id': r.reader_id, onClick: open }, [
        readerHeader(r, false),
        el('div', { class: 'core' }, [el('div', { class: 'name', text: title }), el('p', { text: sub })]),
        el('div', { class: 'aux' }, readerFacts(r)),
        statusPill(m.label, m.tone),
        linkButton('查看详情', (e) => { e.stopPropagation(); open(); })
      ]);
    }
    const canSMS = r.online && r.state === 'ready' && r.iccid_status === 'verified' && r.current_card;
    const rightLinks = el('div', { class: 'link-group' }, [
      canSMS ? el('button', {
        type: 'button',
        class: 'textbtn sms-link',
        onClick: (e) => { e.stopPropagation(); openSMSComposer(r.reader_id); }
      }, [I.icon('msg'), '发短信']) : null,
      linkButton('查看详情', (e) => { e.stopPropagation(); open(); }, 'detail-link')
    ]);
    return el('article', { class: 'unit ' + r.state, 'data-reader-id': r.reader_id, onClick: open }, [
      readerHeader(r, true),
      renderSlabReader(r),
      readerMetaRows(r),
      el('div', { class: 'subline' }, [readerFacts(r), rightLinks])
    ]);
  }

  function renderCardTile(c) {
    const m = c.active_reader_id ? metaForState(c.active_state) : { label: '离线', tone: 'gray' };
    const loc = c.active_reader_name || '当前未连接';
    const open = () => openCardDrawer(c.iccid);
    if (state.mode === 1) {
      return el('article', { class: 'item', 'data-iccid': c.iccid, onClick: open }, [
        el('div', { class: 'flex list-title' }, [toneIcon('sim', 'blue'), el('b', { text: c.name || 'SIM 卡' })]),
        el('div', { class: 'core name', text: 'ICCID ' + maskTail(c.iccid) }),
        el('div', { class: 'aux', text: loc }),
        statusPill(m.label, m.tone),
        linkButton('查看详情', (e) => { e.stopPropagation(); open(); })
      ]);
    }
    const dl = el('dl', { class: 'meta' }, [
      kvRow('当前所在', loc, 'sim'),
      kvRow('运营商', c.spn || (c.mcc ? 'MCC ' + c.mcc : '未知'), 'signal')
    ]);
    return el('article', { class: 'unit', 'data-iccid': c.iccid, onClick: open }, [
      renderSlabCardArchive(c),
      dl,
      el('div', { class: 'subline' }, [
        el('div', null, statusPill(c.active_reader_id ? m.label : '离线档案', m.tone)),
        linkButton('查看详情', (e) => { e.stopPropagation(); open(); })
      ])
    ]);
  }

  function renderEUICCTile(e) {
    const label = e.online ? '芯片在线' : '仅缓存';
    const tone = e.online ? 'purple' : 'gray';
    const loc = e.online ? (e.active_reader_name || '在线读卡器') : '当前未连接';
    const open = () => openEUICCDrawer(e.eid);
    if (state.mode === 1) {
      return el('article', { class: 'item', 'data-eid': e.eid, onClick: open }, [
        el('div', { class: 'flex list-title' }, [toneIcon('chip', 'purple'), el('b', { text: 'eUICC 芯片' })]),
        el('div', { class: 'core name', text: 'EID ' + maskTail(e.eid) }),
        el('div', { class: 'aux', text: loc }),
        statusPill(label, tone),
        linkButton('查看详情', (e2) => { e2.stopPropagation(); open(); })
      ]);
    }
    const dl = el('dl', { class: 'meta' }, [
      kvRow('当前位置', loc, 'chip'),
      kvRow('Profile 缓存', '已安装 ' + e.installed_count + ' 个 · 已启用 ' + e.enabled_count + ' 个', 'layers')
    ]);
    return el('article', { class: 'unit', 'data-eid': e.eid, onClick: open }, [
      renderSlabEUICC(e),
      dl,
      el('div', { class: 'subline' }, [
        el('div', null, statusPill(label, tone)),
        linkButton('查看详情', (e2) => { e2.stopPropagation(); open(); })
      ])
    ]);
  }

  function renderEventsPanel(limit) {
    const panel = el('section', { class: 'panel' });
    const list = limit ? state.sessionEvents.slice(0, limit) : state.sessionEvents;
    if (list.length === 0) {
      panel.appendChild(el('div', { class: 'nodata' }, [
        I.icon('history'),
        el('span', { text: '当前会话暂无新的状态变化。仅记录本次打开控制台后的脱敏动态。' })
      ]));
      return panel;
    }
    list.forEach((ev) => {
      panel.appendChild(el('div', { class: 'event' }, [
        toneIcon(ev.icon, ev.tone),
        el('div', { class: 'ev-body' }, [
          el('span', { class: 'what', text: ev.reader }),
          el('div', { class: 'info', text: ev.what })
        ]),
        el('time', { text: ev.time })
      ]));
    });
    return panel;
  }

  function renderBanners() {
    const wrap = el('div', { class: 'banners' });
    let any = false;
    if (state.loadError) {
      any = true;
      wrap.appendChild(el('div', { class: 'banner err' }, [
        I.icon('warn'),
        el('div', { class: 'banner-body', text: state.loadError })
      ]));
    }
    if (state.health && state.health.degraded) {
      any = true;
      wrap.appendChild(el('div', { class: 'banner warn' }, [
        I.icon('warn'),
        el('div', { class: 'banner-body', text: '设备观测处于降级恢复状态：' + (state.health.degraded_reason || '正在等待完整样本恢复') })
      ]));
    }
    if (state.health && state.health.needs_review_count > 0) {
      any = true;
      wrap.appendChild(el('div', { class: 'banner warn' }, [
        I.icon('warn'),
        el('div', { class: 'banner-body', text: state.health.needs_review_count + ' 张 SIM 卡存在迁移冲突待确认，自动启动已禁用（冲突解决将在 3C 开放）。' })
      ]));
    }
    if (state.lastStopNotice) {
      any = true;
      const n = state.lastStopNotice;
      wrap.appendChild(el('div', { class: 'banner ' + (n.persisted ? 'warn' : 'err') }, [
        I.icon('warn'),
        el('div', { class: 'banner-body', text: n.text }),
        el('button', { type: 'button', class: 'textbtn', text: '关闭', onClick: () => { state.lastStopNotice = null; render(); } })
      ]));
    }
    return any ? wrap : null;
  }

  function renderHead() {
    const h = state.health || {};
    const kicker = el('div', { class: 'kicker' });
    if (state.page === 0) {
      kicker.appendChild(el('span', null, [el('i', { class: 'dot' }), el('b', { text: state.summary.online }), '台在线']));
      kicker.appendChild(el('span', null, [el('i', { class: 'dot blue' }), el('b', { text: state.summary.ready }), '台已注册']));
      kicker.appendChild(el('span', null, [el('i', { class: 'dot gray' }), el('b', { text: state.summary.offline }), '台离线']));
    } else if (state.page === 1) {
      const onlineChips = state.euiccs.filter((x) => x.online).length;
      kicker.appendChild(el('span', null, [el('i', { class: 'dot purple' }), el('b', { text: onlineChips }), '枚芯片在线']));
      kicker.appendChild(el('span', null, [el('i', { class: 'dot gray' }), el('b', { text: state.euiccs.length }), '份芯片档案']));
    } else if (state.page === 2) {
      kicker.textContent = '未读短信 ' + (h.unread_sms || 0) + ' 条 · 未归属历史 ' + (h.unassigned_messages || 0) + ' 条';
    } else if (state.page === 3) {
      const actCnt = state.readers.filter((r) => r.runtime && r.runtime.call && r.runtime.call.state && r.runtime.call.state !== 'idle').length;
      kicker.textContent = '活跃通话 ' + actCnt + ' 通 · 未归属话单 ' + (h.unassigned_calls || 0) + ' 条';
    } else if (state.page === 4) {
      const ps = state.proxyStatus || {};
      const exitCnt = Object.keys(state.countryExits || {}).length;
      kicker.textContent = (h.sim_mode ? '模拟环境' : (ps.running ? 'sing-box 运行中' : 'sing-box 未运行')) + ' · 节点 ' + state.proxies.length + ' 个 · 国家出口 ' + exitCnt + ' 项';
    } else {
      kicker.textContent = '读卡器中心架构 V2';
    }

    const actions = el('div', { class: 'right' }, [
      el('span', { class: 'stamp', text: '更新于 ' + state.lastSyncLabel }),
      el('button', {
        type: 'button',
        class: 'btn refresh',
        'aria-label': '刷新状态',
        onClick: () => {
          scheduleRefresh();
          snack('已刷新只读快照 · 未访问硬件');
        }
      }, [I.icon('refresh'), '刷新状态'])
    ]);
    if (state.health && state.health.sim_mode) {
      actions.appendChild(el('button', {
        type: 'button',
        class: 'btn accent',
        'aria-haspopup': 'dialog',
        onClick: openScenarioDrawer
      }, [I.icon('swap'), '切换场景', I.icon('down')]));
    }
    return el('div', { class: 'headline' }, [
      el('div', null, [el('h1', { text: NAVS[state.page] }), kicker]),
      actions
    ]);
  }

  function renderToolbar() {
    const tabs = el('div', { class: 'tabs' });
    if (state.page === 1) {
      tabs.appendChild(el('button', { type: 'button', class: 'on', 'aria-pressed': 'true' }, [
        '芯片档案', el('span', { class: 'number', text: state.euiccs.length })
      ]));
    } else {
      [['读卡器', state.readers.length], ['SIM 卡片', state.cards.length]].forEach(([label, count], idx) => {
        tabs.appendChild(el('button', {
          type: 'button',
          class: state.tab === idx ? 'on' : '',
          'aria-pressed': String(state.tab === idx),
          onClick: () => { state.tab = idx; state.query = ''; render(); }
        }, [label, el('span', { class: 'number', text: count })]));
      });
    }

    const input = el('input', {
      id: 'find',
      type: 'search',
      'aria-label': '搜索设备或身份尾号',
      placeholder: state.page === 1 ? '搜索 EID 尾号' : (state.tab === 1 ? '搜索卡片或 ICCID 尾号' : '搜索设备或卡片'),
      onInput: (e) => { state.query = e.target.value; updateUnitsOnly(); }
    });
    input.value = state.query;

    const modes = el('div', { class: 'modes' }, [
      el('button', {
        type: 'button',
        class: state.mode === 0 ? 'on' : '',
        'aria-label': '卡片视图',
        title: '卡片视图',
        'aria-pressed': String(state.mode === 0),
        onClick: () => { state.mode = 0; render(); }
      }, I.icon('grid')),
      el('button', {
        type: 'button',
        class: state.mode === 1 ? 'on' : '',
        'aria-label': '列表视图',
        title: '列表视图',
        'aria-pressed': String(state.mode === 1),
        onClick: () => { state.mode = 1; render(); }
      }, I.icon('list'))
    ]);

    return el('div', { class: 'toolbar' + (state.query ? ' searching' : '') }, [
      tabs,
      el('div', { class: 'right' }, [
        el('label', { class: 'search' }, [I.icon('search'), input]),
        modes
      ])
    ]);
  }

  function matches(parts, term) {
    if (!term) return true;
    return parts.filter(Boolean).join(' ').toLowerCase().includes(term);
  }

  function updateUnitsOnly() {
    const units = $('#units');
    if (!units) return;
    clear(units);
    const term = state.query.trim().toLowerCase();
    units.className = (state.mode ? 'rows' : 'grid') + ((state.tab === 1 || state.page === 1) ? ' cards' : '');
    let nodes = [];
    if (state.page === 1) {
      nodes = state.euiccs.filter((e) => matches(['eUICC', e.eid, e.active_reader_name, e.default_smdp], term)).map(renderEUICCTile);
    } else if (state.tab === 1) {
      nodes = state.cards.filter((c) => matches([c.name, c.iccid, c.spn, c.active_reader_name, c.mcc], term)).map(renderCardTile);
    } else {
      nodes = state.readers.filter((r) => matches([
        r.display_name, r.reader_name, r.usb_path, metaForState(r.state).label,
        r.current_card && r.current_card.name,
        r.current_card && r.current_card.iccid,
        r.runtime && r.runtime.carrier,
        r.current_eid,
        r.last_known && r.last_known.card_name
      ], term)).map(renderReaderTile);
    }
    if (nodes.length === 0) {
      const emptyBox = el('div', { class: 'panel nodata nodata-full' }, [
        I.icon('search'),
        el('span', { text: term ? '没有符合条件的记录' : (state.page === 1 ? '暂无已同步的 eUICC 芯片档案' : '暂无设备或卡片档案') }),
        term ? el('button', { type: 'button', class: 'textbtn', text: '清除搜索', onClick: () => { state.query = ''; render(); } }) : null
      ]);
      units.appendChild(emptyBox);
    } else {
      nodes.forEach((n) => units.appendChild(n));
    }
    const tb = document.querySelector('.toolbar');
    if (tb) tb.classList.toggle('searching', state.query.length > 0);
  }

  function renderSecondary() {
    const h = state.health || {};
    const titleRow = (ico, txt) => el('div', { class: 'flex sec-title-row' }, [toneIcon(ico, 'blue'), el('h2', { text: txt })]);

    if (state.page === 5) {
      const wrap = el('div');
      wrap.appendChild(el('div', { class: 'section' }, el('h2', { text: '当前会话动态' })));
      wrap.appendChild(renderEventsPanel(0));
      wrap.appendChild(el('div', { class: 'section' }, el('h2', { text: '显示与运行状态' })));
      const settingsPanel = el('section', { class: 'panel' });
      settingsPanel.appendChild(el('div', { class: 'event between' }, [
        '页面主题',
        el('button', {
          type: 'button',
          class: 'btn',
          onClick: () => applyTheme(!document.documentElement.classList.contains('dark'))
        }, [I.icon('moon'), '切换深浅模式'])
      ]));
      settingsPanel.appendChild(el('div', { class: 'event between' }, [
        '架构模式 / 版本',
        el('span', { class: 'tag', text: 'V2 · ' + (h.version || '—') })
      ]));
      settingsPanel.appendChild(el('div', { class: 'event between' }, [
        '实时通道 (SSE)',
        el('span', { class: 'tag', text: state.sseConnected ? '已连接（附 15s 低频校准）' : '重连中（依赖低频校准）' })
      ]));
      wrap.appendChild(settingsPanel);
      return wrap;
    }

    if (state.page === 2) {
      return renderSMSCenter();
    }

    if (state.page === 3) {
      return renderSIPAndCallsPage();
    }

    return renderProxiesPage();
  }

  function renderProxiesPage() {
    const h = state.health || {};
    const ps = state.proxyStatus || { available: false, running: false, active_count: 0 };
    const wrap = el('div', { class: 'page-stack' });

    const statusPanel = el('section', { class: 'card-panel' }, [
      el('div', { class: 'card-panel-head' }, [
        el('div', { class: 'flex sec-title-row' }, [
          toneIcon('globe', ps.running ? 'green' : 'amber'),
          el('h2', { text: '代理引擎状态（策略 A）' }),
          statusPill(h.sim_mode ? '模拟模式' : (ps.running ? '运行中' : '未运行'), h.sim_mode ? 'blue' : (ps.running ? 'green' : 'amber'))
        ]),
        el('button', {
          type: 'button',
          class: 'btn sm',
          onClick: () => scheduleRefresh()
        }, [I.icon('refresh'), '刷新'])
      ]),
      el('section', { class: 'group' }, el('dl', null, [
        kvRow('sing-box', h.sim_mode ? '模拟出口（不启动真实进程）' : (ps.available ? (ps.version || '已安装') : '未检测到')),
        kvRow('活跃入站数', String(ps.active_count || 0)),
        ps.last_error ? kvRow('最近错误', ps.last_error) : null,
        kvRow('在线卡出口', state.readers.filter((r) => r.runtime && r.runtime.proxy_name).map((r) => r.display_name + ' → ' + r.runtime.proxy_name).join('、') || '暂无')
      ])),
      el('p', { class: 'help', text: 'auto 模式下无匹配国家出口或节点不可用时进入 waiting_proxy，禁止静默回退直连；仅显式配置 direct 的卡片才直连。' })
    ]);
    wrap.appendChild(statusPanel);

    const importErrSlot = el('div');
    const importTA = el('textarea', {
      id: 'proxy-import-text',
      class: 'form-textarea',
      rows: 4,
      placeholder: '每行粘贴一个分享链接（支持 vless://、vmess://、ss://、trojan://、hy2://、hysteria2://、socks5:// 等，导入后自动脱敏展示）',
      onInput: (e) => { state.proxyImportText = e.target.value; }
    });
    importTA.value = state.proxyImportText || '';
    const importForm = el('form', {
      onSubmit: async (e) => {
        e.preventDefault();
        clear(importErrSlot);
        const rawText = (state.proxyImportText || '').trim();
        if (!rawText) {
          importErrSlot.appendChild(el('div', { class: 'alert-box warn', text: '请先输入至少一条代理链接' }));
          return;
        }
        try {
          const res = await apiJSON('/api/v2/proxies/import', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: rawText })
          });
          state.proxyImportText = '';
          importTA.value = '';
          const errList = Array.isArray(res.errors) ? res.errors : [];
          if (errList.length) {
            snack('成功导入 ' + (res.imported || 0) + ' 个节点，' + errList.length + ' 行失败');
          } else {
            snack('已导入 ' + (res.imported || 0) + ' 个代理节点');
          }
          scheduleRefresh();
        } catch (err) {
          importErrSlot.appendChild(el('div', { class: 'alert-box err', text: err.message }));
        }
      }
    }, [
      importErrSlot,
      el('div', { class: 'form-field' }, [el('label', { class: 'form-label', for: 'proxy-import-text', text: '批量导入分享链接' }), importTA]),
      el('div', { class: 'btn-row' }, [
        el('button', { type: 'submit', class: 'btn primary sm', text: '导入并重载' }),
        el('button', {
          type: 'button',
          class: 'btn sm',
          text: '清空输入',
          onClick: () => { state.proxyImportText = ''; importTA.value = ''; clear(importErrSlot); }
        })
      ])
    ]);
    wrap.appendChild(el('section', { class: 'card-panel' }, [
      el('div', { class: 'card-panel-head' }, [el('h2', { text: '导入代理节点' })]),
      importForm
    ]));

    const listPanel = el('section', { class: 'card-panel' }, [
      el('div', { class: 'card-panel-head' }, [el('h2', { text: '节点列表 (' + state.proxies.length + ')' })])
    ]);
    if (!state.proxies.length) {
      listPanel.appendChild(el('p', { class: 'inline-note', text: '暂无代理节点。导入后可为国家代码指定自动出口，或在卡片档案中选择 fixed proxy。' }));
    } else {
      state.proxies.forEach((p) => {
        const countryIn = el('input', {
          class: 'form-input country-input',
          type: 'text',
          placeholder: '国家码',
          value: p.country || ''
        });
        const metaParts = [
          String(p.protocol || '').toUpperCase(),
          p.server_display || '—',
          p.local_port ? ('本地 :' + p.local_port) : '未分配端口',
          p.last_latency_ms ? (p.last_latency_ms + ' ms') : null,
          p.last_exit_ip ? ('出口 ' + p.last_exit_ip) : null
        ].filter(Boolean).join(' · ');
        const badges = el('span', { class: 'ext-badges' }, [
          el('span', { class: 'badge-xs ' + (p.enabled ? 'green' : 'gray'), text: p.enabled ? '已启用' : '已停用' }),
          p.country ? el('span', { class: 'badge-xs blue', text: p.country.toUpperCase() }) : null,
          p.last_error ? el('span', { class: 'badge-xs gray', text: '探测异常' }) : null
        ]);
        listPanel.appendChild(el('div', { class: 'ext-card' }, [
          el('div', { class: 'ext-info' }, [
            el('div', { class: 'ext-head' }, [el('strong', { text: p.name || p.id }), badges]),
            el('div', { class: 'inline-note', text: metaParts }),
            el('div', { class: 'inline-note', text: p.redacted_uri || '—' }),
            p.last_error ? el('div', { class: 'inline-note', text: '最近错误：' + p.last_error }) : null
          ]),
          el('div', { class: 'btn-row' }, [
            countryIn,
            el('button', {
              type: 'button',
              class: 'btn sm',
              text: '保存国家',
              onClick: async () => {
                try {
                  await apiJSON('/api/v2/proxies/' + encodeURIComponent(p.id), {
                    method: 'PATCH',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ country: countryIn.value.trim().toLowerCase() })
                  });
                  snack('已更新节点国家标签');
                  scheduleRefresh();
                } catch (err) {
                  snack('更新失败：' + err.message);
                }
              }
            }),
            el('button', {
              type: 'button',
              class: 'btn sm',
              text: p.enabled ? '停用' : '启用',
              onClick: async () => {
                try {
                  await apiJSON('/api/v2/proxies/' + encodeURIComponent(p.id), {
                    method: 'PATCH',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ enabled: !p.enabled })
                  });
                  snack(p.enabled ? '已停用节点' : '已启用节点');
                  scheduleRefresh();
                } catch (err) {
                  snack('操作失败：' + err.message);
                }
              }
            }),
            el('button', {
              type: 'button',
              class: 'btn sm',
              disabled: Boolean(h.sim_mode),
              text: '探活',
              onClick: async () => {
                try {
                  const res = await apiJSON('/api/v2/proxies/' + encodeURIComponent(p.id) + '/probe', { method: 'POST' });
                  if (res.ok) snack('探活成功：' + (res.latency_ms || 0) + ' ms · UDP ' + (res.udp_ok ? '可用' : '不可用'));
                  else snack('探活失败：' + (res.error || '不可用'));
                  scheduleRefresh();
                } catch (err) {
                  snack('探活失败：' + err.message);
                }
              }
            }),
            el('button', {
              type: 'button',
              class: 'btn danger sm',
              text: '删除',
              onClick: async () => {
                if (!window.confirm('确认删除节点 ' + (p.name || p.id) + '？绑定该节点的卡片会保持 proxy 模式并进入 waiting_proxy，不会静默直连。')) return;
                try {
                  await apiJSON('/api/v2/proxies/' + encodeURIComponent(p.id), { method: 'DELETE' });
                  snack('已删除代理节点');
                  scheduleRefresh();
                } catch (err) {
                  snack('删除失败：' + err.message);
                }
              }
            })
          ])
        ]));
      });
    }
    wrap.appendChild(listPanel);

    const exitPanel = el('section', { class: 'card-panel' }, [
      el('div', { class: 'card-panel-head' }, [el('h2', { text: '国家自动出口映射（country_exits）' })])
    ]);
    const exits = Object.assign({}, state.countryExits || {});
    const exitKeys = Object.keys(exits).sort();
    const exitSelectors = [];
    const buildProxySelect = (val, onChange) => {
      const sel = el('select', { class: 'form-select', onChange: (e) => onChange(e.target.value) });
      sel.appendChild(el('option', { value: '', text: '（移除映射）' }));
      state.proxies.forEach((p) => {
        sel.appendChild(el('option', { value: p.id, text: (p.name || p.id) + (p.country ? ' [' + p.country.toUpperCase() + ']' : '') }));
      });
      if (val && !state.proxies.some((p) => p.id === val)) {
        sel.appendChild(el('option', { value: val, text: '未知节点 (' + val + ')' }));
      }
      sel.value = val || '';
      return sel;
    };
    const draftExits = Object.assign({}, exits);
    exitKeys.forEach((cc) => {
      const sel = buildProxySelect(draftExits[cc], (v) => { draftExits[cc] = v; });
      exitSelectors.push(el('div', { class: 'ext-card' }, [
        el('div', { class: 'ext-info' }, [el('strong', { text: cc.toUpperCase() })]),
        el('div', { class: 'exit-select-wrap' }, sel)
      ]));
    });
    if (exitSelectors.length) exitSelectors.forEach((n) => exitPanel.appendChild(n));
    else exitPanel.appendChild(el('p', { class: 'inline-note', text: '暂未配置国家自动出口。auto 模式卡片在缺少对应国家出口时会进入 waiting_proxy。' }));

    const newCC = el('input', {
      class: 'form-input',
      type: 'text',
      placeholder: '国家代码（如 us / ph / nz）',
      value: state.newExitCountry || '',
      onInput: (e) => { state.newExitCountry = e.target.value; }
    });
    const newPSel = buildProxySelect(state.newExitProxyID || '', (v) => { state.newExitProxyID = v; });
    exitPanel.appendChild(el('div', { class: 'form-row-2 exit-add-row' }, [
      el('div', { class: 'form-field' }, [el('label', { class: 'form-label', text: '新增国家代码' }), newCC]),
      el('div', { class: 'form-field' }, [el('label', { class: 'form-label', text: '指定出口节点' }), newPSel])
    ]));
    exitPanel.appendChild(el('div', { class: 'btn-row' }, [
      el('button', {
        type: 'button',
        class: 'btn primary sm',
        text: '保存国家出口映射',
        onClick: async () => {
          const payload = {};
          Object.keys(draftExits).forEach((k) => {
            if (draftExits[k]) payload[k] = draftExits[k];
          });
          const addCode = (state.newExitCountry || '').trim().toLowerCase();
          if (addCode && state.newExitProxyID) payload[addCode] = state.newExitProxyID;
          try {
            await apiJSON('/api/v2/country-exits', {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ exits: payload })
            });
            state.newExitCountry = '';
            state.newExitProxyID = '';
            snack('已保存国家出口映射');
            scheduleRefresh();
          } catch (err) {
            snack('保存失败：' + err.message);
          }
        }
      })
    ]));
    wrap.appendChild(exitPanel);
    return wrap;
  }

  function readyReaders() {
    return state.readers.filter((r) => r.online && r.state === 'ready' && r.iccid_status === 'verified' && r.current_card);
  }

  function renderSMSCenter() {
    const h = state.health || {};
    const wrap = el('div', { class: 'page-stack' });
    const ready = readyReaders();

    const pills = el('div', { class: 'filter-pills' });
    const addPill = (label, val) => {
      pills.appendChild(el('button', {
        type: 'button',
        class: 'filter-pill' + (state.msgFilter === val ? ' on' : ''),
        text: label,
        onClick: () => { state.msgFilter = val; scheduleRefresh(); }
      }));
    };
    addPill('全部卡片', 'all');
    state.cards.forEach((c) => addPill((c.name || 'SIM 卡') + ' · ' + maskTail(c.iccid).replace('•••• ', ''), c.iccid));
    addPill('未归属历史 (' + (h.unassigned_messages || 0) + ')', 'unassigned');

    const headActions = el('div', { class: 'btn-row' }, [
      el('button', {
        type: 'button',
        class: 'btn sm',
        disabled: state.msgFilter === 'unassigned' || !(h.unread_sms > 0),
        onClick: async () => {
          try {
            if (state.msgFilter === 'unassigned') return;
            const payload = state.msgFilter === 'all' ? { scope: 'assigned' } : { iccid: state.msgFilter };
            await apiJSON('/api/v2/messages/read', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(payload)
            });
            snack('已标为已读');
            scheduleRefresh();
          } catch (err) {
            snack('标记失败：' + err.message);
          }
        }
      }, '全部标为已读'),
      el('button', {
        type: 'button',
        class: 'btn primary sm',
        disabled: ready.length === 0,
        onClick: () => {
          if (ready.length === 1) {
            openSMSComposer(ready[0].reader_id);
          } else if (ready.length > 1) {
            openDrawer('选择发信读卡器', ready.map((r) => popRow(
              r.display_name + ' · ' + (r.current_card.name || 'SIM 卡'),
              'ICCID ' + maskTail(r.current_card.iccid) + ' · 版本 ' + maskTail(r.slot_version),
              'msg', false, 'blue',
              () => openSMSComposer(r.reader_id)
            )), 'scenes', null);
          }
        }
      }, [I.icon('msg'), '写短信'])
    ]);

    const panel = el('section', { class: 'card-panel' }, [
      el('div', { class: 'card-panel-head' }, [
        el('div', { class: 'flex sec-title-row' }, [toneIcon('msg', 'blue'), el('h2', { text: '短信中心' })]),
        headActions
      ]),
      pills
    ]);

    if (state.msgFilter === 'unassigned') {
      panel.appendChild(el('div', { class: 'alert-box warn' }, [
        el('strong', { text: '未归属历史（只读隔离）' }),
        el('span', { text: '以下记录无法归属到明确 ICCID，仅供迁移核验，不会投递给任何 Linphone / SIP 分机，也不允许直接回复。' })
      ]));
    }

    const list = el('div', { class: 'msg-list' });
    if (!state.messages.length) {
      list.appendChild(el('div', { class: 'nodata' }, [
        I.icon('msg'),
        el('span', { text: state.msgFilter === 'unassigned' ? '暂无未归属历史短信' : '当前筛选下暂无短信记录' })
      ]));
    } else {
      state.messages.forEach((m) => {
        const st = msgStatusMeta(m.status);
        const dirLabel = m.direction === 'out' ? '发给 ' : '来自 ';
        const peerRow = el('div', { class: 'msg-peer' }, [
          !m.read && m.direction === 'in' ? el('span', { class: 'msg-unread-dot', 'aria-label': '未读' }) : null,
          el('span', { text: dirLabel + (m.peer || '未知') }),
          statusPill(st.label, st.tone),
          m.incomplete ? statusPill('分片不完整', 'amber') : null
        ]);
        const metaParts = [
          (m.card_name || 'SIM 卡') + (m.card_iccid && !m.card_iccid.startsWith('unassigned:') ? ' (' + maskTail(m.card_iccid) + ')' : ''),
          m.reader_name ? '槽位 ' + m.reader_name : '槽位未记录',
          fmtTime(m.created_at)
        ];
        list.appendChild(el('article', { class: 'msg-item' }, [
          el('div', { class: 'msg-head' }, [peerRow]),
          el('div', { class: 'msg-body', text: m.body }),
          el('div', { class: 'msg-meta', text: metaParts.join(' · ') })
        ]));
      });
    }
    panel.appendChild(list);
    wrap.appendChild(panel);
    return wrap;
  }

  function renderCallBox(r) {
    const call = r.runtime && r.runtime.call;
    if (!call || !call.state || call.state === 'idle' || call.state === 'ended') return null;
    const sid = call.session_id || '';
    const isIncoming = call.state === 'incoming' || call.state === 'ringing';
    const actCall = async (action, body) => {
      if (!sid) {
        snack('当前通话缺少不可变 session_id');
        return;
      }
      try {
        await apiJSON('/api/v2/calls/' + encodeURIComponent(sid) + '/' + action, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body || {})
        });
        snack(action === 'answer' ? '已接听' : (action === 'reject' ? '已拒接' : (action === 'hangup' ? '已挂断' : '已发送 DTMF')));
        scheduleRefresh();
      } catch (err) {
        snack('通话操作失败：' + err.message);
        scheduleRefresh();
      }
    };
    const btns = el('div', { class: 'btn-row' }, [
      isIncoming ? el('button', { type: 'button', class: 'btn primary sm', onClick: () => actCall('answer') }, '接听') : null,
      isIncoming ? el('button', { type: 'button', class: 'btn danger sm', onClick: () => actCall('reject') }, '拒接') : null,
      el('button', { type: 'button', class: 'btn danger sm', onClick: () => actCall('hangup') }, '挂断')
    ]);
    const pad = el('div', { class: 'dtmf-pad' });
    ['1', '2', '3', '4', '5', '6', '7', '8', '9', '*', '0', '#'].forEach((d) => {
      pad.appendChild(el('button', { type: 'button', class: 'dtmf-btn', text: d, onClick: () => actCall('dtmf', { digit: d }) }));
    });
    return el('div', { class: 'call-box' }, [
      el('div', { class: 'call-box-head' }, [
        el('strong', { text: (call.direction === 'in' ? '来电 · ' : '去电 · ') + (call.peer || '未知号码') }),
        statusPill(call.state, call.state === 'active' ? 'green' : 'amber')
      ]),
      el('div', { class: 'inline-note', text: '绑定会话 ' + maskTail(sid) + (call.codec ? ' · ' + call.codec : '') }),
      btns,
      !isIncoming ? pad : null
    ]);
  }

  function renderSIPAndCallsPage() {
    const h = state.health || {};
    const wrap = el('div', { class: 'page-stack' });
    const ready = readyReaders();

    // Active calls + Quick dial
    const activeBoxes = state.readers.map((r) => {
      const box = renderCallBox(r);
      if (!box) return null;
      return el('div', null, [
        el('div', { class: 'inline-note', text: r.display_name + (r.current_card ? ' · ' + (r.current_card.name || 'SIM 卡') : '') }),
        box
      ]);
    }).filter(Boolean);

    const callPanel = el('section', { class: 'card-panel' }, [
      el('div', { class: 'card-panel-head' }, [
        el('div', { class: 'flex sec-title-row' }, [toneIcon('phone', 'blue'), el('h2', { text: '活跃通话与快捷拨号' })]),
        el('button', {
          type: 'button',
          class: 'btn primary sm',
          disabled: ready.length === 0,
          onClick: () => {
            if (ready.length === 1) openDialDrawer(ready[0].reader_id);
            else openDrawer('选择拨号读卡器', ready.map((r) => popRow(
              r.display_name + ' · ' + (r.current_card.name || 'SIM 卡'),
              'ICCID ' + maskTail(r.current_card.iccid),
              'phone', false, 'blue', () => openDialDrawer(r.reader_id)
            )), 'scenes', null);
          }
        }, [I.icon('phone'), '发起拨号'])
      ])
    ]);
    if (activeBoxes.length) activeBoxes.forEach((b) => callPanel.appendChild(b));
    else callPanel.appendChild(el('p', { class: 'inline-note', text: '当前无活跃通话。接听、拒接、挂断和 DTMF 均严格绑定不可变 session_id。' }));
    wrap.appendChild(callPanel);

    // RFC 3428 SIP MESSAGE status & switch (default OFF, zero historical replay)
    const smsSt = state.sipSMS || { enabled: false, sip_listening: false, registered_extensions: [], counts: {}, recent_deliveries: [] };
    const counts = smsSt.counts || {};
    const regSet = new Set(Array.isArray(smsSt.registered_extensions) ? smsSt.registered_extensions : []);
    const toggleBtn = el('button', {
      type: 'button',
      class: 'btn ' + (smsSt.enabled ? 'sm' : 'primary sm'),
      text: smsSt.enabled ? '停用 SIP 双向短信' : '启用 SIP 双向短信',
      onClick: async () => {
        try {
          const next = await apiJSON('/api/v2/sip/sms/config', {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: !smsSt.enabled })
          });
          state.sipSMS = next;
          snack(next.enabled ? '已启用 SIP 双向短信（不回放历史短信）' : '已停用 SIP 双向短信');
          render();
        } catch (err) {
          snack('更新配置失败：' + err.message);
        }
      }
    });
    const smsPanel = el('section', { class: 'card-panel', id: 'sip-sms-panel' }, [
      el('div', { class: 'card-panel-head' }, [
        el('div', { class: 'flex sec-title-row' }, [
          toneIcon('msg', smsSt.enabled ? 'green' : 'gray'),
          el('h2', { text: 'Linphone / SIP 双向短信（RFC 3428）' }),
          statusPill(smsSt.enabled ? '已启用' : '默认关闭', smsSt.enabled ? 'green' : 'gray')
        ]),
        toggleBtn
      ]),
      el('p', {
        class: 'help',
        text: '仅支持已授权卡片分机的一对一 UTF-8 text/plain。首次启用不会回放历史短信；验证码默认不做离线补发；字母发送方仅只读展示，禁止回复。'
      }),
      el('section', { class: 'group' }, el('dl', null, [
        kvRow('SIP 监听', smsSt.sip_listening ? (smsSt.listen_addr || '已监听') : '未启动（启用本地 SIP 监听后可用）'),
        kvRow('已注册分机', regSet.size ? Array.from(regSet).join('、') : '暂无客户端注册'),
        kvRow('投递统计', '待投递 ' + (counts.pending || 0) + ' · 已投递 ' + (counts.delivered || 0) + ' · 结果未知(待核对) ' + (counts.outcome_unknown || 0) + ' · 明确失败 ' + (counts.failed || 0) + ' · 已过期 ' + (counts.expired || 0) + ' · 已撤销 ' + (counts.revoked || 0)),
        kvRow('隐私策略', '默认不离线补发验证码 · 日志与状态接口不输出正文')
      ]))
    ]);
    if ((counts.outcome_unknown || 0) > 0) {
      smsPanel.appendChild(el('div', { class: 'alert-box warn', id: 'sip-sms-reconcile-banner' }, [
        el('strong', { text: '存在 ' + counts.outcome_unknown + ' 条结果未知（待核对）投递记录' }),
        el('span', { text: '分机可能已收到短信，但网关未收到最终确认或未能保存投递结果。为避免重复推送，系统已暂停自动补发，请先在对应分机核对。' })
      ]));
    }
    if (Array.isArray(smsSt.recent_deliveries) && smsSt.recent_deliveries.length) {
      const dList = el('div', { class: 'msg-list' });
      smsSt.recent_deliveries.slice(0, 6).forEach((d) => {
        const meta = sipDeliveryStateMeta(d);
        dList.appendChild(el('div', { class: 'msg-item' }, [
          el('div', { class: 'msg-head' }, [
            el('div', { class: 'msg-peer' }, [
              el('span', { text: '分机 ' + d.extension + ' · 卡 ' + d.card_tail }),
              statusPill(meta.label, meta.tone),
              d.sensitive_otp ? el('span', { class: 'badge-xs gray', text: '验证码' }) : null
            ]),
            el('span', { class: 'inline-note', text: '尝试 ' + d.attempts + '/' + d.max_attempts })
          ]),
          el('div', {
            class: 'msg-meta',
            text: ['ID ' + d.message_id_tail, d.last_sip_status ? ('SIP ' + d.last_sip_status) : '无 SIP 响应', meta.detail].join(' · ')
          })
        ]));
      });
      smsPanel.appendChild(dList);
    }
    wrap.appendChild(smsPanel);

    // Dual-mode SIP Extensions
    const extPanel = el('section', { class: 'card-panel' }, [
      el('div', { class: 'card-panel-head' }, [
        el('div', { class: 'flex sec-title-row' }, [toneIcon('chip', 'purple'), el('h2', { text: 'SIP 分机管理（双模式）' })]),
        el('button', { type: 'button', class: 'btn primary sm', onClick: () => openSIPExtDrawer(null) }, '新增分机')
      ]),
      el('p', { class: 'help', text: '按卡片（ICCID）绑定的分机支持随卡换槽并独立开启短信发/收权限；按读卡器绑定的语音分机默认禁用短信权限，避免换卡串号。' })
    ]);
    if (!state.sipExtensions.length) {
      extPanel.appendChild(el('p', { class: 'inline-note', text: '暂无 SIP 分机配置。' }));
    } else {
      state.sipExtensions.forEach((ext) => {
        const targetText = ext.bind_type === 'card'
          ? ('绑定卡片：' + (ext.card_name || 'SIM 卡') + ' (' + maskTail(ext.card_iccid) + ')')
          : ('绑定读卡器：' + (ext.reader_name || ext.reader_id));
        const badges = el('div', { class: 'ext-badges' }, [
          el('span', { class: 'badge-xs ' + (ext.bind_type === 'card' ? 'blue' : 'gray'), text: ext.bind_type === 'card' ? '卡片绑定' : '读卡器语音' }),
          regSet.has(ext.username) ? el('span', { class: 'badge-xs green', text: 'SIP 已注册' }) : null,
          ext.bind_type === 'card' && ext.sms_send_enabled ? el('span', { class: 'badge-xs green', text: '允许发短信' }) : null,
          ext.bind_type === 'card' && ext.sms_receive_enabled ? el('span', { class: 'badge-xs green', text: '允许收短信' }) : null,
          ext.bind_type === 'reader' ? el('span', { class: 'badge-xs gray', text: '仅语音（禁短信）' }) : null,
          !ext.enabled ? el('span', { class: 'badge-xs gray', text: '已停用' }) : null
        ]);
        extPanel.appendChild(el('div', { class: 'ext-card' }, [
          el('div', { class: 'ext-info' }, [
            el('div', { class: 'ext-head' }, [el('strong', { text: '分机 ' + ext.username }), badges]),
            el('div', { class: 'inline-note', text: targetText + ' · 优先级 ' + ext.priority })
          ]),
          el('div', { class: 'btn-row' }, [
            el('button', { type: 'button', class: 'btn sm', onClick: () => openSIPExtDrawer(ext) }, '编辑'),
            el('button', {
              type: 'button',
              class: 'btn danger sm',
              onClick: async () => {
                if (!window.confirm('确定删除分机 ' + ext.username + '？')) return;
                try {
                  await apiJSON('/api/v2/sip/extensions/' + encodeURIComponent(ext.id), { method: 'DELETE' });
                  snack('已删除分机 ' + ext.username);
                  scheduleRefresh();
                } catch (err) {
                  snack('删除失败：' + err.message);
                }
              }
            }, '删除')
          ])
        ]));
      });
    }
    wrap.appendChild(extPanel);

    // Call history
    const pills = el('div', { class: 'filter-pills' }, [
      el('button', { type: 'button', class: 'filter-pill' + (state.callFilter === 'all' ? ' on' : ''), text: '全部通话', onClick: () => { state.callFilter = 'all'; scheduleRefresh(); } }),
      el('button', { type: 'button', class: 'filter-pill' + (state.callFilter === 'unassigned' ? ' on' : ''), text: '未归属话单 (' + (h.unassigned_calls || 0) + ')', onClick: () => { state.callFilter = 'unassigned'; scheduleRefresh(); } })
    ]);
    const histPanel = el('section', { class: 'card-panel' }, [
      el('div', { class: 'card-panel-head' }, [el('h2', { text: '通话历史' })]),
      pills
    ]);
    if (!state.calls.length) {
      histPanel.appendChild(el('p', { class: 'inline-note', text: state.callFilter === 'unassigned' ? '暂无未归属话单。' : '暂无通话记录。' }));
    } else {
      const list = el('div', { class: 'msg-list' });
      state.calls.forEach((c) => {
        list.appendChild(el('div', { class: 'msg-item' }, [
          el('div', { class: 'msg-head' }, [
            el('div', { class: 'msg-peer' }, [
              el('span', { text: (c.direction === 'in' ? '呼入 ' : '呼出 ') + (c.peer || '未知') }),
              statusPill(c.state, c.state === 'ended' ? 'gray' : 'green')
            ]),
            el('span', { class: 'inline-note', text: c.duration_sec ? (c.duration_sec + 's') : '0s' })
          ]),
          el('div', { class: 'msg-meta', text: [c.card_name || 'SIM 卡', c.reader_name || '槽位未记录', fmtTime(c.started_at)].join(' · ') })
        ]));
      });
      histPanel.appendChild(list);
    }
    wrap.appendChild(histPanel);
    return wrap;
  }

  function render() {
    document.title = NAVS[state.page] + ' · VoWiFi Gateway';
    const nav = $('#nav');
    clear(nav);
    NAVS.forEach((label, idx) => {
      nav.appendChild(el('button', {
        type: 'button',
        class: state.page === idx ? 'chosen' : '',
        'aria-current': state.page === idx ? 'page' : null,
        text: label,
        onClick: () => {
          state.page = idx;
          state.tab = 0;
          state.query = '';
          window.scrollTo(0, 0);
          render();
          if (idx === 2 || idx === 3 || idx === 4) scheduleRefresh();
        }
      }));
    });

    const main = $('#main');
    clear(main);
    const banners = renderBanners();
    if (banners) main.appendChild(banners);
    main.appendChild(renderHead());
    if (state.page < 2) {
      main.appendChild(renderToolbar());
      main.appendChild(el('section', { id: 'units', 'aria-label': state.page === 1 ? '芯片档案' : (state.tab === 1 ? 'SIM 卡片档案' : '读卡器列表') }));
      updateUnitsOnly();
      if (state.page === 0 && state.tab === 0) {
        main.appendChild(el('div', { class: 'section' }, [
          el('h2', { text: '最近动态' }),
          el('button', { type: 'button', class: 'textbtn', onClick: () => { state.page = 5; render(); } }, ['查看全部', I.icon('arrow')])
        ]));
        main.appendChild(renderEventsPanel(3));
      }
    } else {
      main.appendChild(renderSecondary());
    }
  }

  function openDrawer(title, bodyNodes, bodyClass, ref) {
    state.drawerOpenRef = ref || null;
    const container = $('#detail');
    clear(container);
    container.appendChild(el('div', { class: 'between dhead' }, [
      el('h2', { id: 'drawerTitle', text: title }),
      el('button', { type: 'button', class: 'iconbtn close', 'aria-label': '关闭', onClick: () => $('#drawer').close() }, I.icon('close'))
    ]));
    const body = el('div', { class: 'dbody' + (bodyClass ? ' ' + bodyClass : '') });
    (Array.isArray(bodyNodes) ? bodyNodes : [bodyNodes]).forEach((n) => { if (n) body.appendChild(n); });
    container.appendChild(body);
    const dlg = $('#drawer');
    dlg.setAttribute('aria-labelledby', 'drawerTitle');
    if (!dlg.open) dlg.showModal();
    dlg.scrollTop = 0;
  }

  function refreshOpenDrawer() {
    const ref = state.drawerOpenRef;
    if (!ref) return;
    if (ref.kind === 'reader') openReaderDrawer(ref.id);
    else if (ref.kind === 'euicc') openEUICCDrawer(ref.id);
    else if (ref.kind === 'sms_compose') updateSMSComposerDriftBanner();
    else if (ref.kind === 'card_edit') updatePolicyConflictHint();
  }

  function sectionGroup(title, rows) {
    const dl = el('dl');
    rows.forEach((r) => { if (r) dl.appendChild(r); });
    return el('section', { class: 'group' }, [el('h3', { text: title }), dl]);
  }

  function openReaderDrawer(readerID) {
    const r = state.readers.find((x) => x.reader_id === readerID);
    if (!r) return;
    const m = metaForState(r.state);
    const nodes = [
      el('div', { class: 'between' }, [
        el('div', { class: 'flex drawer-head-row' }, [I.reader(m.led), el('b', { text: r.reader_name || r.display_name })]),
        statusPill(m.label, m.tone)
      ]),
      renderSlabReader(r)
    ];

    const idRows = [
      kvRow('卡片', r.current_card ? linkButton(r.current_card.name || 'SIM 卡', () => openCardDrawer(r.current_card.iccid))
        : (r.eid_status === 'verified' ? '无已启用的 Profile' : (r.state === 'empty' ? '未插卡' : '未知'))),
      kvRow('ICCID', r.current_card ? (maskTail(r.current_card.iccid) + ' · ' + (r.iccid_status === 'verified' ? '已核验' : '未知')) : '—'),
      kvRow('EID', r.eid_status === 'verified' && r.current_eid
        ? linkButton(maskTail(r.current_eid) + ' · 已核验', () => openEUICCDrawer(r.current_eid))
        : (r.eid_status === 'cached' && r.cached_eid
          ? linkButton(maskTail(r.cached_eid) + ' · 仅缓存', () => openEUICCDrawer(r.cached_eid))
          : '—'))
    ];
    nodes.push(sectionGroup('当前身份', idRows));

    const connRows = [];
    if (r.online && r.current_card) {
      connRows.push(kvRow('运营商', (r.runtime && r.runtime.carrier) || r.current_card.spn || '—', 'signal'));
      connRows.push(kvRow('代理出口', (r.runtime && r.runtime.proxy_name) || (r.state === 'ready' ? '已就绪' : '未启用'), 'globe'));
      connRows.push(kvRow('VoWiFi', r.state === 'ready' ? '已注册' : metaForState(r.state).label));
      connRows.push(kvRow('短信与通话', (r.capabilities.sms || r.capabilities.call) ? '可用' : '不可用'));
    } else if (r.online && r.eid_status === 'verified') {
      connRows.push(kvRow('已安装 Profile', r.euicc_cache ? r.euicc_cache.installed_count + ' 个' : '—', 'layers'));
      connRows.push(kvRow('已启用 Profile', r.euicc_cache ? r.euicc_cache.enabled_count + ' 个' : '—', 'ok'));
    } else if (!r.online) {
      connRows.push(kvRow('上次使用', r.last_known ? (r.last_known.card_name || maskTail(r.last_known.iccid || r.last_known.eid)) : '暂无记录', 'history'));
      connRows.push(kvRow('最后观测', fmtTime(r.last_known && r.last_known.seen_at ? r.last_known.seen_at : r.last_observed_at), 'clock'));
    } else {
      connRows.push(kvRow('状态说明', r.last_error || r.waiting_reason || '等待插卡或识别'));
    }
    nodes.push(sectionGroup(r.online ? '连接状态' : '历史记录', connRows));

    nodes.push(sectionGroup('硬件信息', [
      kvRow('型号', r.reader_name || '—'),
      kvRow('USB 路径', r.usb_path || '—'),
      kvRow('槽位', String(r.slot_no || 0)),
      kvRow('设备标识', r.reader_id)
    ]));

    const callBox = renderCallBox(r);
    if (callBox) nodes.push(callBox);

    if (r.online) {
      const canCardAction = r.iccid_status === 'verified' && r.current_card && r.slot_version;
      const isRunning = r.state === 'ready' || r.state === 'starting' || r.state === 'registering' || r.state === 'waiting_proxy';
      const actionBar = el('div', { class: 'btn-row drawer-actions' }, [
        canCardAction && r.state === 'ready' ? el('button', {
          type: 'button', class: 'btn primary sm',
          onClick: () => openSMSComposer(r.reader_id)
        }, [I.icon('msg'), '发短信']) : null,
        canCardAction && r.state === 'ready' ? el('button', {
          type: 'button', class: 'btn sm',
          onClick: () => openDialDrawer(r.reader_id)
        }, [I.icon('phone'), '拨号']) : null,
        canCardAction && !isRunning ? el('button', {
          type: 'button', class: 'btn sm',
          onClick: () => startReaderAction(r)
        }, '启动') : null,
        canCardAction && isRunning ? el('button', {
          type: 'button', class: 'btn danger sm',
          onClick: () => stopReaderAction(r)
        }, '停止') : null,
        el('button', {
          type: 'button', class: 'btn sm',
          onClick: async () => {
            try {
              await apiJSON('/api/v2/readers/' + encodeURIComponent(r.reader_id) + '/rescan', { method: 'POST' });
              snack('已触发显式重新识别');
              scheduleRefresh();
            } catch (err) {
              snack('重扫失败：' + err.message);
            }
          }
        }, [I.icon('refresh'), '重新识别'])
      ]);
      nodes.push(actionBar);
    }

    if (!r.online) {
      nodes.push(el('p', { class: 'help', text: '离线设备仅展示历史记录，重新连接后会重新识别当前身份。' }));
    } else if (r.eid_status === 'cached') {
      nodes.push(el('p', { class: 'help', text: '当前 EID 仅来自卡片历史缓存关联，未执行实时芯片核验，不能作为芯片在线或写操作依据。' }));
    }
    openDrawer(r.display_name, nodes, '', { kind: 'reader', id: r.reader_id });
  }

  async function startReaderAction(r) {
    try {
      await apiJSON('/api/v2/readers/' + encodeURIComponent(r.reader_id) + '/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'If-Match': r.slot_version },
        body: JSON.stringify({ slot_version: r.slot_version, expected_iccid: r.current_card.iccid })
      });
      snack('已发起启动');
      scheduleRefresh();
    } catch (err) {
      snack('启动失败：' + err.message);
      scheduleRefresh();
    }
  }

  async function stopReaderAction(r) {
    try {
      const res = await apiFetch('/api/v2/readers/' + encodeURIComponent(r.reader_id) + '/stop', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'If-Match': r.slot_version },
        body: JSON.stringify({ slot_version: r.slot_version, expected_iccid: r.current_card.iccid })
      });
      if (res.ok) {
        const stopped = Boolean(res.data.stopped);
        const persisted = Boolean(res.data.persisted);
        if (stopped && persisted) {
          state.lastStopNotice = null;
          snack('已停止运行，并已保存自动启动=关');
        } else {
          state.lastStopNotice = {
            persisted: false,
            text: r.display_name + '：运行已停止=' + (stopped ? '是' : '否') + '，策略持久化=' + (persisted ? '成功' : '未保存')
          };
          snack('停止完成，但策略保存异常，请查看顶部提醒');
        }
      } else if (res.status === 500 && res.data && Object.prototype.hasOwnProperty.call(res.data, 'stopped')) {
        const stopped = Boolean(res.data.stopped);
        const persisted = Boolean(res.data.persisted);
        state.lastStopNotice = {
          persisted: false,
          text: r.display_name + '：运行' + (stopped ? '已停止' : '未完全停止') + '，但 auto_start=false 保存失败（' + ((res.data.error && res.data.error.message) || '存储错误') + '）'
        };
        snack('运行已停止，但策略未保存');
      } else {
        snack('停止失败：' + ((res.data && res.data.error && res.data.error.message) || ('HTTP ' + res.status)));
      }
      scheduleRefresh();
    } catch (err) {
      snack('停止请求异常：' + err.message);
    }
  }

  function composerDriftState(comp) {
    const cur = state.readers.find((x) => x.reader_id === comp.readerID);
    if (!cur || !cur.online) return { drifted: true, reason: '原读卡器已断开连接，草稿已保留。禁止自动改用其他设备。', cur: cur || null };
    if (cur.current_card && cur.iccid_status === 'verified' && cur.current_card.iccid !== comp.expectedICCID) {
      return {
        drifted: true,
        reason: '检测到换卡！原目标 ' + (comp.cardName || 'SIM 卡') + ' (' + maskTail(comp.expectedICCID) + ') 已变为 ' + (cur.current_card.name || '新卡') + ' (' + maskTail(cur.current_card.iccid) + '，当前状态：' + metaForState(cur.state).label + ')。草稿已保留，禁止自动改用新卡发信。',
        cur
      };
    }
    if (cur.state !== 'ready' || !cur.current_card || cur.iccid_status !== 'verified') {
      return { drifted: true, reason: '原槽位当前无已就绪 SIM 卡（状态：' + metaForState(cur.state).label + '），草稿已保留。', cur };
    }
    if (cur.slot_version !== comp.slotVersion) {
      return {
        drifted: true,
        reason: '槽位版本已变化（可能经历了拔插或重启），草稿已保留。请重新确认目标卡片后再发送。',
        cur
      };
    }
    return { drifted: false, reason: '', cur };
  }

  function updateSMSComposerDriftBanner() {
    const comp = state.composer;
    const box = $('#sms-drift-slot');
    if (!comp || !box) return;
    clear(box);
    const drift = composerDriftState(comp);
    if (!drift.drifted) return;
    const alert = el('div', { class: 'alert-box warn' }, [
      el('strong', { text: '目标卡片状态已变化，需要重新确认' }),
      el('span', { text: drift.reason })
    ]);
    if (drift.cur && drift.cur.online && drift.cur.state === 'ready' && drift.cur.current_card && drift.cur.iccid_status === 'verified') {
      alert.appendChild(el('div', { class: 'btn-row' }, [
        el('button', {
          type: 'button',
          class: 'btn sm primary',
          text: '确认改用当前卡片：' + (drift.cur.current_card.name || 'SIM 卡') + ' (' + maskTail(drift.cur.current_card.iccid) + ')',
          onClick: () => {
            comp.expectedICCID = drift.cur.current_card.iccid;
            comp.cardName = drift.cur.current_card.name || 'SIM 卡';
            comp.slotVersion = drift.cur.slot_version;
            comp.clientMsgID = genClientMsgID();
            comp.outcome = null;
            renderSMSComposerBody();
          }
        })
      ]));
    }
    box.appendChild(alert);
  }

  function renderSMSComposerBody() {
    const comp = state.composer;
    if (!comp) return;
    const bound = el('div', { class: 'bound-chip' }, [
      el('div', { class: 'bc-title' }, [
        el('span', { text: comp.readerName + ' · ' + (comp.cardName || 'SIM 卡') }),
        statusPill('已绑定', 'blue')
      ]),
      el('div', { class: 'bc-sub', text: 'ICCID ' + maskTail(comp.expectedICCID) + ' · 原始槽位版本 ' + maskTail(comp.slotVersion) })
    ]);

    const driftSlot = el('div', { id: 'sms-drift-slot' });
    const outcomeSlot = el('div', { id: 'sms-outcome-slot' });
    if (comp.outcome) {
      const o = comp.outcome;
      outcomeSlot.appendChild(el('div', { class: 'alert-box ' + o.tone }, [
        el('strong', { text: o.title }),
        el('span', { text: o.detail })
      ]));
    }

    const toInput = el('input', {
      id: 'sms-to',
      class: 'form-input',
      type: 'text',
      placeholder: '例如 +18005550100',
      value: comp.recipient,
      onInput: (e) => {
        comp.recipient = e.target.value;
        if (comp.submitted) {
          comp.submitted = false;
          comp.clientMsgID = genClientMsgID();
        }
      }
    });
    const textInput = el('textarea', {
      id: 'sms-body',
      class: 'form-textarea',
      placeholder: '输入短信内容（UTF-8）',
      value: comp.text,
      onInput: (e) => {
        comp.text = e.target.value;
        if (comp.submitted) {
          comp.submitted = false;
          comp.clientMsgID = genClientMsgID();
        }
      }
    });
    const sendBtn = el('button', {
      id: 'sms-send-btn',
      type: 'submit',
      class: 'btn primary',
      disabled: comp.sending,
      text: comp.sending ? '发送中...' : '发送短信'
    });

    const form = el('form', {
      onSubmit: async (e) => {
        e.preventDefault();
        if (comp.sending) return;
        const recipient = comp.recipient.trim();
        if (!recipient || !comp.text) {
          comp.outcome = { tone: 'warn', title: '请填写完整', detail: '收件号码与短信内容均不能为空。' };
          renderSMSComposerBody();
          return;
        }
        comp.sending = true;
        comp.submitted = true;
        sendBtn.disabled = true;
        sendBtn.textContent = '发送中...';
        try {
          const res = await apiFetch('/api/v2/readers/' + encodeURIComponent(comp.readerID) + '/sms', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'If-Match': comp.slotVersion
            },
            body: JSON.stringify({
              slot_version: comp.slotVersion,
              expected_iccid: comp.expectedICCID,
              recipient: recipient,
              text: comp.text,
              client_msg_id: comp.clientMsgID
            })
          });
          const d = res.data || {};
          if (res.ok) {
            const ds = d.delivery_state || 'accepted';
            const title = ds === 'delivered' ? '对端已送达' : '已受理（尚未收到对端送达回执）';
            comp.outcome = {
              tone: 'ok',
              title: title + (d.duplicate ? ' · 重复提交已去重' : ''),
              detail: '卡 ' + maskTail(comp.expectedICCID) + ' · 目标 ' + recipient + ' · 消息ID ' + maskTail(d.message && d.message.id)
            };
          } else if (res.status === 500 && d.delivery_state === 'history_save_failed') {
            comp.outcome = {
              tone: 'err',
              title: '已提交至引擎，但本地历史保存失败',
              detail: '系统不会自动重发，以免重复计费。请先核对运营商账单或对端是否收到。'
            };
          } else if (res.status === 504 || d.delivery_state === 'unknown') {
            comp.outcome = {
              tone: 'warn',
              title: '发送结果未知（超时或断线）',
              detail: '系统不会自动重发，避免重复计费。草稿已保留供核对。'
            };
          } else if (res.status === 409 && d.error && d.error.code === 'sms_id_conflict') {
            comp.outcome = {
              tone: 'warn',
              title: '提交编号冲突（与换卡无关）',
              detail: ((d.error && d.error.message) || '该提交编号已用于其他短信') + '。已拒绝本次提交，请先核对发送历史，系统不会自动重发。'
            };
          } else if (res.status === 412 || res.status === 409) {
            comp.outcome = {
              tone: 'warn',
              title: '目标槽位已变化，本次发送已拒绝（0 次发送）',
              detail: ((d.error && d.error.message) || '槽位版本或 ICCID 不匹配') + '。草稿已保留，未自动改用新卡。'
            };
            scheduleRefresh();
          } else {
            comp.outcome = {
              tone: 'err',
              title: '发送失败',
              detail: (d.error && d.error.message) || ('HTTP ' + res.status)
            };
          }
        } catch (err) {
          comp.outcome = {
            tone: 'warn',
            title: '网络中断，发送结果未知',
            detail: '系统不会自动重发，请先刷新短信历史确认。'
          };
        } finally {
          comp.sending = false;
          renderSMSComposerBody();
          if (state.page === 2) scheduleRefresh();
        }
      }
    }, [
      el('div', { class: 'form-field' }, [el('label', { class: 'form-label', for: 'sms-to', text: '收件号码' }), toInput]),
      el('div', { class: 'form-field' }, [el('label', { class: 'form-label', for: 'sms-body', text: '短信正文' }), textInput]),
      el('div', { class: 'btn-row' }, [
        sendBtn,
        el('button', { type: 'button', class: 'btn', text: '取消', onClick: () => $('#drawer').close() })
      ]),
      el('p', { class: 'help', text: '发送请求严格携带原始 slot_version 与 expected_iccid。即使后台换卡或错过 SSE，旧表单也绝不会被新卡发送。' })
    ]);

    openDrawer('发送短信', [bound, driftSlot, outcomeSlot, form], '', { kind: 'sms_compose', id: comp.readerID });
    updateSMSComposerDriftBanner();
  }

  function openSMSComposer(readerID) {
    const r = state.readers.find((x) => x.reader_id === readerID);
    if (!r || !r.online || !r.current_card || r.state !== 'ready') {
      snack('当前读卡器未就绪，无法打开短信发送框');
      return;
    }
    state.composer = {
      readerID: r.reader_id,
      readerName: r.display_name,
      cardName: r.current_card.name || 'SIM 卡',
      expectedICCID: r.current_card.iccid,
      slotVersion: r.slot_version,
      recipient: '',
      text: '',
      clientMsgID: genClientMsgID(),
      sending: false,
      submitted: false,
      outcome: null
    };
    renderSMSComposerBody();
  }

  function openDialDrawer(readerID) {
    const r = state.readers.find((x) => x.reader_id === readerID);
    if (!r || !r.online || !r.current_card || r.state !== 'ready') {
      snack('当前读卡器未就绪，无法发起拨号');
      return;
    }
    const frozen = { readerID: r.reader_id, readerName: r.display_name, iccid: r.current_card.iccid, cardName: r.current_card.name || 'SIM 卡', slotVersion: r.slot_version };
    const destInput = el('input', { id: 'dial-dest', class: 'form-input', type: 'text', placeholder: '例如 +18005550100' });
    const statusBox = el('div');
    const form = el('form', {
      onSubmit: async (e) => {
        e.preventDefault();
        clear(statusBox);
        const dest = destInput.value.trim();
        if (!dest) return;
        try {
          const data = await apiJSON('/api/v2/readers/' + encodeURIComponent(frozen.readerID) + '/dial', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'If-Match': frozen.slotVersion },
            body: JSON.stringify({ slot_version: frozen.slotVersion, expected_iccid: frozen.iccid, destination: dest })
          });
          snack('已发起拨号 · 会话 ' + maskTail(data.session_id));
          $('#drawer').close();
          scheduleRefresh();
        } catch (err) {
          statusBox.appendChild(el('div', { class: 'alert-box err', text: err.message }));
        }
      }
    }, [
      el('div', { class: 'bound-chip' }, [
        el('div', { class: 'bc-title', text: frozen.readerName + ' · ' + frozen.cardName }),
        el('div', { class: 'bc-sub', text: 'ICCID ' + maskTail(frozen.iccid) + ' · 版本 ' + maskTail(frozen.slotVersion) })
      ]),
      statusBox,
      el('div', { class: 'form-field' }, [el('label', { class: 'form-label', for: 'dial-dest', text: '被叫号码' }), destInput]),
      el('div', { class: 'btn-row' }, [
        el('button', { type: 'submit', class: 'btn primary', text: '呼叫' }),
        el('button', { type: 'button', class: 'btn', text: '取消', onClick: () => $('#drawer').close() })
      ])
    ]);
    openDrawer('发起拨号', form, '', { kind: 'dial', id: frozen.readerID });
  }

  function updatePolicyConflictHint() {
    const pd = state.policyDraft;
    const slot = $('#policy-conflict-slot');
    if (!pd || !slot) return;
    const cur = state.cards.find((x) => x.iccid === pd.iccid);
    if (!cur) return;
    if (cur.policy_version !== pd.expectedPolicyVersion) {
      clear(slot);
      slot.appendChild(el('div', { class: 'alert-box warn' }, [
        el('strong', { text: '检测到策略版本已更新（服务器版本 v' + cur.policy_version + '，草稿基于 v' + pd.expectedPolicyVersion + '）' }),
        el('span', { text: '已保留你当前的修改草稿，未静默覆盖。请点击“载入最新并重新确认”。' }),
        el('div', { class: 'btn-row' }, [
          el('button', { type: 'button', class: 'btn sm primary', text: '载入最新并重新确认', onClick: () => openCardDrawer(pd.iccid) })
        ])
      ]));
    }
  }

  function openCardDrawer(iccid) {
    const c = state.cards.find((x) => x.iccid === iccid);
    if (!c) return;
    const pd = {
      iccid: c.iccid,
      expectedPolicyVersion: c.policy_version || 1,
      name: c.name || '',
      autoStart: Boolean(c.auto_start),
      proxyMode: c.proxy_mode || 'auto',
      proxyID: c.proxy_id || '',
      fallbackToReaderExt: Boolean(c.fallback_to_reader_ext),
      imei: c.imei || '',
      userAgent: c.user_agent || '',
      pin: '',
      clearPIN: false
    };
    state.policyDraft = pd;

    const conflictSlot = el('div', { id: 'policy-conflict-slot' });
    const nameIn = el('input', { id: 'pol-name', class: 'form-input', type: 'text', value: pd.name, onInput: (e) => { pd.name = e.target.value; } });
    const autoIn = el('input', { id: 'pol-auto', type: 'checkbox', checked: pd.autoStart, onChange: (e) => { pd.autoStart = e.target.checked; } });
    const fbIn = el('input', { id: 'pol-fb', type: 'checkbox', checked: pd.fallbackToReaderExt, onChange: (e) => { pd.fallbackToReaderExt = e.target.checked; } });
    const proxyIDSel = el('select', { id: 'pol-proxy-id', class: 'form-select', onChange: (e) => { pd.proxyID = e.target.value; } });
    proxyIDSel.appendChild(el('option', { value: '', text: '（未指定 · 将进入 waiting_proxy）' }));
    state.proxies.forEach((p) => {
      proxyIDSel.appendChild(el('option', { value: p.id, text: (p.name || p.id) + (p.country ? ' [' + p.country.toUpperCase() + ']' : '') }));
    });
    if (pd.proxyID && !state.proxies.some((p) => p.id === pd.proxyID)) {
      proxyIDSel.appendChild(el('option', { value: pd.proxyID, text: '未知/已删除节点 (' + pd.proxyID + ')' }));
    }
    proxyIDSel.value = pd.proxyID;
    const proxyIDWrap = el('div', { class: 'form-field' + (pd.proxyMode === 'proxy' ? '' : ' hidden') }, [
      el('label', { class: 'form-label', for: 'pol-proxy-id', text: '固定代理节点' }),
      proxyIDSel
    ]);
    const modeSel = el('select', {
      id: 'pol-proxy',
      class: 'form-select',
      onChange: (e) => {
        pd.proxyMode = e.target.value;
        proxyIDWrap.classList.toggle('hidden', pd.proxyMode !== 'proxy');
      }
    }, [
      el('option', { value: 'auto', text: 'auto（按国家自动匹配，缺出口等待）' }),
      el('option', { value: 'proxy', text: 'proxy（固定指定代理节点）' }),
      el('option', { value: 'direct', text: 'direct（显式直连）' })
    ]);
    modeSel.value = (pd.proxyMode === 'direct' || pd.proxyMode === 'proxy') ? pd.proxyMode : 'auto';
    const imeiIn = el('input', { id: 'pol-imei', class: 'form-input', type: 'text', placeholder: '留空继承读卡器默认 IMEI', value: pd.imei, onInput: (e) => { pd.imei = e.target.value; } });
    const uaIn = el('input', { id: 'pol-ua', class: 'form-input', type: 'text', placeholder: '留空继承读卡器默认 User-Agent', value: pd.userAgent, onInput: (e) => { pd.userAgent = e.target.value; } });
    const pinIn = el('input', { id: 'pol-pin', class: 'form-input', type: 'password', placeholder: c.has_pin ? '已配置（留空不改）' : '可选 PIN', onInput: (e) => { pd.pin = e.target.value; } });
    const clrPinIn = el('input', { id: 'pol-clrpin', type: 'checkbox', checked: pd.clearPIN, onChange: (e) => { pd.clearPIN = e.target.checked; } });

    const form = el('form', {
      onSubmit: async (e) => {
        e.preventDefault();
        const body = {
          expected_policy_version: pd.expectedPolicyVersion,
          name: pd.name,
          auto_start: pd.autoStart,
          proxy_mode: pd.proxyMode,
          proxy_id: pd.proxyMode === 'proxy' ? pd.proxyID : '',
          fallback_to_reader_ext: pd.fallbackToReaderExt,
          imei: pd.imei,
          user_agent: pd.userAgent,
          clear_pin: pd.clearPIN
        };
        if (!pd.clearPIN && pd.pin.trim() !== '') body.pin = pd.pin.trim();
        const res = await apiFetch('/api/v2/cards/' + encodeURIComponent(c.iccid), {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body)
        });
        if (res.ok) {
          snack('卡片策略已保存（v' + res.data.policy_version + '）');
          $('#drawer').close();
          scheduleRefresh();
        } else if (res.status === 409) {
          clear(conflictSlot);
          const latestVer = res.data.current_policy_version;
          conflictSlot.appendChild(el('div', { class: 'alert-box warn' }, [
            el('strong', { text: '策略版本冲突（服务器已更新至 v' + latestVer + '）' }),
            el('span', { text: '已保留你当前的修改草稿，未静默覆盖。请先重新确认后再保存。' }),
            el('div', { class: 'btn-row' }, [
              el('button', { type: 'button', class: 'btn sm', text: '载入最新', onClick: () => openCardDrawer(c.iccid) }),
              el('button', {
                type: 'button', class: 'btn sm primary', text: '确认覆盖至 v' + latestVer,
                onClick: () => { pd.expectedPolicyVersion = latestVer; clear(conflictSlot); snack('已更新目标版本为 v' + latestVer + '，请再次点击保存'); }
              })
            ])
          ]));
        } else {
          clear(conflictSlot);
          conflictSlot.appendChild(el('div', { class: 'alert-box err', text: (res.data && res.data.error && res.data.error.message) || ('HTTP ' + res.status) }));
        }
      }
    }, [
      conflictSlot,
      el('div', { class: 'form-field' }, [el('label', { class: 'form-label', for: 'pol-name', text: '卡片名称' }), nameIn]),
      el('div', { class: 'form-row-2' }, [
        el('div', { class: 'form-field' }, [el('label', { class: 'form-label', for: 'pol-proxy', text: '代理模式' }), modeSel]),
        el('div', { class: 'form-field' }, [el('label', { class: 'form-label', for: 'pol-pin', text: 'SIM PIN' }), pinIn])
      ]),
      proxyIDWrap,
      el('label', { class: 'form-check' }, [autoIn, '插入此卡时自动启动 VoWiFi']),
      el('label', { class: 'form-check' }, [fbIn, '无卡绑定分机接听时回落读卡器分机']),
      c.has_pin ? el('label', { class: 'form-check' }, [clrPinIn, '清除已保存的 SIM PIN']) : null,
      el('div', { class: 'form-row-2' }, [
        el('div', { class: 'form-field' }, [el('label', { class: 'form-label', for: 'pol-imei', text: '卡级 IMEI' }), imeiIn]),
        el('div', { class: 'form-field' }, [el('label', { class: 'form-label', for: 'pol-ua', text: '卡级 User-Agent' }), uaIn])
      ]),
      el('div', { class: 'btn-row' }, [
        el('button', { type: 'submit', class: 'btn primary', text: '保存策略（v' + pd.expectedPolicyVersion + '）' }),
        el('button', { type: 'button', class: 'btn', text: '取消', onClick: () => $('#drawer').close() })
      ])
    ]);

    const nodes = [
      renderSlabCardArchive(c),
      sectionGroup('身份信息', [
        kvRow('ICCID', maskTail(c.iccid)),
        kvRow('身份来源', c.active_reader_id ? '当前已核验' : '仅历史缓存'),
        kvRow('当前读卡器', c.active_reader_id ? linkButton(c.active_reader_name || c.active_reader_id, () => openReaderDrawer(c.active_reader_id)) : '无'),
        c.cached_eid ? kvRow('关联 EID（缓存）', linkButton(maskTail(c.cached_eid) + ' · 未核验芯片', () => openEUICCDrawer(c.cached_eid))) : null,
        kvRow('策略版本', 'v' + (c.policy_version || 1))
      ]),
      el('section', { class: 'group' }, [el('h3', { text: '卡片策略编辑（CAS 版本保护）' }), form])
    ];

    if (!c.active_reader_id) {
      nodes.push(el('div', { class: 'card-action-divider' }, [
        el('p', { class: 'inline-note', text: '离线卡片删除默认保留短信/通话历史，并停用关联的卡绑定 SIP 分机。' }),
        el('div', { class: 'btn-row' }, [
          el('button', {
            type: 'button', class: 'btn danger sm', text: '删除离线档案',
            onClick: async () => {
              if (!window.confirm('确认删除离线卡片档案？短信与通话历史将被保留，卡绑定分机将停用。')) return;
              try {
                await apiJSON('/api/v2/cards/' + encodeURIComponent(c.iccid), { method: 'DELETE' });
                snack('已删除离线卡片档案（历史已保留）');
                $('#drawer').close();
                scheduleRefresh();
              } catch (err) {
                snack('删除失败：' + err.message);
              }
            }
          })
        ])
      ]));
    }
    openDrawer('SIM 卡片档案', nodes, '', { kind: 'card_edit', id: c.iccid });
  }

  function openSIPExtDrawer(ext) {
    const isEdit = Boolean(ext);
    const model = {
      username: isEdit ? ext.username : '',
      password: '',
      bindType: isEdit ? ext.bind_type : 'card',
      cardICCID: isEdit ? (ext.card_iccid || '') : (state.cards[0] ? state.cards[0].iccid : ''),
      readerID: isEdit ? (ext.reader_id || '') : (state.readers[0] ? state.readers[0].reader_id : ''),
      priority: isEdit ? (ext.priority || 100) : 10,
      enabled: isEdit ? Boolean(ext.enabled) : true,
      smsSend: isEdit ? Boolean(ext.sms_send_enabled) : false,
      smsRecv: isEdit ? Boolean(ext.sms_receive_enabled) : false
    };
    const errSlot = el('div');
    const renderForm = () => {
      const userIn = el('input', { class: 'form-input', type: 'text', value: model.username, disabled: isEdit, placeholder: '例如 1003', onInput: (e) => { model.username = e.target.value; } });
      const pwdIn = el('input', { class: 'form-input', type: 'password', placeholder: isEdit ? '留空不改密码' : '设置分机密码', onInput: (e) => { model.password = e.target.value; } });
      const bindSel = el('select', { class: 'form-select', disabled: isEdit, onChange: (e) => { model.bindType = e.target.value; if (model.bindType === 'reader') { model.smsSend = false; model.smsRecv = false; } renderForm(); } }, [
        el('option', { value: 'card', text: '卡片绑定（ICCID · 支持授权短信）' }),
        el('option', { value: 'reader', text: '读卡器绑定（仅语音 · 禁短信）' })
      ]);
      bindSel.value = model.bindType;
      const targetField = model.bindType === 'card'
        ? el('div', { class: 'form-field' }, [
          el('label', { class: 'form-label', text: '绑定 SIM 卡' }),
          (() => {
            const sel = el('select', { class: 'form-select', disabled: isEdit, onChange: (e) => { model.cardICCID = e.target.value; } });
            state.cards.forEach((c) => sel.appendChild(el('option', { value: c.iccid, text: (c.name || 'SIM 卡') + ' (' + maskTail(c.iccid) + ')' })));
            sel.value = model.cardICCID;
            return sel;
          })()
        ])
        : el('div', { class: 'form-field' }, [
          el('label', { class: 'form-label', text: '绑定读卡器' }),
          (() => {
            const sel = el('select', { class: 'form-select', disabled: isEdit, onChange: (e) => { model.readerID = e.target.value; } });
            state.readers.forEach((r) => sel.appendChild(el('option', { value: r.reader_id, text: r.display_name })));
            sel.value = model.readerID;
            return sel;
          })()
        ]);
      const isReader = model.bindType === 'reader';
      const form = el('form', {
        onSubmit: async (e) => {
          e.preventDefault();
          clear(errSlot);
          try {
            if (isEdit) {
              const payload = { priority: Number(model.priority) || 100, enabled: model.enabled, sms_send_enabled: isReader ? false : model.smsSend, sms_receive_enabled: isReader ? false : model.smsRecv };
              if (model.password.trim()) payload.password = model.password.trim();
              await apiJSON('/api/v2/sip/extensions/' + encodeURIComponent(ext.id), {
                method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
              });
            } else {
              await apiJSON('/api/v2/sip/extensions', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  username: model.username.trim(),
                  password: model.password.trim(),
                  bind_type: model.bindType,
                  card_iccid: model.bindType === 'card' ? model.cardICCID : '',
                  reader_id: model.bindType === 'reader' ? model.readerID : '',
                  priority: Number(model.priority) || 100,
                  enabled: model.enabled,
                  sms_send_enabled: isReader ? false : model.smsSend,
                  sms_receive_enabled: isReader ? false : model.smsRecv
                })
              });
            }
            snack(isEdit ? '分机已更新' : '分机已创建');
            $('#drawer').close();
            scheduleRefresh();
          } catch (err) {
            errSlot.appendChild(el('div', { class: 'alert-box err', text: err.message }));
          }
        }
      }, [
        errSlot,
        el('div', { class: 'form-field' }, [el('label', { class: 'form-label', text: '分机用户名' }), userIn]),
        el('div', { class: 'form-field' }, [el('label', { class: 'form-label', text: '密码' }), pwdIn]),
        el('div', { class: 'form-field' }, [el('label', { class: 'form-label', text: '绑定模式' }), bindSel]),
        targetField,
        el('label', { class: 'form-check' }, [el('input', { type: 'checkbox', checked: model.enabled, onChange: (e) => { model.enabled = e.target.checked; } }), '启用该分机']),
        el('label', { class: 'form-check' + (isReader ? ' disabled' : '') }, [el('input', { type: 'checkbox', checked: model.smsSend, disabled: isReader, onChange: (e) => { model.smsSend = e.target.checked; } }), '允许发送短信（仅卡绑定可用）']),
        el('label', { class: 'form-check' + (isReader ? ' disabled' : '') }, [el('input', { type: 'checkbox', checked: model.smsRecv, disabled: isReader, onChange: (e) => { model.smsRecv = e.target.checked; } }), '允许接收短信（仅卡绑定可用）']),
        el('div', { class: 'btn-row' }, [
          el('button', { type: 'submit', class: 'btn primary', text: isEdit ? '保存分机' : '创建分机' }),
          el('button', { type: 'button', class: 'btn', text: '取消', onClick: () => $('#drawer').close() })
        ])
      ]);
      openDrawer(isEdit ? ('编辑分机 ' + ext.username) : '新增 SIP 分机', form, '', { kind: 'sip_ext', id: isEdit ? ext.id : 'new' });
    };
    renderForm();
  }

  function openEUICCDrawer(eid) {
    const e = state.euiccs.find((x) => x.eid === eid);
    if (!e) return;
    const nodes = [
      renderSlabEUICC(e),
      sectionGroup('身份信息', [
        kvRow('EID', maskTail(e.eid)),
        kvRow('身份来源', e.online ? '当前已核验' : '仅历史缓存'),
        kvRow('当前读卡器', e.online && e.active_reader_id ? linkButton(e.active_reader_name || e.active_reader_id, () => openReaderDrawer(e.active_reader_id)) : '无'),
        kvRow('最后同步', fmtTime(e.last_synced_at))
      ]),
      sectionGroup('芯片信息（缓存）', [
        kvRow('默认 SM-DP+', e.default_smdp || '—'),
        kvRow('固件版本', e.firmware_version || '—'),
        kvRow('已安装 / 已启用', e.installed_count + ' 个 / ' + e.enabled_count + ' 个')
      ])
    ];
    if (Array.isArray(e.profiles) && e.profiles.length > 0) {
      const pWrap = el('section', { class: 'group' }, [el('h3', { text: 'Profile 缓存列表' })]);
      e.profiles.forEach((p) => {
        pWrap.appendChild(el('div', { class: 'prof-card' }, [
          el('div', { class: 'prof-head' }, [
            el('span', { class: 'prof-name', text: p.nickname || p.profile_name || p.provider || 'Profile' }),
            statusPill(p.state === 'enabled' ? '已启用' : '未启用', p.state === 'enabled' ? 'green' : 'gray')
          ]),
          el('div', { class: 'model', text: 'ICCID ' + maskTail(p.iccid) + (p.provider ? ' · ' + p.provider : '') })
        ]));
      });
      nodes.push(pWrap);
    }
    nodes.push(el('p', { class: 'help', text: 'Profile 列表来自历史缓存。查看详情不会访问芯片；写卡及 SM-DS 发现将在阶段 3C 通过受保护租约路径开放。' }));
    openDrawer('eUICC 详情', nodes, '', { kind: 'euicc', id: e.eid });
  }

  function popRow(title, sub, iconName, active, tone, onClick) {
    return el('button', {
      type: 'button',
      class: 'pop-row' + (active ? ' isOn' : ''),
      'aria-pressed': String(active),
      onClick: onClick
    }, [
      toneIcon(iconName, tone),
      el('span', null, [el('b', { text: title }), sub ? el('small', { text: sub }) : null]),
      active ? I.icon('check') : null
    ]);
  }

  function openMenuDrawer() {
    const items = NAVS.map((label, idx) => popRow(label, '', NAV_ICONS[idx], state.page === idx, 'blue', () => {
      $('#drawer').close();
      state.page = idx;
      state.tab = 0;
      state.query = '';
      window.scrollTo(0, 0);
      render();
      if (idx === 2 || idx === 3 || idx === 4) scheduleRefresh();
    }));
    openDrawer('功能导航', items, 'scenes', null);
  }

  async function openScenarioDrawer() {
    try {
      const data = await apiJSON('/api/v2/sim/scenarios');
      state.scenarios = Array.isArray(data.items) ? data.items : [];
      state.currentScenario = data.current || 0;
    } catch (err) {
      snack('无法加载模拟场景：' + err.message);
      return;
    }
    const nodes = [
      el('p', { class: 'help', text: '可按顺序体验插拔与换槽，也可直接选择任一场景。全部通过后端模拟设备触发，不会连接真实硬件。' })
    ];
    state.scenarios.forEach((sc) => {
      nodes.push(popRow(sc.title, sc.description, sc.icon || 'swap', sc.id === state.currentScenario, sc.tone || 'blue', async () => {
        $('#drawer').close();
        try {
          await apiJSON('/api/v2/sim/scenario', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: sc.id })
          });
          state.currentScenario = sc.id;
          state.query = '';
          scheduleRefresh();
          snack(sc.title + ' · 模拟状态已更新');
        } catch (err) {
          snack('切换场景失败：' + err.message);
        }
      }));
    });
    openDrawer('切换演示场景', nodes, 'scenes', null);
  }

  async function init() {
    initTheme();
    $('#login-logo').appendChild(I.brandLogo());
    $('#brand-logo').appendChild(I.brandLogo());
    $('#hamburger').appendChild(I.icon('menu'));
    $('#logout-btn').appendChild(I.icon('logout'));
    const simBadge = $('#sim-badge');
    simBadge.appendChild(I.icon('test'));
    simBadge.appendChild(document.createTextNode('模拟环境'));

    $('#brand-btn').addEventListener('click', () => {
      state.page = 0; state.tab = 0; state.query = ''; window.scrollTo(0, 0); render();
    });
    $('#hamburger').addEventListener('click', openMenuDrawer);
    $('#theme-btn').addEventListener('click', () => applyTheme(!document.documentElement.classList.contains('dark')));
    $('#logout-btn').addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
      stopRealtime();
      state.authenticated = false;
      showLogin();
    });
    $('#drawer').addEventListener('click', (e) => {
      if (e.target === $('#drawer')) $('#drawer').close();
    });
    $('#drawer').addEventListener('close', () => {
      state.drawerOpenRef = null;
      state.composer = null;
      state.policyDraft = null;
    });
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && state.authenticated) scheduleRefresh();
    });

    $('#login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errNode = $('#login-error');
      errNode.textContent = '';
      const pwd = $('#login-password').value;
      try {
        await apiJSON('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ password: pwd })
        });
        $('#login-password').value = '';
        state.authenticated = true;
        showApp();
        startRealtime();
        scheduleRefresh();
      } catch (err) {
        errNode.textContent = err.message || '登录失败';
      }
    });

    try {
      const auth = await apiJSON('/api/auth/status');
      state.authRequired = Boolean(auth.required);
      state.authenticated = Boolean(auth.authenticated);
      if (state.authRequired && !state.authenticated) {
        showLogin();
        return;
      }
      state.authenticated = true;
      showApp();
      render();
      startRealtime();
      scheduleRefresh();
    } catch (_) {
      showApp();
      state.loadError = '无法连接后端服务，请稍后重试。';
      render();
    }
  }

  init();
})();
