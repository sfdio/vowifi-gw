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
    drawerOpenRef: null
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

  function linkButton(label, onClick) {
    return el('button', { type: 'button', class: 'textbtn', onClick }, [label, I.icon('right')]);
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

  async function apiJSON(url, opts) {
    const res = await fetch(url, Object.assign({ credentials: 'same-origin' }, opts));
    if (res.status === 401 && !url.startsWith('/api/auth/')) {
      stopRealtime();
      state.authenticated = false;
      showLogin();
      throw new Error('auth_required');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = (data && data.error && (data.error.message || data.error)) || ('HTTP ' + res.status);
      throw new Error(msg);
    }
    return data;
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
    Promise.all([
      apiJSON('/api/v2/health'),
      apiJSON('/api/v2/readers'),
      apiJSON('/api/v2/cards'),
      apiJSON('/api/v2/euiccs')
    ]).then(([health, readersRes, cardsRes, euiccsRes]) => {
      if (seq < state.appliedSeq) return;
      state.appliedSeq = seq;
      state.health = health;
      state.readers = Array.isArray(readersRes.items) ? readersRes.items : [];
      state.summary = readersRes.summary || state.summary;
      state.cards = Array.isArray(cardsRes.items) ? cardsRes.items : [];
      state.unassignedCards = cardsRes.unassigned_count || 0;
      state.euiccs = Array.isArray(euiccsRes.items) ? euiccsRes.items : [];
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
    return el('article', { class: 'unit ' + r.state, 'data-reader-id': r.reader_id, onClick: open }, [
      readerHeader(r, true),
      renderSlabReader(r),
      readerMetaRows(r),
      el('div', { class: 'subline' }, [readerFacts(r), linkButton('查看详情', (e) => { e.stopPropagation(); open(); })])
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
    return any ? wrap : null;
  }

  function renderHead() {
    const kicker = el('div', { class: 'kicker' });
    if (state.page === 0) {
      kicker.appendChild(el('span', null, [el('i', { class: 'dot' }), el('b', { text: state.summary.online }), '台在线']));
      kicker.appendChild(el('span', null, [el('i', { class: 'dot blue' }), el('b', { text: state.summary.ready }), '台已注册']));
      kicker.appendChild(el('span', null, [el('i', { class: 'dot gray' }), el('b', { text: state.summary.offline }), '台离线']));
    } else if (state.page === 1) {
      const onlineChips = state.euiccs.filter((x) => x.online).length;
      kicker.appendChild(el('span', null, [el('i', { class: 'dot purple' }), el('b', { text: onlineChips }), '枚芯片在线']));
      kicker.appendChild(el('span', null, [el('i', { class: 'dot gray' }), el('b', { text: state.euiccs.length }), '份芯片档案']));
    } else {
      kicker.textContent = '3A 只读预览 · 后续批次接入完整操作';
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
      const readyCards = state.cards.filter((c) => c.active_state === 'ready');
      return el('div', { class: 'preview' }, [
        titleRow('msg', '短信中心（3A 只读预览）'),
        el('section', { class: 'group' }, el('dl', null, [
          kvRow('当前可用卡片', readyCards.length ? readyCards.map((c) => (c.name || 'SIM 卡') + ' · ' + c.active_reader_name).join('、') : '暂无'),
          kvRow('未读短信数', String(h.unread_sms || 0)),
          kvRow('未归属历史（独立只读）', String(h.unassigned_messages || 0) + ' 条')
        ])),
        el('p', { class: 'help', text: '阶段 3B 将开放受槽位版本和目标 ICCID 保护的短信发送。迁移未归属历史将在此处独立只读展示，不会推定给当前插入的卡片。' }),
        readyCards.length ? linkButton('查看 ' + (readyCards[0].name || 'SIM 卡') + ' 档案', () => openCardDrawer(readyCards[0].iccid)) : null
      ]);
    }

    if (state.page === 3) {
      const group = el('section', { class: 'group' }, [el('h3', { text: '读卡器状态' })]);
      const dl = el('dl');
      state.readers.forEach((r) => {
        dl.appendChild(kvRow(r.display_name, metaForState(r.state).label + (r.capabilities && r.capabilities.call ? ' · 通话可用' : ' · 不可用')));
      });
      group.appendChild(dl);
      return el('div', { class: 'preview' }, [
        titleRow('phone', 'SIP 与通话（3A 只读预览）'),
        el('section', { class: 'group' }, el('dl', null, [
          kvRow('当前活跃通话', state.readers.filter((r) => r.runtime && r.runtime.call && r.runtime.call.state && r.runtime.call.state !== 'idle').length + ' 通'),
          kvRow('未归属话单（独立只读）', String(h.unassigned_calls || 0) + ' 条')
        ])),
        group,
        el('p', { class: 'help', text: '阶段 3B/3C 将接入按 session_id 精确控制的会话操作及双模式（读卡器绑定 / 卡片绑定）SIP 分机管理。' })
      ]);
    }

    return el('div', { class: 'preview' }, [
      titleRow('globe', '代理与出口（3A 只读预览）'),
      el('section', { class: 'group' }, el('dl', null, [
        kvRow('运行环境', h.sim_mode ? '模拟代理出口（不启动真实 sing-box）' : '策略 A（缺出口进入 waiting_proxy）'),
        kvRow('已配置且在线出口', state.readers.filter((r) => r.runtime && r.runtime.proxy_name).map((r) => r.display_name + ' → ' + r.runtime.proxy_name).join('、') || '暂无')
      ])),
      el('p', { class: 'help', text: '阶段 3C 将开放代理节点导入、探活及按国家自动出口映射管理。auto 模式下绝不静默回退直连。' })
    ]);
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
    else if (ref.kind === 'card') openCardDrawer(ref.id);
    else if (ref.kind === 'euicc') openEUICCDrawer(ref.id);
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

    if (!r.online) {
      nodes.push(el('p', { class: 'help', text: '离线设备仅展示历史记录，重新连接后会重新识别当前身份。' }));
    } else if (r.eid_status === 'cached') {
      nodes.push(el('p', { class: 'help', text: '当前 EID 仅来自卡片历史缓存关联，未执行实时芯片核验，不能作为芯片在线或写操作依据。' }));
    }
    openDrawer(r.display_name, nodes, '', { kind: 'reader', id: r.reader_id });
  }

  function openCardDrawer(iccid) {
    const c = state.cards.find((x) => x.iccid === iccid);
    if (!c) return;
    const nodes = [
      renderSlabCardArchive(c),
      sectionGroup('身份信息', [
        kvRow('ICCID', maskTail(c.iccid)),
        kvRow('身份来源', c.active_reader_id ? '当前已核验' : '仅历史缓存'),
        kvRow('当前读卡器', c.active_reader_id ? linkButton(c.active_reader_name || c.active_reader_id, () => openReaderDrawer(c.active_reader_id)) : '无'),
        c.cached_eid ? kvRow('关联 EID（缓存）', linkButton(maskTail(c.cached_eid) + ' · 未核验芯片', () => openEUICCDrawer(c.cached_eid))) : null
      ]),
      sectionGroup('卡片策略（3A 只读）', [
        kvRow('运营商', c.spn || (c.mcc ? 'MCC ' + c.mcc : '未知')),
        kvRow('自动启动', c.auto_start ? '已开启' : '已关闭'),
        kvRow('代理模式', c.proxy_mode || 'auto'),
        kvRow('SIM PIN', c.has_pin ? '已配置（已隐藏）' : '未配置'),
        kvRow('状态', c.active_reader_id ? metaForState(c.active_state).label : '离线')
      ]),
      el('p', { class: 'help', text: '策略和历史跟随 ICCID。更换读卡器槽位后仍使用同一份卡片档案，不会复制给新卡。' })
    ];
    openDrawer('SIM 卡片档案', nodes, '', { kind: 'card', id: c.iccid });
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
