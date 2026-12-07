/* 晒福智能锁管理平台 前端逻辑（登录鉴权 + 角色权限） */
'use strict';
const $ = s => document.querySelector(s);
const $$ = s => document.querySelectorAll(s);

let PRESETS = [];
let CMD_NAMES = {};
let DEVICES = [];
let WS = null;
let logOffset = 0;
let streamCount = 0;

/* 登录态：token 存 localStorage，刷新后自动恢复会话 */
let TOKEN = localStorage.getItem('sf_token') || '';
let ME = null;                       // { id, account, role, customer_id, is_admin }
function isAdmin() { return !!(ME && ME.is_admin); }

/* ================= 基础 ================= */
function toast(msg, type) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = type || '';
  t.hidden = false;
  clearTimeout(t._tm);
  t._tm = setTimeout(() => t.hidden = true, 2600);
}
async function api(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
  const r = await fetch('/api' + path, { ...opts, headers });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) {
    showLogin('登录已过期，请重新登录');
    throw new Error(data.detail || '未登录或登录已过期');
  }
  if (!r.ok) {
    let msg = data.detail;
    if (Array.isArray(msg)) msg = msg.map(m => m.msg || '').filter(Boolean).join('；') || '参数格式错误';
    throw new Error(msg || ('请求失败(' + r.status + ')'));
  }
  return data;
}
// 固件版本统一显示为 V1.03：兼容库里已有的 1.3 / 1.03 / V1.3 等旧值
function fmtFwVer(v) {
  if (v == null || String(v).trim() === '') return '';
  const s = String(v).trim().replace(/^v/i, '');
  const m = s.match(/^(\d+)\.(\d+)$/);
  if (m) {
    const major = Number(m[1]) === 0 ? 1 : Number(m[1]);  // 锁端 0x000x → V1.0x
    return `V${major}.${m[2].padStart(2, '0')}`;
  }
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    if (n < 10) return `V1.${String(n).padStart(2, '0')}`;
    return `V${s[0]}.${s.slice(1).padStart(2, '0')}`;
  }
  return 'V' + s;
}
function fmtTime(ts, ms) {
  if (!ts) return '-';
  const d = new Date(ms ? ts : ts * 1000);
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function esc(s) { const d = document.createElement('div'); d.textContent = s == null ? '' : s; return d.innerHTML; }
/* 升级耗时（秒）→ 1小时02分 / 2分35秒 / 42秒 */
function fmtDur(sec) {
  if (sec == null || sec === '' || isNaN(sec)) return '-';
  const s = Math.max(0, Math.floor(Number(sec)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h) return `${h}小时${String(m).padStart(2, '0')}分`;
  if (m) return `${m}分${String(r).padStart(2, '0')}秒`;
  return s ? `${s}秒` : '<1秒';
}
let MODAL_SEQ = 0;
function closeModal(id) {
  if (id === 'modal-cred') { fpShutdown(); rdShutdown(); }   // 关弹窗时释放采集器/读卡器
  if (id === 'modal-creds') credPollStop();
  const m = $('#' + id);
  m.hidden = true;
  m.style.zIndex = '';
}
function openModal(id) {
  /* 后打开的弹窗永远盖在先打开的上面（如 房间详情 → 设备详情 → 添加钥匙） */
  const m = $('#' + id);
  m.hidden = false;
  m.style.zIndex = 100 + (++MODAL_SEQ) * 10;
}

function statusBadge(d) {
  if (d.online && d.link === 'guess')
    return '<span class="dot on"></span>在线<span class="muted" title="TCP 链路已连接并保持，但设备未上报身份，按同来源链路数推断归属">·待确认</span>';
  if (d.online) return '<span class="dot on"></span>在线';
  if (d.status === 'pending') return '<span class="dot pending"></span>待入库';
  return '<span class="dot off"></span>离线';
}
function batteryBar(v) {
  if (v == null) return '-';
  const color = v > 40 ? '#16a34a' : v > 15 ? '#d97706' : '#dc2626';
  return `<span class="battery"><span class="bar"><i style="width:${v}%;background:${color}"></i></span>${v}%</span>`;
}
function signalBars(v) { return v == null ? '-' : `<span class="sig">▮▮▮</span> ${v}`; }
function taskBadge(s) {
  const m = { pending: ['gray', '待发送'], queued: ['blue', '排队中'], sent: ['blue', '已下发'], ok: ['ok', '成功'], fail: ['err', '失败'], timeout: ['warn', '超时'] };
  const [c, t] = m[s] || ['gray', s];
  return `<span class="badge ${c}">${t}</span>`;
}

/* ================= 登录 ================= */
function showLogin(msg) {
  TOKEN = '';
  ME = null;
  localStorage.removeItem('sf_token');
  try { if (WS) WS.close(); } catch (e) {}
  WS = null;
  const app = $('#app-view');
  if (app) app.hidden = true;
  const lv = $('#login-view');
  if (lv) lv.hidden = false;
  const err = $('#login-err');
  if (err) {
    if (msg) { err.textContent = msg; err.hidden = false; } else { err.hidden = true; }
  }
  const acc = $('#login-account');
  if (acc) setTimeout(() => acc.focus(), 60);
}

async function doLogin() {
  const account = ($('#login-account').value || '').trim();
  const password = $('#login-pwd').value || '';
  const err = $('#login-err');
  if (!account || !password) {
    err.textContent = '请输入账号ID与密码';
    err.hidden = false;
    return;
  }
  const btn = $('#login-btn');
  btn.disabled = true;
  btn.textContent = '登录中…';
  try {
    const r = await api('/login', { method: 'POST', body: JSON.stringify({ account, password }) });
    TOKEN = r.token;
    localStorage.setItem('sf_token', TOKEN);
    ME = r.user;
    err.hidden = true;
    $('#login-pwd').value = '';
    enterApp();
  } catch (e) {
    err.textContent = e.message;
    err.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = '登 录';
  }
}

async function doLogout() {
  if (!confirm('确认退出登录？')) return;
  try { await api('/logout', { method: 'POST' }); } catch (e) {}
  showLogin('');
}

/* ================= 启动 ================= */
function applyRoleUI() {
  const admin = isAdmin();
  $$('#nav [data-admin="1"]').forEach(a => { a.hidden = !admin; });
  document.body.classList.toggle('is-user', !admin);
  $('#side-user').textContent = (ME ? ME.account : '-') + (admin ? '（管理员）' : '');
  $('#side-role').textContent = (ME && ME.customer_id) ? ('客户ID：' + ME.customer_id) : '';
  const stockBtn = $('#dev-stock-btn');
  if (stockBtn) stockBtn.hidden = !admin;
  // 普通账号停留在管理员页面时，回到概览
  const active = $('#nav a.active');
  if (active && active.dataset.admin && !admin) switchPage('dashboard');
}

function enterApp() {
  $('#login-view').hidden = true;
  $('#app-view').hidden = false;
  applyRoleUI();
  if (!window.__appBound) {
    const cdev = $('#console-dev');
    if (cdev) cdev.addEventListener('change', () => { renderDevInfo(); LAST_AUTOFILL_DEV = cdev.value; refreshCurrentDevice().then(() => autofillAll(true)); });
    // 二维码时间选择：变更时刷新时间戳/Hex 提示
    $('#qr-t1').addEventListener('input', qrTimeHint);
    $('#qr-t2').addEventListener('input', qrTimeHint);
    window.__appBound = true;
  }
  connectWS();
  loadMeta();
  loadOptions().then(() => {
    fillLockOptions();
    fillModelOptions();
    loadDevices().then(fillConsoleDevices);
  });
  applyHashPage();
  if (!window.__ckTimer) {
    dbTick();
    window.__ckTimer = setInterval(dbTick, 1000);
    // 看板每 60 秒拉一次真实数据（仅停留看板页时）
    setInterval(() => {
      if (CUR_PAGE === 'dashboard' && TOKEN && !document.hidden) loadDashboard();
    }, 60000);
  }
}

async function boot() {
  if (!TOKEN) return showLogin('');
  try {
    const r = await api('/me');
    ME = r.user;
    enterApp();
  } catch (e) {
    if (TOKEN) showLogin('登录已过期，请重新登录');
  }
}

/* ================= 页面切换 ================= */
const PAGE_TITLES = { dashboard: '数据看板', devices: '设备管理', stock: '设备入库', meta: '型号与类型', estate: '房源管理', checkin: '入住登记', records: '设备记录', qrcode: '二维码生成', auth: '新增授权', logs: '指令记录查询', console: '调试控制台', 'fw-pkgs': '固件管理', 'fw-upgrade': '升级管理', ota: '固件升级' };
let CUR_PAGE = 'dashboard';
let recOffset = 0;
let recTab = 'unlocks';
const ADMIN_PAGES = ['stock', 'meta', 'auth', 'logs', 'console', 'fw-pkgs', 'fw-upgrade', 'ota'];
function switchPage(p) {
  if (p === 'ota') p = 'fw-pkgs';   // 兼容旧的 #ota 链接
  if (ADMIN_PAGES.includes(p) && !isAdmin()) {
    toast('该功能仅管理员可用', 'err');
    p = 'dashboard';
  }
  CUR_PAGE = p;
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.page === p));
  $$('.page').forEach(s => s.hidden = s.id !== 'page-' + p);
  $('#page-title').textContent = PAGE_TITLES[p] || p;
  document.body.classList.toggle('on-dash', p === 'dashboard');
  if (p === 'dashboard') { dbBuildRing(); dbTick(); loadDashboard(); }
  if (p === 'devices') loadDevices();
  if (p === 'stock') loadStockPage();
  if (p === 'meta') loadMetaPage();
  if (p === 'estate') loadEstate();
  if (p === 'checkin') loadCheckin();
  if (p === 'records') { recOffset = 0; loadRecords(); }
  if (p === 'qrcode') fillQrDevices();
  if (p === 'auth') loadAuthPage();
  if (p === 'logs') loadLogs();
  if (p === 'console') { loadDevices().then(fillConsoleDevices); loadConsoleTasks(); }
  if (p === 'fw-pkgs') loadFwPkgsPage();
  if (p === 'fw-upgrade') loadFwUpgradePage();
}

/* ================= 数据看板（1:1 大屏复刻） ================= */
function dbText(id, v) { const el = document.getElementById(id); if (el) el.textContent = v; }

/* 顶部时间 */
function dbTick() {
  const n = new Date(), p2 = x => String(x).padStart(2, '0');
  dbText('db-time', `${n.getFullYear()}-${p2(n.getMonth() + 1)}-${p2(n.getDate())} ` +
    `${p2(n.getHours())}:${p2(n.getMinutes())}:${p2(n.getSeconds())}`);
}

/* 全屏显示 */
function dbFullscreen() {
  const el = document.getElementById('db-screen');
  if (!el) return;
  if (document.fullscreenElement) document.exitFullscreen();
  else if (el.requestFullscreen) el.requestFullscreen();
}

/* 生成环形刻度 + 底部城市光柱（只构建一次） */
function dbBuildRing() {
  const box = document.getElementById('db-ticks');
  const NS = 'http://www.w3.org/2000/svg';
  const mk = (t, a) => {
    const e = document.createElementNS(NS, t);
    for (const k in a) e.setAttribute(k, a[k]);
    return e;
  };
  if (box && !box.childNodes.length) {
    for (let i = 0; i <= 44; i++) {
      const a = (125 + 290 * i / 44) * Math.PI / 180;
      const major = i % 5 === 0;
      const r1 = 176, r2 = major ? 196 : 188;
      box.appendChild(mk('line', {
        x1: (200 + Math.cos(a) * r1).toFixed(2), y1: (200 + Math.sin(a) * r1).toFixed(2),
        x2: (200 + Math.cos(a) * r2).toFixed(2), y2: (200 + Math.sin(a) * r2).toFixed(2),
        stroke: '#2bd4ea', 'stroke-width': major ? 3 : 2.2,
        'stroke-linecap': 'round', opacity: major ? 1 : .8,
      }));
    }
  }
  const city = document.getElementById('db-city');
  if (city && !city.childNodes.length) {
    let bars = '';
    for (let i = 0; i < 90; i++) {
      const x = 60 + i * 5.4;
      const mid = Math.max(0, 1 - Math.abs(i - 44.5) / 48);
      const h = 8 + (Math.sin(i * 2.37) * .5 + .5) * (20 + mid * 80);
      bars += `<rect x="${x.toFixed(1)}" y="${(132 - h).toFixed(1)}" width="2.5" height="${h.toFixed(1)}" ` +
        `fill="url(#dbCityG)" opacity="${(.3 + mid * .6).toFixed(2)}"/>`;
    }
    city.innerHTML = `<defs><linearGradient id="dbCityG" x1="0" y1="1" x2="0" y2="0">
        <stop offset="0" stop-color="#0a5aa8" stop-opacity=".22"/>
        <stop offset="1" stop-color="#41e9e2" stop-opacity=".92"/>
      </linearGradient></defs>
      <ellipse cx="300" cy="132" rx="250" ry="32" fill="none" stroke="rgba(45,205,225,.22)" stroke-width="1"/>
      <ellipse cx="300" cy="132" rx="205" ry="24" fill="none" stroke="rgba(45,205,225,.28)" stroke-width="1"/>
      <ellipse cx="300" cy="132" rx="150" ry="16" fill="none" stroke="rgba(45,205,225,.20)" stroke-width="1"/>
      <path d="M40,132 H560" stroke="rgba(45,205,225,.38)" stroke-width="1"/>${bars}`;
  }
}

/* ---------- 数据看板：全部指标来自 /api/dashboard（库内真实数据） ---------- */
let DB_DATA = null, DB_MONTHS = 6;

function dbNum(n) {
  if (n === null || n === undefined || n === '' || isNaN(n)) return '-';
  return Number(n).toLocaleString('en-US');
}
function dbSet(id, v) { const el = document.getElementById(id); if (el) el.textContent = v; }
function dbEmpty(tb, cols, text) {
  tb.innerHTML = `<tr><td colspan="${cols}" class="db-nodata">${text || '暂无数据'}</td></tr>`;
}
function dbFmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000), p2 = x => String(x).padStart(2, '0');
  return `${p2(d.getMonth() + 1)}/${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
}

async function loadDashboard(months) {
  DB_MONTHS = Number(months) || DB_MONTHS || 6;
  let d;
  try { d = await api('/dashboard?months=' + DB_MONTHS); } catch (e) { return; }
  DB_DATA = d;
  dbRenderHouses(d.houses || {});
  dbRenderLease(d.lease || {});
  dbRenderBattery(d.battery || {});
  dbRenderIdle(d.idle || {});
  dbRenderTamper(d.tamper || {});
  dbRenderTrend(d.trend || {});
  dbRenderAlarms(d.alarms || []);
  dbRenderSpecial(d.special || []);
  if (d.account) dbSet('db-user-name', d.account);
  dbBindSwitches();
}

/* 中央：房屋总量 */
function dbRenderHouses(h) {
  dbSet('db-house-total', dbNum(h.total || 0));
  dbSet('db-house-assured', dbNum(h.assured || 0));
  dbSet('db-kpi-comm', dbNum(h.communities || 0));
  dbSet('db-kpi-vacant', dbNum(h.vacant || 0));
  dbSet('db-kpi-residents', dbNum(h.residents || 0));
  dbSet('db-kpi-rented', dbNum(h.rented || 0));
}

/* 左1：入住情况 */
function dbRenderLease(l) {
  dbSet('db-lease-living', dbNum(l.living || 0));
  dbSet('db-lease-in30', dbNum(l.in30 || 0));
  dbSet('db-lease-out30', dbNum(l.out30 || 0));
}

/* 左2：门锁电量 */
function dbRenderBattery(b) {
  const total = b.total || 0, low = b.low || 0;
  dbSet('db-bat-total', dbNum(total));
  dbSet('db-bat-low', dbNum(low));
  dbSet('db-bat-ok', dbNum(b.ok || 0));
  const arc = document.getElementById('db-bat-arc');
  if (arc) arc.setAttribute('opacity', low > 0 ? '1' : '0');   // 无低电量时不画红弧
}

/* 左3：长期未开门 */
function dbRenderIdle(v) {
  const d90 = v.d90 || 0, d180 = v.d180 || 0, d365 = v.d365 || 0;
  dbSet('db-idle-d90', dbNum(d90));
  dbSet('db-idle-d180', dbNum(d180));
  dbSet('db-idle-d365', dbNum(d365));
  const mx = Math.max(d90, d180, d365, 1);
  const step = Math.max(1, Math.ceil(mx / 5));
  const cap = step * 5;
  const w = x => (x ? Math.max(3, Math.round(x / cap * 100)) : 0) + '%';
  const b90 = document.getElementById('db-idle-bar90');
  const b180 = document.getElementById('db-idle-bar180');
  const b365 = document.getElementById('db-idle-bar365');
  if (b90) b90.style.width = w(d90);
  if (b180) b180.style.width = w(d180);
  if (b365) b365.style.width = w(d365);
  const xa = document.querySelector('.db-xaxis');
  if (xa) xa.innerHTML = [0, 1, 2, 3, 4, 5].map(i => `<span>${dbNum(i * step)}</span>`).join('');
  const tb = document.getElementById('db-idle-tbl');
  if (!tb) return;
  const rows = v.rows || [];
  if (!rows.length) return dbEmpty(tb, 3, '暂无长期未开门设备');
  tb.innerHTML = rows.map(r => `<tr>
      <td>${esc(r.community_name || '-')}</td>
      <td>${esc(r.room_name || r.dev_name || r.device_id || '-')}</td>
      <td>超过${dbNum(r.days)}天未开门</td>
    </tr>`).join('');
}

/* 右1：门锁防拆预警 */
function dbRenderTamper(t) {
  dbSet('db-tamper-total', dbNum(t.total || 0));
  dbSet('db-tamper-pending', dbNum(t.pending || 0));
  dbSet('db-tamper-done', dbNum(t.done || 0));
}

/* 右2：开锁量趋势 */
function dbRenderTrend(t) {
  const labels = t.labels || [], vals = t.values || [], n = vals.length;
  const svg = document.getElementById('db-trend-svg');
  const tags = document.getElementById('db-trend-tags');
  const xl = document.getElementById('db-trend-x');
  const yl = document.getElementById('db-trend-y');
  if (!svg || !n) return;

  const H = 130;
  const max = Math.max.apply(null, vals.concat([1]));
  const allZero = !vals.some(v => v > 0);
  const top = max <= 5 ? 5 : Math.ceil(max / 5) * 5;
  const X = i => (n <= 1 ? 150 : (i / (n - 1)) * 300);
  const Y = allZero ? (() => H - 1.5) : (v => H - (v / top) * H);

  const pts = vals.map((v, i) => [X(i), Y(v)]);
  const line = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
  const areaD = `${line} L300,${H} L0,${H} Z`;

  // 清掉上一次动态绘制的内容（保留 defs 与网格线）
  svg.querySelectorAll('.db-dyn').forEach(e => e.remove());
  const NS = 'http://www.w3.org/2000/svg';
  const mk = (tag, attrs) => {
    const e = document.createElementNS(NS, tag);
    e.setAttribute('class', 'db-dyn');
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  };
  svg.appendChild(mk('path', { d: areaD, fill: 'url(#dbAreaG)' }));
  svg.appendChild(mk('path', { d: line, fill: 'none', stroke: '#43e2ef', 'stroke-width': 1.6 }));
  pts.forEach((p, i) => svg.appendChild(mk('circle', {
    cx: p[0].toFixed(1), cy: p[1].toFixed(1), r: i === n - 1 ? 2.6 : 2.2, fill: '#ff8a4c',
  })));

  if (yl) yl.innerHTML = [1, .8, .6, .4, .2, 0]
    .map(r => `<span>${dbNum(Math.round(top * r))}</span>`).join('');
  if (tags) {
    tags.innerHTML = allZero ? '' : vals.map((v, i) => {
      if (n > 6 && i % 2 !== 0 && i !== n - 1) return '';
      const left = X(i) / 300 * 100;
      const tp = Math.max(0, Y(v) / H * 100 - 1);
      const cls = i === n - 1 ? 'end' : '';
      return `<span class="${cls}" style="left:${left.toFixed(1)}%;top:${tp.toFixed(1)}%">${dbNum(v)}</span>`;
    }).join('');
  }
  if (xl) {
    xl.innerHTML = labels.map((l, i) => {
      if (n > 8 && i % 2 !== 0 && i !== n - 1) return '<span></span>';
      return `<span>${esc(l)}</span>`;
    }).join('');
  }
}

/* 右3：异常信息预警 */
function dbRenderAlarms(list) {
  const tb = document.getElementById('db-alarm-tbl');
  if (!tb) return;
  if (!list.length) return dbEmpty(tb, 4, '暂无报警记录');
  tb.innerHTML = list.map(a => `<tr>
      <td>${esc(a.community_name || '-')}</td>
      <td>${esc(a.room_name || a.dev_name || a.device_id || '-')}</td>
      <td>${esc(a.message || '-')}</td>
      <td>${dbFmtTime(a.event_time || a.created_at)}</td>
    </tr>`).join('');
}

/* 中下：特殊人群未开门提醒 */
function dbRenderSpecial(list) {
  const tb = document.getElementById('db-special-tbl');
  if (!tb) return;
  if (!list.length) return dbEmpty(tb, 6, '暂无长期未开门住户');
  tb.innerHTML = list.map(r => `<tr>
      <td>${esc(r.tenant || '-')}</td>
      <td>${esc(r.community_name || '-')}</td>
      <td>${esc(r.room_name || '-')}</td>
      <td>${esc(r.note || '普通住户')}</td>
      <td>${(r.days === null || r.days === undefined) ? '从未开门' : '超过' + dbNum(r.days) + '天未开门'}</td>
      <td>${r.last_open ? dbFmtTime(r.last_open) : '—'}</td>
    </tr>`).join('');
}

/* 面板切换（近7天/近30天、近6/12个月） */
function dbBindSwitches() {
  const sw = document.getElementById('db-tamper-switch');
  if (sw && !sw.dataset.bound) {
    sw.dataset.bound = '1';
    sw.querySelectorAll('span').forEach(sp => sp.addEventListener('click', () => {
      sw.querySelectorAll('span').forEach(x => x.classList.remove('on'));
      sp.classList.add('on');
      if (!DB_DATA || !DB_DATA.tamper) return;
      const n = Number(sp.dataset.days) === 7 ? DB_DATA.tamper.d7 : DB_DATA.tamper.d30;
      dbSet('db-tamper-total', dbNum(n || 0));
      dbSet('db-tamper-pending', dbNum(n || 0));
      dbSet('db-tamper-done', '0');
    }));
  }
  const ts = document.getElementById('db-trend-switch');
  if (ts && !ts.dataset.bound) {
    ts.dataset.bound = '1';
    ts.querySelectorAll('span').forEach(sp => sp.addEventListener('click', () => {
      ts.querySelectorAll('span').forEach(x => x.classList.remove('on'));
      sp.classList.add('on');
      loadDashboard(Number(sp.dataset.months));
    }));
  }
}

/* ================= 设备管理 ================= */
// 门锁类型 / 设备型号字典：启动时从 /api/options 拉取，后台「型号与类型」可维护
let LOCK_TYPES = {};        // code -> { code, name, need_deveui, need_imei }
let DEVICE_MODELS = [];     // [{ name, brand, remark }]
const LT_COLORS = { bluetooth: 'blue', wifi: 'ok', lora: 'warn', '4g': 'violet', wlan: 'gray' };
function lockTypeBadge(t) {
  if (!t) return '<span class="muted">-</span>';
  const r = LOCK_TYPES[t];
  return `<span class="badge ${LT_COLORS[t] || 'gray'}">${esc(r ? r.name : t)}</span>`;
}
async function loadOptions() {
  try {
    const o = await api('/options');
    const m = {};
    (o.lock_types || []).forEach(x => { m[x.code] = x; });
    LOCK_TYPES = m;
    DEVICE_MODELS = o.device_models || [];
  } catch (e) { /* 字典拉取失败时保留上一次结果，不阻塞主流程 */ }
}
function regBadge(d) {
  return d && d.registered
    ? '<span class="badge ok">已注册</span>'
    : '<span class="badge gray">未注册</span>';
}
/* ---------- 设备列表：状态筛选 / 分页 / 稳定排序 ----------
   1) 行位置只跟「入库顺序」有关，不随在线状态变化（后端已改稳定排序，前端再兜一层）
   2) 每页 20 条，超过则分页
   3) 实时上下线事件只就地更新状态单元格；只有「当前页可见设备集合」变化时才整表重绘，
      否则表体被反复重建，鼠标按下瞬间按钮就没了，表现为「功能点不动」 */
const DEV_PAGE_SIZE = 20;
let DEV_PAGE = 1;
let DEV_FILTER = 'all';
let DEV_RENDERED_IDS = [];     // 当前表体已渲染的设备ID（顺序敏感）
let DEV_ROW_MAP = {};          // device_id -> <tr>，用于就地刷新

function devStatusCode(d) {
  if (d.online) return 'online';
  return d.status === 'pending' ? 'pending' : 'offline';
}
function devMatchFilter(d) {
  return DEV_FILTER === 'all' || devStatusCode(d) === DEV_FILTER;
}
function sortDevices(list) {
  return (list || []).slice().sort((a, b) =>
    ((b.first_seen || 0) - (a.first_seen || 0)) ||
    String(a.device_id).localeCompare(String(b.device_id)));
}
function devFilteredRows() {
  const q = (($('#dev-search') && $('#dev-search').value) || '').trim().toLowerCase();
  return DEVICES.filter(d => devMatchFilter(d) &&
    (!q || String(d.device_id).toLowerCase().includes(q) || String(d.name || '').toLowerCase().includes(q)));
}
function devView() {
  const all = devFilteredRows();
  const pages = Math.max(1, Math.ceil(all.length / DEV_PAGE_SIZE));
  if (DEV_PAGE > pages) DEV_PAGE = pages;
  if (DEV_PAGE < 1) DEV_PAGE = 1;
  const start = (DEV_PAGE - 1) * DEV_PAGE_SIZE;
  return { all, pages, start, rows: all.slice(start, start + DEV_PAGE_SIZE) };
}
function onDevStatusFilter() {
  const sel = $('#dev-status');
  DEV_FILTER = sel ? sel.value : 'all';
  DEV_PAGE = 1;
  renderDevices();            // 用内存里的全量数据重绘，不再请求后端
}
function devGoPage(p) {
  const { pages } = devView();
  DEV_PAGE = Math.min(Math.max(1, p), pages);
  renderDevices();
  const card = $('#page-devices');
  if (card) card.scrollIntoView({ block: 'start', behavior: 'smooth' });
}
/* 通用分页条：total 总条数 / page 当前页 / size 每页条数 / goFn 跳页函数名（全局函数） */
function pagerHtml(total, page, size, goFn) {
  const pages = Math.max(1, Math.ceil(total / size));
  const p = Math.min(Math.max(1, page), pages);
  const from = total ? (p - 1) * size + 1 : 0;
  const to = Math.min(p * size, total);
  const btn = n => `<button class="btn btn-sm${n === p ? ' btn-primary' : ''}" onclick="${goFn}(${n})">${n}</button>`;
  let nums = '';
  if (pages <= 7) {
    for (let i = 1; i <= pages; i++) nums += btn(i);
  } else {
    const set = new Set([1, pages, p - 1, p, p + 1]);
    const arr = [...set].filter(n => n >= 1 && n <= pages).sort((a, b) => a - b);
    let prev = 0;
    arr.forEach(n => {
      if (prev && n - prev > 1) nums += '<span class="pager-gap">…</span>';
      nums += btn(n);
      prev = n;
    });
  }
  return `<span class="pager-info">共 <b>${total}</b> 条，第 ${from}-${to} 条，第 ${p}/${pages} 页</span>` +
    `<div class="pager-btns">
       <button class="btn btn-sm"${p <= 1 ? ' disabled' : ''} onclick="${goFn}(${p - 1})">上一页</button>
       ${nums}
       <button class="btn btn-sm"${p >= pages ? ' disabled' : ''} onclick="${goFn}(${p + 1})">下一页</button>
     </div>`;
}
function renderDevPager(total, pages, start) {
  const el = $('#dev-pager');
  if (!el) return;
  if (!total) { el.innerHTML = ''; return; }
  el.innerHTML = pagerHtml(total, DEV_PAGE, DEV_PAGE_SIZE, 'devGoPage');
}
function renderDevices() {
  const admin = isAdmin();
  const { all, pages, start, rows } = devView();
  const tb = $('#devices-tbl tbody');
  const cols = 7;
  tb.innerHTML = rows.map(d => `<tr data-dev="${esc(d.device_id)}">
      <td class="mono">${esc(d.device_id)}</td>
      <td>${lockTypeBadge(d.lock_type)}</td>
      <td>${regBadge(d)}</td>
      <td>${batteryBar(d.battery)}</td>
      <td>${statusBadge(d)}</td>
      <td>${fmtTime(d.last_seen)}</td>
      <td class="act-cell">
        <div class="act-grid">
          <button class="btn btn-sm" onclick="showDevice('${esc(d.device_id)}')">详情</button>
          ${admin ? `<button class="btn btn-sm" onclick="openStockEdit('${esc(d.device_id)}')">编辑</button>` : ''}
          ${d.registered
            ? `<button class="btn btn-sm btn-primary" onclick="openCredManager('${esc(d.device_id)}')">钥匙管理</button>`
            : `<button class="btn btn-sm" disabled title="设备未注册，请先完成注册">钥匙管理</button>`}
          ${admin ? (d.registered
            ? `<button class="btn btn-sm" disabled title="设备已注册，如需重新注册请先清空注册">注册</button>`
            : `<button class="btn btn-sm btn-primary" onclick="openRegisterModal('${esc(d.device_id)}')">注册</button>`) : ''}
          ${admin && d.registered ? `<button class="btn btn-sm btn-danger" onclick="openUnregisterModal('${esc(d.device_id)}')">清空注册</button>` : ''}
          ${admin ? `<button class="btn btn-sm btn-danger" onclick="delDevice('${esc(d.device_id)}')">删除</button>` : ''}
        </div>
      </td></tr>`).join('') ||
    `<tr><td colspan="${cols}" class="empty">${all.length ? '没有符合当前筛选条件的设备'
      : (admin ? '暂无设备，请先到「设备入库」登记设备' : '暂无已授权设备，请联系管理员授权')}</td></tr>`;
  DEV_RENDERED_IDS = rows.map(d => d.device_id);
  DEV_ROW_MAP = {};
  tb.querySelectorAll('tr[data-dev]').forEach(tr => { DEV_ROW_MAP[tr.dataset.dev] = tr; });
  renderDevPager(all.length, pages, start);
}
function patchDeviceRow(tr, d) {
  const tds = tr.children;
  if (!tds || tds.length < 6) return;
  tds[2].innerHTML = regBadge(d);
  tds[3].innerHTML = batteryBar(d.battery);
  tds[4].innerHTML = statusBadge(d);
  tds[5].innerHTML = fmtTime(d.last_seen);
}
/* 就地应用新数据：可见集合没变就只更新单元格，避免整表重建导致按钮点不中 */
function applyDeviceList(list) {
  DEVICES = sortDevices(list);
  const { all, pages, start, rows } = devView();
  const ids = rows.map(d => d.device_id);
  const same = ids.length === DEV_RENDERED_IDS.length &&
    ids.every((v, i) => v === DEV_RENDERED_IDS[i]);
  if (!same) { renderDevices(); return; }
  const map = {};
  DEVICES.forEach(d => { map[d.device_id] = d; });
  ids.forEach(id => { const tr = DEV_ROW_MAP[id]; if (tr) patchDeviceRow(tr, map[id]); });
  renderDevPager(all.length, pages, start);
}
async function loadDevices() {
  try {
    /* 普通账号由后端按「授权给本账号」自动过滤，只返回自己的设备 */
    const list = await api('/devices');
    DEVICES = sortDevices(list);
    renderDevices();
  } catch (e) { toast(e.message, 'err'); }
}
/* 实时事件触发的轻量同步：拉最新数据后尽量就地更新，不重建表格 */
async function syncDevices() {
  if (!TOKEN) return;
  try {
    const list = await api('/devices');
    applyDeviceList(list);
    if (CUR_PAGE === 'console') fillConsoleDevices();
  } catch (e) { /* 静默：实时通道抖动时不打扰用户 */ }
}

/* ---------- 设备注册 / 清空注册 ---------- */
function openRegisterModal(deviceId) {
  const d = DEVICES.find(x => x.device_id === deviceId) || {};
  CUR_REG_DEVICE = deviceId;
  $('#reg-dev-info').innerHTML =
    `设备：<b class="mono">${esc(deviceId)}</b>` +
    (d.name ? ` · ${esc(d.name)}` : '') +
    ` · 当前状态：${regBadge(d)}`;
  $('#reg-phone').value = d.admin_phone || '';
  openModal('modal-register');
  setTimeout(() => $('#reg-phone').focus(), 60);
}

async function doRegister() {
  if (!CUR_REG_DEVICE) return;
  const phone = ($('#reg-phone').value || '').trim();
  if (!/^1\d{10}$/.test(phone)) return toast('管理员手机号应为 11 位数字（1 开头）', 'err');
  const btn = $('#reg-submit');
  btn.disabled = true;
  btn.textContent = '下发中…';
  try {
    const r = await api(`/devices/${encodeURIComponent(CUR_REG_DEVICE)}/register`, {
      method: 'POST', body: JSON.stringify({ admin_phone: phone }),
    });
    closeModal('modal-register');
    if (r.ok) {
      toast(`${r.message}；管理员密码：${r.admin_pwd}（请记录）`, 'ok');
    } else {
      toast(r.message || '注册指令未下发', 'err');
    }
    loadDevices();
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = '确认注册';
  }
}

let CUR_REG_DEVICE = null;
let CUR_UNREG_DEVICE = null;

function openUnregisterModal(deviceId) {
  const d = DEVICES.find(x => x.device_id === deviceId) || {};
  CUR_UNREG_DEVICE = deviceId;
  $('#unreg-dev').textContent = deviceId + (d.name ? ' · ' + d.name : '');
  $('#unreg-ack').checked = false;
  toggleUnregSubmit();
  openModal('modal-unregister');
}

function toggleUnregSubmit() {
  const ok = $('#unreg-ack').checked;
  const btn = $('#unreg-submit');
  btn.disabled = !ok;
}

async function doUnregister() {
  if (!CUR_UNREG_DEVICE) return;
  if (!$('#unreg-ack').checked) return toast('请先勾选确认项', 'err');
  const btn = $('#unreg-submit');
  btn.disabled = true;
  btn.textContent = '执行中…';
  try {
    const r = await api(`/devices/${encodeURIComponent(CUR_UNREG_DEVICE)}/unregister`, { method: 'POST' });
    closeModal('modal-unregister');
    toast(r.message || '已清空注册', 'ok');
    loadDevices();
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = '确认清空注册';
  }
}

let CUR_DEVICE = null;      // 当前详情弹窗的设备ID
let CUR_CREDS = [];         // 当前设备的电子钥匙列表
let EDIT_CRED_ID = null;    // 正在修改的电子钥匙 id（null=新增）

/* ================= 房源管理（区域/小区/房间） ================= */
const ROOM_STATUS = { vacant: ['gray', '空置'], occupied: ['ok', '入住中'], disabled: ['err', '停用'] };
let ESTATE_TAB = 'rooms';
let AREAS = [];             // 区域缓存（含 community_count/room_count）
let COMMUNITIES = [];       // 小区缓存（含 area_id/area_name/room_count）
let EDIT_AREA_ID = null, EDIT_COMMUNITY_ID = null, EDIT_ROOM_ID = null;
let CUR_ROOM_DETAIL = null; // 当前房间详情

async function loadEstate() {
  await Promise.all([loadAreas(), loadCommunities()]);
  switchEstateTab(ESTATE_TAB);
}

function switchEstateTab(t) {
  ESTATE_TAB = t;
  ['rooms', 'communities', 'areas'].forEach(k => {
    const tab = $('#estate-tab-' + k), pane = $('#estate-' + k);
    if (tab) tab.classList.toggle('active', k === t);
    if (pane) pane.hidden = k !== t;
  });
  const act = $('#estate-actions');
  if (t === 'rooms') {
    act.innerHTML = '<button class="btn btn-sm btn-primary" onclick="openRoomModal()">+ 新增房间</button>' +
      '<button class="btn btn-sm" onclick="openRoomImport()">⤓ 批量导入</button>';
    fillAreaSelect($('#rm-area'), true);
    fillCommunitySelect($('#rm-community'), $('#rm-area').value, true);
    switchRoomView(ROOM_VIEW);
  } else if (t === 'communities') {
    act.innerHTML = '<button class="btn btn-sm btn-primary" onclick="openCommunityModal()">+ 新增小区</button>';
    loadCommunities().then(renderCommunities);
  } else {
    act.innerHTML = '<button class="btn btn-sm btn-primary" onclick="openAreaModal()">+ 新增区域</button>';
    renderAreas();
  }
}

function fillAreaSelect(sel, withAll, selected) {
  if (!sel) return;
  const cur = selected != null ? selected : sel.value;
  sel.innerHTML = (withAll ? '<option value="">全部区域</option>' : '<option value="">请选择区域</option>') +
    AREAS.map(a => `<option value="${a.id}">${esc(a.name)}</option>`).join('');
  if (cur && AREAS.some(a => String(a.id) === String(cur))) sel.value = cur;
}

function fillCommunitySelect(sel, areaId, withAll, selected) {
  if (!sel) return;
  const list = areaId ? COMMUNITIES.filter(c => String(c.area_id) === String(areaId)) : COMMUNITIES;
  const cur = selected != null ? selected : sel.value;
  sel.innerHTML = (withAll ? '<option value="">全部小区</option>' : '<option value="">请选择小区</option>') +
    list.map(c => `<option value="${c.id}">${esc(c.name)}</option>`).join('');
  if (cur && list.some(c => String(c.id) === String(cur))) sel.value = cur;
}

function roomStatusBadge(s) {
  const [cls, text] = ROOM_STATUS[s] || ['gray', s || '-'];
  return `<span class="badge ${cls}">${text}</span>`;
}

/* ---------- 区域管理 ---------- */
function renderAreas() {
  const tb = $('#areas-tbl tbody');
  tb.innerHTML = AREAS.map((a, i) => `<tr>
    <td>${i + 1}</td><td>${esc(a.name)}</td>
    <td>${a.community_count}</td><td>${a.room_count}</td>
    <td><button class="btn btn-sm" onclick="openAreaModal(${a.id})">编辑</button>
        <button class="btn btn-sm btn-danger" onclick="delArea(${a.id})">删除</button></td></tr>`
  ).join('') || '<tr><td colspan="5" class="empty">暂无区域，点击右上角「+ 新增区域」</td></tr>';
}

function openAreaModal(id) {
  EDIT_AREA_ID = id || null;
  const a = id ? AREAS.find(x => x.id === id) : null;
  $('#area-title').textContent = a ? '修改区域' : '新增区域';
  $('#area-name').value = a ? a.name : '';
  openModal('modal-area');
  setTimeout(() => $('#area-name').focus(), 50);
}

async function doSaveArea() {
  const name = $('#area-name').value.trim();
  if (!name) return toast('请填写区域名称', 'err');
  try {
    if (EDIT_AREA_ID) await api('/areas/' + EDIT_AREA_ID, { method: 'PUT', body: JSON.stringify({ name }) });
    else await api('/areas', { method: 'POST', body: JSON.stringify({ name }) });
    closeModal('modal-area');
    toast('已保存', 'ok');
    await loadAreas();
    renderAreas();
  } catch (e) { toast(e.message, 'err'); }
}

async function delArea(id) {
  const a = AREAS.find(x => x.id === id);
  if (!confirm(`确定删除区域「${a ? a.name : id}」？`)) return;
  try {
    await api('/areas/' + id, { method: 'DELETE' });
    toast('已删除', 'ok');
    await Promise.all([loadAreas(), loadCommunities()]);
    renderAreas();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---------- 小区管理 ---------- */
async function loadCommunities() {
  COMMUNITIES = await api('/communities');
  return COMMUNITIES;
}

function renderCommunities() {
  const tb = $('#communities-tbl tbody');
  tb.innerHTML = COMMUNITIES.map((c, i) => `<tr>
    <td>${i + 1}</td><td>${esc(c.name)}</td><td>${esc(c.area_name || '-')}</td>
    <td>${esc(c.address || '-')}</td><td>${c.room_count}</td>
    <td><button class="btn btn-sm" onclick="openCommunityModal(${c.id})">编辑</button>
        <button class="btn btn-sm btn-danger" onclick="delCommunity(${c.id})">删除</button></td></tr>`
  ).join('') || '<tr><td colspan="6" class="empty">暂无小区，点击右上角「+ 新增小区」</td></tr>';
}

function openCommunityModal(id) {
  EDIT_COMMUNITY_ID = id || null;
  const c = id ? COMMUNITIES.find(x => x.id === id) : null;
  $('#community-title').textContent = c ? '修改小区' : '新增小区';
  fillAreaSelect($('#community-area'), false, c ? c.area_id : null);
  $('#community-name').value = c ? c.name : '';
  $('#community-addr').value = c ? (c.address || '') : '';
  openModal('modal-community');
}

async function doSaveCommunity() {
  const body = {
    area_id: parseInt($('#community-area').value, 10),
    name: $('#community-name').value.trim(),
    address: $('#community-addr').value.trim()
  };
  if (!body.area_id) return toast('请选择所属区域', 'err');
  if (!body.name) return toast('请填写小区名称', 'err');
  try {
    if (EDIT_COMMUNITY_ID) await api('/communities/' + EDIT_COMMUNITY_ID, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/communities', { method: 'POST', body: JSON.stringify(body) });
    closeModal('modal-community');
    toast('已保存', 'ok');
    await Promise.all([loadAreas(), loadCommunities()]);
    renderCommunities();
  } catch (e) { toast(e.message, 'err'); }
}

async function delCommunity(id) {
  const c = COMMUNITIES.find(x => x.id === id);
  if (!confirm(`确定删除小区「${c ? c.name : id}」？`)) return;
  try {
    await api('/communities/' + id, { method: 'DELETE' });
    toast('已删除', 'ok');
    await Promise.all([loadAreas(), loadCommunities()]);
    renderCommunities();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---------- 房间管理 ---------- */
async function loadAreas() { AREAS = await api('/areas'); return AREAS; }

function onRoomAreaChange() {
  fillCommunitySelect($('#rm-community'), $('#rm-area').value, true);
  roomQuery();
}

function estateResetFilters() {
  $('#rm-area').value = '';
  fillCommunitySelect($('#rm-community'), '', true);
  $('#rm-q').value = '';
  $('#rm-status').value = '';
  roomQuery();
}

// 查询按钮/筛选变化：跟随当前视图（列表 / 网格）
function roomQuery() {
  if (ROOM_VIEW === 'grid') loadRoomGrid();
  else loadRooms();
}

async function loadRooms() {
  try {
    const p = new URLSearchParams();
    if ($('#rm-area').value) p.set('area_id', $('#rm-area').value);
    if ($('#rm-community').value) p.set('community_id', $('#rm-community').value);
    if ($('#rm-status').value) p.set('status', $('#rm-status').value);
    const q = $('#rm-q').value.trim();
    if (q) p.set('q', q);
    const list = await api('/rooms?' + p.toString());
    const tb = $('#rooms-tbl tbody');
    tb.innerHTML = list.map((r, i) => {
      const dev = r.device_id
        ? `<a class="link" onclick="showDevice('${esc(r.device_id)}')">${esc(r.dev_name || r.device_id)}</a>`
        : '<span class="muted">未绑定</span>';
      return `<tr>
      <td>${i + 1}</td>
      <td>${esc(r.area_name || '-')}</td>
      <td>${esc(r.community_name || '-')}</td>
      <td><a class="link" onclick="openRoomDetail(${r.id})">${esc(r.name)}</a></td>
      <td>${roomStatusBadge(r.status)}</td>
      <td>${dev}</td>
      <td>${r.device_id ? batteryBar(r.dev_battery) : '-'}</td>
      <td>
        <button class="btn btn-sm" onclick="openRoomDetail(${r.id})">管理</button>
        <button class="btn btn-sm" onclick="openRoomModal(${r.id})">编辑</button>
        <button class="btn btn-sm btn-danger" onclick="delRoom(${r.id})">删除</button>
      </td></tr>`;
    }).join('') || '<tr><td colspan="8" class="empty">暂无房间，点击右上角「+ 新增房间」</td></tr>';
  } catch (e) { toast(e.message, 'err'); }
}

/* ---------- 房间网格视图（酒店房态看板风格） ---------- */
let ROOM_VIEW = (localStorage.getItem('room_view') === 'list') ? 'list' : 'grid';

function switchRoomView(v) {
  ROOM_VIEW = v === 'grid' ? 'grid' : 'list';
  try { localStorage.setItem('room_view', ROOM_VIEW); } catch (e) { /* 忽略无痕模式 */ }
  const sw = $('#room-view-switch');
  if (sw) sw.querySelectorAll('a').forEach(a => a.classList.toggle('active', a.dataset.view === ROOM_VIEW));
  if ($('#room-list-view')) $('#room-list-view').hidden = ROOM_VIEW !== 'list';
  if ($('#room-grid-view')) $('#room-grid-view').hidden = ROOM_VIEW !== 'grid';
  if (ROOM_VIEW === 'grid') loadRoomGrid();
  else loadRooms();
}

/* ---------- 房间网格视图（房态看板，酒店 PMS 风格） ---------- */
function dayStartTs(y, m, d) { return Math.floor(new Date(y, m - 1, d, 0, 0, 0).getTime() / 1000); }

function isSameDay(ts, y, m, d) {
  if (!ts) return false;
  const t = new Date(ts * 1000);
  return t.getFullYear() === y && t.getMonth() + 1 === m && t.getDate() === d;
}

async function loadRoomGrid() {
  const wrap = $('#room-grid');
  if (!wrap) return;
  wrap.innerHTML = '<div class="grid-loading muted">加载中…</div>';
  const n = new Date();
  const p = new URLSearchParams();
  p.set('start', dayStartTs(n.getFullYear(), n.getMonth() + 1, n.getDate()));
  p.set('end', dayStartTs(n.getFullYear(), n.getMonth() + 1, n.getDate()) + 86399);
  if ($('#rm-area').value) p.set('area_id', $('#rm-area').value);
  if ($('#rm-community').value) p.set('community_id', $('#rm-community').value);
  try {
    renderRoomGrid(await api('/rooms/calendar?' + p.toString()));
  } catch (e) {
    wrap.innerHTML = `<div class="grid-loading muted">加载失败：${esc(e.message)}</div>`;
    if ($('#grid-summary')) $('#grid-summary').innerHTML = '';
  }
}

function renderRoomGrid(data) {
  const wrap = $('#room-grid');
  const sum = $('#grid-summary');
  const n = new Date();
  const y = n.getFullYear(), m = n.getMonth() + 1, d = n.getDate();
  const q = ($('#rm-q').value || '').trim().toLowerCase();
  const st = $('#rm-status').value;

  // 房间 + 当日入住状态
  const nowSec = Math.floor(Date.now() / 1000);
  let rooms = (data.rooms || []).map(r => {
    const stays = r.stays || [];
    const active = stays.filter(s => !s.checkout_at || s.checkout_at > nowSec);
    const stay = active.find(s => s.checkin_at || s.checkout_at) || null;
    const names = active.map(s => s.tenant_name).filter(Boolean);
    const checkouts = active.map(s => s.checkout_at).filter(Boolean).sort((a, b) => a - b);
    let state = 'vacant';
    if (r.status === 'disabled') state = 'disabled';
    else if (active.length || r.status === 'occupied') state = 'occupied';
    return { room: r, stay, names, checkouts, state,
             arrive: stays.some(s => isSameDay(s.checkin_at, y, m, d)),
             leave: stays.some(s => isSameDay(s.checkout_at, y, m, d)) };
  });

  // 统计（按全量，不受搜索影响）
  const total = rooms.length;
  const occupied = rooms.filter(x => x.state === 'occupied').length;
  const disabled = rooms.filter(x => x.state === 'disabled').length;
  const bound = rooms.filter(x => x.room.device_id).length;
  const arrivals = rooms.filter(x => x.arrive).length;
  const departures = rooms.filter(x => x.leave).length;

  sum.innerHTML = `
    <div class="gs-head">
      <span class="gs-date">${y} 年 ${m} 月 ${d} 日</span>
      <span class="muted">房态看板 · 点击房卡查看房间详情</span>
    </div>
    <div class="gs-chips">
      <div class="gs-chip"><b>${total}</b><span>总房数</span></div>
      <div class="gs-chip c-occ"><b>${occupied}</b><span>在住</span></div>
      <div class="gs-chip c-vac"><b>${total - occupied - disabled}</b><span>空净</span></div>
      <div class="gs-chip c-off"><b>${disabled}</b><span>停用</span></div>
      <div class="gs-chip c-in"><b>${arrivals}</b><span>今日入住</span></div>
      <div class="gs-chip c-out"><b>${departures}</b><span>今日退房</span></div>
      <div class="gs-chip c-lock"><b>${bound}</b><span>已绑锁</span></div>
      <div class="gs-chip c-nolock"><b>${total - bound}</b><span>未绑锁</span></div>
    </div>`;

  // 搜索 / 状态筛选
  rooms = rooms.filter(x =>
    (!q || (x.room.name || '').toLowerCase().includes(q)) &&
    (!st || x.room.status === st));

  if (!rooms.length) {
    wrap.innerHTML = '<div class="empty" style="padding:40px">该筛选条件下暂无房间</div>';
    return;
  }

  wrap.innerHTML = rooms.map(x => {
    const r = x.room;
    const s = x.stay;
    const tags = [];
    if (x.arrive) tags.push('<i class="rtag in">今日入住</i>');
    if (x.leave) tags.push('<i class="rtag out">今日退房</i>');
    if (x.state === 'occupied' && !r.device_id) tags.push('<i class="rtag nolock">未绑锁</i>');

    const name = x.state === 'occupied'
      ? (x.names.length ? x.names.join('、') : (r.tenant || '在住'))
      : '空置';
    const foot = x.state === 'occupied'
      ? (x.checkouts.length ? '最早离店 ' + fmtDate(x.checkouts[0]) : '未定离店')
      : (x.state === 'disabled' ? '停用不可用' : (r.device_id ? '门锁已就绪' : '待绑定门锁'));

    const tip = `${r.name}｜${x.state === 'occupied' ? '在住：' + name : (x.state === 'disabled' ? '停用' : '空置')}`
      + `${r.community_name ? '｜' + r.community_name : ''}${r.device_id ? '｜已绑锁' : '｜未绑锁'}`;

    return `<div class="room-tile ${x.state}" title="${esc(tip)}" onclick="openRoomDetail(${r.id})">
      <div class="rt-top"><span class="rt-name">${esc(r.name)}</span>
        <span class="rt-dot" aria-hidden="true"></span></div>
      <div class="rt-sub">${esc(r.community_name || r.area_name || '-')}</div>
      <div class="rt-main">${esc(name)}</div>
      <div class="rt-bot">${tags.join('')}${foot}</div>
    </div>`;
  }).join('');
}

function fmtDate(ts) {
  const d = new Date(ts * 1000);
  return `${d.getMonth() + 1}/${d.getDate()}`;
}

function roomDeviceOptions() {
  return '<option value="">不绑定</option>' +
    DEVICES.map(d => `<option value="${esc(d.device_id)}">${esc(d.name || d.device_id)}（${esc(d.device_id)}）</option>`).join('');
}

function openRoomModal(id) {
  EDIT_ROOM_ID = id || null;
  let room = null;
  if (id) {
    // 从已加载的列表行取基础信息；详情字段通过接口补全
    api('/rooms/' + id).then(r => {
      room = r;
      $('#room-title').textContent = '修改房间';
      fillAreaSelect($('#room-area'), false, r.area_id);
      fillCommunitySelect($('#room-community'), r.area_id, false, r.community_id);
      $('#room-name').value = r.name || '';
      $('#room-building').value = r.building || '';
      $('#room-unit').value = r.unit || '';
      $('#room-roomno').value = r.room_no || '';
      $('#room-status').value = r.status || 'vacant';
      $('#room-device').value = r.device_id || '';
      $('#room-note').value = r.note || '';
    }).catch(e => toast(e.message, 'err'));
  } else {
    $('#room-title').textContent = '新增房间';
    fillAreaSelect($('#room-area'), false);
    $('#room-area').value = $('#rm-area').value || (AREAS[0] ? AREAS[0].id : '');
    fillCommunitySelect($('#room-community'), $('#room-area').value, false,
      $('#rm-community').value || null);
    $('#room-name').value = '';
    $('#room-building').value = '';
    $('#room-unit').value = '';
    $('#room-roomno').value = '';
    $('#room-status').value = 'vacant';
    $('#room-device').value = '';
    $('#room-note').value = '';
  }
  $('#room-device').innerHTML = roomDeviceOptions();
  openModal('modal-room');
}

function onRoomModalAreaChange() {
  fillCommunitySelect($('#room-community'), $('#room-area').value, false);
}

async function doSaveRoom() {
  const body = {
    community_id: parseInt($('#room-community').value, 10),
    name: $('#room-name').value.trim(),
    building: $('#room-building').value.trim(),
    unit: $('#room-unit').value.trim(),
    room_no: $('#room-roomno').value.trim(),
    status: $('#room-status').value,
    device_id: $('#room-device').value || null,
    note: $('#room-note').value.trim()
  };
  if (!body.community_id) return toast('请选择所属小区（先选区域）', 'err');
  if (!body.name) return toast('请填写房间名称', 'err');
  try {
    if (EDIT_ROOM_ID) await api('/rooms/' + EDIT_ROOM_ID, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/rooms', { method: 'POST', body: JSON.stringify(body) });
    closeModal('modal-room');
    toast('已保存', 'ok');
    await loadEstate();
  } catch (e) { toast(e.message, 'err'); }
}

async function delRoom(id) {
  if (!confirm('确定删除该房间？')) return;
  try {
    await api('/rooms/' + id, { method: 'DELETE' });
    toast('已删除', 'ok');
    closeModal('modal-room-detail');
    await loadEstate();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---------- 房间批量导入（Excel） ---------- */
let RM_FILE = null, RM_PARSED = [];

function openRoomImport() {
  RM_FILE = null;
  RM_PARSED = [];
  const inp = $('#rm-excel');
  if (inp) inp.value = '';
  $('#rm-file-name').textContent = '未选择文件';
  $('#rm-parse-btn').disabled = true;
  renderRoomImportPreview();
  openModal('modal-room-import');
}

function downloadRoomTemplate() {
  downloadWithToken('/api/rooms/template', '房间批量导入模板.xlsx');
}

function onRoomFilePick(inp) {
  RM_FILE = inp.files && inp.files[0] ? inp.files[0] : null;
  $('#rm-file-name').textContent = RM_FILE ? RM_FILE.name : '未选择文件';
  $('#rm-parse-btn').disabled = !RM_FILE;
  RM_PARSED = [];
  renderRoomImportPreview();
  if (RM_FILE) parseRoomExcel();
}

async function _roomImport(dry) {
  const fd = new FormData();
  fd.append('file', RM_FILE);
  const r = await fetch('/api/rooms/import' + (dry ? '?dry_run=1' : ''), {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + TOKEN },
    body: fd,
  });
  const d = await r.json().catch(() => ({}));
  if (r.status === 401) { showLogin('登录已过期，请重新登录'); throw new Error('未登录'); }
  if (!r.ok) {
    let msg = d.detail;
    if (Array.isArray(msg)) msg = msg.map(m => m.msg || '').filter(Boolean).join('；');
    throw new Error(msg || ('请求失败(' + r.status + ')'));
  }
  return d;
}

async function parseRoomExcel() {
  if (!RM_FILE) return toast('请先选择 Excel 文件', 'err');
  const btn = $('#rm-parse-btn');
  btn.disabled = true;
  btn.textContent = '解析中…';
  try {
    const r = await _roomImport(true);
    RM_PARSED = r.rows || [];
    renderRoomImportPreview(r);
    const ok = RM_PARSED.filter(x => !x.error).length;
    if (ok) toast(`解析成功：${ok} 条可导入`, 'ok');
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = '解析预览';
  }
}

function renderRoomImportPreview(meta) {
  const box = $('#rm-batch-preview');
  const tip = $('#rm-batch-tip');
  const submit = $('#rm-batch-submit');
  if (!RM_PARSED.length) {
    box.innerHTML = '';
    if (tip) tip.textContent = '选择文件后自动解析预览';
    if (submit) { submit.disabled = true; submit.textContent = '确认导入'; }
    return;
  }
  box.innerHTML = `<div class="stock-preview"><table class="tbl">
    <thead><tr><th>行</th><th>行政区域</th><th>小区名称</th><th>房间名称</th><th>楼幢/单元/室</th><th>房间状态</th><th>绑定设备</th><th>状态</th></tr></thead>
    <tbody>${RM_PARSED.map(r => `<tr>
      <td class="muted">${r.index}</td>
      <td>${esc(r.area || '-')}${r.new_area ? ' <span class="badge blue">新建</span>' : ''}</td>
      <td>${esc(r.community || '-')}${r.new_community ? ' <span class="badge blue">新建</span>' : ''}</td>
      <td>${esc(r.name || '-')}</td>
      <td class="mono">${esc([r.building, r.unit, r.room_no].filter(Boolean).join('-') || '-')}</td>
      <td>${esc(r.status || '空置')}</td>
      <td class="mono">${esc(r.device_id || '-')}</td>
      <td>${r.error ? `<span class="badge err">${esc(r.error)}</span>` : '<span class="badge ok">可导入</span>'}</td>
    </tr>`).join('')}</tbody></table></div>`;
  const bad = RM_PARSED.filter(r => r.error).length;
  const ok = RM_PARSED.length - bad;
  if (tip) tip.innerHTML = `共 ${RM_PARSED.length} 条，可导入 <b>${ok}</b> 条` +
    (bad ? `，<span style="color:#b91c1c">异常 ${bad} 条</span>` : '') +
    (meta && meta.areas_created ? `；将新建区域 ${meta.areas_created} 个` : '') +
    (meta && meta.communities_created ? `、小区 ${meta.communities_created} 个` : '');
  if (submit) {
    submit.disabled = ok === 0;
    submit.textContent = ok ? `确认导入（${ok} 条）` : '确认导入';
  }
}

async function doRoomImport() {
  if (!RM_FILE) return toast('请先选择 Excel 文件', 'err');
  if (!RM_PARSED.some(r => !r.error)) return toast('没有可导入的数据，请先解析预览', 'err');
  const btn = $('#rm-batch-submit');
  btn.disabled = true;
  btn.textContent = '提交中…';
  try {
    const r = await _roomImport(false);
    toast(`导入完成：新增房间 ${r.created} 条` +
      (r.areas_created ? `，新建区域 ${r.areas_created} 个` : '') +
      (r.communities_created ? `，新建小区 ${r.communities_created} 个` : '') +
      (r.failed.length ? `，失败 ${r.failed.length} 条` : ''), r.failed.length ? 'err' : 'ok');
    if (r.failed.length) {
      RM_PARSED = r.rows || [];
      renderRoomImportPreview();
    } else {
      closeModal('modal-room-import');
    }
    await loadEstate();       // 重新拉区域/小区/房间，房态看板同步刷新
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = '确认导入';
    if (RM_PARSED.some(x => x.error)) {
      const ok = RM_PARSED.filter(x => !x.error).length;
      btn.textContent = ok ? `确认导入（${ok} 条）` : '确认导入';
    }
  }
}

/* ---------- 房间详情（房间信息 / 智能设备 / 钥匙管理） ---------- */
let ROOM_DETAIL_TAB = 'info';
async function openRoomDetail(id) {
  try {
    CUR_ROOM_DETAIL = await api('/rooms/' + id);
    ROOM_DETAIL_TAB = 'info';
    const r = CUR_ROOM_DETAIL;
    const [cls, stText] = ROOM_STATUS[r.status] || ['gray', r.status];
    $('#room-detail-title').innerHTML =
      `${esc((r.community_name || '-') + '-' + r.name)} <span class="badge ${cls}">${stText}</span>`;
    renderRoomDetail();
    openModal('modal-room-detail');
  } catch (e) { toast(e.message, 'err'); }
}

function switchRoomDetailTab(t) {
  ROOM_DETAIL_TAB = t;
  renderRoomDetail();
}

function renderRoomDetail() {
  const r = CUR_ROOM_DETAIL;
  if (!r) return;
  const tabs = ['info', 'device', 'creds'];
  const names = { info: '房间信息', device: '智能设备', creds: '钥匙管理' };
  let html = `<div class="tabs box">${tabs.map(t =>
    `<a class="${t === ROOM_DETAIL_TAB ? 'active' : ''}" onclick="switchRoomDetailTab('${t}')">${names[t]}</a>`).join('')}</div>`;
  if (ROOM_DETAIL_TAB === 'info') {
    html += `<div class="kv" style="grid-template-columns:110px 1fr">
      <b>区域</b><span>${esc(r.area_name || '-')}</span>
      <b>小区</b><span>${esc(r.community_name || '-')}</span>
      <b>房间名称</b><span>${esc(r.name)}</span>
      <b>楼幢信息</b><span>${esc([r.building, r.unit, r.room_no].filter(Boolean).join(' ') || '-')}</span>
      <b>状态</b><span>${roomStatusBadge(r.status)}</span>
      <b>住户</b><span>${esc(r.tenant || '-')}</span>
      <b>住户电话</b><span class="mono">${esc(r.tenant_phone || '-')}</span>
      <b>备注</b><span>${esc(r.note || '-')}</span>
      <b>绑定门锁</b><span class="mono">${esc(r.device_id || '未绑定')}</span>
    </div>
    <div style="margin-top:14px;text-align:right">
      <button class="btn btn-primary" ${r.device_id ? '' : 'disabled title="该房间尚未绑定门锁"'}
              onclick="remoteUnlockRoom(${r.id})">远程开锁</button>
      <button class="btn" onclick="openRoomModal(${r.id});closeModal('modal-room-detail')">编辑房间</button>
      <button class="btn btn-danger" onclick="delRoom(${r.id})">删除房间</button>
    </div>`;
  } else if (ROOM_DETAIL_TAB === 'device') {
    const d = r.device;
    if (d) {
      html += `<div class="device-card">
        <div class="device-card-h">🔒 智能门锁 <span class="muted">${d.online ? '在线' : '离线'}</span> ｜ ${batteryBar(d.battery)}</div>
        <div class="device-card-b">
          <div><b>设备ID：</b><span class="mono">${esc(d.device_id)}</span></div>
          <div><b>设备名称：</b><span>${esc(d.name || '-')}</span></div>
          <div><b>通信状态：</b><span>${d.online ? '正常' : '离线'}</span></div>
          <div><b>固件版本：</b><span>${d.fw_ver ? esc(fmtFwVer(d.fw_ver)) : '-'}</span></div>
          <div><b>最后在线：</b><span>${fmtTime(d.last_seen)}</span></div>
        </div>
        <div class="device-card-f">
          <button class="btn btn-sm" onclick="gotoRoomRecords('${esc(d.device_id)}')">开门记录</button>
          <button class="btn btn-sm" onclick="showDevice('${esc(d.device_id)}')">设备详情</button>
          <button class="btn btn-sm btn-danger" onclick="unbindRoomDevice(${r.id})">设备解绑</button>
        </div>
      </div>`;
    } else {
      html += `<div class="device-card empty-bind">
        <div class="muted" style="margin-bottom:10px">该房间尚未绑定智能门锁</div>
        <div class="form-item" style="max-width:360px"><label>选择设备</label>
          <select id="bind-dev" class="input-block"></select></div>
        <button class="btn btn-sm btn-primary" onclick="bindRoomDevice(${r.id})">绑定</button>
      </div>`;
    }
  } else {
    html += '<div id="room-creds-box"><div class="muted">加载中…</div></div>';
  }
  $('#room-detail-body').innerHTML = html;
  if (ROOM_DETAIL_TAB === 'device' && !r.device) {
    const sel = $('#bind-dev');
    if (sel) sel.innerHTML = '<option value="">请选择设备</option>' +
      DEVICES.map(d => `<option value="${esc(d.device_id)}">${esc(d.name || d.device_id)}（${esc(d.device_id)}）</option>`).join('');
  }
  if (ROOM_DETAIL_TAB === 'creds') loadRoomCreds();
}

/* ---------- 房间详情 → 钥匙管理（绑定门锁的电子钥匙，用户=在住住户） ---------- */
async function loadRoomCreds() {
  const box = $('#room-creds-box');
  if (!box) return;
  const r = CUR_ROOM_DETAIL;
  if (!r) return;
  if (!r.device_id) {
    box.innerHTML = `<div class="device-card empty-bind">
        <div class="muted">该房间尚未绑定智能门锁，请先在「智能设备」中绑定后再管理电子钥匙</div>
      </div>`;
    return;
  }
  try {
    const d = await api('/devices/' + r.device_id);
    const dev = d.device || {};
    const rows = d.creds || [];
    CUR_DEVICE = r.device_id;
    CUR_CREDS = rows;
    const reg = !!dev.registered;
    const body = rows.slice().sort((a, b) => a.kind === b.kind ? b.id - a.id : a.kind.localeCompare(b.kind))
      .map(c => `<tr>
        <td>${c.resident_name ? `<span class="badge violet">${esc(c.resident_name)}</span>` : '<span class="muted">未指定</span>'}</td>
        <td>${esc(CRED_KINDS[c.kind] || c.kind)}</td>
        <td class="mono cred-secret" data-cid="${c.id}" data-secret="${esc(c.secret || '')}">${credSecretHtml(c)}</td>
        <td>${c.t_start ? fmtTime(c.t_start) : '永久'} ~ ${c.t_end ? fmtTime(c.t_end) : '永久'}</td>
        <td>${c.count == null ? '不限(FF)' : c.count}</td>
        <td class="cred-st" data-cid="${c.id}" data-st="${esc(c.t_status || c.status || '')}">${credBadge(c)}</td>
        <td>
          <button class="btn btn-sm" onclick="openCredModal(${c.id})">修改</button>
          <button class="btn btn-sm btn-danger" onclick="delCred(${c.id})">删除</button>
        </td></tr>`).join('');
    box.innerHTML = `
      <div class="cred-panel-h" style="margin-bottom:10px">
        <span>电子钥匙<span class="muted"> · 共 ${rows.length} 条</span>
          ${reg ? '' : ' <span class="badge warn">设备未注册，钥匙不可下发</span>'}</span>
        <button class="btn btn-sm btn-primary" ${reg ? '' : 'disabled'} onclick="openRoomCredAdd()">+ 添加电子钥匙</button>
      </div>
      <div class="tbl-scroll"><table class="tbl"><thead><tr><th>用户</th><th>类型</th><th>内容</th><th>有效期</th><th>次数</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>${body || '<tr><td colspan="7" class="empty">暂无电子钥匙，点击右上角「+ 添加电子钥匙」</td></tr>'}</tbody></table></div>`;
  } catch (e) {
    box.innerHTML = `<div class="muted">加载失败：${esc(e.message)}</div>`;
  }
}

function openRoomCredAdd() {
  const r = CUR_ROOM_DETAIL;
  if (!r || !r.device_id) return toast('该房间尚未绑定门锁', 'err');
  CUR_DEVICE = r.device_id;
  openCredModal(null, 'numpwd');
}

async function bindRoomDevice(rid) {
  const dev = ($('#bind-dev') || {}).value;
  if (!dev) return toast('请选择要绑定的设备', 'err');
  try {
    const r = CUR_ROOM_DETAIL;
    await api('/rooms/' + rid, {
      method: 'PUT',
      body: JSON.stringify({
        community_id: r.community_id, name: r.name, building: r.building, unit: r.unit,
        room_no: r.room_no, status: r.status, device_id: dev,
        tenant: r.tenant, tenant_phone: r.tenant_phone, note: r.note
      })
    });
    toast('已绑定', 'ok');
    await loadRooms();
    openRoomDetail(rid);
  } catch (e) { toast(e.message, 'err'); }
}

async function unbindRoomDevice(rid) {
  if (!confirm('确定解绑该房间的门锁设备？')) return;
  try {
    await api('/rooms/' + rid + '/unbind', { method: 'POST' });
    toast('已解绑', 'ok');
    await loadRooms();
    openRoomDetail(rid);
  } catch (e) { toast(e.message, 'err'); }
}

/* ---------- 房间远程开锁（下发 0x41，管理员账号 + 蓝牙密码） ---------- */
async function remoteUnlockRoom(rid) {
  const r = CUR_ROOM_DETAIL || {};
  if (!r.device_id) return toast('该房间尚未绑定门锁', 'err');
  const name = (r.community_name ? r.community_name + '-' : '') + (r.name || rid);
  if (!confirm(`确认远程开启「${name}」的门锁？`)) return;
  try {
    const res = await api('/rooms/' + rid + '/unlock', { method: 'POST' });
    toast(res.message || '开锁指令已下发', res.ok === false ? 'err' : 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

function gotoRoomRecords(deviceId) {
  closeModal('modal-room-detail');
  switchPage('records');
  $('#rec-dev').value = deviceId;
  recOffset = 0;
  loadRecords();
}

/* ================= 入住登记 ================= */
let CHECKIN_ROOMS = [];      // 当前区域/小区下的可入住房间缓存
const CI_NONE = '__none__';  // 楼栋/单元未填写的占位值

async function loadCheckin() {
  await Promise.all([loadAreas(), loadCommunities()]);
  fillAreaSelect($('#ci-area'), false);
  fillCommunitySelect($('#ci-community'), $('#ci-area').value, false);
  await loadCheckinRooms();
  loadCheckinRecords();
}

function onCheckinAreaChange() {
  fillCommunitySelect($('#ci-community'), $('#ci-area').value, false);
  const cs = $('#ci-community');
  if (!cs.value && cs.options.length > 1) cs.value = cs.options[1].value;  // 自动选中第一个小区
  loadCheckinRooms();
}

function onCheckinCommunityChange() {
  loadCheckinRooms();
}

/* 只取空置房间，按 新建房源的 楼栋→单元→室 层次级联选择 */
async function loadCheckinRooms() {
  const p = new URLSearchParams();
  if ($('#ci-area').value) p.set('area_id', $('#ci-area').value);
  if ($('#ci-community').value) p.set('community_id', $('#ci-community').value);
  try {
    // 一个房间可登记多人：除停用房外都允许办理入住
    CHECKIN_ROOMS = (await api('/rooms?' + p.toString())).filter(r => r.status !== 'disabled');
  } catch (e) { CHECKIN_ROOMS = []; }
  fillCheckinBuilding();
}

const ciKey = v => (v == null || String(v).trim() === '') ? CI_NONE : String(v).trim();

/* 未填楼栋/单元排最后，其余按自然数字顺序 */
function ciSort(arr) {
  return arr.sort((a, b) => (a === CI_NONE ? 1 : b === CI_NONE ? -1 : a.localeCompare(b, 'zh', { numeric: true })));
}

function fillCheckinBuilding() {
  const sel = $('#ci-building');
  const bld = ciSort([...new Set(CHECKIN_ROOMS.map(r => ciKey(r.building)))]);
  sel.innerHTML = bld.length
    ? bld.map(b => `<option value="${esc(b)}">${b === CI_NONE ? '未填楼栋' : esc(b) + '幢'}</option>`).join('')
    : '<option value="">（无可入住房间，请先在房源管理中添加）</option>';
  fillCheckinUnit();
}

function onCheckinBuildingChange() { fillCheckinUnit(); }

function fillCheckinUnit() {
  const sel = $('#ci-unit');
  const b = $('#ci-building').value;
  const rooms = CHECKIN_ROOMS.filter(r => ciKey(r.building) === b);
  const units = ciSort([...new Set(rooms.map(r => ciKey(r.unit)))]);
  sel.innerHTML = units.length
    ? units.map(u => `<option value="${esc(u)}">${u === CI_NONE ? '未填单元' : esc(u) + '单元'}</option>`).join('')
    : '<option value="">—</option>';
  fillCheckinRoomOptions();
}

function onCheckinUnitChange() { fillCheckinRoomOptions(); }

function fillCheckinRoomOptions() {
  const sel = $('#ci-room');
  const b = $('#ci-building').value, u = $('#ci-unit').value;
  const rooms = CHECKIN_ROOMS.filter(r => ciKey(r.building) === b && ciKey(r.unit) === u)
    .sort((a, b2) => String(a.name).localeCompare(String(b2.name), 'zh', { numeric: true }));
  sel.innerHTML = rooms.length
    ? rooms.map(r => `<option value="${r.id}">${esc(r.name)}${r.status === 'occupied' ? '（在住，可继续添加住户）' : ''}${r.device_id ? '（有门锁）' : ''}</option>`).join('')
    : '<option value="">（该单元下无可入住房间）</option>';
}

async function doCheckin() {
  const room = $('#ci-room').value;
  const name = $('#ci-name').value.trim();
  const phone = $('#ci-phone').value.trim();
  const idc = $('#ci-idcard').value.trim().toUpperCase();
  const vfEl = $('#ci-valid-from'), vuEl = $('#ci-valid-until');
  const vf = vfEl && vfEl.value ? Math.floor(new Date(vfEl.value).getTime() / 1000) : null;
  const vu = vuEl && vuEl.value ? Math.floor(new Date(vuEl.value).getTime() / 1000) : null;
  if (!room) return toast('请选择入住房间', 'err');
  if (!name) return toast('请填写用户姓名', 'err');
  if (!/^1\d{10}$/.test(phone)) return toast('手机号应为 1 开头的 11 位数字', 'err');
  if (!/^\d{17}[\dX]$/.test(idc)) return toast('身份证号应为 18 位（末位可为 X）', 'err');
  if (vf && vu && vu <= vf) return toast('时效结束时间应晚于开始时间', 'err');
  try {
    await api('/checkins', { method: 'POST', body: JSON.stringify({
      room_id: parseInt(room, 10), tenant_name: name, tenant_phone: phone, id_card: idc,
      valid_from: vf, valid_until: vu,
    }) });
    toast('入住登记成功', 'ok');
    resetCheckinForm();
    loadCheckinRooms();
    loadCheckinRecords();
  } catch (e) { toast(e.message, 'err'); }
}

function resetCheckinForm() {
  ['ci-name', 'ci-phone', 'ci-idcard', 'ci-valid-from', 'ci-valid-until'].forEach(id => {
    const el = $('#' + id); if (el) el.value = '';
  });
  $('#ci-area').value = '';
  fillCommunitySelect($('#ci-community'), '', false);
  loadCheckinRooms();
}

async function loadCheckinRecords() {
  try {
    const list = await api('/checkins');
    $('#checkins-tbl tbody').innerHTML = list.map((k, i) => `<tr>
      <td class="muted">${i + 1}</td>
      <td>${esc(k.area_name || '-')} / ${esc(k.community_name || '-')} / ${esc(k.room_name || '-')}</td>
      <td>${esc(k.tenant_name)}</td>
      <td class="mono">${esc(k.tenant_phone || '-')}</td>
      <td class="mono">${esc(k.id_card || '-')}</td>
      <td>${fmtTime(k.checkin_at)}</td>
      <td>${(k.valid_from ? fmtTime(k.valid_from) : '立即')} ~ ${(k.valid_until ? fmtTime(k.valid_until) : '长期')}</td>
      <td>${k.checkout_at ? '<span class="badge gray">已退房</span>' : '<span class="badge ok">在住</span>'}</td>
      <td>${k.checkout_at ? '-' :
        `<button class="btn btn-sm btn-danger" onclick="doCheckout(${k.id})">退房</button>`}</td>
    </tr>`).join('') || '<tr><td colspan="9" class="empty">暂无入住记录</td></tr>';
  } catch (e) { /* 静默 */ }
}

async function doCheckout(cid) {
  if (!confirm('确定办理退房？\n将删除该住户名下全部电子钥匙并向设备下发删除指令，入住记录同时清空。')) return;
  try {
    const r = await api('/checkins/' + cid + '/checkout', { method: 'POST' });
    toast(r && r.creds_deleted ? `已退房，删除电子钥匙 ${r.creds_deleted} 条` : '已退房', 'ok');
    loadCheckinRooms();
    loadCheckinRecords();
  } catch (e) { toast(e.message, 'err'); }
}

const CRED_KINDS = { numpwd: '密码', nfc: '磁卡', idcard: '身份证', fingerprint: '指纹', face: '人脸' };
const CRED_HINT = {
  numpwd: '6 位数字',
  nfc: '卡号 HEX（4 字节 UID，最多 16 个 hex 字符）或 ASCII（≤8 字符）',
  idcard: '身份证 UID（8 字节 HEX）：点下方「读卡」用读卡器读取，也可粘贴 16 个 hex 字符',
  fingerprint: '指纹特征值 HEX（≤512 字节）：点下方「开始采集」用采集器录入。'
    + '保存的是门锁 0x53 回执的 10 字节密码，后续修改/删除都用它',
  face: '可上传照片自动提取，也可直接粘贴 HEX（参考帧 1028 字节）。'
    + '特征值只用于下发，保存的是门锁 0x58 回执的 10 字节人脸编号'
};

/* 电子钥匙「用户」下拉：管理员 + 当前在住住户（来自入住登记） */
let CRED_RESIDENTS = [];

async function loadCredResidents(deviceId) {
  try {
    CRED_RESIDENTS = await api('/residents' + (deviceId ? '?device_id=' + encodeURIComponent(deviceId) : ''));
  } catch (e) { CRED_RESIDENTS = []; }
}

function fillResidentOptions(c) {
  const sel = $('#cred-resident');
  if (!sel) return;
  const opts = ['<option value="admin">管理员</option>'];
  CRED_RESIDENTS.forEach(r => {
    opts.push(`<option value="c${r.checkin_id}">${esc(r.name)}</option>`);
  });
  sel.innerHTML = opts.join('');
  let cur = 'admin';
  if (c) {
    if (c.checkin_id && CRED_RESIDENTS.some(r => r.checkin_id === c.checkin_id)) cur = 'c' + c.checkin_id;
    else if (c.resident_name && c.resident_name !== '管理员') {
      // 原住户已退房或不在当前在住名单：保留原登记，避免打开就改成管理员
      sel.insertAdjacentHTML('beforeend',
        `<option value="keep">${esc(c.resident_name)}（原登记）</option>`);
      cur = 'keep';
    }
  }
  sel.value = cur;
  updateResidentHint();
}

function updateResidentHint() {
  const sel = $('#cred-resident');
  const hint = $('#cred-resident-hint');
  if (!sel || !hint) return;
  const v = sel.value;
  let text = '';
  let r = null;
  if (v === 'keep') text = '保留原住户登记不变';
  else if (v === 'admin') text = '管理员钥匙，不占用入住住户';
  else if (v) {
    r = CRED_RESIDENTS.find(x => 'c' + x.checkin_id === v) || null;
    if (r) {
      const eff = `${r.valid_from ? fmtTime(r.valid_from) : '立即'} ~ ${r.valid_until ? fmtTime(r.valid_until) : '长期'}`;
      text = `入住登记住户：${r.name}（时效 ${eff}）`;
    }
  }
  hint.textContent = text;
  hint.hidden = !text;
  // 新增钥匙时按住户时效预填有效期（已手填则不覆盖）
  if (r && !EDIT_CRED_ID) {
    const t1 = $('#cred-t1'), t2 = $('#cred-t2');
    if (t1 && !t1.value) t1.value = r.valid_from ? tsToLocal(r.valid_from) : '';
    if (t2 && !t2.value) t2.value = r.valid_until ? tsToLocal(r.valid_until) : '';
  }
}

// 住户选择 → 提交给后端的字段（keep 表示不改动原值）
function credResidentBody() {
  const v = ($('#cred-resident') || {}).value;
  if (!v || v === 'keep') return {};
  if (v === 'admin') return { resident_name: '管理员', resident_phone: null, checkin_id: null };
  const r = CRED_RESIDENTS.find(x => 'c' + x.checkin_id === v);
  if (!r) return {};
  return { resident_name: r.name, resident_phone: r.phone || null, checkin_id: r.checkin_id };
}

async function showDevice(id) {
  try {
    const d = await api('/devices/' + id);
    const dev = d.device;
    $('#device-detail').innerHTML = `
      <div class="kv">
        <b>设备ID</b><span class="mono">${esc(dev.device_id)}</span>
        <b>名称</b><span>${esc(dev.name || '-')}</span>
        <b>状态</b><span>${statusBadge(dev)}</span>
        <b>电量</b><span>${batteryBar(dev.battery)}</span>
        <b>信号</b><span>${signalBars(dev.signal)}</span>
        <b>工作模式</b><span>${dev.mode == 1 ? '蓝牙+NB' : dev.mode == 2 ? '纯蓝牙' : (dev.mode ?? '-')}</span>
        <b>固件版本</b><span>${esc(dev.fw_name || '-')} ${dev.fw_ver ? '(' + esc(fmtFwVer(dev.fw_ver)) + ')' : ''}</span>
        <b>设备型号</b><span>${esc(dev.model || '-')}</span>
        <b>门锁类型</b><span>${lockTypeBadge(dev.lock_type)}</span>
        ${dev.lock_type === 'lora' ? `<b>DevEUI</b><span class="mono">${esc(dev.dev_eui || '-')}</span>` : ''}
        ${dev.imei ? `<b>IMEI</b><span class="mono">${esc(dev.imei)}</span>` : ''}
        <b>客户ID</b><span class="mono">${esc(dev.customer_id || '-')}</span>
        <b>SIM/ICCID</b><span class="mono">${esc(dev.iccid || dev.sim || '-')}</span>
        <b>蓝牙密码</b><span class="mono">${esc(dev.bt_pwd || '-')}</span>
        <b>入库时间</b><span>${dev.stocked_at ? fmtTime(dev.stocked_at) : '<span class="muted">未入库</span>'}</span>
        <b>首次接入</b><span>${fmtTime(dev.first_seen)}</span>
        <b>最后在线</b><span>${fmtTime(dev.last_seen)}</span>
      </div>
      <div class="tabs"><a class="active" onclick="devTab(this,'unlocks')">开门记录</a><a onclick="devTab(this,'alarms')">报警记录</a></div>
      <div id="tab-unlocks">
        <table class="tbl"><thead><tr><th>开锁时间</th><th>住户</th><th>方式</th><th>电量</th></tr></thead><tbody>
        ${d.unlocks.map(r => `<tr><td>${fmtTime(r.open_time)}</td><td>${esc(r.resident_name || r.phone || '-')}</td>
          <td><span class="badge blue">${esc(CMD_META.unlock_methods[r.method] || r.method)}</span></td><td>${r.battery ?? '-'}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">暂无开门记录</td></tr>'}
        </tbody></table>
      </div>
      <div id="tab-alarms" hidden>
        <table class="tbl"><thead><tr><th>时间</th><th>报警</th></tr></thead><tbody>
        ${d.alarms.map(r => `<tr><td>${fmtTime(r.event_time)}</td><td><span class="badge err">${esc(r.message)}</span></td></tr>`).join('') || '<tr><td colspan="2" class="empty">暂无报警</td></tr>'}
        </tbody></table>
      </div>`;
    openModal('modal-device');
  } catch (e) { toast(e.message, 'err'); }
}
let CMD_META = { unlock_methods: {}, alarm_codes: {}, cmd_names: {} };
function devTab(el, which) {
  el.parentElement.querySelectorAll('a').forEach(a => a.classList.remove('active'));
  el.classList.add('active');
  $('#tab-unlocks').hidden = which !== 'unlocks';
  $('#tab-alarms').hidden = which !== 'alarms';
}

/* ---------- 钥匙管理（设备列表 → 钥匙管理） ---------- */
async function openCredManager(id) {
  try {
    const d = await api('/devices/' + id);
    const dev = d.device || {};
    CUR_DEVICE = id;
    CUR_CREDS = d.creds || [];
    $('#creds-dev-title').innerHTML = `电子钥匙管理
      <span class="muted" style="font-weight:400;margin-left:8px">
        ${esc(dev.name || '未命名')} · <span class="mono">${esc(id)}</span>
      </span>`;
    renderCreds();
    openModal('modal-creds');
    // 还有没落地的任务（已下发/排队中）就持续刷新状态
    if (CUR_CREDS.some(c => CRED_PENDING_ST.indexOf(c.t_status || c.status) >= 0)) credPollStart(20000);
  } catch (e) { toast(e.message, 'err'); }
}

/* ---------- 电子钥匙：全部类型同表展示（与房间详情钥匙管理页签同一版式） ---------- */
let CRED_LAST_KIND = null;      // 上一次渲染的钥匙类型（用于切换类型时清空输入框）

function credSecretText(c) {
  const s = (c.secret || '').replace(/\s/g, '');
  if (c.kind === 'numpwd') return s;
  if (c.kind === 'nfc' || c.kind === 'idcard') return s.length > 24 ? s.slice(0, 24) + '…' : s;
  if (c.kind === 'fingerprint' || c.kind === 'face') {
    if (!s) return '待设备回执';
    const t = s.toUpperCase();
    let h = t;
    while (h.length > 2 && h.endsWith('FF')) h = h.slice(0, -2);
    const n = Math.ceil(t.length / 2);
    return `${h}（${n} 字节密码）`;
  }
  const bytes = Math.floor(s.length / 2);
  return `${s.slice(0, 16)}…（${bytes} 字节）`;
}

/* 内容列 HTML：指纹/人脸的密码由设备回执（0x53/0x58）写入，未回执时给出提示 */
function credSecretHtml(c) {
  const s = (c.secret || '').replace(/\s/g, '');
  if ((c.kind === 'fingerprint' || c.kind === 'face') && !s) {
    return '<span class="muted">待设备回执</span>';
  }
  return esc(credSecretText(c));
}
// 钥匙下发状态：优先用最近一次任务状态
function credBadge(c) {
  const st = c.t_status || c.status;
  const m = { ok: ['ok', '成功'], sent: ['blue', '已下发'], queued: ['blue', '排队中'],
              pending: ['gray', '待补发'], fail: ['err', '失败'], timeout: ['warn', '超时'] };
  const [cls, text] = m[st] || ['gray', st || '-'];
  return `<span class="badge ${cls}">${text}</span>`;
}

// 房间详情「钥匙管理」页签与设备弹窗共用同一份数据，操作后同步刷新
function refreshRoomCreds() {
  const m = $('#modal-room-detail');
  if (!m || m.hidden) return;
  if (ROOM_DETAIL_TAB === 'creds') loadRoomCreds();
}

function switchCredTab(k) {
  // 已合并为单表展示，保留空实现以兼容可能残留的旧调用
}

function renderCreds() {
  const body = $('#creds-body');
  if (!body) return;
  /* 版式与「房间详情 → 钥匙管理」保持一致（图1）：
     单张表列出全部类型，类型单独成列；有效期合并成「起始 ~ 结束」；
     顶部为浅灰信息条 + 右侧蓝色添加按钮，不用边框卡片、不用下划线页签。 */
  const rows = CUR_CREDS.slice().sort((a, b) =>
    a.kind === b.kind ? b.id - a.id : String(a.kind).localeCompare(String(b.kind)));
  const tr = rows.map(c => `<tr>
      <td>${c.resident_name ? `<span class="badge violet">${esc(c.resident_name)}</span>`
            : '<span class="muted">未指定</span>'}</td>
      <td>${esc(CRED_KINDS[c.kind] || c.kind)}</td>
      <td class="mono cred-secret" data-cid="${c.id}" data-secret="${esc(c.secret || '')}">${credSecretHtml(c)}${c.name && c.kind === 'face' ? ' <span class="muted">姓名:' + esc(c.name) + '</span>' : ''}</td>
      <td>${credValidText(c)}</td>
      <td>${c.count == null ? '不限(FF)' : c.count}</td>
      <td class="cred-st" data-cid="${c.id}" data-st="${esc(c.t_status || c.status || '')}">${credBadge(c)}</td>
      <td>
        <button class="btn btn-sm" onclick="openCredModal(${c.id})">修改</button>
        <button class="btn btn-sm btn-danger" onclick="delCred(${c.id})">删除</button>
      </td></tr>`).join('');

  body.innerHTML = `
    <div class="cred-panel-h" style="margin-bottom:10px">
      <span>电子钥匙<span class="muted"> · 共 ${rows.length} 条</span></span>
      <button class="btn btn-sm btn-primary" onclick="openCredModal(null)">+ 添加电子钥匙</button>
    </div>
    <div class="tbl-scroll"><table class="tbl"><thead><tr><th>用户</th><th>类型</th><th>内容</th><th>有效期</th><th>次数</th><th>状态</th><th>操作</th></tr></thead>
    <tbody>${tr || '<tr><td colspan="7" class="empty">暂无电子钥匙，点击右上角「+ 添加电子钥匙」</td></tr>'}</tbody></table></div>`;
}

/* 有效期列：与房间详情钥匙页签同一种写法，未设置时间显示「永久」 */
function credValidText(c) {
  return `${c.t_start ? fmtTime(c.t_start) : '永久'} ~ ${c.t_end ? fmtTime(c.t_end) : '永久'}`;
}

/* ---------- 钥匙下发状态轮询 ----------
   下发后要等设备回 0x37，任务才由「已下发」变「成功」；弹窗开着时轮询刷新，不必重开界面 */
let CRED_POLL = null, CRED_POLL_DEADLINE = 0;
const CRED_PENDING_ST = ['sent', 'queued', 'pending'];

function credPollStart(ms) {
  CRED_POLL_DEADLINE = Math.max(CRED_POLL_DEADLINE, Date.now() + (ms || 20000));
  if (!CRED_POLL) CRED_POLL = setInterval(credPollTick, 1500);
}

function credPollStop() {
  if (CRED_POLL) { clearInterval(CRED_POLL); CRED_POLL = null; }
  CRED_POLL_DEADLINE = 0;
}

/* 只改状态列，避免整表重绘闪烁；状态翻成成功/失败时给个提示
   钥匙弹窗（#creds-body）与房间详情钥匙页签（#room-creds-box）共用同一份数据 */
function patchCredStatus() {
  const boxes = [$('#creds-body'), $('#room-creds-box')].filter(Boolean);
  if (!boxes.length) return;
  let ok = 0, fail = 0;
  CUR_CREDS.forEach(c => {
    const st = String(c.t_status || c.status || '');
    let changed = false;
    boxes.forEach(box => {
      // 指纹/人脸：设备回执后密码内容才落库，内容列也要跟着更新
      const tdc = box.querySelector('.cred-secret[data-cid="' + c.id + '"]');
      if (tdc) {
        const sk = String(c.secret || '');
        if ((tdc.getAttribute('data-secret') || '') !== sk) {
          tdc.innerHTML = credSecretHtml(c) +
            (c.name && c.kind === 'face' ? ' <span class="muted">姓名:' + esc(c.name) + '</span>' : '');
          tdc.setAttribute('data-secret', sk);
        }
      }
      const td = box.querySelector('.cred-st[data-cid="' + c.id + '"]');
      if (!td) return;
      if ((td.getAttribute('data-st') || '') === st) return;
      td.innerHTML = credBadge(c);
      td.setAttribute('data-st', st);
      changed = true;
    });
    if (!changed) return;
    if (st === 'ok') ok++;
    else if (st === 'fail') fail++;
  });
  if (ok) toast('电子钥匙已下发成功', 'ok');
  if (fail) toast('电子钥匙下发失败，可删除后重新添加', 'err');
}

async function credPollTick() {
  const m = $('#modal-creds');
  if (!m || m.hidden || !CUR_DEVICE) { credPollStop(); return; }
  if (Date.now() > CRED_POLL_DEADLINE) { credPollStop(); return; }
  try {
    const d = await api('/devices/' + CUR_DEVICE);
    CUR_CREDS = d.creds || [];
    patchCredStatus();
  } catch (e) { credPollStop(); return; }
  if (!CUR_CREDS.some(c => CRED_PENDING_ST.indexOf(c.t_status || c.status) >= 0)) credPollStop();
}

/* 实时通道推来的任务回执：按 task_id 直接改对应钥匙的状态，秒级更新 */
function credTaskEvent(evt) {
  if (!evt || !evt.task_id) return;
  const mgr = $('#modal-creds'), room = $('#modal-room-detail');
  const onCredView = (mgr && !mgr.hidden) || (room && !room.hidden);
  if (!onCredView) return;
  const c = CUR_CREDS.find(x => x.task_id != null && String(x.task_id) === String(evt.task_id));
  if (c) {
    c.t_status = evt.status;
    patchCredStatus();
    // 指纹/人脸：设备回执的同时带回 10 字节密码，重新拉一次把「内容」补上
    if (evt.status === 'ok' && (c.kind === 'fingerprint' || c.kind === 'face')) {
      credPollStart(8000);
      credPollTick();
    }
  } else if (CUR_CREDS.some(x => CRED_PENDING_ST.indexOf(x.t_status || x.status) >= 0)) {
    credPollStart(6000);   // 回执先于钥匙记录落库时，用轮询兜底
  }
}

function onCredKindChange() {
  const k = $('#cred-kind').value;
  const locked = !!EDIT_CRED_ID;
  const sec0 = $('#cred-secret');
  // 新增时切换类型 → 先清空内容，避免上一类型的值残留成"默认数据"
  if (!locked && CRED_LAST_KIND && CRED_LAST_KIND !== k && sec0) sec0.value = '';
  CRED_LAST_KIND = k;
  const label = { numpwd: '密码内容（6 位数字）', nfc: '磁卡卡号', idcard: '身份证卡号（8 字节 UID）',
                  fingerprint: '指纹特征值', face: '人脸特征值' }[k];
  $('#cred-secret-label').textContent = label;
  $('#cred-hint').textContent = CRED_HINT[k] || '';
  $('#cred-name-wrap').hidden = k !== 'face';
  // 人脸：新增时提供「上传照片自动提取特征值」，修改时沿用原特征值不再上传
  $('#cred-face-wrap').hidden = !(k === 'face' && !locked);
  // 指纹：新增时可用采集器录入特征值；修改时沿用原值
  const fpWrap = $('#cred-fp-wrap');
  if (fpWrap) fpWrap.hidden = !(k === 'fingerprint' && !locked);
  if (!(k === 'fingerprint' && !locked)) fpShutdown();
  // 磁卡/身份证：新增时可用读卡器读卡号
  const rdWrap = $('#cred-rd-wrap');
  const useRd = (k === 'nfc' || k === 'idcard') && !locked;
  if (rdWrap) rdWrap.hidden = !useRd;
  if (!useRd) rdShutdown();
  else { rdSetState('读卡器未连接'); rdTip((k === 'idcard'
    ? '点「读卡」后把身份证放在读卡器感应区，读取 8 字节卡号并自动填入。'
    : '点「读卡」后把磁卡放在读卡器感应区，读取 4 字节卡号并自动填入。')
    + (IS_LOCAL_PAGE ? '' : '（本机需运行「采集代理」，读卡器插在操作员电脑上）')); }
  const inp = $('#cred-secret');
  inp.rows = k === 'face' ? 4 : 1;
  inp.placeholder = '';   // 不显示示例值，避免被误认为默认数据（填什么见下方提示）
  inp.maxLength = k === 'numpwd' ? 6 : 4096;
  inp.readOnly = false;
  if (locked) { inp.readOnly = true; }   // 修改时不改凭证内容
  if (k === 'face' && !locked) checkFaceService();
}

/* ---------- 人脸照片 → 特征值 ---------- */
let FACE_IMAGE = null;       // 压缩后的 data URL

function pickFaceFile() { $('#face-file').click(); }

function onFaceFile(input) {
  const f = input.files && input.files[0];
  if (!f) return;
  if (!/^image\//.test(f.type)) return toast('请选择图片文件', 'err');
  const img = new Image();
  const reader = new FileReader();
  reader.onload = () => {
    img.onload = () => {
      // 等比缩放到最长边 1024，转 JPEG，减小请求体
      const max = 1024;
      let { width: w, height: h } = img;
      if (Math.max(w, h) > max) {
        const r = max / Math.max(w, h);
        w = Math.round(w * r); h = Math.round(h * r);
      }
      const cv = document.createElement('canvas');
      cv.width = w; cv.height = h;
      cv.getContext('2d').drawImage(img, 0, 0, w, h);
      FACE_IMAGE = cv.toDataURL('image/jpeg', 0.92);
      $('#face-thumb').innerHTML = `<img src="${FACE_IMAGE}" alt="人脸照片">`;
      $('#face-extract').disabled = false;
      $('#face-status').textContent = `已选择照片（${w}×${h}，${Math.round(FACE_IMAGE.length / 1365)}KB），点击「提取特征值」`;
      // 算法服务在线时选完照片直接提取，省一次点击
      if ($('#face-svc-dot').classList.contains('on')) extractFaceFeature();
    };
    img.onerror = () => toast('图片解析失败，请换一张', 'err');
    img.src = reader.result;
  };
  reader.onerror = () => toast('读取文件失败', 'err');
  reader.readAsDataURL(f);
}

async function extractFaceFeature() {
  if (!FACE_IMAGE) return toast('请先选择照片', 'err');
  const btn = $('#face-extract');
  btn.disabled = true;
  const old = btn.textContent;
  btn.textContent = '提取中…';
  $('#face-status').textContent = '正在调用算法服务提取特征值…';
  try {
    const r = await api('/face/feature', { method: 'POST', body: JSON.stringify({ image: FACE_IMAGE }) });
    $('#cred-secret').value = r.hex;
    const warn = r.bytes !== 1028 ? `（注意：参考帧为 1028 字节，当前 ${r.bytes} 字节）` : '';
    $('#face-status').innerHTML = `<span style="color:var(--ok)">✓ 已提取 ${r.bytes} 字节特征值</span>，CRC ${r.crc}${warn}`;
    toast('已获取特征值，可保存下发', 'ok');
  } catch (e) {
    $('#face-status').innerHTML = `<span style="color:var(--err)">提取失败：${esc(e.message)}</span>`;
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = old;
  }
}

async function checkFaceService() {
  try {
    const st = await api('/face/status');
    const dot = $('#face-svc-dot');
    $('#face-svc-url').value = st.url || '';
    dot.classList.toggle('on', !!st.ok);
    dot.title = st.ok ? ('算法服务正常 ' + (st.version || '')) : st.detail;
    if (!st.ok) $('#face-status').innerHTML =
      `<span style="color:var(--warn)">算法服务未连接（${esc(st.url)}），可直接粘贴特征值</span>`;
  } catch (e) { /* 静默 */ }
}

async function saveFaceService() {
  const url = $('#face-svc-url').value.trim();
  try {
    const st = await api('/face/config', { method: 'POST', body: JSON.stringify({ url }) });
    toast(st.ok ? '已保存，算法服务连接正常' : ('已保存，但连接失败：' + st.detail), st.ok ? 'ok' : 'err');
    checkFaceService();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---------- 读卡器（MR210 Websocket SDK，本机 WebSocket 8001） ---------- */
/* MR210Service.exe 提供服务 ws://localhost:8001/finger：
   发送 "命令字|port|content"，回 {"result":0,"data":...}
   · ICCard         读卡 UID（A 卡返回 "UID+ATQA(2B)+SAK(1B)"，如 M1 卡 7 字节；B 卡身份证返回 8 字节）
   · CmdReadIDMsg   读身份证芯片序号（8 字节，作身份证兜底）
   result：0 成功，-1 无设备，-3 超时（等待放卡），-5 设备繁忙，其余见 RD_ERR */
/* 采集走哪条通道
   · 本机页面（127.0.0.1 / localhost，即采集客户端代理过来的页面）→ 直连本机插件
   · 公网页面（IP 或域名，http/https）→ 走平台 /api/collect/* 中转：
     页面只连平台，由操作员电脑上的「采集代理」把帧转给 ws://localhost:8001，
     这样不受 Chrome 私有网络访问（PNA）与 https 混合内容限制。
   · window.RD_WS_URL / window.FP_WS_URL 仍可强制覆盖。 */
const IS_LOCAL_PAGE = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(location.hostname);
function collectWsUrl(ch, localUrl) {
  if (IS_LOCAL_PAGE) return localUrl;
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  return `${proto}://${location.host}/api/collect/${ch}?token=${encodeURIComponent(TOKEN || '')}`;
}
const rdWsUrl = () => (typeof window !== 'undefined' && window.RD_WS_URL)
  || collectWsUrl('rd', 'ws://localhost:8001/finger');
const fpWsUrl = () => (typeof window !== 'undefined' && window.FP_WS_URL)
  || collectWsUrl('fp', 'ws://localhost:9618');
/* 公网页面先用一次轻量请求确认采集代理在线，避免把「代理没开」误报成「读卡器没插」 */
async function collectAgentReady(ch) {
  if (IS_LOCAL_PAGE) return true;
  try {
    const st = await api('/collect/status');
    return !!(st && st.agents && st.agents[ch]);
  } catch (e) { return false; }
}
const COLLECT_AGENT_HINT = '采集代理未连接：请在本机双击「启动采集代理.bat」并保持黑窗口不要关闭';
const RD_ERR = {
  '1': '未感应到卡片（请把卡贴紧读卡器感应区再试）',
  '-1': '未检测到读卡器（请检查 USB 连接与 MR210 服务）', '-2': '当前序号下无设备',
  '-3': '等待放卡超时，请把卡放在感应区再试', '-4': '已取消', '-5': '设备繁忙',
  '-10': '设备句柄非法', '-11': '数据校验错误', '-14': '参数为空', '-18': '不支持的指令',
  '-100': '设备正忙（请关闭其他占用读卡器的程序）'
};
let RD = { ws: null, pending: null, running: false };

function rdErrText(code) { return RD_ERR[String(code)] || ('读卡失败（错误码 ' + code + '）'); }

function rdSetState(text, kind) {
  const el = $('#rd-state');
  if (!el) return;
  el.textContent = text;
  el.style.color = kind === 'ok' ? 'var(--ok)' : (kind === 'err' ? 'var(--err)' : '');
  const dot = $('#rd-dot');
  if (dot) dot.classList.toggle('on', kind === 'ok');
}

function rdTip(text) {
  const el = $('#rd-tip');
  if (el) el.textContent = text;
}

async function rdConnect() {
  if (RD.ws && RD.ws.readyState === 1) return RD.ws;
  if (!(await collectAgentReady('rd'))) throw new Error(COLLECT_AGENT_HINT);
  return new Promise((resolve, reject) => {
    let ws;
    try { ws = new WebSocket(rdWsUrl()); }
    catch (e) { return reject(new Error('无法连接读卡器服务，请确认 MR210Service 已启动')); }
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { ws.close(); } catch (e) {}
      reject(new Error(IS_LOCAL_PAGE
        ? '连接读卡器超时，请确认 MR210 服务已启动（端口 8001）'
        : '采集通道连接超时，请确认本机「采集代理」窗口仍在运行'));
    }, 3000);
    ws.onopen = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      RD.ws = ws;
      resolve(ws);
    };
    ws.onerror = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(IS_LOCAL_PAGE
        ? '连接读卡器失败，请确认 MR210 服务已启动（端口 8001）'
        : '采集通道连接失败，请确认本机「采集代理」窗口仍在运行'));
    };

    ws.onmessage = ev => {
      let obj;
      try { obj = JSON.parse(ev.data); } catch (e) { return; }
      const p = RD.pending;
      if (p) { RD.pending = null; p.resolve(obj); }
    };
    ws.onclose = () => {
      if (RD.ws === ws) RD.ws = null;
      const p = RD.pending;
      if (p) { RD.pending = null; p.reject(new Error('读卡器连接已断开')); }
    };
  });
}

/* 发一条 "命令字|0|" 并等应答；读卡可能要等用户放卡，超时给足 */
function rdCall(cmd, timeoutMs) {
  return new Promise(async (resolve, reject) => {
    let ws;
    try { ws = await rdConnect(); } catch (e) { return reject(e); }
    if (ws.readyState !== 1) return reject(new Error('读卡器未连接'));
    const t = setTimeout(() => {
      if (RD.pending) RD.pending = null;
      reject(new Error('读卡器无响应（' + cmd + '）'));
    }, timeoutMs || 12000);
    RD.pending = {
      cmd,
      resolve: o => { clearTimeout(t); resolve(o); },
      reject: e => { clearTimeout(t); reject(e); }
    };
    ws.send(cmd + '|0|');
  });
}

/* 读卡器返回的原始字节 → 大写 HEX（兼容 "12 34 56 78" / "0x1234..." / 对象字段） */
function rdCardHex(data) {
  let s;
  if (data == null) return '';
  if (typeof data === 'object') {
    s = data.UID || data.Uid || data.uid || data.CardNo || data.ChipNo
      || data.ChipSerial || data.Serial || data.ID || '';
  } else {
    s = String(data);
  }
  s = String(s).replace(/0x/gi, '').replace(/[\s:,;\-]/g, '');
  if (!s || s.length % 2 !== 0 || !/^[0-9A-Fa-f]+$/.test(s)) return '';
  return s.toUpperCase();
}

/* ICCard 返回的不只是 UID：Type A 卡会在 UID 后面拼上 ATQA(2B) + SAK(1B)，
   例如 M1 卡 UID=E0847D4E 时实测返回 "E0 84 7D 4E 04 00 28"（7 字节）。
   ISO14443A 的 UID 只有 4 / 7 / 10 字节三种，据此把尾部 3 字节剥掉：
     7 → 4、10 → 7、13 → 10 字节 UID；
   身份证是 Type B，无 ATQA/SAK，返回 8 字节（个别固件带参则 11 → 8）。
   返回 { uid, kind, raw, note }，认不出返回 null。 */
function rdParseCard(data) {
  const raw = rdCardHex(data);
  if (!raw) return null;
  const n = raw.length / 2;
  const u = b => raw.slice(0, b * 2);
  if (n === 4) return { uid: raw, kind: 'nfc', raw, note: 'A 卡 4 字节' };
  if (n === 7) return { uid: u(4), kind: 'nfc', raw, note: 'A 卡 4 字节（已去掉 ATQA/SAK 3 字节）' };
  if (n === 10) return { uid: u(7), kind: 'nfc', raw, note: 'A 卡 7 字节 UID（已去掉 3 字节）' };
  if (n === 13) return { uid: u(10), kind: 'nfc', raw, note: 'A 卡 10 字节 UID（已去掉 3 字节）' };
  if (n === 8) return { uid: raw, kind: 'idcard', raw, note: 'B 卡 8 字节' };
  if (n === 11) return { uid: u(8), kind: 'idcard', raw, note: 'B 卡 8 字节（已去掉 3 字节）' };
  return null;
}

async function rdRead() {
  if (RD.running) return;
  const kind = $('#cred-kind').value;
  if (kind !== 'nfc' && kind !== 'idcard') return toast('只有磁卡/身份证需要用读卡器', 'err');
  RD.running = true;
  const btn = $('#rd-start'), cancel = $('#rd-cancel'), sec = $('#cred-secret');
  if (btn) { btn.disabled = true; btn.textContent = '读卡中…'; }
  if (cancel) cancel.hidden = false;
  try {
    rdSetState('正在连接读卡器…');
    await rdConnect();
    rdSetState('读卡器已连接', 'ok');
    const isId = kind === 'idcard';
    rdTip(isId ? '请把身份证贴在读卡器感应区，保持不动…' : '请把磁卡放在读卡器感应区，保持不动…');
    /* 两种卡都用 ICCard 取卡 UID：A 卡（磁卡）返回 UID+ATQA+SAK，B 卡（身份证）返回 8 字节 */
    let raw = await rdCall('ICCard', 12000);
    let card = String(raw.result) === '0' ? rdParseCard(raw.data) : null;
    if (!card && isId) {
      // 身份证兜底：读芯片序号（8 字节）
      const r2 = await rdCall('CmdReadIDMsg', 12000);
      const h2 = String(r2.result) === '0' ? rdCardHex(r2.data) : '';
      if (h2.length === 16) {
        card = { uid: h2, kind: 'idcard', raw: h2, note: '身份证芯片序号 8 字节' };
        raw = r2;
      }
    }
    if (!card) {
      if (String(raw.result) !== '0') throw new Error(rdErrText(raw.result));
      const bad = rdCardHex(raw.data) || String(raw.data == null ? '' : raw.data);
      throw new Error('读到原始数据「' + (bad || '空') + '」，不是可识别的磁卡或身份证，请贴近感应区再试');
    }
    const hex = card.uid;
    const n = hex.length / 2;
    const realKind = card.kind;
    if (realKind !== kind) {
      if (EDIT_CRED_ID) {
        toast(`这张卡是${realKind === 'idcard' ? '身份证（8 字节）' : '磁卡（4 字节 UID）'}，与当前类型不一致`, 'err');
      } else {
        $('#cred-kind').value = realKind;      // 新增时按实际卡类型自动切换
        onCredKindChange();
        toast(`检测到${realKind === 'idcard' ? '身份证（8 字节）' : '磁卡（4 字节 UID）'}，已自动切换类型`, 'ok');
      }
    }
    if (sec) sec.value = hex;
    rdSetState(`读取成功（${n} 字节）`, 'ok');
    const rawNote = card.raw && card.raw !== hex ? `读卡器原始数据 ${card.raw} → ` : '';
    rdTip(`✓ ${rawNote}卡号 ${hex}（${card.note}）已填入上方输入框。`);
    toast(`读卡成功（${n} 字节卡号）`, 'ok');
  } catch (e) {
    rdSetState(e.message, 'err');
    rdTip(e.message);
  } finally {
    RD.running = false;
    if (btn) { btn.disabled = false; btn.textContent = '重新读卡'; }
    if (cancel) cancel.hidden = true;
  }
}

function rdCancel() {
  const p = RD.pending;
  RD.pending = null;
  const ws = RD.ws;
  RD.ws = null;
  if (p) p.reject(new Error('已取消读卡'));
  if (ws) { try { ws.close(); } catch (e) {} }
  RD.running = false;
  rdSetState('已取消读卡');
  const btn = $('#rd-start'), cancel = $('#rd-cancel');
  if (btn) { btn.disabled = false; btn.textContent = '读卡'; }
  if (cancel) cancel.hidden = true;
}

/* 关闭弹窗/切走类型：断开读卡器连接 */
function rdShutdown() {
  const ws = RD.ws;
  RD.ws = null;
  RD.pending = null;
  RD.running = false;
  if (ws) { try { ws.close(); } catch (e) {} }
  rdSetState('读卡器未连接');
  const dot = $('#rd-dot');
  if (dot) dot.classList.remove('on');
  const btn = $('#rd-start'), cancel = $('#rd-cancel');
  if (btn) { btn.disabled = false; btn.textContent = '读卡'; }
  if (cancel) cancel.hidden = true;
}

/* ---------- 指纹采集器（FMPlugin，本机 WebSocket 9618） ---------- */
/* 插件安装后由 FMWeb.exe 在 ws://localhost:9618 提供 JSON 服务：
   FM_Init → FM_DetectFinger(轮询) → FM_Extract(index 1~3) → FM_Enroll 得到模板(base64) */
const FP_ERR = {
  '-1': '参数错误', '-2': '内存不足', '-3': '功能未实现',
  '-4': '未检测到采集器（请检查 USB 连接与驱动）', '-5': '采集器未初始化',
  '-6': '未知错误', '-7': '提取特征失败（手指过干/过湿或按压不完整）', '-9': '其它错误'
};
let FP = { ws: null, pending: null, running: false, cancelled: false };

function fpErrText(code) { return FP_ERR[String(code)] || ('错误码 ' + code); }

function fpSetState(text, kind) {
  const el = $('#fp-state');
  if (!el) return;
  el.textContent = text;
  el.style.color = kind === 'ok' ? 'var(--ok)' : (kind === 'err' ? 'var(--err)' : '');
  const dot = $('#fp-dot');
  if (dot) dot.classList.toggle('on', kind === 'ok');
}

function fpProgress(done) {
  const box = $('#fp-progress'), bar = $('#fp-progress-fill');
  if (!box || !bar) return;
  box.hidden = false;
  bar.style.width = Math.round(done * 100 / 3) + '%';
}

const fpSleep = ms => new Promise(r => setTimeout(r, ms));

async function fpConnect() {
  if (FP.ws && FP.ws.readyState === 1) return FP.ws;
  if (!(await collectAgentReady('fp'))) throw new Error(COLLECT_AGENT_HINT);
  return new Promise((resolve, reject) => {
    let ws;
    try { ws = new WebSocket(fpWsUrl()); }
    catch (e) { return reject(new Error('无法连接指纹插件，请确认已安装 FMPlugin')); }
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { ws.close(); } catch (e) {}
      reject(new Error(IS_LOCAL_PAGE
        ? '连接指纹插件超时，请确认 FMPlugin 服务已启动（端口 9618）'
        : '采集通道连接超时，请确认本机「采集代理」窗口仍在运行'));
    }, 3000);
    ws.onopen = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      FP.ws = ws;
      resolve(ws);
    };
    ws.onerror = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(IS_LOCAL_PAGE
        ? '连接指纹插件失败，请确认 FMPlugin 服务已启动（端口 9618）'
        : '采集通道连接失败，请确认本机「采集代理」窗口仍在运行'));
    };
    ws.onmessage = ev => {
      let obj;
      try { obj = JSON.parse(ev.data); } catch (e) { return; }
      const p = FP.pending;
      if (p && (!obj.repcode || obj.repcode === p.code)) {
        FP.pending = null;
        p.resolve(obj);
      }
    };
    ws.onclose = () => {
      if (FP.ws === ws) FP.ws = null;
      const p = FP.pending;
      if (p) { FP.pending = null; p.reject(new Error('指纹插件连接已断开')); }
    };
  });
}

async function fpCall(code, extra, timeoutMs) {
  const ws = await fpConnect();
  if (ws.readyState !== 1) throw new Error('指纹插件未连接');
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => {
      if (FP.pending) FP.pending = null;
      reject(new Error('指纹插件无响应（' + code + '）'));
    }, timeoutMs || 6000);
    FP.pending = {
      code,
      resolve: o => { clearTimeout(t); resolve(o); },
      reject: e => { clearTimeout(t); reject(e); }
    };
    ws.send(JSON.stringify(Object.assign({ reqcode: code }, extra || {})));
  });
}

/* 等待手指按下（result=1），超时报错 */
async function fpWaitDown(timeoutMs) {
  const limit = Date.now() + (timeoutMs || 20000);
  while (Date.now() < limit) {
    if (FP.cancelled) throw new Error('已取消采集');
    const r = await fpCall('FM_DetectFinger', null, 4000);
    const v = String(r.result);
    if (v === '1') return;
    if (v !== '0') throw new Error(fpErrText(v));
    await fpSleep(220);
  }
  throw new Error('等待按压超时，请重新开始采集');
}

/* 等待手指抬起，避免一次按压被算成多次 */
async function fpWaitUp() {
  for (let i = 0; i < 40; i++) {
    if (FP.cancelled) throw new Error('已取消采集');
    const r = await fpCall('FM_DetectFinger', null, 4000);
    if (String(r.result) !== '1') return;
    await fpSleep(200);
  }
}

function fpB64ToHex(b64) {
  const bin = atob(String(b64).replace(/\s/g, ''));
  let out = '';
  for (let i = 0; i < bin.length; i++) {
    out += bin.charCodeAt(i).toString(16).padStart(2, '0');
  }
  return out.toUpperCase();
}

/* ---------- 采集弹窗（仿手机指纹录入） ----------
   注意：SDK 只返回特征值不返回指纹图片，这里的指纹图形是按采集进度逐条纹路"画"出来的。 */
const FP_RING_C = 2 * Math.PI * 54;

function fpUiSet(title, sub, kind) {
  const t = $('#fp-ui-hint'), s = $('#fp-ui-sub');
  if (t) {
    t.textContent = title;
    t.style.color = kind === 'err' ? 'var(--err)' : (kind === 'ok' ? 'var(--ok)' : '');
  }
  if (s) s.textContent = sub || '';
}

function fpUiStage(cls) {
  const st = $('#fp-stage');
  if (st) st.className = 'fp-stage' + (cls ? ' ' + cls : '');
}

/* 已完成 done 次；current = 正在进行第几次（0 表示没有进行中的） */
function fpUiProgress(done, current) {
  const p = Math.max(0, Math.min(3, done));
  const ring = $('#fp-ring-fg');
  if (ring) ring.style.strokeDashoffset = String(FP_RING_C * (1 - p / 3));
  const g = $('#fp-ridges');
  if (g && g.children) {
    const n = g.children.length;
    for (let i = 0; i < n; i++) {
      const q = Math.max(0, Math.min(1, (p / 3) * n - i));
      g.children[i].style.strokeDashoffset = String(1 - q);
    }
  }
  for (let i = 1; i <= 3; i++) {
    const d = $('#fp-step-' + i);
    if (!d) continue;
    d.className = 'fp-step' + (i <= p ? ' done' : (i === current ? ' on' : ''));
  }
}

function fpUiOpen() {
  const m = $('#modal-fp');
  if (m) {
    m.hidden = false;
    // 钥匙弹窗是后打开的（z-index 递增），采集弹窗必须压在它上面
    try { m.style.zIndex = 100 + (++MODAL_SEQ) * 10; } catch (e) {}
  }
  const title = $('#fp-ui-title');
  if (title) title.textContent = '录入指纹';
  const chk = $('#fp-check');
  if (chk) chk.textContent = '✓';
  const ring = $('#fp-ring-fg');
  if (ring) ring.style.stroke = '';
  fpUiStage('');
  fpUiProgress(0, 0);
  const cancel = $('#fp-ui-cancel'), done = $('#fp-ui-done'), retry = $('#fp-ui-retry');
  if (cancel) { cancel.hidden = false; cancel.textContent = '取消'; }
  if (done) done.hidden = true;
  if (retry) retry.hidden = true;
  fpUiSet('正在连接指纹采集器…', '请稍候，正在连接本机指纹插件', '');
}

function fpUiClose() {
  const m = $('#modal-fp');
  if (m) m.hidden = true;
}

function fpUiSuccess(bytes) {
  fpUiStage('ok');
  const chk = $('#fp-check');
  if (chk) chk.textContent = '✓';
  fpUiProgress(3, 0);
  const title = $('#fp-ui-title');
  if (title) title.textContent = '指纹录入完成';
  let sub = `已提取 ${bytes} 字节指纹特征值，已填入上方输入框`;
  if (bytes > 512) sub = `采集到 ${bytes} 字节，超过锁端 512 字节上限，请确认固件是否支持`;
  else if (bytes !== 512) sub = `已提取 ${bytes} 字节特征值（锁端参考长度 512 字节），已填入输入框`;
  fpUiSet('采集成功', sub, 'ok');
  const cancel = $('#fp-ui-cancel'), done = $('#fp-ui-done'), retry = $('#fp-ui-retry');
  if (cancel) cancel.hidden = true;
  if (retry) retry.hidden = true;
  if (done) done.hidden = false;
}

function fpUiError(msg) {
  fpUiStage('err');
  const chk = $('#fp-check');
  if (chk) chk.textContent = '✕';
  const title = $('#fp-ui-title');
  if (title) title.textContent = '录入指纹';
  fpUiSet('采集失败', msg, 'err');
  const cancel = $('#fp-ui-cancel'), done = $('#fp-ui-done'), retry = $('#fp-ui-retry');
  if (cancel) { cancel.hidden = false; cancel.textContent = '关闭'; }
  if (done) done.hidden = true;
  if (retry) retry.hidden = false;
}

function fpUiCancel() {
  if (FP.running) fpCancel();
  fpUiClose();
}

function fpUiDone() { fpUiClose(); }

async function fpStart() {
  if (FP.running) return;
  FP.running = true;
  FP.cancelled = false;
  fpUiOpen();
  const btn = $('#fp-start'), cancel = $('#fp-cancel'), tip = $('#fp-tip');
  if (btn) { btn.disabled = true; btn.textContent = '采集中…'; }
  if (cancel) cancel.hidden = false;
  if (tip) tip.textContent = '正在连接指纹插件…';
  try {
    await fpConnect();
    fpSetState('正在初始化采集器…');
    fpUiSet('正在初始化采集器…', '请确认采集器已插好在 USB 口', '');
    const init = await fpCall('FM_Init', null, 5000);
    if (String(init.result) !== '0') throw new Error(fpErrText(init.result));
    fpSetState('采集器就绪', 'ok');
    for (let i = 1; i <= 3; i++) {
      if (tip) tip.textContent = `请按压第 ${i}/3 次（同一手指，抬起后再按）`;
      fpProgress(i - 1);
      fpUiProgress(i - 1, i);
      fpUiStage('waiting');
      fpUiSet(i === 1 ? '请将手指放在采集器上' : `请按压第 ${i} 次`,
        `同一手指按压后抬起，共 3 次（已完成 ${i - 1}/3）`);
      await fpWaitDown();
      fpUiStage('reading');
      fpUiSet('正在读取指纹…', '保持手指按住，不要移动');
      const ex = await fpCall('FM_Extract', { index: String(i) }, 8000);
      if (String(ex.result) !== '0') throw new Error('第 ' + i + ' 次采集失败：' + fpErrText(ex.result));
      fpProgress(i);
      fpUiProgress(i, i < 3 ? i + 1 : 0);
      fpUiStage('pressed');
      fpUiSet(`第 ${i} 次采集完成`, i < 3 ? `请抬起手指，再按第 ${i + 1} 次` : '正在合成指纹模板…', '');
      await fpWaitUp();
    }
    fpUiStage('reading');
    fpUiSet('正在合成指纹模板…', '指纹已采集完成，请稍候', '');
    const en = await fpCall('FM_Enroll', null, 10000);
    if (String(en.result) !== '0' || !en.template) throw new Error('合成模板失败：' + fpErrText(en.result));
    const hex = fpB64ToHex(en.template);
    const n = hex.length / 2;
    $('#cred-secret').value = hex;
    const box = $('#fp-progress');
    if (box) box.hidden = true;
    fpSetState(`采集成功（${n} 字节）`, 'ok');
    fpUiSuccess(n);
    if (tip) {
      let msg = `✓ 已采集 ${n} 字节指纹特征值，已填入上方输入框；可直接「保存并下发」。`;
      if (n > 512) msg = `⚠ 采集到 ${n} 字节，超过锁端 512 字节上限，请确认固件是否支持该模板长度。`;
      else if (n !== 512) msg += ` 注意：锁端参考长度为 512 字节，当前为 ${n} 字节。`;
      tip.innerHTML = msg;
    }
    toast(`指纹采集完成（${n} 字节）`, 'ok');
  } catch (e) {
    fpSetState(e.message, 'err');
    if (tip) tip.textContent = e.message;
    const box = $('#fp-progress');
    if (box) box.hidden = true;
    if (FP.cancelled) fpUiClose(); else fpUiError(e.message);
  } finally {
    FP.running = false;
    if (btn) { btn.disabled = false; btn.textContent = '重新采集'; }
    if (cancel) cancel.hidden = true;
  }
}

function fpCancel() {
  FP.cancelled = true;
  const p = FP.pending;
  if (p) { FP.pending = null; p.reject(new Error('已取消采集')); }
  FP.running = false;
  fpSetState('已取消采集');
  fpUiClose();
  const box = $('#fp-progress');
  if (box) box.hidden = true;
  const btn = $('#fp-start'), cancel = $('#fp-cancel');
  if (btn) { btn.disabled = false; btn.textContent = '开始采集'; }
  if (cancel) cancel.hidden = true;
}

/* 关闭弹窗/切走类型：取消并释放采集器 */
function fpShutdown() {
  if (FP.running) fpCancel();
  fpUiClose();
  const ws = FP.ws;
  FP.ws = null;
  FP.pending = null;
  if (ws) {
    try { if (ws.readyState === 1) ws.send(JSON.stringify({ reqcode: 'FM_Deinit' })); } catch (e) {}
    // 留一点时间让 Deinit 发出再断开，避免采集器被占住
    setTimeout(() => { try { ws.close(); } catch (e) {} }, 80);
  }
  fpSetState('采集器未连接');
  const dot = $('#fp-dot');
  if (dot) dot.classList.remove('on');
  const box = $('#fp-progress');
  if (box) box.hidden = true;
  const btn = $('#fp-start');
  if (btn) { btn.disabled = false; btn.textContent = '开始采集'; }
}

async function openCredModal(cid, kind) {
  EDIT_CRED_ID = cid || null;
  const c = cid ? CUR_CREDS.find(x => x.id === cid) : null;
  // 每次打开都重置照片区
  FACE_IMAGE = null;
  $('#face-thumb').innerHTML = '<span>点击选择照片</span>';
  $('#face-extract').disabled = true;
  $('#face-status').textContent = 'JPG/PNG，单人正脸、光线均匀效果最好';
  $('#cred-title').textContent = c ? ('修改' + CRED_KINDS[c.kind]) : '添加电子钥匙';
  $('#cred-kind').value = c ? c.kind : (kind || 'numpwd');
  $('#cred-kind').disabled = !!c;
  $('#cred-secret').value = c ? (c.secret || '') : '';
  CRED_LAST_KIND = null;    // 重新打开时重置，避免把原值当"切换类型"清掉
  $('#cred-name').value = (c && c.name) || '1';
  $('#cred-t1').value = (c && c.t_start) ? tsToLocal(c.t_start) : '';
  $('#cred-t2').value = (c && c.t_end) ? tsToLocal(c.t_end) : '';
  $('#cred-count').value = (c && c.count != null) ? c.count : '';
  // 用户下拉：管理员 + 入住登记中的住户，默认管理员
  await loadCredResidents(CUR_DEVICE);
  fillResidentOptions(c);
  onCredKindChange();
  if (c && (c.kind === 'fingerprint' || c.kind === 'face') && !c.secret) {
    $('#cred-secret').placeholder = '设备尚未回执，成功后这里会显示 10 字节密码';
  }
  openModal('modal-cred');
}

// Unix 秒 → datetime-local 字符串（本地时区）
function tsToLocal(ts) {
  const d = new Date(ts * 1000);
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

async function doSaveCred() {
  if (typeof FP !== 'undefined' && FP.running) return toast('正在采集指纹，请等待采集完成', 'err');
  if (typeof RD !== 'undefined' && RD.running) return toast('正在读卡，请等待读取完成', 'err');
  const kind = $('#cred-kind').value;
  const secret = $('#cred-secret').value.trim();
  const body = {
    kind,
    secret,
    name: kind === 'face' ? ($('#cred-name').value.trim() || '1') : null,
    t_start: $('#cred-t1').value ? Math.floor(new Date($('#cred-t1').value).getTime() / 1000) : null,
    t_end: $('#cred-t2').value ? Math.floor(new Date($('#cred-t2').value).getTime() / 1000) : null,
    count: $('#cred-count').value === '' ? null : parseInt($('#cred-count').value, 10),
    ...credResidentBody()
  };
  if (kind === 'numpwd' && !/^\d{6}$/.test(secret)) return toast('密码须为 6 位数字', 'err');
  // 指纹/人脸改为「设备回执后才有密码内容」，修改时允许内容为空（后端会给出明确提示）
  const pendingPwd = EDIT_CRED_ID && (kind === 'fingerprint' || kind === 'face') && !secret;
  if (kind !== 'numpwd' && !secret && !pendingPwd) return toast('请填写' + CRED_KINDS[kind] + '内容', 'err');
  if (kind === 'face' && secret && !/^[0-9A-Fa-f]+$/.test(secret.replace(/\s/g, '')))
    return toast('人脸特征值须为十六进制串，可点击「选择照片」自动提取', 'err');
  if (kind === 'fingerprint' && secret) {
    const hx = secret.replace(/\s/g, '');
    if (!/^[0-9A-Fa-f]+$/.test(hx) || hx.length % 2 !== 0)
      return toast('指纹特征值须为十六进制串，可点击「开始采集」用采集器录入', 'err');
    const n = hx.length / 2;
    if (n > 512) return toast(`指纹特征值最多 512 字节（当前 ${n} 字节）`, 'err');
  }
  if (kind === 'nfc') {
    const bytes = /^[0-9A-Fa-f]+$/.test(secret) && secret.length % 2 === 0
      ? secret.length / 2 : secret.length;
    if (bytes > 8) return toast(`磁卡卡号最多 8 字节（当前 ${bytes} 字节）`, 'err');
  }
  if (kind === 'idcard') {
    const hx = secret.replace(/\s/g, '');
    if (!/^[0-9A-Fa-f]+$/.test(hx) || hx.length % 2 !== 0)
      return toast('身份证卡号须为十六进制串，可点「读卡」用读卡器读取', 'err');
    const n = hx.length / 2;
    if (n !== 8) return toast(`身份证卡号应为 8 字节（当前 ${n} 字节）`, 'err');
  }
  if (body.t_start && body.t_end && body.t_start > body.t_end) return toast('起始时间不能晚于结束时间', 'err');
  try {
    const r = EDIT_CRED_ID
      ? await api('/creds/' + EDIT_CRED_ID, { method: 'PUT', body: JSON.stringify(body) })
      : await api('/devices/' + CUR_DEVICE + '/creds', { method: 'POST', body: JSON.stringify(body) });
    closeModal('modal-cred');
    if (r && r.await_pwd) toast('已下发，设备回执后自动记录 10 字节密码', 'ok');
    else toast(EDIT_CRED_ID ? '已下发修改指令' : '已下发添加指令', 'ok');
    const d = await api('/devices/' + CUR_DEVICE);
    CUR_CREDS = d.creds || [];
    renderCreds();
    refreshRoomCreds();
    credPollStart(30000);      // 等设备回 0x37，状态自动从「已下发」变「成功」
    const t = (r && r.task) || {};
    if (t && t.queued) toast(t.message || '指令已入队，等待设备心跳下发', 'ok');
    else if (t && t.sent === false) toast(t.message || '设备离线，指令已缓存', 'err');
  } catch (e) { toast(e.message, 'err'); }
}

async function delCred(cid) {
  const c = CUR_CREDS.find(x => x.id === cid);
  if (!confirm(`确定删除该${c ? CRED_KINDS[c.kind] : '电子钥匙'}？将同时向设备下发删除指令`)) return;
  try {
    await api('/creds/' + cid, { method: 'DELETE' });
    toast('已下发删除指令', 'ok');
  } catch (e) {
    // 指纹/人脸还没拿到设备回执的 10 字节密码时，锁端删不掉，只能清平台记录
    if (!/还没有设备返回|无法定位/.test(e.message || '')) return toast(e.message, 'err');
    if (!confirm(`${e.message}\n\n是否只删除平台记录？（门锁上的${c ? CRED_KINDS[c.kind] : ''}需要在锁上手动删除）`)) return;
    try {
      await api('/creds/' + cid + '?local_only=1', { method: 'DELETE' });
      toast('已删除平台记录，锁内条目请手动删除', 'ok');
    } catch (e2) { return toast(e2.message, 'err'); }
  }
  try {
    const d = await api('/devices/' + CUR_DEVICE);
    CUR_CREDS = d.creds || [];
    renderCreds();
    refreshRoomCreds();
  } catch (e) {}
}

/* ================= 新增授权（账号管理 + 设备授权，仅管理员） ================= */
let ACCOUNTS = [];
let ASSIGN_LIST = [];
let EDIT_ACC_ID = null;

function accountOfCustomer(cid) {
  if (!cid) return '';
  const hit = ACCOUNTS.filter(a => a.role === 'user' && (a.customer_id || '') === cid);
  return hit.length === 1 ? hit[0].username : '';
}

async function loadAuthPage() {
  if (!isAdmin()) return;
  await loadAccounts();
  fillAssignOwners();
  loadAssignList();
}

async function loadAccounts() {
  try {
    ACCOUNTS = await api('/accounts');
    renderAccounts();
    fillAssignOwners();
  } catch (e) { toast(e.message, 'err'); }
}

function renderAccounts() {
  if (!isAdmin()) return;
  const q = (($('#acc-search') && $('#acc-search').value) || '').toLowerCase();
  const rows = ACCOUNTS.filter(a => !q ||
    (a.username || '').toLowerCase().includes(q) || (a.customer_id || '').toLowerCase().includes(q));
  $('#acc-tbl tbody').innerHTML = rows.map(a => `<tr>
    <td class="mono">${esc(a.username)}</td>
    <td class="mono">${a.customer_id ? esc(a.customer_id) : '<span class="muted">-</span>'}</td>
    <td>${a.role === 'admin' ? '<span class="badge blue">管理员</span>' : '<span class="badge gray">普通账号</span>'}</td>
    <td>${a.role === 'admin' ? '<span class="muted">全部设备</span>' : `<b>${a.dev_count || 0}</b> 台`}</td>
    <td>${a.disabled ? '<span class="badge err">已停用</span>' : '<span class="badge ok">正常</span>'}</td>
    <td>${fmtTime(a.created_at)}</td>
    <td>
      <button class="btn btn-sm" onclick="openAccountEdit(${a.id})">编辑</button>
      ${a.role === 'admin' ? '' : `<button class="btn btn-sm" onclick="jumpAssign(${a.id})">分配设备</button>`}
      <button class="btn btn-sm" onclick="doToggleAccount(${a.id}, ${a.disabled ? 0 : 1})">${a.disabled ? '启用' : '停用'}</button>
      <button class="btn btn-sm btn-danger" onclick="delAccount(${a.id})">删除</button>
    </td></tr>`).join('') ||
    '<tr><td colspan="7" class="empty">暂无账号，点击右上角「+ 新增账号」创建</td></tr>';
}

function openAccountModal() {
  $('#acc-name').value = '';
  $('#acc-pwd').value = '';
  $('#acc-customer').value = '';
  $('#acc-role').value = 'user';
  onAccRoleChange();
  openModal('modal-account');
  setTimeout(() => $('#acc-name').focus(), 60);
}

/* 管理员客户ID由系统固定为 admin：选中管理员时客户ID自动填 admin 并只读 */
function onAccRoleChange() {
  const admin = $('#acc-role').value === 'admin';
  const inp = $('#acc-customer');
  inp.disabled = admin;
  inp.value = admin ? 'admin' : (inp.value === 'admin' ? '' : inp.value);
  inp.placeholder = admin ? '管理员固定为 admin' : '如 C0001，登录后加载该客户ID下的设备';
  $('#acc-customer-req').style.display = admin ? 'none' : '';
  $('#acc-customer-hint').textContent = admin
    ? '管理员客户ID由系统写死为 admin，不可修改；管理员可查看全部设备。'
    : '';
}

function onAccEditRoleChange() {
  const admin = $('#acc-edit-role').value === 'admin';
  const inp = $('#acc-edit-customer');
  inp.disabled = admin;
  if (admin) inp.value = 'admin';
  else if (inp.value === 'admin') inp.value = '';
  inp.placeholder = admin ? '管理员固定为 admin' : '修改后该账号可见设备范围随之变化';
  $('#acc-edit-customer-hint').textContent = admin
    ? '管理员客户ID由系统写死为 admin；由管理员降为普通账号时需填写新的客户ID。'
    : '';
}

async function doSaveAccount() {
  const account = ($('#acc-name').value || '').trim();
  const password = $('#acc-pwd').value || '';
  const role = $('#acc-role').value || 'user';
  const customer_id = role === 'admin' ? 'admin' : ($('#acc-customer').value || '').trim();
  if (!/^[0-9A-Za-z_.@-]{3,32}$/.test(account)) return toast('账号ID 需为 3-32 位数字/字母/_ . @ -', 'err');
  if (password.length < 6) return toast('密码至少 6 位', 'err');
  if (role !== 'admin' && !customer_id) return toast('请填写客户ID', 'err');
  try {
    await api('/accounts', { method: 'POST', body: JSON.stringify({ account, password, customer_id, role }) });
    toast('账号创建成功：' + account, 'ok');
    closeModal('modal-account');
    loadAccounts().then(loadAssignList);
  } catch (e) { toast(e.message, 'err'); }
}

function openAccountEdit(id) {
  const a = ACCOUNTS.find(x => x.id === id);
  if (!a) return;
  EDIT_ACC_ID = id;
  $('#acc-edit-title').textContent = '编辑账号 · ' + a.username;
  $('#acc-edit-name').value = a.username;
  $('#acc-edit-customer').value = a.customer_id || '';
  $('#acc-edit-pwd').value = '';
  $('#acc-edit-role').value = a.role;
  onAccEditRoleChange();
  openModal('modal-account-edit');
}

async function doUpdateAccount() {
  if (!EDIT_ACC_ID) return;
  const role = $('#acc-edit-role').value;
  const body = { role };
  if (role === 'admin') body.customer_id = 'admin';
  else body.customer_id = ($('#acc-edit-customer').value || '').trim();
  const pwd = $('#acc-edit-pwd').value || '';
  if (pwd) {
    if (pwd.length < 6) return toast('密码至少 6 位', 'err');
    body.password = pwd;
  }
  try {
    await api('/accounts/' + EDIT_ACC_ID, { method: 'PUT', body: JSON.stringify(body) });
    toast('账号已更新', 'ok');
    closeModal('modal-account-edit');
    loadAccounts().then(loadAssignList);
  } catch (e) { toast(e.message, 'err'); }
}

async function doToggleAccount(id, disabled) {
  const a = ACCOUNTS.find(x => x.id === id);
  if (!a) return;
  if (!confirm(`确认${disabled ? '停用' : '启用'}账号「${a.username}」？` +
    (disabled ? '\n停用后该账号无法登录，已授权设备保持不变。' : ''))) return;
  try {
    await api('/accounts/' + id, { method: 'PUT', body: JSON.stringify({ disabled }) });
    toast('账号已' + (disabled ? '停用' : '启用'), 'ok');
    loadAccounts();
  } catch (e) { toast(e.message, 'err'); }
}

async function delAccount(id) {
  const a = ACCOUNTS.find(x => x.id === id);
  if (!a) return;
  if (!confirm(`确认删除账号「${a.username}」？\n该账号名下设备将变为未授权状态，设备本身不会被删除。`)) return;
  try {
    const r = await api('/accounts/' + id, { method: 'DELETE' });
    toast(`账号已删除，回收设备 ${r.released} 台`, 'ok');
    loadAccounts().then(loadAssignList);
    loadDevices();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---------- 设备授权（批量） ---------- */
function fillAssignOwners() {
  const sel = $('#assign-owner');
  if (!sel) return;
  const cur = sel.value;
  const users = ACCOUNTS.filter(a => a.role === 'user');
  sel.innerHTML = '<option value="">选择授权账号…</option>' + users.map(a =>
    `<option value="${a.id}">${esc(a.username)}${a.customer_id ? '（客户 ' + esc(a.customer_id) + '）' : ''}${a.disabled ? ' [停用]' : ''}</option>`
  ).join('');
  if (cur && users.some(a => String(a.id) === String(cur))) sel.value = cur;
}

function jumpAssign(uid) {
  const sel = $('#assign-owner');
  if (sel) sel.value = String(uid);
  $('#assign-scope').value = 'unassigned';
  loadAssignList();
  const card = $('#assign-tbl');
  if (card && card.scrollIntoView) card.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

async function loadAssignList() {
  if (!isAdmin()) return;
  const scope = $('#assign-scope').value;
  try {
    ASSIGN_LIST = await api(scope === 'unassigned' ? '/devices?scope=unassigned' : '/devices');
    renderAssignList();
  } catch (e) { toast(e.message, 'err'); }
}

function renderAssignList() {
  const q = (($('#assign-search') && $('#assign-search').value) || '').toLowerCase();
  const rows = ASSIGN_LIST.filter(d => !q ||
    d.device_id.toLowerCase().includes(q) || (d.name || '').toLowerCase().includes(q));
  $('#assign-tbl tbody').innerHTML = rows.map(d => `<tr>
    <td><input type="checkbox" class="assign-chk" value="${esc(d.device_id)}"></td>
    <td class="mono">${esc(d.device_id)}</td>
    <td>${esc(d.name || '-')}</td>
    <td class="mono">${esc(d.customer_id || '-')}</td>
    <td>${lockTypeBadge(d.lock_type)}</td>
    <td>${statusBadge(d)}</td>
    <td>${d.owner_name ? `<span class="badge blue">${esc(d.owner_name)}</span>` : '<span class="muted">未授权</span>'}</td>
  </tr>`).join('') || `<tr><td colspan="7" class="empty">${$('#assign-scope').value === 'unassigned' ? '没有未授权设备' : '暂无设备'}</td></tr>`;
  const chk = $('#assign-all');
  if (chk) chk.checked = false;
  const tip = $('#assign-tip');
  if (tip) tip.textContent = `共 ${rows.length} 台设备，已选 0 台`;
  $$('.assign-chk').forEach(c => c.onchange = updateAssignTip);
}

function updateAssignTip() {
  const n = $$('.assign-chk:checked').length;
  const all = $$('.assign-chk').length;
  const tip = $('#assign-tip');
  if (tip) tip.textContent = `共 ${all} 台设备，已选 ${n} 台`;
  const chk = $('#assign-all');
  if (chk) chk.checked = n > 0 && n === all;
}

function toggleAssignAll(on) {
  $$('.assign-chk').forEach(c => { c.checked = !!on; });
  updateAssignTip();
}

async function doAssign(revoke) {
  const ids = [...$$('.assign-chk')].filter(c => c.checked).map(c => c.value);
  if (!ids.length) return toast('请先勾选要处理的设备', 'err');
  const ownerSel = $('#assign-owner');
  const owner = revoke ? null : Number(ownerSel.value || 0);
  if (!revoke && !owner) return toast('请先选择要授权到的账号', 'err');
  const acc = ACCOUNTS.find(a => a.id === owner);
  const msg = revoke
    ? `确认回收选中的 ${ids.length} 台设备（取消授权）？`
    : `确认把选中的 ${ids.length} 台设备授权给账号「${acc ? acc.username : owner}」？`;
  if (!confirm(msg)) return;
  try {
    const r = await api('/devices/assign', {
      method: 'POST',
      body: JSON.stringify({ owner_id: revoke ? null : owner, device_ids: ids }),
    });
    toast(`已处理 ${r.count} 台设备 → ${r.owner}`, 'ok');
    loadAssignList();
    loadAccounts();
    loadDevices();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---------- Excel 批量授权 ---------- */
function downloadAssignTemplate() {
  downloadWithToken('/api/assign/template', '设备批量授权模板.xlsx');
}

async function onAssignFilePick(inp) {
  const f = inp.files && inp.files[0] ? inp.files[0] : null;
  inp.value = '';                       // 允许重复选择同一文件
  if (!f) return;
  if (!confirm('确认按 Excel 导入授权？\n动作列为「授权」的行会把设备分给账号，「回收」的行会取消授权。')) return;
  const fd = new FormData();
  fd.append('file', f);
  try {
    const r = await fetch('/api/assign/import', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + TOKEN },
      body: fd,
    });
    const d = await r.json().catch(() => ({}));
    if (r.status === 401) { showLogin('登录已过期，请重新登录'); return; }
    if (!r.ok) {
      let msg = d.detail;
      if (Array.isArray(msg)) msg = msg.map(m => m.msg || '').filter(Boolean).join('；');
      throw new Error(msg || ('请求失败(' + r.status + ')'));
    }
    toast(`导入完成：授权 ${d.granted} 条，回收 ${d.revoked} 条` +
      (d.failed.length ? `，失败 ${d.failed.length} 条` : ''), d.failed.length ? 'err' : 'ok');
    showImportResult('Excel 批量授权结果', d.rows);
    loadAccounts();
    loadAssignList();
    loadDevices();
  } catch (e) { toast(e.message, 'err'); }
}

function showImportResult(title, rows) {
  $('#import-result-title').textContent = title;
  const tr = (r) => {
    if ('action' in r) {
      return `<tr>
        <td class="muted">${r.index}</td>
        <td class="mono">${esc(r.device_id || '-')}</td>
        <td class="mono">${esc(r.account || '-')}</td>
        <td>${esc(r.action || '-')}</td>
        <td>${r.error ? `<span class="badge err">${esc(r.error)}</span>` :
          `<span class="badge ok">成功</span>${r.action === '授权' && r.owner ? ` → <span class="badge blue">${esc(r.owner)}</span>` : ''}`}</td>
      </tr>`;
    }
    return `<tr>
      <td class="muted">${r.index}</td>
      <td class="mono">${esc(r.device_id || '-')}</td>
      <td>${esc(r.model || '-')}</td>
      <td class="mono">${esc(r.customer_id || '-')}</td>
      <td>${r.lock_type ? lockTypeBadge(r.lock_type) : '-'}</td>
      <td>${r.owner ? `<span class="badge blue">${esc(r.owner)}</span>` : '<span class="muted">未匹配</span>'}</td>
      <td>${r.error ? `<span class="badge err">${esc(r.error)}</span>` : '<span class="badge ok">可入库</span>'}</td>
    </tr>`;
  };
  const head = ('action' in (rows[0] || {}))
    ? '<tr><th>行</th><th>设备ID</th><th>账号ID</th><th>动作</th><th>结果</th></tr>'
    : '<tr><th>行</th><th>设备ID</th><th>型号</th><th>客户ID</th><th>门锁类型</th><th>归属账号</th><th>状态</th></tr>';
  $('#import-result-body').innerHTML = `<table class="tbl">
    <thead>${head}</thead>
    <tbody>${rows.map(tr).join('')}</tbody></table>`;
  openModal('modal-import-result');
}

/* ================= 设备入库（单个 / 批量） ================= */
let STOCK_TAB = 'single';
let STOCK_PARSED = [];       // 批量解析结果
const STOCK_DEVID_RE = /^[0-9A-Za-z]{6,32}$/;
// 门锁类型别名（中文 / 英文都能识别）
const STOCK_TYPE_ALIAS = {
  '蓝牙锁': 'bluetooth', '蓝牙': 'bluetooth', 'bluetooth': 'bluetooth', 'bt': 'bluetooth', 'ble': 'bluetooth',
  'wifi锁': 'wifi', 'wifi': 'wifi', 'wi-fi': 'wifi',
  'lora锁': 'lora', 'lora': 'lora', 'lorawan': 'lora',
  '4g锁': '4g', '4g': '4g', 'lte': '4g',
  'wlan锁': 'wlan', 'wlan': 'wlan',
};

function fillLockOptions(selected) {
  const sel = $('#st-lock');
  if (!sel) return;
  const cur = selected !== undefined ? selected : sel.value;
  const list = Object.values(LOCK_TYPES);
  sel.innerHTML = list.length
    ? list.map(x => `<option value="${escA(x.code)}">${esc(x.name)}</option>`).join('')
    : '<option value="">（请先在「型号与类型」新增门锁类型）</option>';
  if (cur && list.some(x => x.code === cur)) sel.value = cur;
}

function fillModelOptions(selected) {
  const sel = $('#st-model');
  if (!sel) return;
  const cur = selected !== undefined ? selected : sel.value;
  let html = '<option value="">请选择设备型号</option>' +
    DEVICE_MODELS.map(m => `<option value="${escA(m.name)}">${esc(m.name)}${m.brand ? ' · ' + esc(m.brand) : ''}</option>`).join('');
  // 兼容历史设备：型号已不在字典中时补一个临时选项，避免回填丢失
  if (cur && !DEVICE_MODELS.some(m => m.name === cur)) {
    html += `<option value="${escA(cur)}">${esc(cur)}（未登记）</option>`;
  }
  sel.innerHTML = html;
  if (cur) sel.value = cur;
}

function loadStockPage() {
  fillLockOptions();
  fillModelOptions();
  onStockLockChange();
  switchStockTab(STOCK_TAB);
  if (isAdmin() && !ACCOUNTS.length) loadAccounts().then(renderStockPreview).catch(() => {});
  if (!window.__stockBound) {
    $('#st-dev').addEventListener('blur', checkStockDevice);
    window.__stockBound = true;
  }
  loadStockRecent();
}

function switchStockTab(t) {
  STOCK_TAB = t;
  $('#stock-tab-single').classList.toggle('active', t === 'single');
  $('#stock-tab-batch').classList.toggle('active', t === 'batch');
  $('#stock-single').hidden = t !== 'single';
  $('#stock-batch').hidden = t !== 'batch';
}

function onStockLockChange() {
  const t = $('#st-lock').value;
  const r = LOCK_TYPES[t] || {};
  $('#st-deveui-wrap').hidden = !r.need_deveui;
  $('#st-imei-wrap').hidden = !r.need_imei;
}

/* ---------- 单个入库 ---------- */
function stockFormValues() {
  return {
    device_id: ($('#st-dev').value || '').trim(),
    model: ($('#st-model').value || '').trim(),
    customer_id: ($('#st-customer').value || '').trim(),
    lock_type: $('#st-lock').value,
    dev_eui: ($('#st-deveui').value || '').trim(),
    imei: ($('#st-imei').value || '').trim(),
  };
}

function validateStockRow(r) {
  if (!r.device_id) return '请填写设备ID';
  if (!STOCK_DEVID_RE.test(r.device_id)) return '设备ID应为 6-32 位数字或字母';
  if (!r.model) return '请选择设备型号（型号需先在「型号与类型」中新增）';
  if (!r.customer_id) return '请填写客户ID';
  if (!r.lock_type) return '请选择门锁类型';
  const lt = LOCK_TYPES[r.lock_type] || {};
  if (lt.need_deveui) {
    const e = (r.dev_eui || '').replace(/[\s:：-]/g, '').toUpperCase();
    if (!e) return `${lt.name || '该类型'} 必须填写 DevEUI`;
    if (!/^[0-9A-F]{16}$/.test(e)) return 'DevEUI 应为 16 位十六进制';
  }
  if (lt.need_imei) {
    const i = (r.imei || '').replace(/[\s-]/g, '');
    if (!i) return `${lt.name || '该类型'} 必须填写 IMEI`;
    if (!/^\d{15}$/.test(i)) return 'IMEI 应为 15 位数字';
  }
  return '';
}

function checkStockDevice() {
  const id = ($('#st-dev').value || '').trim();
  const hint = $('#st-dev-hint');
  if (!id) { hint.textContent = ''; return; }
  const d = DEVICES.find(x => x.device_id === id);
  if (!d) {
    hint.innerHTML = '<span style="color:var(--ok)">新设备，入库后加入设备列表</span>';
    return;
  }
  hint.innerHTML = '<span style="color:var(--warn)">该设备已入库，保存将更新其资料</span>';
  if (d.model) fillModelOptions(d.model);
  if (d.customer_id) $('#st-customer').value = d.customer_id;
  if (d.lock_type) {
    if (!LOCK_TYPES[d.lock_type]) {            // 历史类型已从字典删除
      const opt = document.createElement('option');
      opt.value = d.lock_type; opt.textContent = d.lock_type + '（未登记）';
      $('#st-lock').appendChild(opt);
    }
    $('#st-lock').value = d.lock_type;
    onStockLockChange();
  }
  if (d.dev_eui) $('#st-deveui').value = d.dev_eui;
  if (d.imei) $('#st-imei').value = d.imei;
}

async function doStockSingle() {
  const v = stockFormValues();
  const err = validateStockRow(v);
  if (err) return toast(err, 'err');
  try {
    const r = await api('/devices/stock', { method: 'POST', body: JSON.stringify({
      device_id: v.device_id, model: v.model, customer_id: v.customer_id,
      lock_type: v.lock_type, dev_eui: v.dev_eui, imei: v.imei,
    }) });
    toast((r.action === 'created' ? '入库成功：新增设备' : '入库成功：已更新设备资料') +
      (r.owner_name ? `，已授权给账号 ${r.owner_name}` : '，暂未归属账号'), 'ok');
    resetStockForm();
    loadDevices();
    loadStockRecent();
  } catch (e) { toast(e.message, 'err'); }
}

function resetStockForm() {
  ['st-dev', 'st-customer', 'st-deveui', 'st-imei'].forEach(id => {
    const el = $('#' + id);
    if (el) el.value = '';
  });
  fillModelOptions('');
  $('#st-dev-hint').textContent = '';
  onStockLockChange();
  $('#st-dev').focus();
}

/* ---------- 批量入库（Excel） ---------- */
let STOCK_FILE = null;

function downloadWithToken(path, filename) {
  fetch(path, { headers: { Authorization: 'Bearer ' + TOKEN } }).then(r => {
    if (!r.ok) throw new Error('下载失败(' + r.status + ')');
    return r.blob();
  }).then(blob => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  }).catch(e => toast(e.message, 'err'));
}

function downloadStockTemplate() {
  downloadWithToken('/api/stock/template', '设备批量入库模板.xlsx');
}

function onStockFilePick(inp) {
  STOCK_FILE = inp.files && inp.files[0] ? inp.files[0] : null;
  $('#st-file-name').textContent = STOCK_FILE ? STOCK_FILE.name : '未选择文件';
  $('#st-parse-btn').disabled = !STOCK_FILE;
  STOCK_PARSED = [];
  renderStockPreview();
  if (STOCK_FILE) parseStockExcel();
}

async function _stockImport(dry) {
  const fd = new FormData();
  fd.append('file', STOCK_FILE);
  const r = await fetch('/api/stock/import' + (dry ? '?dry_run=1' : ''), {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + TOKEN },
    body: fd,
  });
  const d = await r.json().catch(() => ({}));
  if (r.status === 401) { showLogin('登录已过期，请重新登录'); throw new Error('未登录'); }
  if (!r.ok) {
    let msg = d.detail;
    if (Array.isArray(msg)) msg = msg.map(m => m.msg || '').filter(Boolean).join('；');
    throw new Error(msg || ('请求失败(' + r.status + ')'));
  }
  return d;
}

async function parseStockExcel() {
  if (!STOCK_FILE) return toast('请先选择 Excel 文件', 'err');
  const btn = $('#st-parse-btn');
  btn.disabled = true;
  btn.textContent = '解析中…';
  try {
    const r = await _stockImport(true);
    STOCK_PARSED = (r.rows || []).map(x => ({
      line: x.index, device_id: x.device_id, model: x.model, customer_id: x.customer_id,
      lock_type: x.lock_type, dev_eui: x.dev_eui, imei: x.imei,
      owner: x.owner, error: x.error,
    }));
    renderStockPreview();
    if (r.total && r.ok) toast(`解析成功：${r.total} 条数据可入库`, 'ok');
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = '解析预览';
  }
}

function renderStockPreview() {
  const box = $('#st-batch-preview');
  const tip = $('#st-batch-tip');
  const submit = $('#st-batch-submit');
  if (!STOCK_PARSED.length) {
    box.innerHTML = '';
    if (tip) tip.textContent = '选择文件后自动解析预览';
    if (submit) { submit.disabled = true; submit.textContent = '确认入库'; }
    return;
  }
  box.innerHTML = `<div class="stock-preview"><table class="tbl">
    <thead><tr><th>行</th><th>设备ID</th><th>型号</th><th>客户ID</th><th>门锁类型</th><th>DevEUI/IMEI</th><th>归属账号</th><th>状态</th></tr></thead>
    <tbody>${STOCK_PARSED.map(r => `<tr>
      <td class="muted">${r.line}</td>
      <td class="mono">${esc(r.device_id || '-')}</td>
      <td>${esc(r.model || '-')}</td>
      <td class="mono">${esc(r.customer_id || '-')}</td>
      <td>${r.lock_type ? lockTypeBadge(r.lock_type) : '-'}</td>
      <td class="mono">${esc((r.lock_type === 'lora' ? r.dev_eui : r.imei) || '-')}</td>
      <td>${r.owner ? `<span class="badge blue">${esc(r.owner)}</span>` : '<span class="muted">未匹配</span>'}</td>
      <td>${r.error ? `<span class="badge err">${esc(r.error)}</span>` : '<span class="badge ok">可入库</span>'}</td>
    </tr>`).join('')}</tbody></table></div>`;
  const bad = STOCK_PARSED.filter(r => r.error).length;
  const ok = STOCK_PARSED.length - bad;
  if (tip) tip.innerHTML = `共 ${STOCK_PARSED.length} 条，可入库 <b>${ok}</b> 条` +
    (bad ? `，<span style="color:#b91c1c">异常 ${bad} 条</span>` : '');
  if (submit) {
    submit.disabled = ok === 0;
    submit.textContent = ok ? `确认入库（${ok} 条）` : '确认入库';
  }
}

async function doStockExcel() {
  if (!STOCK_FILE) return toast('请先选择 Excel 文件', 'err');
  if (!STOCK_PARSED.some(r => !r.error)) return toast('没有可入库的数据，请先解析预览', 'err');
  const btn = $('#st-batch-submit');
  btn.disabled = true;
  btn.textContent = '提交中…';
  try {
    const r = await _stockImport(false);
    toast(`入库完成：新增 ${r.created} 条，更新 ${r.updated} 条` +
      (r.assigned ? `，自动授权 ${r.assigned} 条` : '') +
      (r.failed.length ? `，失败 ${r.failed.length} 条` : ''), r.failed.length ? 'err' : 'ok');
    if (r.failed.length) {
      STOCK_PARSED = (r.rows || []).map(x => ({
        line: x.index, device_id: x.device_id, model: x.model, customer_id: x.customer_id,
        lock_type: x.lock_type, dev_eui: x.dev_eui, imei: x.imei,
        owner: x.owner, error: x.error,
      }));
      renderStockPreview();
    } else {
      STOCK_FILE = null;
      $('#st-excel').value = '';
      $('#st-file-name').textContent = '未选择文件';
      STOCK_PARSED = [];
      renderStockPreview();
    }
    loadDevices();
    loadStockRecent();
  } catch (e) {
    toast(e.message, 'err');
    renderStockPreview();
  }
}

async function loadStockRecent() {
  try {
    const list = await api('/devices');
    DEVICES = list;
    const stocked = list.filter(d => d.stocked_at).sort((a, b) => b.stocked_at - a.stocked_at);
    $('#stock-recent-tbl tbody').innerHTML = stocked.slice(0, 10).map(d => `<tr>
      <td class="mono">${esc(d.device_id)}</td>
      <td>${esc(d.model || '-')}</td>
      <td class="mono">${esc(d.customer_id || '-')}</td>
      <td>${lockTypeBadge(d.lock_type)}</td>
      <td class="mono">${esc(d.lock_type === 'lora' ? (d.dev_eui || '-') : d.lock_type === '4g' ? (d.imei || '-') : '-')}</td>
      <td>${fmtTime(d.stocked_at)}</td>
      ${isAdmin() ? `<td><button class="btn btn-sm" onclick="openStockEdit('${esc(d.device_id)}')">编辑</button></td>` : ''}</tr>`).join('')
      || `<tr><td colspan="${isAdmin() ? 7 : 6}" class="empty">暂无入库记录</td></tr>`;
    $('#stock-count').textContent = `已入库 ${stocked.length} 台 / 设备总数 ${list.length} 台`;
  } catch (e) { /* 静默 */ }
}
/* ---------- 编辑入库信息（管理员纠错：型号/名称/客户ID/门锁类型） ---------- */
async function openStockEdit(deviceId) {
  let d = DEVICES.find(x => x.device_id === deviceId);
  if (!d) {
    try {
      const r = await api('/devices/' + encodeURIComponent(deviceId));
      d = r.device;
    } catch (e) { return toast(e.message, 'err'); }
  }
  if (!d) return toast('设备不存在', 'err');

  $('#se-dev').value = d.device_id;
  $('#se-name').value = d.name || '';
  $('#se-customer').value = d.customer_id || '';

  let mh = '<option value="">请选择设备型号</option>' +
    DEVICE_MODELS.map(m => `<option value="${escA(m.name)}">${esc(m.name)}${m.brand ? ' · ' + esc(m.brand) : ''}</option>`).join('');
  if (d.model && !DEVICE_MODELS.some(m => m.name === d.model)) {
    mh += `<option value="${escA(d.model)}">${esc(d.model)}（未登记）</option>`;
  }
  $('#se-model').innerHTML = mh;
  $('#se-model').value = d.model || '';

  let lh = Object.values(LOCK_TYPES).map(x =>
    `<option value="${escA(x.code)}">${esc(x.name)}</option>`).join('');
  if (d.lock_type && !LOCK_TYPES[d.lock_type]) {
    lh += `<option value="${escA(d.lock_type)}">${esc(d.lock_type)}（未登记）</option>`;
  }
  $('#se-lock').innerHTML = lh;
  $('#se-lock').value = d.lock_type || '';
  $('#se-deveui').value = d.dev_eui || '';
  $('#se-imei').value = d.imei || '';
  onStockEditLockChange();
  openModal('modal-stock-edit');
}

function onStockEditLockChange() {
  const t = $('#se-lock').value;
  const r = LOCK_TYPES[t] || {};
  $('#se-deveui-wrap').hidden = !r.need_deveui;
  $('#se-imei-wrap').hidden = !r.need_imei;
}

async function doStockEdit() {
  const id = ($('#se-dev').value || '').trim();
  if (!id) return;
  const model = $('#se-model').value;
  const customerId = ($('#se-customer').value || '').trim();
  if (!model) return toast('请选择设备型号', 'err');
  if (!customerId) return toast('客户ID不能为空', 'err');

  const body = {
    model: model,
    name: ($('#se-name').value || '').trim(),
    customer_id: customerId,
    lock_type: $('#se-lock').value,
    dev_eui: $('#se-deveui').value,
    imei: $('#se-imei').value,
  };
  const btn = $('#se-submit');
  btn.disabled = true;
  btn.textContent = '保存中…';
  try {
    const r = await api('/devices/' + encodeURIComponent(id) + '/stock-info', {
      method: 'PUT', body: JSON.stringify(body),
    });
    closeModal('modal-stock-edit');
    toast(r.changes && r.changes.length ? '已修改：' + r.changes.join('、') : '已保存', 'ok');
    loadDevices();
    if (CUR_PAGE === 'stock') loadStockRecent();
    loadOptions();
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = '保存修改';
  }
}

async function delDevice(id) {
  if (!confirm(`确定删除设备 ${id} ？将同时清除其开锁/报警记录`)) return;
  try { await api('/devices/' + id, { method: 'DELETE' }); toast('已删除', 'ok'); loadDevices(); } catch (e) { toast(e.message, 'err'); }
}
function gotoConsole(id) {
  switchPage('console');
  setTimeout(() => { $('#console-dev').value = id; LAST_AUTOFILL_DEV = id; renderDevInfo(); refreshCurrentDevice().then(() => autofillAll(true)); }, 150);
}

/* ================= 型号与类型（门锁类型 / 设备型号字典） ================= */
let META_TAB = 'lock';
let EDIT_LT_ID = null;
let EDIT_DM_ID = null;
let LOCK_TYPE_ROWS = [];

function escA(s) { return esc(s).replace(/"/g, '&quot;').replace(/'/g, '&#39;'); }

function switchMetaTab(t) {
  META_TAB = t;
  $('#meta-tab-lock').classList.toggle('active', t === 'lock');
  $('#meta-tab-model').classList.toggle('active', t === 'model');
  $('#meta-lock').hidden = t !== 'lock';
  $('#meta-model').hidden = t !== 'model';
  $('#meta-actions').innerHTML = t === 'lock'
    ? '<button class="btn btn-sm btn-primary" onclick="openLockTypeModal()">+ 新增门锁类型</button>'
    : '<button class="btn btn-sm btn-primary" onclick="openDeviceModelModal()">+ 新增设备型号</button>';
  if (t === 'lock') loadLockTypes(); else loadDeviceModels();
}

function loadMetaPage() {
  if (!isAdmin()) return;
  switchMetaTab(META_TAB);
}

async function loadLockTypes() {
  try {
    LOCK_TYPE_ROWS = await api('/lock-types');
    $('#lock-types-tbl tbody').innerHTML = LOCK_TYPE_ROWS.map(r => `<tr>
      <td class="mono">${esc(r.code)}</td>
      <td><span class="badge ${LT_COLORS[r.code] || 'gray'}">${esc(r.name)}</span></td>
      <td>${r.need_deveui ? '<span class="badge warn">必填</span>' : '<span class="muted">-</span>'}</td>
      <td>${r.need_imei ? '<span class="badge warn">必填</span>' : '<span class="muted">-</span>'}</td>
      <td>${esc(r.remark || '-')}</td>
      <td>
        <button class="btn btn-sm" onclick="openLockTypeModal(${r.id})">编辑</button>
        <button class="btn btn-sm btn-danger" onclick="delLockType(${r.id})">删除</button>
      </td></tr>`).join('') || '<tr><td colspan="6" class="empty">暂无门锁类型</td></tr>';
  } catch (e) { toast(e.message, 'err'); }
}

function openLockTypeModal(id) {
  const r = id ? LOCK_TYPE_ROWS.find(x => x.id === id) : null;
  EDIT_LT_ID = id || null;
  $('#lt-title').textContent = r ? '编辑门锁类型' : '新增门锁类型';
  $('#lt-name').value = r ? r.name : '';
  $('#lt-code').value = r ? r.code : '';
  $('#lt-code').disabled = !!r;          // 编码已被设备引用，编辑时不允许改
  $('#lt-deveui').checked = !!(r && r.need_deveui);
  $('#lt-imei').checked = !!(r && r.need_imei);
  $('#lt-remark').value = r ? (r.remark || '') : '';
  openModal('modal-lock-type');
  setTimeout(() => $('#lt-name').focus(), 60);
}

async function doSaveLockType() {
  const name = ($('#lt-name').value || '').trim();
  if (!name) return toast('请填写类型名称', 'err');
  const body = {
    name,
    need_deveui: $('#lt-deveui').checked ? 1 : 0,
    need_imei: $('#lt-imei').checked ? 1 : 0,
    remark: ($('#lt-remark').value || '').trim(),
  };
  try {
    if (EDIT_LT_ID) {
      await api('/lock-types/' + EDIT_LT_ID, { method: 'PUT', body: JSON.stringify(body) });
      toast('门锁类型已更新', 'ok');
    } else {
      body.code = ($('#lt-code').value || '').trim();
      await api('/lock-types', { method: 'POST', body: JSON.stringify(body) });
      toast('门锁类型已新增', 'ok');
    }
    closeModal('modal-lock-type');
    await loadOptions();
    loadLockTypes();
    fillLockOptions();
    loadDevices();
  } catch (e) { toast(e.message, 'err'); }
}

async function delLockType(id) {
  const r = LOCK_TYPE_ROWS.find(x => x.id === id);
  if (!r) return;
  if (!confirm(`确认删除门锁类型「${r.name}」？\n已被设备使用的类型无法删除。`)) return;
  try {
    await api('/lock-types/' + id, { method: 'DELETE' });
    toast('已删除', 'ok');
    await loadOptions();
    loadLockTypes();
    fillLockOptions();
  } catch (e) { toast(e.message, 'err'); }
}

async function loadDeviceModels() {
  try {
    MODEL_ROWS = await api('/device-models');
    const list = MODEL_ROWS;
    DEVICE_MODELS = list.map(r => ({ name: r.name, brand: r.brand || '', remark: r.remark || '' }));
    $('#device-models-tbl tbody').innerHTML = list.map(r => `<tr>
      <td class="mono">${esc(r.name)}</td>
      <td>${esc(r.brand || '-')}</td>
      <td>${esc(r.remark || '-')}</td>
      <td>
        <button class="btn btn-sm" onclick="openDeviceModelModal(${r.id})">编辑</button>
        <button class="btn btn-sm btn-danger" onclick="delDeviceModel(${r.id})">删除</button>
      </td></tr>`).join('') || '<tr><td colspan="4" class="empty">暂无设备型号，点击右上角「+ 新增设备型号」</td></tr>';
    fillModelOptions();
  } catch (e) { toast(e.message, 'err'); }
}

let MODEL_ROWS = [];
async function openDeviceModelModal(id) {
  if (id && !MODEL_ROWS.length) { try { MODEL_ROWS = await api('/device-models'); } catch (e) {} }
  const r = id ? MODEL_ROWS.find(x => x.id === id) : null;
  EDIT_DM_ID = id || null;
  $('#dm-title').textContent = r ? '编辑设备型号' : '新增设备型号';
  $('#dm-name').value = r ? r.name : '';
  $('#dm-brand').value = r ? (r.brand || '') : '';
  $('#dm-remark').value = r ? (r.remark || '') : '';
  openModal('modal-device-model');
  setTimeout(() => $('#dm-name').focus(), 60);
}

async function doSaveDeviceModel() {
  const name = ($('#dm-name').value || '').trim();
  if (!name) return toast('请填写设备型号', 'err');
  const body = { name, brand: ($('#dm-brand').value || '').trim(), remark: ($('#dm-remark').value || '').trim() };
  try {
    if (EDIT_DM_ID) {
      await api('/device-models/' + EDIT_DM_ID, { method: 'PUT', body: JSON.stringify(body) });
      toast('设备型号已更新', 'ok');
    } else {
      await api('/device-models', { method: 'POST', body: JSON.stringify(body) });
      toast('设备型号已新增', 'ok');
    }
    closeModal('modal-device-model');
    await loadOptions();
    loadDeviceModels();
    fillModelOptions();
    loadDevices();
  } catch (e) { toast(e.message, 'err'); }
}

async function delDeviceModel(id) {
  const list = await api('/device-models').catch(() => []);
  const r = list.find(x => x.id === id);
  if (!r) return;
  if (!confirm(`确认删除设备型号「${r.name}」？\n已有设备使用的型号无法删除。`)) return;
  try {
    await api('/device-models/' + id, { method: 'DELETE' });
    toast('已删除', 'ok');
    await loadOptions();
    loadDeviceModels();
    fillModelOptions();
  } catch (e) { toast(e.message, 'err'); }
}

/* ================= 设备记录（开门/报警） ================= */
const REC_PAGE_SIZE = 20;
function switchRecTab(t) {
  recTab = t;
  recOffset = 0;
  $('#rec-tab-unlocks').classList.toggle('active', t === 'unlocks');
  $('#rec-tab-alarms').classList.toggle('active', t === 'alarms');
  $('#rec-unlocks').hidden = t !== 'unlocks';
  $('#rec-alarms').hidden = t !== 'alarms';
  loadRecords();
}
function recGoPage(n) {
  recOffset = Math.max(0, (n - 1) * REC_PAGE_SIZE);
  loadRecords();
}
async function loadRecords() {
  try {
    const dev = $('#rec-dev').value.trim();
    const p = new URLSearchParams();
    if (dev) p.set('device_id', dev);
    p.set('limit', REC_PAGE_SIZE);
    p.set('offset', recOffset);
    p.set('with_total', 1);
    const isUnlock = recTab === 'unlocks';
    const r = await api((isUnlock ? '/records/unlocks?' : '/records/alarms?') + p.toString());
    const rows = Array.isArray(r) ? r : (r.items || []);
    const total = Array.isArray(r) ? rows.length : (r.total || 0);
    const page = Math.floor(recOffset / REC_PAGE_SIZE) + 1;
    const tb = $(isUnlock ? '#rec-unlocks-tbl tbody' : '#rec-alarms-tbl tbody');
    if (isUnlock) {
      tb.innerHTML = rows.map(r => `<tr>
        <td>${fmtTime(r.open_time)}</td>
        <td class="mono">${esc(r.device_id)}</td>
        <td>${esc(r.room_name || r.dev_name || '-')}</td>
        <td>${esc(r.resident_name || r.phone || '-')}</td>
        <td><span class="badge blue">${esc(CMD_META.unlock_methods[r.method] || ('方式' + (r.method ?? '-')))}</span></td>
        <td>${r.battery ?? '-'}</td>
        <td>${r.signal ?? '-'}</td></tr>`).join('') ||
        `<tr><td colspan="7" class="empty">${dev ? '没有匹配的开门记录' : '暂无开门记录'}</td></tr>`;
    } else {
      tb.innerHTML = rows.map(r => `<tr>
        <td>${fmtTime(r.event_time)}</td>
        <td class="mono">${esc(r.device_id)}</td>
        <td>${esc(r.room_name || r.dev_name || '-')}</td>
        <td><span class="badge err">${esc(r.message || ('代码' + r.code))}</span></td>
        <td class="mono">${r.code ?? '-'}</td></tr>`).join('') ||
        `<tr><td colspan="5" class="empty">${dev ? '没有匹配的报警记录' : '暂无报警记录'}</td></tr>`;
    }
    const pg = $('#rec-pager');
    if (pg) pg.innerHTML = total ? pagerHtml(total, page, REC_PAGE_SIZE, 'recGoPage') : '';
  } catch (e) { toast(e.message, 'err'); }
}

/* ================= 二维码生成 ================= */
// datetime-local 值 → Unix 秒级时间戳；无值返回 null
function dtToUnix(v) {
  if (!v) return null;
  const t = new Date(v).getTime();
  return isNaN(t) ? null : Math.floor(t / 1000);
}
// Unix 时间戳 → 4 字节 8 位大写 hex
function unixToHex4(ts) {
  if (ts === null || ts < 946684800 || ts > 4102444800) return null;
  return ts.toString(16).toUpperCase().padStart(8, '0');
}
// 初始化二维码页默认时间：起始=当前，结束=30 天后
function initQrTimes() {
  const now = new Date();
  const end = new Date(now.getTime() + 30 * 86400 * 1000);
  const fmt = d => {
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  };
  $('#qr-t1').value = fmt(now);
  $('#qr-t2').value = fmt(end);
  qrTimeHint();
}
function qrTimeHint() {
  const map = [['qr-t1', 'qr-t1-hint'], ['qr-t2', 'qr-t2-hint']];
  for (const [inp, hint] of map) {
    const ts = dtToUnix($(inp).value);
    const hex = unixToHex4(ts);
    $(hint).textContent = (ts && hex) ? `Unix时间戳 ${ts} → 4字节 hex ${hex}` : '请选择有效日期和时间';
  }
}
function fillQrDevices() {
  const sel = $('#qr-dev');
  const cur = sel.value;
  const opts = DEVICES.map(d =>
    `<option value="${esc(d.device_id)}">${esc(d.device_id)}${d.name ? ' · ' + esc(d.name) : ''}</option>`).join('');
  sel.innerHTML = opts + (opts ? '' : '<option value="">-- 暂无设备，请在设备管理添加 --</option>');
  if (cur) sel.value = cur;
  if (!$('#qr-t1').value) initQrTimes();
}
async function genQrcode() {
  const dev = $('#qr-dev').value.trim();
  const uid = $('#qr-uid').value.trim();
  const s1 = dtToUnix($('#qr-t1').value);
  const s2 = dtToUnix($('#qr-t2').value);
  const h1 = unixToHex4(s1), h2 = unixToHex4(s2);
  if (!dev || dev.length < 10 || dev.length > 20) return toast('设备ID须为 10-20 位', 'err');
  if (!/^\d{4}$/.test(uid)) return toast('用户ID须为 4 位数字', 'err');
  if (!h1 || !h2) return toast('请选择有效的起始/结束日期和时间', 'err');
  if (s1 > s2) return toast('起始时间不能晚于结束时间', 'err');
  const url = `/api/qrcode.png?device_id=${encodeURIComponent(dev)}&user_id=${uid}&t_start=${s1}&t_end=${s2}`;
  try {
    const r = await fetch(url);
    if (!r.ok) {
      const e = await r.json().catch(() => ({}));
      throw new Error(e.detail || ('生成失败(' + r.status + ')'));
    }
    const content = r.headers.get('X-QR-Content') || (dev + uid + h1 + h2);
    const blob = URL.createObjectURL(await r.blob());
    const img = $('#qr-img');
    img.src = blob;
    img.hidden = false;
    $('#qr-empty').hidden = true;
    $('#qr-content').textContent = content;
    const dl = $('#qr-download');
    dl.href = blob;
    dl.hidden = false;
    dl.download = 'qr_' + dev + '_' + uid + '.png';
  } catch (e) { toast(e.message, 'err'); }
}

/* ================= 指令记录 ================= */
async function loadMeta() {
  const m = await api('/presets');
  PRESETS = m.presets;
  CMD_META = m;
  CMD_NAMES = m.cmd_names;
  const sel = $('#log-cmd');
  sel.innerHTML = '<option value="">全部命令</option>' +
    Object.entries(m.cmd_names).map(([k, v]) => `<option value="${k}">${k} ${esc(v)}</option>`).join('');
  renderPresets();
  autofillAll(false);
}
async function loadLogs(append) {
  try {
    const p = new URLSearchParams();
    if ($('#log-dev').value) p.set('device_id', $('#log-dev').value.trim());
    if ($('#log-dir').value) p.set('direction', $('#log-dir').value);
    if ($('#log-cmd').value) p.set('cmd', $('#log-cmd').value);
    if ($('#log-q').value) p.set('q', $('#log-q').value.trim());
    p.set('limit', 200); p.set('offset', logOffset);
    const rows = await api('/logs?' + p.toString());
    const tb = $('#logs-tbl tbody');
    const html = rows.map(r => `<tr>
      <td>${fmtTime(r.ts, true)}</td>
      <td>${r.direction === 'up' ? '<span class="badge ok">↑上行</span>' : '<span class="badge blue">↓下行</span>'}</td>
      <td class="mono">${esc(r.device_id || '-')}</td>
      <td><span class="mono" style="color:var(--primary)">${r.cmd}</span><br><span style="font-size:11px;color:var(--text2)">${esc(r.cmd_name || '')}</span></td>
      <td class="mono">${esc(r.task_id || '-')}</td>
      <td style="max-width:180px">${esc(r.note || '')}</td>
      <td class="mono" style="max-width:260px">${esc(r.plain || '')}</td>
      <td class="mono" style="max-width:300px;color:var(--text2)">${esc(r.raw || '')}</td></tr>`).join('');
    if (append) tb.insertAdjacentHTML('beforeend', html);
    else tb.innerHTML = html || '<tr><td colspan="8" class="empty">暂无记录</td></tr>';
  } catch (e) { toast(e.message, 'err'); }
}

/* ================= 调试控制台 ================= */
function renderPresets() {
  $('#preset-list').innerHTML = PRESETS.map((p, i) => `
    <div class="preset-item">
      <div class="p-head" onclick="togglePreset(${i})">
        <span class="p-name">${esc(p.label)}</span><span class="p-cmd">${p.cmd}</span>
      </div>
      <div class="p-desc">${esc(p.desc)}</div>
      <div class="p-body" id="preset-body-${i}" hidden>
        ${p.fields.map(f => `<div class="form-item"><label>${esc(f.label)}</label>
          ${f.type === 'select'
            ? `<select class="input-block" data-key="${f.key}">${f.options.map(o => `<option value="${o[0]}" ${o[0] === f.default ? 'selected' : ''}>${esc(o[1])}</option>`).join('')}</select>`
            : `<input class="input-block" data-key="${f.key}" type="${f.type === 'number' ? 'number' : 'text'}" value="${esc(f.default || '')}" placeholder="${esc(f.placeholder || '')}">`}
        </div>`).join('')}
        <button class="btn btn-primary btn-block" onclick="sendPreset('${p.name}')">发送 ${p.cmd}</button>
      </div>
    </div>`).join('');
  // 0x63：切换操作类型时，动态提示“凭证”字段应填什么（蓝牙/卡号/指纹512字节等）
  PRESETS.forEach((p, i) => {
    if (!p.op_cred || !Object.keys(p.op_cred).length) return;
    const body = $('#preset-body-' + i);
    const sel = body.querySelector('select[data-key="op"]');
    const secret = body.querySelector('[data-key="secret"]');
    if (!sel || !secret) return;
    const label = secret.closest('.form-item').querySelector('label');
    const apply = () => {
      const hint = p.op_cred[sel.value];
      if (!hint) return;
      label.textContent = '凭证：' + hint;
      secret.placeholder = hint.indexOf('512') >= 0
        ? '粘贴指纹特征值：1024 个 hex 字符（512 字节）'
        : (sel.value === '4' || sel.value === '26' || sel.value === '36'
          ? '留空=平台随机生成 10 字节蓝牙密码' : 'HEX，留空=FF 占位');
    };
    sel.addEventListener('change', apply);
    apply();
  });
}
function togglePreset(i) {
  const b = $('#preset-body-' + i);
  b.hidden = !b.hidden;
  if (!b.hidden) refreshCurrentDevice().then(() => autofillAccount(i, false));
}

/* 账号自动填充：注册成功后，管理员手机号/密码从设备表（数据库）自动带出
   0x63 两类指令：管理员账号 + 用户账号默认同管理员
   其余指令（蓝牙开门/解绑/恢复出厂/设置IP/WiFi/功能）：phone、password 用管理员账号 */
const AUTOFILL_MAP = {
  add_user:       { admin_phone: 'phone', admin_pwd: 'pwd', user_phone: 'phone', user_pwd: 'pwd' },
  add_credential: { admin_phone: 'phone', admin_pwd: 'pwd', user_phone: 'phone', user_pwd: 'pwd' },
  add_face:       { admin_phone: 'phone', admin_pwd: 'pwd', user_phone: 'phone', user_pwd: 'pwd' },
  open_door:      { phone: 'phone', password: 'pwd', bt_pwd: 'bt' },
  unbind:         { phone: 'phone', password: 'pwd' },
  factory_reset:  { phone: 'phone', password: 'pwd' },
  set_ip:         { phone: 'phone', password: 'pwd' },
  wifi:           { phone: 'phone', password: 'pwd' },
  feature:        { phone: 'phone', password: 'pwd' }
};
function currentConsoleDevice() { return $('#console-dev').value; }
function deviceAccount() {
  const d = DEVICES.find(x => x.device_id === currentConsoleDevice());
  if (!d || !d.admin_phone) return null;
  return { phone: d.admin_phone, pwd: d.admin_pwd || '', bt: d.bt_pwd || '' };
}
/* 每次展开面板/切换设备前，从服务器拉取该设备最新数据（管理员账号、蓝牙密码），
   不依赖页面打开时缓存的设备列表 —— 注册成功后无需刷新页面即可看到 */
async function refreshCurrentDevice() {
  const dev = currentConsoleDevice();
  if (!dev) return;
  try {
    const r = await api('/devices/' + dev);
    if (r && r.device) {
      const i = DEVICES.findIndex(x => x.device_id === dev);
      if (i >= 0) DEVICES[i] = Object.assign({}, DEVICES[i], r.device);
      else DEVICES.push(r.device);
      renderDevInfo();
    }
  } catch (e) { /* 静默：拉不到就用缓存 */ }
}
function autofillAccount(idx, force) {
  const p = PRESETS[idx];
  const map = p && AUTOFILL_MAP[p.name];
  if (!map) return;
  const acc = deviceAccount();
  if (!acc) return;
  const body = $('#preset-body-' + idx);
  if (!body) return;
  const put = (key, val) => {
    const el = body.querySelector(`[data-key="${key}"]`);
    if (!el || !val) return;
    if (force || !el.value.trim()) el.value = val;
  };
  Object.keys(map).forEach(key => put(key, acc[map[key]] || ''));
}
function autofillAll(force) { PRESETS.forEach((_, i) => autofillAccount(i, !!force)); }
let LAST_AUTOFILL_DEV = null;
function fillConsoleDevices() {
  const sel = $('#console-dev');
  const cur = sel.value;
  sel.innerHTML = '<option value="">-- 选择设备 --</option>' +
    DEVICES.map(d => `<option value="${esc(d.device_id)}">${esc(d.device_id)}${d.name ? ' · ' + esc(d.name) : ''}${d.online ? ' ●在线' : ''}${d.admin_phone ? '' : ' · 未注册'}</option>`).join('');
  if (cur) sel.value = cur;
  renderDevInfo();
  const dev = currentConsoleDevice();
  const force = dev !== LAST_AUTOFILL_DEV;   // 换设备才强制覆盖，避免刷新设备列表时冲掉手填内容
  LAST_AUTOFILL_DEV = dev;
  autofillAll(force);
}
function renderDevInfo() {
  const d = DEVICES.find(x => x.device_id === currentConsoleDevice());
  if (!d) { $('#console-dev-info').innerHTML = ''; return; }
  const acc = d.admin_phone
    ? `管理员：<b>${esc(d.admin_phone)}</b> / <b>${esc(d.admin_pwd || '-')}</b>`
    : '<span class="muted">管理员：未注册（注册成功 0x13 后自动带出）</span>';
  $('#console-dev-info').innerHTML =
    `状态：${d.online ? '在线' : '离线'} · 电量：${d.battery ?? '-'}% · 信号：${d.signal ?? '-'}`
    + ` · ${acc}` + (d.bt_pwd ? ` · 蓝牙密码：<span class="mono">${esc(d.bt_pwd)}</span>` : '');
}
async function sendPreset(name) {
  const dev = currentConsoleDevice();
  if (!dev) return toast('请先选择目标设备', 'err');
  const preset = PRESETS.find(p => p.name === name);
  const params = {};
  document.querySelectorAll(`#preset-body-${PRESETS.indexOf(preset)} [data-key]`).forEach(el => params[el.dataset.key] = el.value);
  try {
    const r = await api(`/devices/${dev}/command`, { method: 'POST', body: JSON.stringify({ type: 'preset', name, params }) });
    toast(r.sent ? '指令已下发，等待设备响应' : (r.message || '设备离线，指令已缓存'),
          r.sent || r.queued ? 'ok' : '');
    setTimeout(loadConsoleTasks, 500);
  } catch (e) { toast(e.message, 'err'); }
}
async function sendRaw() {
  const dev = currentConsoleDevice();
  if (!dev) return toast('请先选择目标设备', 'err');
  try {
    const r = await api(`/devices/${dev}/command`, { method: 'POST', body: JSON.stringify({ type: 'raw', cmd: $('#raw-cmd').value.trim(), hex: $('#raw-hex').value.trim() }) });
    toast(r.sent ? '原始指令已下发' : (r.message || '设备离线，指令已缓存'), r.sent || r.queued ? 'ok' : '');
    setTimeout(loadConsoleTasks, 500);
  } catch (e) { toast(e.message, 'err'); }
}
async function loadConsoleTasks() {
  try {
    const rows = await api('/tasks');
    $('#console-tasks tbody').innerHTML = rows.slice(0, 30).map(t =>
      `<tr><td>${fmtTime(t.created_at)}</td><td class="mono">${esc(t.device_id)}</td>
       <td>${esc(t.name)} <span class="mono" style="color:var(--primary)">${t.cmd}</span></td>
       <td>${taskBadge(t.status)}</td><td style="max-width:160px">${esc(t.result || '')}</td></tr>`).join('')
      || '<tr><td colspan="5" class="empty">暂无任务</td></tr>';
  } catch (e) {}
}

/* ---------- 实时报文流 ---------- */
let DEV_RELOAD_TIMER = null;
// 设备上下线事件可能瞬间爆发（例如 DTU 反复重连），合并 1.5 秒内的刷新。
// 刷新走 syncDevices()：可见行没变化时只更新状态单元格，不重建整张表，
// 否则按钮在点击瞬间被替换，用户会觉得「列表一直在闪、点不动」。
function scheduleDeviceReload() {
  if (DEV_RELOAD_TIMER) return;
  DEV_RELOAD_TIMER = setTimeout(() => {
    DEV_RELOAD_TIMER = null;
    syncDevices();
  }, 1500);
}
function connectWS() {
  if (WS) try { WS.close(); } catch (e) {}
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  WS = new WebSocket(`${proto}://${location.host}/ws/stream?token=${encodeURIComponent(TOKEN)}`);
  WS.onopen = () => { $('#ws-status').classList.add('on'); $('#ws-text').textContent = '实时通道已连接'; };
  WS.onclose = () => { $('#ws-status').classList.remove('on'); $('#ws-text').textContent = '实时通道断开'; };
  WS.onmessage = ev => {
    let evt; try { evt = JSON.parse(ev.data); } catch (e) { return; }
    if (evt.type === 'frame') appendStream(evt);
    else if (evt.type === 'task') { loadConsoleTasks(); credTaskEvent(evt); }
    else if (evt.type === 'queue') { loadConsoleTasks(); }
    else if (evt.type === 'ota') {
      // 固件升级进度：页面可见时即时刷新任务表（避免只靠定时轮询）
      if (CUR_PAGE === 'fw-upgrade') loadFwJobs(true);
      if (evt.status === 'ok') toast(`设备 ${evt.device_id} 固件升级成功`, 'ok');
      else if (evt.status === 'fail') toast(`设备 ${evt.device_id} 固件升级失败：${evt.message || ''}`, 'err');
    }
    else if (evt.type === 'alarm') {
      toast(`⚠ 收到报警: ${evt.message} (${evt.device_id})`, 'err');
      // 只有停留在第一页时才刷新，避免看历史页码时被新记录顶回第一页
      if (CUR_PAGE === 'records' && recOffset === 0) loadRecords();
    }
    else if (evt.type === 'unlock') {
      toast(`开锁上报: ${evt.method_name} ${evt.device_id}`);
      if (CUR_PAGE === 'records' && recOffset === 0) loadRecords();
    }
    else if (evt.type === 'qrcode') {
      const txt = evt.result === 1 ? `二维码校验成功，已通知设备开锁 (${evt.device_id} 用户${evt.user_id})`
                                   : `二维码校验失败: ${evt.result_text} (${evt.device_id})`;
      toast((evt.result === 1 ? '' : '⚠ ') + txt, evt.result === 1 ? '' : 'err');
    }
    else if (evt.type === 'device_online' || evt.type === 'device_offline') { scheduleDeviceReload(); }
    else if (evt.type === 'device_register_failed') {
      toast(`设备 ${evt.device_id} 注册失败（设备返回结果=${evt.result ?? '?'}），请确认设备是否已注册或恢复出厂后重试`, 'err');
      loadDevices();
    }
    else if (evt.type === 'device_registered') {
      // 注册成功：设备表已写入管理员账号与蓝牙密码，立即重新拉取并回填，不必刷新页面
      toast(`设备 ${evt.device_id} 注册成功` +
        (evt.bt_pwd ? `，蓝牙密码 ${evt.bt_pwd}` : '，管理员账号已记录'), 'ok');
      const sel = $('#console-dev');
      if (sel && !sel.value) sel.value = evt.device_id;   // 未选设备时自动切到刚注册的设备
      loadDevices().then(fillConsoleDevices);
    }
  };
}
function appendStream(f) {
  if ($('#stream-pause').checked) return;
  const el = $('#stream');
  const time = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  const dir = f.direction === 'up' ? '↑ 上行' : '↓ 下行';
  const note = $('#stream-hexonly').checked ? '' : (f.note ? `  <span class="note">${esc(f.note)}</span>` : '');
  const line = document.createElement('div');
  line.className = 'line';
  line.innerHTML = `<span class="t">[${time}]</span> <span class="${f.direction}">${dir}</span> <span class="cmd-tag">${f.cmd} ${esc(f.cmd_name || '')}</span>${note}\n<span class="t">dev:</span>${esc(f.device_id || '-')} <span class="t">task:</span>${esc(f.task_id || '-')}\n<span class="t">plain:</span>${esc(f.plain || '')}\n<span class="t">raw:</span>${esc(f.raw || '')}`;
  el.appendChild(line);
  if (++streamCount > 500) { el.removeChild(el.firstChild); streamCount--; }
  el.scrollTop = el.scrollHeight;
}
function clearStream() { $('#stream').innerHTML = ''; streamCount = 0; }

/* ================= 事件绑定 ================= */
$$('#nav a').forEach(a => a.onclick = () => { switchPage(a.dataset.page); location.hash = a.dataset.page; });
/* 浏览器前进/后退、直接改 hash 时同步切页 */
window.addEventListener('hashchange', () => {
  const p = (location.hash || '').replace('#', '');
  if (p && PAGE_TITLES[p] && p !== CUR_PAGE) switchPage(p);
});
$('#dev-search').onkeydown = e => { if (e.key === 'Enter') { DEV_PAGE = 1; loadDevices(); } };
/* 输入即筛选：只对内存里的列表重绘，不发请求 */
let DEV_SEARCH_TIMER = null;
$('#dev-search').oninput = () => {
  clearTimeout(DEV_SEARCH_TIMER);
  DEV_SEARCH_TIMER = setTimeout(() => { DEV_PAGE = 1; renderDevices(); }, 250);
};
$('#acc-search').oninput = () => renderAccounts();
$('#assign-search').onkeydown = e => { if (e.key === 'Enter') loadAssignList(); };
['#login-account', '#login-pwd'].forEach(sel => {
  const el = $(sel);
  if (el) el.addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });
});

boot();

// 支持 #stock 之类的深链，登录后停留在当前页（switchPage 内部会拦截无权限页面）
function applyHashPage() {
  const p = (location.hash || '').replace('#', '');
  if (p && PAGE_TITLES[p] && p !== 'dashboard') switchPage(p);
  else switchPage('dashboard');
}

/* ================= 固件升级（OTA：0x46/0x47/0x37/0x39/0x38） ================= */
let FW_PKGS = [];
let FW_SEL = null;          // 当前选中的固件包
let FW_TARGETS = [];
let FW_POLL = null;
let FW_JOB_STATUS_LAST = {};   // 监听任务转成功，自动刷新目标设备列表

const FW_JOB_STATUS = {
  queued: ['gray', '排队中'], running: ['blue', '升级中'], flashing: ['warn', '校验/重启'],
  ok: ['ok', '成功'], fail: ['err', '失败'], cancel: ['gray', '已取消']
};

function fmtSize(n) {
  n = n || 0;
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1048576).toFixed(2) + ' MB';
}
function fwHex32(v) { return ((v || 0) >>> 0).toString(16).toUpperCase().padStart(8, '0'); }

function loadFwPkgsPage() {
  fillFwOptions();
  loadFwPkgs();
}

function loadFwUpgradePage() {
  fillFwOptions();
  loadFwPkgs().then(() => { fwSyncPkgSelect(); loadFwTargets(); });
  loadFwJobs();
  if (!FW_POLL) {
    FW_POLL = setInterval(() => { if (CUR_PAGE === 'fw-upgrade') loadFwJobs(true); }, 2500);
  }
}

async function fillFwOptions() {
  try {
    const o = await api('/options');
    const lt = $('#fw-lock-type'), md = $('#fw-model');
    if (lt && !lt.dataset.filled) {
      lt.innerHTML = '<option value="">不限（通用固件）</option>' +
        (o.lock_types || []).map(t => `<option value="${esc(t.code)}">${esc(t.name)}</option>`).join('');
      lt.dataset.filled = '1';
    }
    if (md && !md.dataset.filled) {
      md.innerHTML = '<option value="">不限（通用固件）</option>' +
        (o.device_models || []).map(m => `<option value="${esc(m.name)}">${esc(m.name)}</option>`).join('');
      md.dataset.filled = '1';
    }
  } catch (e) { /* 字典拉取失败不阻塞页面 */ }
}

async function loadFwPkgs() {
  try {
    FW_PKGS = await api('/firmware/pkgs');
  } catch (e) { toast(e.message, 'err'); return; }
  const tb = $('#fw-pkgs-tbl tbody');
  tb.innerHTML = FW_PKGS.map(p => `<tr data-id="${p.id}" class="${FW_SEL && FW_SEL.id === p.id ? 'sel' : ''}"
      onclick="selectFwPkg(${p.id})">
      <td>${esc(p.name)}${p.remark ? `<div class="muted" style="font-size:11px">${esc(p.remark)}</div>` : ''}</td>
      <td>${esc(p.version || '-')}</td>
      <td>${p.lock_type ? esc(p.lock_type_name || p.lock_type) : '<span class="muted">不限</span>'}</td>
      <td>${p.model ? esc(p.model) : '<span class="muted">不限</span>'}</td>
      <td class="fw-mono">${fmtSize(p.size)}</td>
      <td class="fw-mono">${p.packets || 0}</td>
      <td class="fw-mono">${fwHex32(p.checksum)}</td>
      <td class="act-cell">
        <button class="btn btn-sm btn-primary" onclick="event.stopPropagation();fwGotoUpgrade(${p.id})">升级</button>
        <button class="btn btn-sm" onclick="event.stopPropagation();fwDownload(${p.id})">下载</button>
        <button class="btn btn-sm btn-danger" onclick="event.stopPropagation();fwDelete(${p.id})">删除</button>
      </td></tr>`).join('') ||
    '<tr><td colspan="8" class="muted">暂无固件包，点击右上角「上传固件」</td></tr>';
  fwSyncPkgSelect();
  fwSyncPkgInfo();
  if (FW_SEL && !FW_PKGS.some(p => p.id === FW_SEL.id)) {
    FW_SEL = null;
    fwSyncPkgSelect();
    fwSyncPkgInfo();
    loadFwTargets();
  }
}

/* 升级管理页：固件包下拉 */
function fwSyncPkgSelect() {
  const sel = $('#fw-pkg-select');
  if (!sel) return;
  if (!FW_PKGS.length) {
    sel.innerHTML = '<option value="">暂无固件包，请先到「固件管理」上传</option>';
    sel.value = '';
    return;
  }
  const cur = FW_SEL ? String(FW_SEL.id) : '';
  sel.innerHTML = '<option value="">请选择固件包…</option>' + FW_PKGS.map(p =>
    `<option value="${p.id}">${esc(p.name)}${p.version ? ' ' + esc(p.version) : ''}`
    + `${p.model ? ' · ' + esc(p.model) : ''}</option>`).join('');
  sel.value = FW_PKGS.some(p => String(p.id) === cur) ? cur : '';
}

/* 升级管理页：当前固件包信息 */
function fwSyncPkgInfo() {
  const el = $('#fw-pkg-info');
  if (!el) return;
  if (!FW_SEL) {
    el.textContent = '请选择要下发的固件包；下方只列出与固件「门锁类型 + 设备型号」匹配的设备。';
    return;
  }
  const p = FW_SEL;
  el.innerHTML = `已选 <b>${esc(p.name)}</b>${p.version ? ' ' + esc(p.version) : ''}`
    + ` · 门锁类型 ${p.lock_type ? esc(p.lock_type_name || p.lock_type) : '不限'}`
    + ` · 型号 ${p.model ? esc(p.model) : '不限'}`
    + ` · ${fmtSize(p.size)} / ${p.packets || 0} 包`
    + ` · 累加和 <b class="fw-mono">${fwHex32(p.checksum)}</b>`;
}

function fwPickPkg(val) {
  const id = parseInt(val, 10);
  FW_SEL = FW_PKGS.find(p => p.id === id) || null;
  fwSyncPkgInfo();
  loadFwTargets();
}

/* 固件管理 → 直接带上该固件包跳到升级管理 */
function fwGotoUpgrade(id) {
  FW_SEL = FW_PKGS.find(p => p.id === id) || null;
  switchPage('fw-upgrade');
}

function selectFwPkg(id) {
  FW_SEL = FW_PKGS.find(p => p.id === id) || null;
  document.querySelectorAll('#fw-pkgs-tbl tbody tr').forEach(tr => {
    tr.classList.toggle('sel', FW_SEL && String(FW_SEL.id) === tr.dataset.id);
  });
  fwSyncPkgSelect();
  fwSyncPkgInfo();
}

async function loadFwTargets() {
  const tb = $('#fw-targets-tbl tbody');
  if (!FW_SEL) {
    tb.innerHTML = '<tr><td colspan="6" class="muted">请先在上方选择固件包</td></tr>';
    $('#fw-target-hint').textContent = '请先在上方选择一个固件包';
    $('#fw-target-title').textContent = '升级目标设备';
    FW_TARGETS = [];
    return;
  }
  let r;
  try {
    r = await api(`/firmware/targets?pkg_id=${FW_SEL.id}`);
  } catch (e) { toast(e.message, 'err'); return; }
  FW_TARGETS = r.devices || [];
  $('#fw-target-title').textContent =
    `升级目标设备 · ${FW_SEL.name} ${FW_SEL.version || ''}`.trim();
  const ca = $('#fw-check-all'); if (ca) ca.checked = false;
  fwRenderTargets();
}

function fwRenderTargets() {
  const tb = $('#fw-targets-tbl tbody');
  if (!FW_SEL) return;
  const onlyMatch = !!($('#fw-only-match') && $('#fw-only-match').checked);
  const q = (($('#fw-target-q') && $('#fw-target-q').value) || '').trim().toUpperCase();
  const all = FW_TARGETS || [];
  const shown = all.filter(d => {
    if (onlyMatch && !d.match) return false;
    if (q && !((d.device_id || '').toUpperCase().includes(q)
      || (d.name || '').toUpperCase().includes(q))) return false;
    return true;
  });
  const matched = all.filter(d => d.match).length;
  const mismatched = all.length - matched;
  const sameVer = all.filter(d => d.match && d.same_ver).length;
  const upgradable = all.filter(d => d.need_upgrade).length;
  const online = all.filter(d => d.need_upgrade && d.online).length;
  const notReg = all.filter(d => d.match && !d.registered && !d.same_ver).length;
  const pkgVer = FW_SEL ? fmtFwVer(FW_SEL.version) : '';
  let hint = `可升级 ${upgradable} 台（在线 ${online} 台）`;
  if (sameVer) hint += `；${sameVer} 台当前固件已是 ${pkgVer || '该版本'}，无需升级`;
  if (notReg) hint += `；${notReg} 台未入库、不可升级`;
  if (mismatched) {
    hint += `；另有 ${mismatched} 台门锁类型或型号与固件包不一致，灰显不可勾选`;
    if (!matched) hint += '。请检查固件包上填的型号/锁型是否与设备一致';
  }
  $('#fw-target-hint').textContent = hint;
  tb.innerHTML = shown.map(d => {
    const same = !!d.same_ver && !!d.match;
    const can = d.match && d.registered && !same;
    const tip = !d.match ? `不可升级：${d.mismatch_text}`
      : (same ? `无需升级：当前固件已是 ${fmtFwVer(d.fw_ver) || pkgVer}，与固件包版本一致`
        : (!d.registered ? '不可升级：设备未入库' : ''));
    return `<tr class="${(d.match && !same) ? '' : 'row-dim'}" title="${esc(tip)}">
      <td><input type="checkbox" class="fw-dev" value="${esc(d.device_id)}" ${can ? '' : 'disabled'}></td>
      <td class="mono">${esc(d.device_id)}${d.name ? `<div class="muted" style="font-size:11px">${esc(d.name)}</div>` : ''}${d.match ? '' : `<div class="fw-mismatch">${(d.mismatch || [d.mismatch_text]).map(x => `<span>${esc(x)}</span>`).join('')}</div>`}</td>
      <td>${esc(d.lock_type_name || d.lock_type || '-')}</td>
      <td>${esc(d.model || '-')}</td>
      <td class="fw-mono">${d.fw_ver ? esc(fmtFwVer(d.fw_ver)) : '-'}${same ? ' <span class="badge ok">无需升级</span>' : ''}</td>
      <td>${statusBadge(d)}${d.registered || d.status === 'pending' ? '' : '<div class="muted" style="font-size:11px">未入库</div>'}</td></tr>`;
  }).join('') ||
    '<tr><td colspan="6" class="muted">没有符合条件的设备</td></tr>';
}

function fwToggleAll(el) {
  document.querySelectorAll('.fw-dev').forEach(c => { if (!c.disabled) c.checked = el.checked; });
}

function fwChecked() {
  return [...document.querySelectorAll('.fw-dev:checked')].map(x => x.value);
}

async function fwDeploy() {
  if (!FW_SEL) return toast('请先在上方选择固件包', 'err');
  const ids = fwChecked();
  if (!ids.length) return toast('请勾选要升级的设备', 'err');
  // 版本已一致的设备不下发（列表可能已过期，勾选后再校验一次）
  const same = ids.filter(id => { const d = FW_TARGETS.find(x => x.device_id === id); return d && d.same_ver; });
  const send = ids.filter(id => !same.includes(id));
  if (!send.length) {
    return toast(`勾选设备的当前固件已是 ${fmtFwVer(FW_SEL.version) || '该版本'}，无需升级`, 'err');
  }
  if (!confirm(`确认把固件「${FW_SEL.name} ${FW_SEL.version || ''}」下发给 ${send.length} 台设备？`
    + (same.length ? `\n\n另有 ${same.length} 台当前固件已一致，将跳过。` : '')
    + '\n\n升级期间设备会重启，请勿断电；该设备的普通指令会自动排队。')) return;
  try {
    const r = await api('/firmware/deploy', {
      method: 'POST', body: JSON.stringify({ pkg_id: FW_SEL.id, device_ids: send })
    });
    const skipped = (r.results || []).filter(x => x.skipped).length;
    const bad = (r.results || []).filter(x => !x.ok && !x.skipped);
    let msg = `已启动 ${r.started} 台设备升级`;
    if (skipped) msg += `，${skipped} 台版本一致已跳过`;
    if (bad.length) msg += `，${bad.length} 台未开始（见任务说明）`;
    toast(msg, r.started ? 'ok' : 'err');
    if (bad.length) console.warn('升级未启动的设备：', bad);
    loadFwJobs();
    loadFwTargets();
  } catch (e) { toast(e.message, 'err'); }
}

async function fwQueryVer() {
  const ids = fwChecked();
  if (!ids.length) return toast('请勾选设备后再查询版本（0x46）', 'err');
  let n = 0;
  for (const id of ids) {
    try {
      await api(`/devices/${encodeURIComponent(id)}/command`, {
        method: 'POST', body: JSON.stringify({ type: 'preset', name: 'query_fw', params: {} })
      });
      n++;
    } catch (e) { console.warn('查询版本失败', id, e.message); }
  }
  toast(`已下发 ${n} 条查询版本指令（0x46），稍后刷新可看到设备上报的版本`, n ? 'ok' : 'err');
}

function openFwUpload() {
  fillFwOptions();
  ['#fw-file', '#fw-name', '#fw-version', '#fw-remark'].forEach(s => { const el = $(s); if (el) el.value = ''; });
  const lt = $('#fw-lock-type'), md = $('#fw-model');
  if (lt) lt.value = '';
  if (md) md.value = '';
  openModal('modal-fw-upload');
}

async function fwUpload() {
  const f = $('#fw-file').files[0];
  if (!f) return toast('请选择固件文件', 'err');
  const fd = new FormData();
  fd.append('file', f);
  fd.append('name', $('#fw-name').value.trim());
  fd.append('version', $('#fw-version').value.trim());
  fd.append('lock_type', $('#fw-lock-type').value);
  fd.append('model', $('#fw-model').value);
  fd.append('remark', $('#fw-remark').value.trim());
  const btn = $('#fw-upload-btn');
  btn.disabled = true;
  btn.textContent = '上传中…';
  try {
    const headers = TOKEN ? { Authorization: 'Bearer ' + TOKEN } : {};
    const r = await fetch('/api/firmware/pkgs', { method: 'POST', headers, body: fd });
    const d = await r.json().catch(() => ({}));
    if (r.status === 401) { showLogin('登录已过期，请重新登录'); return; }
    if (!r.ok) throw new Error(d.detail || ('上传失败(' + r.status + ')'));
    toast(`固件已上传：${d.packets} 包 / 累加和 ${fwHex32(d.checksum)}`, 'ok');
    closeModal('modal-fw-upload');
    await loadFwPkgs();
    selectFwPkg(d.id);
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = '上传固件';
  }
}

async function fwDownload(id) {
  try {
    const headers = TOKEN ? { Authorization: 'Bearer ' + TOKEN } : {};
    const r = await fetch(`/api/firmware/pkgs/${id}/download`, { headers });
    if (!r.ok) throw new Error('下载失败(' + r.status + ')');
    const blob = await r.blob();
    const a = document.createElement('a');
    const p = FW_PKGS.find(x => x.id === id) || {};
    a.href = URL.createObjectURL(blob);
    a.download = p.file_name || ('firmware_' + id + '.bin');
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 3000);
  } catch (e) { toast(e.message, 'err'); }
}

async function fwDelete(id) {
  const p = FW_PKGS.find(x => x.id === id) || {};
  if (!confirm(`确认删除固件包「${p.name || id}」？已下载到设备的内容不受影响。`)) return;
  try {
    await api(`/firmware/pkgs/${id}`, { method: 'DELETE' });
    toast('固件包已删除', 'ok');
    if (FW_SEL && FW_SEL.id === id) FW_SEL = null;
    loadFwPkgs();
    loadFwTargets();
  } catch (e) { toast(e.message, 'err'); }
}

async function loadFwJobs(silent) {
  let jobs = [];
  try {
    jobs = await api('/firmware/jobs?limit=50');
  } catch (e) {
    if (!silent) toast(e.message, 'err');
    return;
  }
  let justSucceeded = false;
  jobs.forEach(j => {
    if (FW_JOB_STATUS_LAST[j.id] && FW_JOB_STATUS_LAST[j.id] !== 'ok' && j.status === 'ok') {
      justSucceeded = true;
    }
    FW_JOB_STATUS_LAST[j.id] = j.status;
  });
  if (justSucceeded && FW_SEL) loadFwTargets();   // 升级成功后同步「当前固件」

  const tb = $('#fw-jobs-tbl tbody');
  if (!tb) return;
  tb.innerHTML = jobs.map(j => {
    const [cls, txt] = FW_JOB_STATUS[j.status] || ['gray', j.status];
    const total = j.total_pkts || 0;
    const sent = Math.min(j.sent_pkts || 0, total);
    const pct = total ? Math.round(sent * 100 / total) : (j.status === 'ok' ? 100 : 0);
    const running = ['queued', 'running', 'flashing'].includes(j.status);
    const durTxt = j.duration == null ? '-' : (running ? fmtDur(j.duration) + '…' : fmtDur(j.duration));
    const durTip = j.started_at
      ? `开始 ${fmtTime(j.started_at)}${j.finished_at ? '\n结束 ' + fmtTime(j.finished_at) : '\n进行中'}`
      : '尚未开始（排队等待设备上线）';
    const op = running
      ? `<button class="btn btn-sm btn-danger" onclick="fwCancelJob(${j.id})">取消</button>`
      : `<button class="btn btn-sm" onclick="fwRetryJob(${j.id})">重试</button>`;
    return `<tr>
      <td class="fw-mono">${fmtTime(j.created_at)}</td>
      <td class="mono">${esc(j.device_id)}</td>
      <td>${esc(j.fw_name || '-')}<span class="muted" style="font-size:11px"> ${esc(j.fw_version || '')}</span></td>
      <td><div class="fw-progress"><span class="bar"><i style="width:${pct}%"></i></span><b>${sent}/${total}</b></div></td>
      <td class="fw-mono" title="${esc(durTip)}">${durTxt}</td>
      <td><span class="badge ${cls}">${txt}</span></td>
      <td style="font-size:12px;color:var(--text2)">${esc(j.message || '-')}</td>
      <td class="act-cell">${op}</td></tr>`;
  }).join('') || '<tr><td colspan="8" class="muted">暂无升级任务</td></tr>';
}

async function fwClearJobs() {
  if (!confirm('确认清空全部升级任务记录？\n\n'
    + '进行中的升级任务会一并取消，设备可能停留在未完成状态（可重新升级）；'
    + '固件包和设备当前版本不受影响。')) return;
  try {
    const r = await api('/firmware/jobs', { method: 'DELETE' });
    toast(`已清空 ${r.deleted || 0} 条升级任务`
      + (r.cancelled ? `（其中 ${r.cancelled} 条进行中任务已取消）` : ''), 'ok');
    FW_JOB_STATUS_LAST = {};
    loadFwJobs();
  } catch (e) { toast(e.message, 'err'); }
}

async function fwCancelJob(id) {
  if (!confirm('确认取消该升级任务？设备可能停留在未完成状态（可重新升级）。')) return;
  try {
    await api(`/firmware/jobs/${id}/cancel`, { method: 'POST' });
    toast('已取消升级', 'ok');
    loadFwJobs();
  } catch (e) { toast(e.message, 'err'); }
}

async function fwRetryJob(id) {
  try {
    const r = await api(`/firmware/jobs/${id}/retry`, { method: 'POST' });
    toast(r.ok ? '已重新开始升级' : (r.message || '重试失败'), r.ok ? 'ok' : 'err');
    loadFwJobs();
  } catch (e) { toast(e.message, 'err'); }
}
