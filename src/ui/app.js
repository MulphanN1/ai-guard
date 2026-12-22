'use strict';

const RISKS = [
  ['Смена страны / прыжки по VPN-локациям', 'Критическая', 'Google и Anthropic жёстко триггерятся на «телепортацию». Держи один постоянный сервер и закрепи его кнопкой «Закрепить IP».'],
  ['Утечка прямого российского IP при обрыве VPN', 'Критическая', 'Один фоновый запрос Antigravity / agy.exe / Chrome без VPN палит реальный IP. Защищайся Firewall KS + Watchdog по маршруту 0.0.0.0/0.'],
  ['Google гео-метка IP = Россия (даже на евро-сервере)', 'Критическая', 'Если Google относит подсеть VPS/WARP к РФ, Gemini и Antigravity выдают FAILED_PRECONDITION / блок.'],
  ['Смешивание нескольких Google-аккаунтов в одном профиле', 'Высокая', 'Один профиль Chrome = один Google-аккаунт. Не смешивай основной и рабочий аккаунты.'],
  ['Утечка системного DNS Windows в РФ', 'Средняя', 'Antigravity и CLI используют системный DNS Windows. AI Guard включает строгий 1.1.1.1/1.0.0.1 DoH (NRPT) без UDP-отката.'],
  ['Утечка реального IP через WebRTC UDP', 'Средняя', 'Зависит от того, перехватывает ли твой VPN UDP-трафик (режим TUN обычно перехватывает).'],
  ['Tor, абьюз-метки, грязные публичные VPN', 'Средняя', 'Личный VPS или чистый платный VPN на голову безопаснее массовых бесплатных серверов.'],
  ['Часовой пояс и язык системы', 'Низкая', 'Вторичный сигнал, но легко синхронизировать кнопкой «Починить» в 1 клик.'],
];

const S = {
  cfg: {},
  apps: {},
  adm: null,
  pf: null,
  rtc: null,
  fw: null,
  wd: null,
  ah: null,
  history: [],
  fixPlan: null,
  busy: false,
  checkSeq: 0,
  tab: 'check',
  mode: 'simple',
  visible: true,
  procTimer: null,
  dangerLinkWarnAt: 0,
  autoLaunchedForCycle: false,
  updateInfo: null,
  appVersion: '6.0.2',
  githubRepo: 'MulphanN1/ai-guard',
};

const $ = (id) => document.getElementById(id);
const api = () => window.pywebview && window.pywebview.api;
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function maskIp(ip) {
  if (!ip) return '–';
  if (!S.cfg.hide_ip) return ip;
  if (ip.includes(':')) return ip.split(':').slice(0, 2).join(':') + ':****';
  const p = ip.split('.');
  return p.length === 4 ? `${p[0]}.${p[1]}.*.*` : '***';
}

function toast(msg, type = '', id = '') {
  if (id) {
    const old = document.getElementById(id);
    if (old) old.remove();
  }
  const el = document.createElement('div');
  if (id) el.id = id;
  el.className = 'toast ' + type;
  el.textContent = msg;
  $('toasts').appendChild(el);
  setTimeout(() => el.remove(), id ? 1400 : 3800);
}

async function copyText(text, label = 'Скопировано') {
  if (!text) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      throw new Error('fallback');
    }
    toast(label);
  } catch (_) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      toast(label);
    } catch (e) {
      toast('Не удалось скопировать: ' + e, 'err');
    }
  }
}

function applyZoom(pct, notify = false) {
  const z = Math.max(70, Math.min(200, Math.round(Number(pct) || 110)));
  S.cfg.ui_zoom = z;
  document.documentElement.style.setProperty('--zoom', String(z / 100));
  const sel = $('cfg-zoom');
  if (sel) {
    if (!Array.from(sel.options).some((o) => Number(o.value) === z)) {
      const opt = document.createElement('option');
      opt.value = String(z);
      opt.textContent = `${z}%`;
      sel.appendChild(opt);
    }
    sel.value = String(z);
  }
  if (notify) toast(`Масштаб: ${z}%`, '', 'zoom-toast');
}

async function stepZoom(delta, reset = false) {
  const cur = Number(S.cfg.ui_zoom) || 110;
  const next = reset ? 110 : Math.max(70, Math.min(200, cur + delta));
  applyZoom(next, true);
  if (api()) {
    try { S.cfg = await api().update_config({ ui_zoom: next }); } catch (_) {}
  }
}

/* ---------- Режим: Простой / Расширенный ---------- */
function setUiModeLocal(mode, persist = false) {
  const m = mode === 'advanced' ? 'advanced' : 'simple';
  S.mode = m;
  document.body.classList.toggle('mode-simple', m === 'simple');
  document.body.classList.toggle('mode-advanced', m === 'advanced');
  if (persist && api()) {
    api().set_ui_mode(m).then((c) => { S.cfg = c; applyCfg(); }).catch(() => {});
  }
  if (m === 'simple') {
    if (S.cfg.auto_heal_on_simple !== false && (!S.ah || (!S.ah.running && S.ah.phase !== 'ready'))) {
      startAutoHeal();
    } else if (S.ah) {
      renderSimpleState(S.ah);
    }
    if (S.procTimer) { clearInterval(S.procTimer); S.procTimer = null; }
  } else {
    if (S.ah && S.ah.running && api()) {
      api().stop_auto_heal().catch(() => {});
    }
    if (!S.pf && S.cfg.auto_check_on_start) runCheck(true);
    restartProcTimer();
  }
}

window.switchUiMode = (mode) => setUiModeLocal(mode, false);

/* ---------- Статус прав администратора ---------- */
function renderAdminStatus() {
  const a = S.adm || { is_admin: false, installed: false, target_matches: false };
  const btn = $('btn-simple-admin');
  if (btn) {
    if (a.is_admin && a.installed && a.target_matches) {
      btn.textContent = '🛡 Админ · без UAC';
      btn.classList.add('is-admin');
      btn.title = 'Запущено с правами администратора через Планировщик Windows (без окон UAC).';
    } else if (a.is_admin) {
      btn.textContent = '🛡 Админ (закрепить без UAC)';
      btn.classList.remove('is-admin');
      btn.title = 'Сейчас админ, но задачи Планировщика ещё не установлены — нажми для закрепления.';
    } else if (a.installed && a.target_matches) {
      btn.textContent = '🛡 Перезапустить от админа';
      btn.classList.remove('is-admin');
      btn.title = 'Задачи установлены — нажми, чтобы перезапуститься с правами админа без UAC.';
    } else {
      btn.textContent = '🛡 Включить права админа (без UAC)';
      btn.classList.remove('is-admin');
      btn.title = '1 раз подтвердить UAC — дальше всегда с правами администратора и без окон UAC.';
    }
  }
  const sAdm = $('side-adm');
  if (sAdm) {
    sAdm.textContent = a.is_admin ? (a.installed ? 'админ (б/UAC)' : 'админ') : 'обычный';
    sAdm.className = a.is_admin ? 'c-ok' : 'c-warn';
  }
  const desc = $('adm-status-desc');
  if (desc) {
    if (a.is_admin && a.installed && a.target_matches) {
      desc.textContent = 'Активно: запущен от администратора, 4 задачи Планировщика настроены на текущий exe.';
    } else if (a.installed && !a.target_matches) {
      desc.textContent = 'Задачи Планировщика указывают на старый путь — нажми «Обновить задачи».';
    } else if (a.is_admin) {
      desc.textContent = 'Сейчас запущен от администратора. Закрепи задачи, чтобы всегда стартовать без UAC.';
    } else {
      desc.textContent = 'Обычный режим. Нажми «Включить режим без UAC» (1 окно UAC при установке).';
    }
  }
  const btnInst = $('btn-adm-install');
  const btnUn = $('btn-adm-uninstall');
  if (btnInst) {
    btnInst.textContent = a.installed && a.target_matches ? 'Переустановить задачи' : 'Включить режим без UAC';
  }
  if (btnUn) {
    btnUn.style.display = a.installed ? '' : 'none';
  }
}

async function handleSimpleAdminClick() {
  if (!api()) return;
  const a = S.adm || {};
  if (a.is_admin && a.installed && a.target_matches) return;
  if (a.installed && a.target_matches && !a.is_admin) {
    const r = await api().relaunch_as_admin();
    toast(r.message, r.ok ? '' : 'warn');
    return;
  }
  await installAdminMode();
}

async function installAdminMode() {
  if (!api()) return;
  toast('Устанавливаю задачи Планировщика (подтверди UAC 1 раз)…');
  try {
    const r = await api().install_admin_mode();
    if (r.status) S.adm = r.status;
    renderAdminStatus();
    toast(r.message, r.ok ? '' : 'warn');
  } catch (e) {
    toast('Ошибка: ' + e, 'err');
  }
}

async function uninstallAdminMode() {
  if (!api()) return;
  const r = await api().uninstall_admin_mode();
  if (r.status) S.adm = r.status;
  renderAdminStatus();
  toast(r.message, r.ok ? '' : 'warn');
}

/* ---------- Автообновление из GitHub Releases ---------- */
function renderUpdateInfo(info) {
  S.updateInfo = info;
  const line = $('upd-status-line');
  const bSimple = $('btn-simple-update');
  const bSide = $('btn-side-update');
  if (!info || !info.ok) {
    if (line) line.textContent = `Текущая версия: v${S.appVersion} · ${info && info.message ? info.message : 'GitHub: ' + S.githubRepo}`;
    return;
  }
  if (info.update_available) {
    const label = `⬆ Обновить до v${info.latest_version}`;
    if (bSimple) { bSimple.textContent = label; bSimple.style.display = ''; }
    if (bSide) { bSide.textContent = label; bSide.style.display = ''; }
    if (line) line.innerHTML = `Доступна <b class="c-ok">v${esc(info.latest_version)}</b> (сейчас v${esc(info.current_version)}) · <a href="#" id="lnk-upd-rel" style="color:var(--accent-ag)">Release Notes</a>`;
    const lnk = $('lnk-upd-rel');
    if (lnk) lnk.onclick = (e) => { e.preventDefault(); openExternalSafe(info.release_url); };
  } else {
    if (bSimple) bSimple.style.display = 'none';
    if (bSide) bSide.style.display = 'none';
    if (line) line.textContent = `Установлена актуальная версия v${info.current_version} · GitHub: ${S.githubRepo}`;
  }
}

async function checkForUpdates(manual = false) {
  if (!api()) return;
  if (manual) toast('Проверяю обновления на GitHub…');
  try {
    const info = await api().check_updates();
    renderUpdateInfo(info);
    if (manual) toast(info.message || 'Готово', info.ok ? '' : 'warn');
  } catch (e) {
    if (manual) toast('Ошибка проверки обновлений: ' + e, 'err');
  }
}

async function applyUpdateNow() {
  if (!api()) return;
  toast('Скачиваю обновление и проверяю SHA256…');
  try {
    const r = await api().apply_update();
    toast(r.message, r.ok ? '' : 'warn');
    if (!r.ok && r.release_url) openExternalSafe(r.release_url);
  } catch (e) {
    toast('Ошибка обновления: ' + e, 'err');
  }
}

/* ---------- Автопочинка циклами (Простой режим) ---------- */
function googleBtnLabel() {
  const t = S.cfg.google_launch_target || 'antigravity_2';
  if (t === 'gemini_chrome') return 'Открыть Gemini';
  if (t === 'aistudio_chrome') return 'AI Studio';
  if (t === 'antigravity_ide') return 'Antigravity IDE';
  return 'Antigravity 2.0';
}

function setPill(id, state) {
  const el = $(id);
  if (!el) return;
  el.className = 'hpill ' + (state === 'ok' ? 'ok' : state === 'bad' ? 'bad' : state === 'warn' ? 'warn' : '');
}

function renderSimpleState(ah) {
  if (!ah) return;
  S.ah = ah;
  const phase = ah.phase || 'idle';
  const ring = $('simple-ring');
  ring.className = 'status-ring';
  if (phase === 'ready') ring.classList.add('ready');
  else if (phase === 'waiting_manual' || phase === 'waiting_vpn' || phase === 'waiting_network') ring.classList.add('warn');
  else if (phase === 'stopped') ring.classList.add('bad');
  else if (ah.running || phase === 'checking' || phase === 'healing') ring.classList.add('spinning');

  $('simple-score').textContent = ah.score != null ? String(ah.score) : '–';
  $('simple-cycle').textContent = phase === 'ready' ? 'ГОТОВО' : (ah.cycle ? `цикл ${ah.cycle}` : 'старт');

  const titles = {
    idle: 'Готов к запуску',
    checking: 'Проверяю защиту…',
    healing: 'Чиню систему…',
    waiting_vpn: 'Жду VPN-туннель…',
    waiting_network: 'Нет связи — проверяю…',
    waiting_manual: 'Нужно одно действие',
    ready: 'Всё готово — можно работать!',
    stopped: 'Автопочинка остановлена',
  };
  $('simple-title').textContent = titles[phase] || 'Проверка…';
  $('simple-title').className = 'simple-title ' + (phase === 'ready' ? 'c-ok' : phase === 'waiting_manual' ? 'c-warn' : phase === 'stopped' ? 'c-bad' : '');
  $('simple-desc').textContent = ah.message || '';

  const pills = ah.pills || {};
  setPill('hpill-vpn', pills.vpn);
  setPill('hpill-dns', pills.dns);
  setPill('hpill-fw', pills.firewall);
  setPill('hpill-wd', pills.watchdog);

  const gLabel = googleBtnLabel();
  const isReady = phase === 'ready';
  const bc = $('btn-simple-claude');
  const bg = $('btn-simple-google');
  [bc, bg].forEach((b) => { b.disabled = !isReady; b.classList.toggle('locked', !isReady); });
  bc.textContent = isReady ? 'Открыть Claude' : '🔒 Claude';
  bg.textContent = isReady ? gLabel : '🔒 ' + gLabel;

  $('btn-simple-stop').style.display = ah.running ? '' : 'none';
  $('btn-simple-restore-tz').style.display = ah.can_restore_tz ? '' : 'none';
  if (ah.can_restore_tz && ah.original_tz) {
    $('btn-simple-restore-tz').textContent = `Вернуть пояс (${ah.original_tz})`;
  }

  const log = ah.log || [];
  if (log.length) {
    $('simple-log').innerHTML = log.map((x) =>
      `<div class="slog ${esc(x.kind || 'info')}"><span class="st">${esc(x.ts || '')}</span><span>${esc(x.text || '')}</span></div>`
    ).join('');
    $('simple-log').scrollTop = $('simple-log').scrollHeight;
  }

  if (ah.last_pf) {
    S.pf = ah.last_pf;
    if (ah.last_pf.firewall) S.fw = ah.last_pf.firewall;
    if (ah.last_pf.watchdog) S.wd = ah.last_pf.watchdog;
    if (ah.last_pf.admin) { S.adm = ah.last_pf.admin; renderAdminStatus(); }
    if (ah.last_pf.processes) renderProcs(ah.last_pf.processes);
    if (ah.last_pf.history) { S.history = ah.last_pf.history; renderHistory(S.history); }
    renderGuardIndicators();
  }

  if (isReady && !S.autoLaunchedForCycle) {
    const autoL = S.cfg.auto_launch_after_heal || 'none';
    if (autoL === 'claude') {
      S.autoLaunchedForCycle = true;
      launchClaude();
    } else if (autoL === 'google') {
      S.autoLaunchedForCycle = true;
      launchGoogle();
    }
  }
}

window.onAutoHealUpdate = (ah) => {
  renderSimpleState(ah);
  if (ah && ah.last_pf && ah.phase === 'ready') {
    probeWebRtc().then((ips) => {
      const rtcRes = webrtcCheck(ips, ah.last_pf);
      if (api()) api().notify_webrtc_result(!!rtcRes.leaked, ips);
    }).catch(() => {});
  }
};

async function startAutoHeal() {
  if (!api()) return;
  S.autoLaunchedForCycle = false;
  try {
    const st = await api().start_auto_heal();
    renderSimpleState(st);
  } catch (e) {
    toast('Ошибка запуска автопочинки: ' + e, 'err');
  }
}

async function stopAutoHeal() {
  if (!api()) return;
  const st = await api().stop_auto_heal();
  renderSimpleState(st);
}

/* ---------- Навигация Расширенного режима ---------- */
function switchTab(t) {
  S.tab = t;
  document.querySelectorAll('.nav button').forEach((b) => b.classList.toggle('active', b.dataset.tab === t));
  document.querySelectorAll('.tab').forEach((x) => x.classList.toggle('active', x.id === 'tab-' + t));
  if (t === 'procs') {
    refreshProcs();
    refreshFirewallAndWatchdog();
  }
  restartProcTimer();
}

/* ---------- WebRTC ---------- */
function isPrivateOrLocalIp(ip) {
  if (!ip) return true;
  const s = ip.toLowerCase();
  if (s.endsWith('.local') || s === '::1' || s === '0.0.0.0') return true;
  if (s.startsWith('10.') || s.startsWith('127.') || s.startsWith('169.254.') || s.startsWith('192.168.')) return true;
  if (s.startsWith('172.')) {
    const second = Number(s.split('.')[1]);
    if (second >= 16 && second <= 31) return true;
  }
  if (s.startsWith('fe80:') || s.startsWith('fc') || s.startsWith('fd')) return true;
  return false;
}

async function probeWebRtc() {
  const ips = new Set();
  try {
    const pc = new RTCPeerConnection({
      iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }, { urls: 'stun:stun.l.google.com:19302' }],
    });
    pc.createDataChannel('p');
    await new Promise((resolve) => {
      let done = false;
      let shortTimer = null;
      const end = () => {
        if (!done) {
          done = true;
          clearTimeout(hardTimer);
          clearTimeout(shortTimer);
          try { pc.close(); } catch (_) {}
          resolve();
        }
      };
      const hardTimer = setTimeout(end, 2000);
      pc.onicecandidate = (e) => {
        if (!e.candidate) { end(); return; }
        const m = (e.candidate.candidate || '').match(/\s(\S+)\s+\d+\s+typ\s+srflx/);
        if (m && !isPrivateOrLocalIp(m[1])) {
          ips.add(m[1]);
          if (!shortTimer) shortTimer = setTimeout(end, 380);
        }
      };
      pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(end);
    });
  } catch (_) {}
  return Array.from(ips);
}

function webrtcCheck(ips, pf) {
  if (ips === null) return { status: 'pending', leaked: false, value: 'проверяется…', detail: '' };
  if (!ips.length) return { status: 'pass', leaked: false, value: 'утечки нет', detail: '' };
  const known = new Set([
    ...(pf?.known_ips || []),
    pf?.claude_exit?.ip,
    pf?.general_exit?.ip,
    pf?.general_exit?.ipv4,
  ].filter(Boolean));
  const other = ips.filter((i) => !known.has(i));
  if (!other.length) return { status: 'pass', leaked: false, value: 'идёт через VPN', detail: '' };
  return {
    status: 'warn',
    leaked: true,
    value: 'виден другой IP: ' + maskIp(other[0]),
    detail: 'WebRTC отдаёт внешний адрес, не совпадающий с выходом VPN. Проверь UDP-туннелирование в настройках VPN.',
  };
}

function computeEffective(pf, rtcIps) {
  const rtcRes = webrtcCheck(rtcIps, pf);
  let verdict = pf.verdict;
  let score = pf.composite_score;
  let subtitle = pf.verdict_subtitle || '';
  const deductions = (pf.deductions || []).slice();

  if (rtcRes.leaked) {
    score = Math.max(0, score - 15);
    deductions.push({ points: -15, label: 'Утечка внешнего IP через WebRTC UDP', category: 'Утечки', tier: 'important' });
    if (verdict === 'safe') {
      verdict = 'caution';
      subtitle = rtcRes.detail;
    }
  }
  return { verdict, score, subtitle, deductions, rtcRes };
}

/* ---------- Sidebar mini-status ---------- */
function renderGuardIndicators() {
  const wd = S.wd || { enabled: false, state: 'disabled', adapters: [] };
  const fw = S.fw || { active: false, rule_count: 0 };

  const sw = $('side-wd');
  if (sw) {
    if (!wd.enabled) { sw.textContent = 'выкл'; sw.className = ''; }
    else if (wd.state === 'armed') { sw.textContent = 'взведён'; sw.className = 'c-ok'; }
    else if (wd.state === 'triggered') { sw.textContent = 'сработал!'; sw.className = 'c-bad'; }
    else { sw.textContent = 'ждёт VPN'; sw.className = 'c-warn'; }
  }

  const wdDet = $('wd-detail');
  if (wdDet) {
    if (!wd.enabled) {
      wdDet.textContent = 'Статус: выключен';
      wdDet.className = 'mono';
    } else if (wd.state === 'armed') {
      const ad = (wd.adapters || []).join(', ') || wd.route_iface || 'VPN';
      const ign = (wd.ignored_adapters || []).length ? ` (игнор: ${wd.ignored_adapters.join(', ')})` : '';
      wdDet.textContent = `Взведён (${ad})${ign}`;
      wdDet.className = 'mono c-ok';
    } else if (wd.state === 'triggered') {
      wdDet.textContent = `Сработал в ${wd.last_trigger_ts || '?'} — ждёт восстановления VPN`;
      wdDet.className = 'mono c-bad';
    } else {
      wdDet.textContent = 'Ждёт поднятия реального VPN-маршрута…';
      wdDet.className = 'mono c-warn';
    }
  }
  if ($('proc-wd-toggle')) $('proc-wd-toggle').checked = !!S.cfg.auto_kill_on_vpn_drop;

  const sf = $('side-fw');
  if (sf) {
    sf.textContent = fw.active ? `ВКЛ (${fw.rule_count})` : 'выкл';
    sf.className = fw.active ? 'c-ok' : 'c-warn';
  }
  const fwb = $('fw-badge');
  if (fwb) {
    const extra = fw.active ? ` · ${fw.rule_count} прав.` : '';
    fwb.textContent = fw.active ? `АКТИВЕН${extra}` : 'ВЫКЛЮЧЕН';
    fwb.className = 'mono ' + (fw.active ? 'c-ok' : 'c-warn');
  }
  if ($('btn-fw-enable')) {
    $('btn-fw-enable').textContent = fw.active ? 'Обновить правила' : 'Включить Firewall KS';
  }
  if ($('btn-fw-disable')) {
    $('btn-fw-disable').style.display = fw.active ? '' : 'none';
  }

  const sp = $('side-pin');
  if (sp) {
    const pcc = S.cfg.pinned_country || 'ANY';
    const pip = S.cfg.pinned_ipv4 || '';
    sp.textContent = pcc === 'ANY' && !pip ? 'нет' : (pip ? `${pcc}+IP` : pcc);
    sp.className = pcc === 'ANY' && !pip ? '' : 'c-ag';
  }

  const nrptBanner = $('nrpt-banner');
  if (nrptBanner && S.pf && S.pf.nrpt_info) {
    const ni = S.pf.nrpt_info;
    if (ni.has_ag_unlocker) {
      nrptBanner.style.display = '';
      nrptBanner.textContent = `Обнаружен сторонний NRPT AG Unlocker (${(ni.ag_unlocker_rules || []).join(', ')} → 127.0.0.53). AI Guard его не трогает и проверяет Google API параллельно, чтобы избежать ложных падений индекса.`;
    } else {
      nrptBanner.style.display = 'none';
    }
  }
}

async function refreshFirewallAndWatchdog() {
  if (!api()) return;
  try {
    const [fw, wd, adm] = await Promise.all([
      api().get_firewall_status(),
      api().get_watchdog_status(),
      api().get_admin_status(),
    ]);
    S.fw = fw; S.wd = wd; S.adm = adm;
    renderGuardIndicators();
    renderAdminStatus();
  } catch (_) {}
}

window.onWatchdogState = (wd) => { S.wd = wd; renderGuardIndicators(); };

window.onWatchdogKill = (r) => {
  renderKill(r);
  const ad = (r.dropped_adapters || []).join(', ') || 'VPN';
  toast(`Watchdog: упал ${ad}! Закрыто ${r.total_killed} процессов (${r.elapsed_ms} мс).`, 'warn');
  refreshProcs();
  refreshFirewallAndWatchdog();
};

/* ---------- Проверка (Расширенный режим) ---------- */
function updateLaunchLock() {
  const btnC = $('btn-launch-claude');
  const btnG = $('btn-launch-google');
  const gLabel = googleBtnLabel();

  if (S.busy || !S.pf) {
    [btnC, btnG].forEach((b) => { b.disabled = true; b.classList.add('locked'); });
    btnC.textContent = S.busy ? 'Проверка…' : '🔒 Claude';
    btnG.textContent = S.busy ? 'Проверка…' : '🔒 ' + gLabel;
    btnC.title = btnG.title = 'Дождись окончания проверки перед запуском';
    return;
  }

  const eff = computeEffective(S.pf, S.rtc);
  const blockDanger = !!S.cfg.block_unsafe_launch && eff.verdict === 'danger';
  const blockCaution = !!S.cfg.lock_on_caution && eff.verdict !== 'safe';
  if (blockDanger || blockCaution) {
    const tip = blockDanger
      ? (eff.subtitle || 'Нарушены критичные правила безопасности')
      : 'Строгий лок: есть замечания. Нажми «Починить» или отключи строгий режим в Настройках.';
    [btnC, btnG].forEach((b) => { b.disabled = true; b.classList.add('locked'); b.title = tip; });
    btnC.textContent = '🔒 Claude';
    btnG.textContent = '🔒 ' + gLabel;
  } else {
    [btnC, btnG].forEach((b) => { b.disabled = false; b.classList.remove('locked'); b.title = ''; });
    btnC.textContent = 'Открыть Claude';
    btnG.textContent = gLabel;
  }
}

function applyFixPlan(plan) {
  S.fixPlan = plan || { items: [], can_restore_tz: false };
  const btn = $('btn-fix');
  const count = (S.fixPlan.items || []).length;
  const canRestore = !!S.fixPlan.can_restore_tz;
  btn.classList.toggle('fix-ready', count > 0);
  if (count > 0) { btn.style.display = ''; btn.textContent = `Починить (${count})`; }
  else if (canRestore) { btn.style.display = ''; btn.textContent = 'Вернуть пояс'; }
  else { btn.style.display = 'none'; }
}

async function runCheck(forceRefresh = true) {
  if (S.busy || !api()) return;
  const seq = ++S.checkSeq;
  S.busy = true;
  S.rtc = null;
  $('btn-recheck').disabled = true;
  $('btn-recheck').textContent = 'Проверяю…';
  $('v-title').textContent = 'Проверка…';
  $('v-title').className = 'verdict-title';
  $('v-sub').textContent = '';
  $('v-meta').textContent = '';
  updateLaunchLock();

  const rtcPromise = probeWebRtc();

  try {
    const pf = await api().run_preflight(!!forceRefresh);
    if (seq !== S.checkSeq) return;
    S.pf = pf;
    if (pf.firewall) S.fw = pf.firewall;
    if (pf.watchdog) S.wd = pf.watchdog;
    if (pf.admin) { S.adm = pf.admin; renderAdminStatus(); }
    renderGuardIndicators();
    renderCheck();
    applyFixPlan(pf.fix_plan);
    if (pf.processes) renderProcs(pf.processes);
    if (pf.history) { S.history = pf.history; renderHistory(S.history); }

    S.busy = false;
    $('btn-recheck').disabled = false;
    $('btn-recheck').textContent = 'Проверить';
    updateLaunchLock();

    const rtc = await rtcPromise;
    if (seq === S.checkSeq && S.pf === pf) {
      S.rtc = rtc;
      const rtcRes = webrtcCheck(rtc, pf);
      if (api()) api().notify_webrtc_result(!!rtcRes.leaked, rtc);
      renderCheck();
    }
  } catch (e) {
    toast('Ошибка проверки: ' + e, 'err');
    $('v-title').textContent = 'Не удалось проверить';
  } finally {
    if (seq === S.checkSeq) {
      S.busy = false;
      $('btn-recheck').disabled = false;
      $('btn-recheck').textContent = 'Проверить';
      updateLaunchLock();
    }
  }
}

const DOT = {
  pass: ['●', 'c-ok'],
  warn: ['●', 'c-warn'],
  fail: ['●', 'c-bad'],
  pending: ['○', 'pulse'],
  info: ['●', ''],
  unknown: ['○', ''],
};
const VERDICT = {
  safe: ['Можно открывать', 'c-ok'],
  caution: ['Можно, но есть замечания', 'c-warn'],
  danger: ['СТОП! Не открывать', 'c-bad'],
};

function openExternalSafe(url) {
  if (!api()) return;
  const eff = S.pf ? computeEffective(S.pf, S.rtc) : null;
  if (eff && eff.verdict === 'danger') {
    const now = Date.now();
    if (now - S.dangerLinkWarnAt > 5000) {
      S.dangerLinkWarnAt = now;
      toast('Осторожно: сейчас опасный статус! Кликни ещё раз в течение 5 сек.', 'warn');
      return;
    }
  }
  api().open_url(url);
}

function renderCheck() {
  const pf = S.pf;
  if (!pf) return;
  const eff = computeEffective(pf, S.rtc);
  const [vt, vc] = VERDICT[eff.verdict] || ['—', ''];
  const sc = $('score');
  sc.innerHTML = `${eff.score}<small>/100</small>`;
  sc.className = 'score ' + vc;
  $('v-title').textContent = vt;
  $('v-title').className = 'verdict-title ' + vc;
  $('v-sub').textContent = eff.subtitle;

  const secStr = pf.elapsed_ms ? `${(pf.elapsed_ms / 1000).toFixed(1)} с` : '';
  const cacheHint = pf.from_cache ? ' · кэш IP' : '';
  const lockHint = (eff.verdict === 'caution' && S.cfg.lock_on_caution) ? ' · строгий лок' : '';
  $('v-meta').textContent = pf.checked_at ? `Проверено в ${pf.checked_at}${secStr ? ' · ' + secStr : ''}${cacheHint}${lockHint} · F5 обновить` : '';
  updateLaunchLock();

  const ce = pf.claude_exit || {}, ge = pf.general_exit || {}, gex = pf.google_exit || {};
  const loc = (x) => x.country_code ? `${x.country}${x.city ? ', ' + x.city : ''}` : 'не определена';
  const tags = [ce.warp ? 'WARP' : '', ce.ip_version === 'IPv6' ? 'IPv6' : ''].filter(Boolean).join(', ');

  $('f-claude-badge').textContent = tags || ce.ip_version || 'IPv4';
  const claudeIpHtml = ce.ip
    ? `<span class="copy-ip" id="cp-claude-ip" title="Клик — скопировать IP">${esc(maskIp(ce.ip))}</span>`
    : '–';
  $('f-claude').innerHTML = `${claudeIpHtml} · ${esc(loc(ce))}`;
  if (ce.ip && $('cp-claude-ip')) $('cp-claude-ip').onclick = () => copyText(ce.ip, 'IP для Claude скопирован');

  const a = pf.anthropic || {};
  $('f-avail').textContent = a.claude_ok
    ? `OK · ${a.claude_ms} мс · ${(a.service_status || {}).description_ru || ''}`
    : 'не отвечает';

  const nc = pf.scores?.net_coffee, inn = pf.scores?.ipnet_coffee;
  const ncV = nc && nc.ok && nc.trust_score != null ? nc.trust_score : '–';
  const inV = inn && inn.ok && inn.score != null ? inn.score : '–';
  $('f-scores').innerHTML = `<a id="lnk-nc">Net.Coffee ${esc(ncV)}</a> &nbsp;·&nbsp; <a id="lnk-in">ipnet.coffee ${esc(inV)}</a>`;
  $('lnk-nc').onclick = () => openExternalSafe(ce.ip ? `https://ip.net.coffee/ip/${encodeURIComponent(ce.ip)}` : 'https://ip.net.coffee/claude/');
  $('lnk-in').onclick = () => openExternalSafe('https://ipnet.coffee/claude');

  const gIp = gex.ipv4 || ge.ipv4 || ge.ip || '';
  const gIpHtml = gIp
    ? `<span class="copy-ip" id="cp-google-ip" title="Клик — скопировать IPv4 сервера">${esc(maskIp(gIp))}</span>`
    : '–';
  const glTag = gex.google_gl ? ` · Google GL: ${gex.google_gl}` : '';
  $('f-google-ip').innerHTML = `${gIpHtml} · ${esc(loc(gex))}${esc(glTag)}`;
  if (gIp && $('cp-google-ip')) $('cp-google-ip').onclick = () => copyText(gIp, 'IPv4 сервера скопирован');

  const gem = gex.gemini || {}, aga = gex.antigravity_api || {};
  if (gex.geo_blocked) $('f-google-avail').innerHTML = '<span class="c-bad">Заблокирован по региону!</span>';
  else if (gex.ok) $('f-google-avail').textContent = `Gemini ${gem.latency_ms} мс · API ${aga.latency_ms} мс`;
  else $('f-google-avail').innerHTML = '<span class="c-warn">Часть доменов не отвечает</span>';

  const pin = pf.pin || {};
  if (!pin.country && !pin.ipv4) $('f-pin').textContent = 'Не закреплён (любая страна)';
  else if (pin.violated) $('f-pin').innerHTML = `<span class="c-bad">НЕСОВПАДЕНИЕ (${esc(pin.country || '')}${pin.ipv4 ? ' · ' + esc(maskIp(pin.ipv4)) : ''})</span>`;
  else $('f-pin').innerHTML = `<span class="c-ok">${esc(pin.country || 'ANY')}${pin.ipv4 ? ' · ' + esc(maskIp(pin.ipv4)) : ''} · OK</span>`;

  const checks = (pf.checks || []).map((c) => (c.id === 'webrtc' ? { ...c, ...eff.rtcRes } : c));
  $('checks').innerHTML = checks.map((c) => {
    const [ch, cls] = DOT[c.status] || DOT.info;
    const why = (c.status === 'warn' || c.status === 'fail' || c.status === 'info') && c.detail ? `<div class="why">${esc(c.detail)}</div>` : '';
    return `<div class="row"><span class="dot ${cls}">${ch}</span><span class="name">${esc(c.title)}</span><span class="val">${esc(c.value)}</span>${why}</div>`;
  }).join('');

  const deds = eff.deductions;
  $('breakdown').innerHTML = deds.length
    ? deds.map((d) => `<div class="line"><span>${esc(d.label)}</span><b>${d.points}</b></div>`).join('') + `<div class="line"><span>Итого</span><b>${eff.score}</b></div>`
    : '<div class="line"><span>Штрафов нет</span><b>100</b></div>';

  let html = '';
  if (nc && nc.ok) {
    const f = [
      nc.is_residential ? 'домашний IP' : (nc.is_datacenter ? 'дата-центр' : 'обычный'),
      nc.is_vpn ? 'VPN' : null, nc.is_proxy ? 'прокси' : null,
      nc.is_tor ? 'Tor' : null, nc.is_abuser ? 'абьюз' : null, nc.is_crawler ? 'бот' : null,
    ].filter(Boolean).join(', ');
    html += `<h3>Net.Coffee — ${esc(ncV)}/100</h3>
      <div class="line"><span>Признаки</span><b>${esc(f)}</b></div>
      <div class="line"><span>Abuse score</span><b>${esc(nc.abuser_score || '0')}</b></div>
      <div class="line"><span>Страна в их базе</span><b>${esc(nc.country || '–')}</b></div>`;
  } else {
    html += `<h3>Net.Coffee</h3><div class="line"><span>Нет ответа</span><b></b></div>`;
  }
  if (inn && inn.ok) {
    html += `<h3>ipnet.coffee — ${esc(inV)}/100</h3>`;
    const fs = inn.factors || [];
    html += fs.length ? fs.map((x) => `<div class="line"><span>${esc(x.label)}</span><b>${x.impact}</b></div>`).join('') : '<div class="line"><span>Штрафов нет</span><b>0</b></div>';
  } else {
    html += `<h3>ipnet.coffee</h3><div class="line"><span>Нет ответа</span><b></b></div>`;
  }
  $('coffee').innerHTML = html;
}

/* ---------- Процессы ---------- */
async function refreshProcs() {
  if (!api() || !S.visible || S.mode !== 'advanced') return;
  try {
    const p = await api().scan_processes();
    if (p && p.paused) { S.visible = false; if (S.procTimer) { clearInterval(S.procTimer); S.procTimer = null; } return; }
    renderProcs(p);
  } catch (_) {}
}

function restartProcTimer() {
  if (S.procTimer) { clearInterval(S.procTimer); S.procTimer = null; }
  if (!S.visible || S.mode !== 'advanced') return;
  const intervalMs = S.tab === 'procs' ? 3000 : 7000;
  S.procTimer = setInterval(() => {
    if (S.visible && S.mode === 'advanced' && !document.hidden) refreshProcs();
  }, intervalMs);
}

window.onWindowVisibility = (vis) => {
  S.visible = !!vis;
  if (S.visible) {
    if (S.mode === 'advanced') {
      refreshProcs();
      refreshFirewallAndWatchdog();
      restartProcTimer();
    } else if (S.cfg.auto_heal_on_simple !== false) {
      startAutoHeal();
    }
  } else if (S.procTimer) {
    clearInterval(S.procTimer); S.procTimer = null;
  }
};

window.triggerRecheck = () => {
  if (S.mode === 'simple') startAutoHeal();
  else { switchTab('check'); runCheck(true); }
};

function renderProcs(p) {
  if (!p) return;
  const nc = $('nav-count');
  nc.textContent = p.watched_active_count;
  nc.className = 'count' + (p.watched_active_count ? ' hot' : '');

  $('procs-sub').textContent = p.all_clear
    ? 'Целевых процессов нет — можно безопасно отключать VPN.'
    : `Запущено защищённых процессов: ${p.watched_active_count}. Закрой их перед отключением VPN.`;

  const row = (name, n, extra, targeted) =>
    `<div class="proc"><span>${name}${targeted ? '' : ' <span style="color:var(--text-3)">· не закрывается на этом уровне</span>'}</span><span class="n">${n}${extra ? ' · ' + esc(extra) : ''}</span></div>`;
  const ext = (p.extra_browsers.items || []).filter((i) => i.count > 0).map((i) => `${i.label} ${i.count}`).join(', ');
  const ag = p.antigravity || { total: 0, ram_mb: 0, targeted: false, ls_count: 0, agy_count: 0 };
  const agParts = [];
  if (ag.ls_count) agParts.push(`LS ${ag.ls_count}`);
  if (ag.agy_count) agParts.push(`agy ${ag.agy_count}`);
  const agExtra = `${ag.ram_mb} МБ` + (agParts.length ? ` (${agParts.join(', ')})` : '');

  const helpers = (p.helpers || []).map((h) => h.label).join(', ');
  $('proc-list').innerHTML =
    row('Google Chrome и PWA', p.chrome.total, `${p.chrome.ram_mb} МБ`, true) +
    row('<span class="c-ag">Google Antigravity 2.0</span> (GUI + LS + agy.exe)', ag.total, agExtra, ag.targeted) +
    row('<span class="c-claude">Claude Desktop</span>', p.claude.count, `${p.claude.ram_mb} МБ`, p.claude.targeted) +
    row('Другие браузеры', p.extra_browsers.total, ext, p.extra_browsers.targeted) +
    row('VPN (не трогаем)', (p.vpn_processes || []).length, (p.vpn_processes || []).map((v) => v.label).join(', '), true) +
    (helpers ? row('Помощники (не трогаем)', (p.helpers || []).length, helpers, true) : '');

  document.querySelectorAll('.level').forEach((b) => b.classList.toggle('sel', Number(b.dataset.level) === p.level));
  const names = { 1: 'Уровень 1', 2: 'Уровень 2', 3: 'Уровень 3' };
  $('kill-level').textContent = names[p.level] || 'Уровень ' + p.level;
}

function renderKill(r) {
  const st = { killed: 'закрыто', fallback_killed: 'закрыто принудительно', not_running: 'не было запущено', skipped: 'пропущено', failed: 'не закрылось' };
  const dns = { ok: 'очищен', need_admin: 'нужны права админа', disabled: 'выключено', error: 'ошибка' };
  const srcNote = r.source === 'watchdog' ? ' (авто-Watchdog)' : '';
  const summaryText = r.success ? `Готово: ${r.total_killed} шт., ${r.elapsed_ms} мс` : 'Часть процессов осталась';
  $('kill-note').textContent = summaryText;
  if ($('simple-kill-note')) $('simple-kill-note').textContent = summaryText;
  const tzLine = r.tz_restore ? `<div>Часовой пояс: ${esc(r.tz_restore.message)}</div>` : '';
  const ag = r.antigravity || { status: 'skipped', killed_count: 0 };
  $('kill-report').innerHTML =
    `<div class="${r.success ? 'c-ok' : 'c-bad'}">${r.success ? 'Всё закрыто, VPN можно отключать' : 'Не всё закрылось — запусти от администратора'}${srcNote} · ${esc(r.timestamp)}</div>` +
    `<div>Chrome: ${st[r.chrome.status] || r.chrome.status} (${r.chrome.killed_count})</div>` +
    `<div>Antigravity + agy: ${st[ag.status] || ag.status} (${ag.killed_count})</div>` +
    `<div>Claude Desktop: ${st[r.claude.status] || r.claude.status} (${r.claude.killed_count})</div>` +
    `<div>Другие браузеры: ${st[r.extra_browsers.status] || r.extra_browsers.status} (${r.extra_browsers.killed_count})</div>` +
    `<div>DNS: ${dns[r.dns.status] || r.dns.status}</div>` +
    tzLine;
}

async function doKill() {
  if (!api()) return;
  try {
    const r = await api().execute_kill();
    renderKill(r);
    const tzNote = (r.tz_restore && r.tz_restore.ok) ? ' Пояс возвращён.' : '';
    toast(
      r.success ? `Закрыто: ${r.total_killed} (${r.elapsed_ms} мс).${tzNote} VPN можно отключать.` : 'Не всё закрылось — нужны права админа',
      r.success ? '' : 'err',
    );
    refreshProcs();
  } catch (e) { toast('Ошибка: ' + e, 'err'); }
}

window.onGlobalHotkeyKill = (r) => {
  renderKill(r);
  const tzNote = (r.tz_restore && r.tz_restore.ok) ? ' Пояс возвращён.' : '';
  toast(`Ctrl+Alt+K: закрыто ${r.total_killed} (${r.elapsed_ms} мс).${tzNote}`, r.success ? '' : 'err');
  refreshProcs();
};

/* ---------- Запуск и Починка ---------- */
async function launchClaude() {
  if (!api()) return;
  const r = await api().launch_claude();
  toast(r.message, r.ok ? '' : 'err');
  setTimeout(refreshProcs, 1200);
}

async function launchGoogle() {
  if (!api()) return;
  const r = await api().launch_google();
  toast(r.message, r.ok ? '' : 'err');
  setTimeout(refreshProcs, 1200);
}

function closeFixModal() { $('fix-modal').classList.remove('open'); }

function openFixModal() {
  const plan = S.fixPlan || { items: [], can_restore_tz: false };
  const items = plan.items || [];
  if (!items.length && !plan.can_restore_tz) { toast('Проблем для автопочинки нет'); return; }
  $('fix-sub').textContent = items.length ? 'Отметь, что исправить сейчас:' : 'Можно вернуть исходный часовой пояс.';
  $('fix-list').innerHTML = items.map((it) => `
    <label class="fix-item">
      <input type="checkbox" value="${esc(it.id)}" ${it.checked ? 'checked' : ''} />
      <div><div class="ft">${esc(it.title)}</div><div class="fd">${esc(it.desc)}</div></div>
    </label>`).join('');
  $('fix-apply').style.display = items.length ? '' : 'none';
  const rBtn = $('fix-restore-tz');
  rBtn.style.display = plan.can_restore_tz ? '' : 'none';
  if (plan.can_restore_tz) rBtn.textContent = `Вернуть пояс (${plan.original_tz})`;
  $('fix-modal').classList.add('open');
}

async function applyFixesFromModal() {
  const ids = Array.from(document.querySelectorAll('#fix-list input:checked')).map((el) => el.value);
  if (!ids.length) { closeFixModal(); return; }
  $('fix-apply').disabled = true;
  $('fix-apply').textContent = 'Применяю…';
  try {
    const res = await api().apply_fixes(ids);
    (res.results || []).forEach((x) => toast(x.message, x.ok ? '' : 'warn'));
    closeFixModal();
    await runCheck(true);
  } catch (e) { toast('Ошибка: ' + e, 'err'); }
  finally { $('fix-apply').disabled = false; $('fix-apply').textContent = 'Применить'; }
}

async function restoreTz() {
  if (!api()) return;
  const r = await api().restore_timezone();
  toast(r.message, r.ok ? '' : 'warn');
  closeFixModal();
  if (S.mode === 'simple') startAutoHeal();
  else await runCheck(true);
}

/* ---------- Риски / история ---------- */
function renderRisks() {
  $('risk-body').innerHTML = RISKS.map((r, i) =>
    `<tr><td class="dim">${i + 1}</td><td>${esc(r[0])}<div style="color:var(--text-3);font-size:12px">${esc(r[1])}</div></td><td class="dim">${esc(r[2])}</td></tr>`
  ).join('');
}

function renderHistory(list) {
  if (!list || !list.length) {
    $('history').innerHTML = '<tr><td colspan="7" class="dim">Пока пусто</td></tr>';
    return;
  }
  $('history').innerHTML = list.map((h) => {
    const dt = (h.ts || '').replace('T', ' ').slice(5, 16);
    const cls = h.verdict === 'safe' ? 'c-ok' : h.verdict === 'danger' ? 'c-bad' : 'c-warn';
    const ipCell = h.ipv4 && h.ipv4 !== h.ip
      ? `${esc(maskIp(h.ip))}<div style="color:var(--text-3);font-size:11px">IPv4: ${esc(maskIp(h.ipv4))}</div>`
      : esc(maskIp(h.ip));
    const gl = h.google_gl ? ` · GL:${esc(h.google_gl)}` : '';
    return `<tr><td class="dim num">${esc(dt)}</td><td class="num selectable">${ipCell}</td>` +
      `<td>${esc(h.country || h.country_code || '–')}${h.city ? ', ' + esc(h.city) : ''}<span style="color:var(--text-3)">${gl}</span></td>` +
      `<td class="dim">${esc(h.isp || '–')}</td><td class="num">${h.net_coffee_score ?? '–'}</td>` +
      `<td class="num">${h.ipnet_score ?? '–'}</td><td class="num ${cls}">${h.score ?? '–'}</td></tr>`;
  }).join('');
}

/* ---------- Настройки ---------- */
function applyCfg() {
  const c = S.cfg, apps = S.apps || {};
  $('cfg-always-admin').checked = c.always_admin !== false;
  $('cfg-ui-mode').value = c.ui_mode || 'simple';
  $('cfg-heal-auto').checked = c.auto_heal_on_simple !== false;
  $('cfg-hf-vpn').checked = c.auto_heal_fix_vpn !== false;
  $('cfg-hf-dns').checked = c.auto_heal_fix_dns !== false;
  $('cfg-hf-fw').checked = c.auto_heal_fix_firewall !== false;
  $('cfg-hf-tz').checked = c.auto_heal_fix_tz !== false;
  $('cfg-hf-chrome').checked = c.auto_heal_fix_chrome !== false;
  $('cfg-heal-max').value = c.auto_heal_max_cycles ?? 12;
  $('cfg-heal-launch').value = c.auto_launch_after_heal || 'none';

  const pinSel = $('cfg-pin-country');
  const pinVal = c.pinned_country || 'ANY';
  if (pinSel) {
    if (!Array.from(pinSel.options).some((o) => o.value === pinVal)) {
      const opt = document.createElement('option');
      opt.value = pinVal; opt.textContent = `${pinVal} — строго`;
      pinSel.appendChild(opt);
    }
    pinSel.value = pinVal;
  }
  $('cfg-pin-ipv4').value = c.pinned_ipv4 || '';
  $('cfg-watchdog').checked = !!c.auto_kill_on_vpn_drop;
  $('cfg-kill-ag').checked = !!c.kill_antigravity;
  $('cfg-fw-agy').checked = c.firewall_include_agy !== false;
  $('cfg-fw-chrome').checked = !!c.firewall_include_chrome;
  $('cfg-manage-sys-dns').checked = c.manage_system_dns !== false;

  $('cfg-target').value = c.launch_target || 'chrome';
  $('cfg-url').value = c.launch_url || 'https://claude.ai';
  $('cfg-cmd').value = c.custom_launch_cmd || '';
  $('cfg-google-target').value = c.google_launch_target || 'antigravity_2';

  $('cfg-block').checked = !!c.block_unsafe_launch;
  $('cfg-lock-caution').checked = !!c.lock_on_caution;
  $('cfg-auto').checked = !!c.auto_check_on_start;
  applyZoom(c.ui_zoom || 110, false);
  $('cfg-hideip').checked = !!c.hide_ip;
  $('cfg-dns').checked = !!c.dns_flush;
  $('cfg-restore-tz').checked = !!c.restore_tz_on_kill;
  $('cfg-tray').checked = !!c.minimize_to_tray;
  $('cfg-hotkey').checked = !!c.hotkey_enabled;
  $('cfg-autostart').checked = !!c.autostart;

  const vpnBtn = $('btn-vpn');
  if (apps.vpn_client && apps.vpn_client.name) {
    vpnBtn.style.display = '';
    vpnBtn.textContent = `Открыть ${apps.vpn_client.name}`;
  } else {
    vpnBtn.style.display = 'none';
  }

  const profs = apps.chrome_profiles || [{ id: 'Default', label: 'Default' }];
  const profOpts = profs.map((p) => `<option value="${esc(p.id)}">${esc(p.label)}</option>`).join('');
  $('cfg-profile').innerHTML = profOpts;
  $('cfg-profile').value = profs.some((p) => p.id === c.chrome_profile) ? c.chrome_profile : profs[0].id;
  $('cfg-google-profile').innerHTML = profOpts;
  $('cfg-google-profile').value = profs.some((p) => p.id === c.google_chrome_profile) ? c.google_chrome_profile : profs[0].id;

  rows();
  renderGuardIndicators();
  renderAdminStatus();
  updateLaunchLock();
}

function rows() {
  const t = $('cfg-target').value;
  $('row-profile').style.display = t === 'chrome' ? '' : 'none';
  $('row-url').style.display = t === 'chrome' ? '' : 'none';
  $('row-cmd').style.display = t === 'custom' ? '' : 'none';
  const gt = $('cfg-google-target').value;
  $('row-google-profile').style.display = (gt === 'antigravity_2' || gt === 'antigravity_ide' || gt === 'antigravity') ? 'none' : '';
}

async function save(patch, quiet) {
  try {
    S.cfg = await api().update_config(patch);
    applyCfg();
    if (!quiet) toast('Сохранено');
  } catch (e) { toast('Ошибка сохранения: ' + e, 'err'); }
}

async function maybeReapplyFirewall() {
  if (!S.fw || !S.fw.active || !api()) return;
  toast('Обновляю правила Firewall Kill-Switch…');
  const r = await api().enable_firewall_killswitch(!!S.cfg.firewall_include_chrome, S.cfg.firewall_include_agy !== false);
  if (r.status) S.fw = r.status;
  renderGuardIndicators();
  toast(r.message, r.ok ? '' : 'warn');
}

async function pinCurrentServer() {
  if (!api()) return;
  const r = await api().pin_current_server(true);
  if (r.ok && r.config) { S.cfg = r.config; applyCfg(); toast(r.message); runCheck(true); }
  else toast(r.message || 'Не удалось закрепить', 'warn');
}

async function unpinServer() {
  if (!api()) return;
  const r = await api().unpin_server();
  if (r.ok && r.config) { S.cfg = r.config; applyCfg(); toast(r.message); runCheck(true); }
  else toast(r.message || 'Не удалось сбросить', 'warn');
}

/* ---------- События ---------- */
function bind() {
  $('btn-to-advanced').onclick = () => setUiModeLocal('advanced', true);
  $('btn-to-simple').onclick = () => setUiModeLocal('simple', true);
  $('btn-simple-admin').onclick = handleSimpleAdminClick;
  $('btn-simple-update').onclick = applyUpdateNow;
  $('btn-side-update').onclick = applyUpdateNow;
  $('btn-check-update').onclick = () => checkForUpdates(true);
  $('btn-adm-install').onclick = installAdminMode;
  $('btn-adm-uninstall').onclick = uninstallAdminMode;

  $('btn-simple-claude').onclick = () => { if (!$('btn-simple-claude').disabled) launchClaude(); };
  $('btn-simple-google').onclick = () => { if (!$('btn-simple-google').disabled) launchGoogle(); };
  $('btn-simple-restart').onclick = startAutoHeal;
  $('btn-simple-stop').onclick = stopAutoHeal;
  $('btn-simple-restore-tz').onclick = restoreTz;
  $('btn-simple-kill').onclick = doKill;

  document.querySelectorAll('.nav button').forEach((b) => b.onclick = () => switchTab(b.dataset.tab));
  $('btn-recheck').onclick = () => runCheck(true);
  $('btn-fix').onclick = openFixModal;
  $('btn-launch-claude').onclick = () => { if (!$('btn-launch-claude').disabled) launchClaude(); };
  $('btn-launch-google').onclick = () => { if (!$('btn-launch-google').disabled) launchGoogle(); };
  $('btn-pin-quick').onclick = pinCurrentServer;
  $('btn-pin-from-check').onclick = pinCurrentServer;
  $('btn-pin-clear').onclick = unpinServer;
  $('btn-kill').onclick = doKill;
  $('btn-scan').onclick = () => { refreshProcs(); refreshFirewallAndWatchdog(); };
  $('btn-dns').onclick = async () => { const r = await api().flush_dns(); toast(r.message, r.status === 'ok' ? '' : 'warn'); };
  document.querySelectorAll('.level').forEach((b) => b.onclick = async () => { await save({ protection_level: Number(b.dataset.level) }); refreshProcs(); });
  $('btn-clear-hist').onclick = async () => { S.history = await api().clear_history(); renderHistory(S.history); toast('История очищена'); };

  $('proc-wd-toggle').onchange = async (e) => { await save({ auto_kill_on_vpn_drop: e.target.checked }); await refreshFirewallAndWatchdog(); };
  $('btn-fw-enable').onclick = async () => {
    $('btn-fw-enable').disabled = true;
    try {
      const r = await api().enable_firewall_killswitch(!!S.cfg.firewall_include_chrome, S.cfg.firewall_include_agy !== false);
      if (r.status) S.fw = r.status;
      renderGuardIndicators();
      toast(r.message, r.ok ? '' : 'warn');
      if (r.ok) runCheck(false);
    } finally { $('btn-fw-enable').disabled = false; }
  };
  $('btn-fw-disable').onclick = async () => {
    $('btn-fw-disable').disabled = true;
    try {
      const r = await api().disable_firewall_killswitch();
      if (r.status) S.fw = r.status;
      renderGuardIndicators();
      toast(r.message, r.ok ? '' : 'warn');
      if (r.ok) runCheck(false);
    } finally { $('btn-fw-disable').disabled = false; }
  };

  $('cfg-always-admin').onchange = (e) => save({ always_admin: e.target.checked });
  $('cfg-ui-mode').onchange = (e) => save({ ui_mode: e.target.value });
  $('cfg-heal-auto').onchange = (e) => save({ auto_heal_on_simple: e.target.checked });
  $('cfg-hf-vpn').onchange = (e) => save({ auto_heal_fix_vpn: e.target.checked });
  $('cfg-hf-dns').onchange = (e) => save({ auto_heal_fix_dns: e.target.checked });
  $('cfg-hf-fw').onchange = (e) => save({ auto_heal_fix_firewall: e.target.checked });
  $('cfg-hf-tz').onchange = (e) => save({ auto_heal_fix_tz: e.target.checked });
  $('cfg-hf-chrome').onchange = (e) => save({ auto_heal_fix_chrome: e.target.checked });
  $('cfg-heal-max').onchange = (e) => save({ auto_heal_max_cycles: Number(e.target.value) || 12 });
  $('cfg-heal-launch').onchange = (e) => save({ auto_launch_after_heal: e.target.value });

  $('cfg-pin-country').onchange = async (e) => { await save({ pinned_country: e.target.value }); runCheck(false); };
  $('cfg-pin-ipv4').onchange = async (e) => { await save({ pinned_ipv4: e.target.value.trim() }); runCheck(false); };
  $('cfg-watchdog').onchange = async (e) => { await save({ auto_kill_on_vpn_drop: e.target.checked }); await refreshFirewallAndWatchdog(); };
  $('cfg-kill-ag').onchange = async (e) => { await save({ kill_antigravity: e.target.checked }); refreshProcs(); };
  $('cfg-fw-agy').onchange = async (e) => { await save({ firewall_include_agy: e.target.checked }); await maybeReapplyFirewall(); };
  $('cfg-fw-chrome').onchange = async (e) => { await save({ firewall_include_chrome: e.target.checked }); await maybeReapplyFirewall(); };
  $('cfg-manage-sys-dns').onchange = async (e) => {
    await save({ manage_system_dns: e.target.checked });
    if (S.pf) runCheck(false);
  };
  $('btn-restore-dns').onclick = async () => {
    $('btn-restore-dns').disabled = true;
    try {
      const r = await api().disable_system_dns();
      toast(r.message, r.ok ? '' : 'warn');
      if (r.ok && S.pf) runCheck(false);
    } finally { $('btn-restore-dns').disabled = false; }
  };

  $('cfg-target').onchange = (e) => { rows(); save({ launch_target: e.target.value }); };
  $('cfg-profile').onchange = (e) => save({ chrome_profile: e.target.value });
  $('cfg-url').onchange = (e) => save({ launch_url: e.target.value.trim() || 'https://claude.ai' });
  $('cfg-cmd').onchange = (e) => save({ custom_launch_cmd: e.target.value.trim() });
  $('cfg-google-target').onchange = (e) => { rows(); save({ google_launch_target: e.target.value }); };
  $('cfg-google-profile').onchange = (e) => save({ google_chrome_profile: e.target.value });

  $('cfg-block').onchange = async (e) => { await save({ block_unsafe_launch: e.target.checked }); updateLaunchLock(); };
  $('cfg-lock-caution').onchange = async (e) => { await save({ lock_on_caution: e.target.checked }); renderCheck(); };
  $('cfg-auto').onchange = (e) => save({ auto_check_on_start: e.target.checked });
  $('cfg-zoom').onchange = async (e) => {
    const z = Number(e.target.value) || 110;
    applyZoom(z, true);
    await save({ ui_zoom: z }, true);
  };
  $('cfg-hideip').onchange = async (e) => {
    await save({ hide_ip: e.target.checked }, true);
    renderCheck();
    renderHistory(S.history);
  };
  $('cfg-dns').onchange = (e) => save({ dns_flush: e.target.checked });
  $('cfg-restore-tz').onchange = (e) => save({ restore_tz_on_kill: e.target.checked });
  $('cfg-tray').onchange = (e) => save({ minimize_to_tray: e.target.checked });
  $('cfg-hotkey').onchange = (e) => save({ hotkey_enabled: e.target.checked });
  $('cfg-autostart').onchange = async (e) => {
    const r = await api().set_autostart(e.target.checked);
    toast(r.message, r.ok ? '' : 'err');
    await save({ autostart: e.target.checked }, true);
  };

  $('btn-shortcuts').onclick = async () => { const r = await api().install_shortcuts(); toast(r.message, r.ok ? '' : 'err'); };
  $('btn-folder').onclick = () => api().open_app_folder();
  $('btn-vpn').onclick = async () => { const r = await api().launch_vpn(); toast(r.message, r.ok ? '' : 'err'); };
  $('btn-diag').onclick = async () => { const txt = await api().export_diagnostics(); await copyText(txt, 'Диагностика скопирована (без IP)'); };
  $('btn-selftest').onclick = async () => {
    const r = await api().run_selftest();
    $('selftest').innerHTML = (r.items || []).map((i) =>
      `<div class="it"><span>${esc(i.name)}<small>${esc(i.detail)}</small></span><span class="${i.ok ? 'c-ok' : 'c-bad'}">${i.ok ? 'ок' : 'проблема'}</span></div>`).join('');
    toast(r.all_ok ? 'Самотест пройден' : 'Есть замечания', r.all_ok ? '' : 'warn');
  };

  $('fix-cancel').onclick = closeFixModal;
  $('fix-modal').onclick = (e) => { if (e.target === $('fix-modal')) closeFixModal(); };
  $('fix-apply').onclick = applyFixesFromModal;
  $('fix-restore-tz').onclick = restoreTz;

  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && $('fix-modal').classList.contains('open')) { e.preventDefault(); closeFixModal(); return; }
    if (e.key === 'F5' || (e.ctrlKey && !e.altKey && (e.key === 'r' || e.key === 'R' || e.code === 'KeyR'))) {
      e.preventDefault();
      if (S.mode === 'simple') startAutoHeal();
      else if (S.tab === 'procs') { refreshProcs(); refreshFirewallAndWatchdog(); }
      else runCheck(true);
      return;
    }
    if (!e.ctrlKey || e.altKey) return;
    if (e.key === '+' || e.key === '=' || e.code === 'Equal' || e.code === 'NumpadAdd') { e.preventDefault(); stepZoom(10, false); }
    else if (e.key === '-' || e.key === '_' || e.code === 'Minus' || e.code === 'NumpadSubtract') { e.preventDefault(); stepZoom(-10, false); }
    else if (e.key === '0' || e.code === 'Digit0' || e.code === 'Numpad0') { e.preventDefault(); stepZoom(0, true); }
  });

  window.addEventListener('wheel', (e) => {
    if (!e.ctrlKey) return;
    e.preventDefault();
    stepZoom(e.deltaY < 0 ? 10 : -10, false);
  }, { passive: false });
}

async function boot() {
  renderRisks();
  bind();
  try {
    const init = await api().get_initial_state();
    if (init.version) {
      S.appVersion = init.version;
      $('app-ver').textContent = 'v' + init.version;
      $('simple-ver').textContent = 'v' + init.version;
    }
    if (init.github_repo) S.githubRepo = init.github_repo;
    renderUpdateInfo(null);
    S.cfg = init.config || {};
    S.apps = init.apps || {};
    S.adm = init.admin || null;
    S.fw = init.firewall || null;
    S.wd = init.watchdog || null;
    S.ah = init.auto_heal || null;
    S.history = init.history || [];
    S.visible = init.visible !== false;
    if (init.hotkey_active) $('kill-hk').classList.add('hk-on');
    applyCfg();
    if (init.processes) renderProcs(init.processes);
    if (init.tab) switchTab(init.tab);
    renderHistory(S.history);

    const startMode = init.mode || S.cfg.ui_mode || 'simple';
    setUiModeLocal(startMode, false);
    setTimeout(() => checkForUpdates(false), 3500);
  } catch (e) { toast('Ошибка запуска: ' + e, 'err'); }
}

if (window.pywebview && window.pywebview.api) boot();
else window.addEventListener('pywebviewready', boot);
