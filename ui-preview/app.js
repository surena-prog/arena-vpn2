/* Arena UI Preview — engine.
 *
 * This file deliberately mirrors the branching in
 *   app/src/main/java/com/arena/vpn/ui/screens/OrbitalHomeScreen.kt
 * and the string table in
 *   app/src/main/java/com/arena/vpn/i18n/Strings.kt
 *
 * When you change either of those, change this file too. The value it adds over a
 * screenshot is that it can show every state -- connecting, 43% through a Tor
 * bootstrap, failed-after-90-seconds -- without a build.
 */

const STRINGS = {
  fa: {
    statusScanning:'اسکن هوشمند گیت‌وی‌های سالم...',
    statusStarting:'راه‌اندازی هسته Aether...',
    statusRegistering:'ثبت هویت رمزنگاری‌شده...',
    statusBootstrappingTor:'اتصال به شبکه Tor و پل‌ها...',
    statusStartingPsiphon:'راه‌اندازی تونل Psiphon...',
    statusSolvingGephPow:'حل معمای ضدسانسور Geph5...',
    statusStartingGeph:'اتصال حامل Sosistab3 به Geph5...',
    statusVerifying:'تأیید واقعی عبور داده (Data-Plane)...',
    statusReconnecting:'تعویض هوشمند گیت‌وی...',
    statusDisconnecting:'در حال قطع اتصال...',
    statusError:'خطا در برقراری اتصال',
    tapToConnect:'لمس برای اتصال امن',
    tapToDisconnect:'متصل است • لمس برای قطع',
    tapToCancel:'در حال برقراری • لمس برای لغو',
    pingTest:'تست پینگ و خروج واقعی',
    testingPing:'در حال بررسی...',
    diagnose:'تشخیص شبکه',
    diagnosing:'تشخیص...',
    switch:'تغییر ▾',
    exitStandby:'🌐 خروجی آماده اتصال',
    retest:'تست مجدد',
    recoveryLabel:'یا با موتور دیگری امتحان کنید:',
    copyHint:'برای کپی جزئیات کامل لمس کنید',
    onlyModeWarn:'سایر دامنه‌ها کاملاً دست‌نخورده و مستقیم عبور می‌کنند — توجه: موتور فعال هنوز این حالت را اعمال نکرده؛ با اتصال بعدی اعمال می‌شود',
    watchdogOn:'🛡 پایشگر: روشن',
    watchdogOff:'پایشگر: خاموش',
    autoHeals:'ترمیم خودکار: ',
    errAddressInUse:'درخواست VPN توسط برنامهٔ دیگری گرفته شده است',
    errGeneric:'اتصال برقرار نشد',
    sec:'ثانیه',
    pct:'پیشرفت ',
    dockAether:'Arena Auto',
    dockShroudly:'سپر ضد-DPI هسته Shroudly',
    dockVless:'انتخاب یا افزودن سرور VLESS',
    bannerTitle:'مسدودیت IP شناسایی شد (Youtube)',
    relay:'زنجیره IP',
  },
  en: {
    statusScanning:'Sweeping Clean Gateways...',
    statusStarting:'Starting Aether Core...',
    statusRegistering:'Provisioning WARP Identity...',
    statusBootstrappingTor:'Bootstrapping Tor & Bridges...',
    statusStartingPsiphon:'Establishing Psiphon Tunnel...',
    statusSolvingGephPow:'Solving Geph5 Anti-Censorship PoW...',
    statusStartingGeph:'Connecting Geph5 Sosistab3 Carrier...',
    statusVerifying:'Verifying End-to-End Data Plane...',
    statusReconnecting:'Healing Tunnel Route...',
    statusDisconnecting:'Stopping Tunnel...',
    statusError:'Connection Failed',
    tapToConnect:'Tap to launch secure tunnel',
    tapToDisconnect:'Protected • Tap to disconnect',
    tapToCancel:'Negotiating • Tap to abort',
    pingTest:'Verify Exit & Ping',
    testingPing:'Probing...',
    diagnose:'Diagnose',
    diagnosing:'Diagnosing...',
    switch:'Switch ▾',
    exitStandby:'🌐 Exit node standby',
    retest:'Re-test',
    recoveryLabel:'Or try another engine:',
    copyHint:'Tap to copy full detail',
    onlyModeWarn:'All unlisted domains pass through untouched — note: the running engine has not applied this yet; it takes effect on the next connect',
    watchdogOn:'🛡 Watchdog: ON',
    watchdogOff:'Watchdog: OFF',
    autoHeals:'Auto-Heals: ',
    errAddressInUse:'VPN request is held by another app',
    errGeneric:'Could not connect',
    sec:'s',
    pct:'',
    dockAether:'Arena Auto',
    dockShroudly:'Shroudly Anti-DPI Shield',
    dockVless:'Select or Import VLESS',
    bannerTitle:'IP Block Detected (Youtube)',
    relay:'+ Relay',
  }
};

const PHASE_TITLE = {
  DISCONNECTED:'tapToConnect',
  STARTING:'statusStarting',
  REGISTERING:'statusRegistering',
  SCANNING:'statusScanning',
  BOOTSTRAPPING_TOR:'statusBootstrappingTor',
  STARTING_PSIPHON:'statusStartingPsiphon',
  SOLVING_GEPH_POW:'statusSolvingGephPow',
  STARTING_GEPH:'statusStartingGeph',
  VERIFYING:'statusVerifying',
  CONNECTED:'tapToDisconnect',
  RECONNECTING:'statusReconnecting',
  DISCONNECTING:'statusDisconnecting',
  ERROR:'statusError'
};

const CONNECTING = ['STARTING','REGISTERING','SCANNING','BOOTSTRAPPING_TOR',
  'STARTING_PSIPHON','SOLVING_GEPH_POW','STARTING_GEPH','VERIFYING','RECONNECTING'];

const ENGINE_LABEL = {AETHER_TUNNEL:'Aether', SHROUDLY_DIRECT:'Shroudly', VLESS_ENGINE:'VLESS'};

const $ = id => document.getElementById(id);

const state = {
  phase:'DISCONNECTED',
  engine:'AETHER_TUNNEL',
  pct:-1,
  lang:'fa',
  warp:false,
  onlyMode:false,
  onlyModeEngine:false,
};

/* ---------- formatting helpers, mirroring the Kotlin ---------- */

function humanizeError(key, lang){
  const t = STRINGS[lang];
  return key === 'inuse' ? t.errAddressInUse : t.errGeneric;
}

/* ---------- the composable, in JS ---------- */

function render(){
  const t = STRINGS[state.lang];
  const isFa = state.lang === 'fa';
  const connecting = CONNECTING.includes(state.phase);
  const connected = state.phase === 'CONNECTED';
  const failed = state.phase === 'ERROR';

  document.body.dataset.mode = $('mode').value;
  document.body.dataset.palette = $('palette').value;
  document.documentElement.dir = isFa ? 'rtl' : 'ltr';
  document.documentElement.lang = state.lang;

  // orb colour
  document.body.dataset.orb = connected ? 'CONNECTED' : failed ? 'ERROR'
    : connecting ? 'CONNECTING' : 'IDLE';

  // 1. header
  $('langToggle').textContent = isFa ? 'EN' : 'فا';
  $('geoPill').textContent = connected ? '🇩🇪 DE ▾' : (state.engine === 'VLESS_ENGINE' ? 'VLESS ▾'
    : state.engine === 'SHROUDLY_DIRECT' ? 'Shroudly ▾' : 'Aether ▾');

  // 2. banner only while connected (matches the isConnected&&blocked branch)
  $('ctxBanner').hidden = !connected;

  // 3. status title — the phase name and nothing else while connecting.
  // Elapsed seconds and the inline percent were removed at the user's request:
  // the number belongs under the bar, not inside the sentence.
  const base = t[PHASE_TITLE[state.phase]] || t.statusStarting;
  $('statusTitle').textContent = failed ? t.statusError : base;

  // status dot colour
  const dot = $('statusDot');
  dot.style.background = connected ? 'var(--connected)' : failed ? 'var(--error)'
    : connecting ? 'var(--connecting)' : 'var(--primary)';

  // progress bar — BUG-2026-185/186/192
  // Progress bar. Determinate when the core reports a real percentage, with that
  // number printed directly beneath it; indeterminate otherwise. The cascade
  // step ratio was removed -- it held still for a whole Tor bootstrap and read
  // as progress that was not happening.
  const bar = $('progressBar'), fill = $('progressFill');
  const pctLabel = $('barPct');
  bar.hidden = !connecting;
  if (connecting && state.pct >= 0 && state.pct <= 100){
    bar.classList.remove('indeterminate');
    fill.style.width = Math.max(2, state.pct) + '%';
    pctLabel.hidden = false;
    pctLabel.textContent = state.pct + '%';
  } else {
    if (connecting) bar.classList.add('indeterminate');
    fill.style.width = '';
    pctLabel.hidden = true;
  }

  // 3b. recovery buttons after a failure — BUG-2026-190
  const rec = $('recovery');
  rec.hidden = !failed;
  if (failed){
    $('recoveryLabel').textContent = t.recoveryLabel;
    const box = $('recoveryBtns');
    box.innerHTML = '';
    Object.keys(ENGINE_LABEL).filter(e => e !== state.engine).forEach(e => {
      const b = document.createElement('button');
      b.className = 'recBtn';
      b.textContent = ENGINE_LABEL[e];
      b.onclick = () => { state.engine = e; syncEngineRadios(); render(); };
      box.appendChild(b);
    });
  }

  // status pills row
  const pills = $('statusPills');
  pills.innerHTML = '';
  const addPill = (text, cls) => {
    const s = document.createElement('span');
    s.className = 'pillChip' + (cls ? ' ' + cls : '');
    s.textContent = text;
    pills.appendChild(s);
    return s;
  };

  if (failed){
    // the copyable error pill — BUG-2026-184
    pills.innerHTML = '';
    const err = document.createElement('div');
    err.className = 'errPill';
    err.innerHTML = `<div class="errText">${humanizeError('generic', state.lang)}</div>
                     <div class="errHint">${t.copyHint}</div>`;
    err.onclick = () => err.classList.add('copied');
    pills.appendChild(err);
    pills.style.flexDirection = 'column';
  } else {
    pills.style.flexDirection = '';
    if (state.warp) addPill('+ WARP');
    if (state.onlyMode){
      const p = addPill(isFa ? 'ONLY-MODE' : 'ONLY-MODE');
      if (!state.onlyModeEngine){
        p.classList.remove();
        p.classList.add('pillChip');
        p.classList.add('warn');
        p.title = t.onlyModeWarn;
      }
    }
    if (connected){
      addPill(t.watchdogOn, 'watch');
      addPill(`${isFa ? 'ترمیم خودکار: ' : 'Auto-Heals: '}2`, 'watch');
    }
  }

  // 4. dock
  const dock = {AETHER_TUNNEL: t.dockAether, SHROUDLY_DIRECT: t.dockShroudly,
                VLESS_ENGINE: t.dockVless};
  $('dockTitle').textContent = dock[state.engine];
  $('switchBtn').textContent = t.switch;
  document.querySelectorAll('.segBtn').forEach(b => {
    b.classList.toggle('active', b.dataset.engine === state.engine);
  });

  // 5. telemetry
  const on = connected;
  $('downSpeed').textContent = on ? '428 KB/s' : '0 B/s';
  $('upSpeed').textContent = on ? '96 KB/s' : '0 B/s';
  $('downTotal').textContent = on ? '143.2 MB' : '0 B';
  $('upTotal').textContent = on ? '28.7 MB' : '0 B';
  $('exitNode').textContent = on ? '🇩🇪 FRA • 185.51.x.x' : t.exitStandby;

  const overlayPhase2 = state.phase === 'BOOTSTRAPPING_TOR'
    || state.phase === 'STARTING_PSIPHON';
  const ping = $('ping');
  ping.classList.toggle('live', on);
  if (connecting) ping.textContent = '🔍 ' + t.diagnosing;
  else if (on) ping.textContent = '⚡ 128 ms';
  else ping.textContent = '🔍 ' + t.diagnose;

  drawSpark(on);

  // 6. leak strip
  $('retest').textContent = t.retest;
  setLeak('leakDns', on ? 'ok' : 'unknown', 'DNS');
  setLeak('leakV4', on ? 'ok' : 'unknown', 'IPv4');
  setLeak('leakV6', on ? 'bad' : 'unknown', 'IPv6');

  // footer label under the phone
  $('phoneLabel').textContent =
    `${t[PHASE_TITLE[state.phase]] || state.phase} — ${ENGINE_LABEL[state.engine]}`
    + (connecting && state.pct >= 0 ? ` — ${state.pct}%` : '');
}

function setLeak(id, kind, label){
  const el = $(id);
  el.className = 'leakItem' + (kind === 'ok' ? '' : ' ' + kind);
  el.textContent = `${label} ${kind === 'ok' ? '✓' : kind === 'bad' ? '✗' : '—'}`;
}

function drawSpark(active){
  const pts = [];
  const n = 26;
  for (let i = 0; i < n; i++){
    const v = active ? (0.35 + 0.65*Math.abs(Math.sin(i*0.9)) * (0.6+0.4*Math.random())) : 0.04;
    pts.push(v);
  }
  const w = 74, h = 38;
  const path = pts.map((v,i) =>
    `${(i/(n-1))*w},${h - v*(h-6) - 3}`).join(' L ');
  $('spark').innerHTML =
    `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
       <polyline points="${path}" fill="none" stroke="var(--primary)"
                 stroke-width="1.4" stroke-linejoin="round" opacity="0.9"/>
     </svg>`;
}

/* ---------- wiring ---------- */

function syncEngineRadios(){
  document.querySelectorAll('input[name=engine]').forEach(r =>
    r.checked = r.value === state.engine);
}

document.querySelectorAll('input[name=phase]').forEach(r => {
  r.addEventListener('change', () => {
    state.phase = r.value;
    render();
  });
});

document.querySelectorAll('input[name=engine]').forEach(r => {
  r.addEventListener('change', () => { state.engine = r.value; render(); });
});

$('pct').addEventListener('input', e => {
  state.pct = +e.target.value; $('pctOut').textContent = state.pct; render();
});
$('warp').addEventListener('change', e => { state.warp = e.target.checked; render(); });
$('onlyMode').addEventListener('change', e => { state.onlyMode = e.target.checked; render(); });
$('onlyModeEngine').addEventListener('change', e => {
  state.onlyModeEngine = e.target.checked; render();
});
$('lang').addEventListener('change', e => { state.lang = e.target.value; render(); });
$('palette').addEventListener('change', render);
$('mode').addEventListener('change', render);

$('langToggle').addEventListener('click', () => {
  state.lang = state.lang === 'fa' ? 'en' : 'fa';
  $('lang').value = state.lang;
  render();
});

document.querySelectorAll('.segBtn').forEach(b => {
  b.addEventListener('click', () => { state.engine = b.dataset.engine;
    syncEngineRadios(); render(); });
});

$('switchBtn').addEventListener('click', () =>
  document.querySelector('.phone').scrollTo({top:0, behavior:'smooth'}));

$('orb').addEventListener('click', () => {
  state.phase = state.phase === 'DISCONNECTED' || state.phase === 'ERROR'
    ? 'STARTING' : state.phase === 'CONNECTED' ? 'DISCONNECTING' : 'DISCONNECTED';
  document.querySelector(`input[name=phase][value="${state.phase}"]`).checked = true;
  render();
});

window.__probe = () => ({ state, render });

render();
