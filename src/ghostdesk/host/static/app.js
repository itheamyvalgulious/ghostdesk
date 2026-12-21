/* GhostDesk Zero-Build Web Desktop Console (ES Module + noVNC RFB + Per-Tab Env Switcher) */

import RFB from './vendor/novnc/core/rfb.js';

function resolveInitialEnv() {
  const params = new URLSearchParams(window.location.search);
  const qEnv = (params.get('env') || '').trim();
  const metaEl = document.querySelector('meta[name="ghostdesk-env"]');
  const metaEnv = metaEl ? (metaEl.getAttribute('content') || '').trim() : '';
  return qEnv || metaEnv || '';
}

function syncUrlEnv(envName) {
  const url = new URL(window.location.href);
  url.searchParams.delete('token');
  if (envName) {
    url.searchParams.set('env', envName);
  }
  const clean = url.pathname + (url.search ? url.search : '');
  window.history.replaceState({}, document.title, clean);
}

const initialEnv = resolveInitialEnv();
syncUrlEnv(initialEnv);

const SOURCE_COLORS = {
  cdp_ax: '#64d2ff',
  atspi: '#bf5af2',
  ocr: '#ff9f0a',
  vision: '#30d158',
};

const MODE_LABELS = {
  standalone: '自由桌面',
  ai_auto: 'AI 运行旁观',
  human_takeover: '人工接管中',
  needs_human: '需人工协助',
};

const state = {
  activeEnv: initialEnv || '',
  environments: [],
  envSwitchEpoch: 0,
  rfb: null,
  vncConnected: false,
  controlMode: 'standalone',
  needsHumanReason: '',
  overlayEnabled: false,
  screenSize: [1920, 1080],
  elements: [],
  trajectory: [],
  eventsWs: null,
  reconnectTimer: null,
  eventsReconnectTimer: null,
};

// DOM References
const elTopbar = document.getElementById('topbar');
const elBtnCollapse = document.getElementById('btn-collapse-bar');
const elBtnTlCollapse = document.getElementById('btn-tl-collapse');
const elBtnTlFullscreen = document.getElementById('btn-tl-fullscreen');
const elBtnExpand = document.getElementById('btn-expand-bar');
const elExpandEnvLabel = document.getElementById('expand-env-label');
const elEnvDot = document.getElementById('env-dot');
const elSelectEnv = document.getElementById('select-env');
const elBtnEnvNewTab = document.getElementById('btn-env-new-tab');
const elGpuBadge = document.getElementById('gpu-badge');
const elConnDot = document.getElementById('vnc-conn-dot');
const elStatusBadge = document.getElementById('status-badge');
const elStatusText = document.getElementById('status-text');
const elBtnTakeover = document.getElementById('btn-takeover');
const elBtnStandalone = document.getElementById('btn-standalone');

const elNhBanner = document.getElementById('needs-human-banner');
const elNhReason = document.getElementById('needs-human-reason');
const elBtnNhTakeover = document.getElementById('btn-nh-takeover');
const elBtnNhHandback = document.getElementById('btn-nh-handback');

const elChineseForm = document.getElementById('chinese-form');
const elChineseInput = document.getElementById('chinese-input');
const elChineseSubmitEnter = document.getElementById('chinese-submit-enter');

const elBtnOverlay = document.getElementById('btn-overlay');
const elBtnChrome = document.getElementById('btn-chrome');
const elBtnTerminal = document.getElementById('btn-terminal');
const elBtnClipboard = document.getElementById('btn-clipboard');
const elSelectResolution = document.getElementById('select-resolution');
const elBtnScreenshot = document.getElementById('btn-screenshot');
const elBtnFiles = document.getElementById('btn-files');
const elBtnCredentials = document.getElementById('btn-credentials');
const elBtnTraces = document.getElementById('btn-traces');

const elStage = document.getElementById('stage-container');
const elVncScreen = document.getElementById('vnc-screen');
const elSvgOverlay = document.getElementById('perception-overlay');
const elOverlayBoxes = document.getElementById('overlay-boxes');
const elOverlayTraj = document.getElementById('overlay-trajectory');
const elOverlayLegend = document.getElementById('overlay-legend');
const elBtnRefreshOverlay = document.getElementById('btn-refresh-overlay');
const elToast = document.getElementById('toast');

const elClipPopover = document.getElementById('clipboard-popover');
const elClipTextarea = document.getElementById('clipboard-textarea');
const elDrawerFiles = document.getElementById('drawer-files');
const elDrawerCredentials = document.getElementById('drawer-credentials');
const elDrawerTraces = document.getElementById('drawer-traces');

let toastTimer = null;
function showToast(msg, durationMs = 2600) {
  elToast.textContent = msg;
  elToast.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => elToast.classList.add('hidden'), durationMs);
}

function withEnv(path) {
  if (!state.activeEnv) return path;
  const sep = path.includes('?') ? '&' : '?';
  return `${path}${sep}env=${encodeURIComponent(state.activeEnv)}`;
}

async function apiFetch(path, options = {}) {
  const headers = {
    'Content-Type': 'application/json',
    ...(state.activeEnv ? { 'X-GhostDesk-Env': state.activeEnv } : {}),
    ...(options.headers || {}),
  };
  const opts = {
    credentials: 'same-origin',
    ...options,
    headers,
  };
  const resp = await fetch(withEnv(path), opts);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || (data && data.ok === false)) {
    throw new Error(data.error || data.error_code || data.reason || `HTTP ${resp.status}`);
  }
  return data;
}

function wsUrl(pathname) {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}${withEnv(pathname)}`;
}

/* ------------------------------------------------------------------
 * 0. Per-Tab Environment Switcher & GPU Badge
 * ------------------------------------------------------------------ */

function updateTabEnvMetadata(envName) {
  const next = String(envName || '').trim();
  if (!next) return;
  state.activeEnv = next;
  syncUrlEnv(state.activeEnv);
  document.title = `GhostDesk — ${state.activeEnv}`;
  if (elExpandEnvLabel) {
    elExpandEnvLabel.textContent = state.activeEnv;
  }
}

function updateGpuBadge(gpuInfo, gpuMode = '') {
  if (!elGpuBadge) return;
  const g = gpuInfo && typeof gpuInfo === 'object' ? gpuInfo : {};
  const mode = String(g.gpu_mode || gpuMode || '').toLowerCase();
  const renderer = String(g.gl_renderer || '').trim();
  const driver = String(g.drm_driver || '').trim();
  const dev = String(g.drm_device || '').trim();
  const fds = g.sway_dri_fds;

  if (mode === 'cpu') {
    elGpuBadge.className = 'gpu-pill cpu';
    elGpuBadge.textContent = 'CPU (pixman)';
    elGpuBadge.title = '当前环境显式配置为 CPU 软件渲染 (GPU_MODE=cpu)';
    return;
  }
  if (g.verified && g.hardware_gpu) {
    elGpuBadge.className = 'gpu-pill hw';
    const shortLabel = mode === 'nvidia' ? 'NVIDIA GPU' : mode === 'wsl2' ? 'WSL2 GPU' : 'Intel GPU';
    elGpuBadge.textContent = shortLabel;
    elGpuBadge.title = [
      `渲染器: ${renderer || shortLabel}`,
      driver ? `DRM驱动: ${driver}` : '',
      dev ? `设备: ${dev}` : '',
      Number.isFinite(fds) ? `Sway DRI FD: ${fds}` : '',
    ].filter(Boolean).join(' | ');
    return;
  }
  if (g.error || g.software_renderer) {
    elGpuBadge.className = 'gpu-pill err';
    elGpuBadge.textContent = 'GPU 异常';
    elGpuBadge.title = g.error || `检测到软件渲染回退: ${renderer}`;
    return;
  }
  elGpuBadge.className = 'gpu-pill unknown';
  elGpuBadge.textContent = mode ? `${mode.toUpperCase()} GPU` : 'GPU —';
  elGpuBadge.title = renderer || '等待容器 GPU 状态上报';
}

function renderEnvSelector() {
  if (!elSelectEnv) return;
  const list = Array.isArray(state.environments) && state.environments.length
    ? state.environments
    : (state.activeEnv ? [{ name: state.activeEnv, daemon_online: false }] : []);

  const seen = new Set();
  elSelectEnv.replaceChildren();
  for (const item of list) {
    if (!item || !item.name || seen.has(item.name)) continue;
    seen.add(item.name);
    const opt = document.createElement('option');
    opt.value = item.name;
    const dot = item.daemon_online ? '●' : '○';
    opt.textContent = `${dot} ${item.name}`;
    opt.title = item.daemon_online
      ? `${item.name} (在线 | ${item.gpu_mode || 'gpu'} | ${item.resolution || ''})`
      : `${item.name} (离线)`;
    elSelectEnv.appendChild(opt);
  }
  if (!state.activeEnv && list.length && list[0].name) {
    updateTabEnvMetadata(list[0].name);
  }
  if (state.activeEnv && !seen.has(state.activeEnv)) {
    const opt = document.createElement('option');
    opt.value = state.activeEnv;
    opt.textContent = `○ ${state.activeEnv}`;
    elSelectEnv.appendChild(opt);
  }
  elSelectEnv.value = state.activeEnv;

  const activeObj = list.find((e) => e.name === state.activeEnv);
  if (elEnvDot) {
    elEnvDot.className = `env-dot ${activeObj && activeObj.daemon_online ? 'online' : 'offline'}`;
    elEnvDot.title = activeObj && activeObj.daemon_online
      ? `环境 ${state.activeEnv} 在线 (daemon:${activeObj.daemon_port || ''} vnc:${activeObj.vnc_port || ''})`
      : `环境 ${state.activeEnv} 当前离线或未启动`;
  }
  if (activeObj) {
    updateGpuBadge(activeObj.gpu, activeObj.gpu_mode);
  }
}

async function refreshEnvs() {
  try {
    const data = await apiFetch('/api/ui/envs');
    if (Array.isArray(data.environments)) {
      state.environments = data.environments;
    }
    if (data.active_env && !state.activeEnv) {
      updateTabEnvMetadata(data.active_env);
    }
    renderEnvSelector();
  } catch (_) {
    renderEnvSelector();
  }
}

async function loadActiveEnvState(epoch) {
  try {
    const st = await apiFetch('/api/ui/state');
    if (epoch !== state.envSwitchEpoch) return;
    if (st.env) {
      updateTabEnvMetadata(st.env);
    }
    applyControlMode(st.control_mode || 'standalone', st.needs_human_reason || '');
    if (Array.isArray(st.screen_size) && st.screen_size.length === 2) {
      state.screenSize = st.screen_size;
      const res = `${st.screen_size[0]}x${st.screen_size[1]}`;
      if ([...elSelectResolution.options].some((o) => o.value === res)) {
        elSelectResolution.value = res;
      }
    }
    updateGpuBadge(st.gpu, st.gpu_mode);
    if (elEnvDot) {
      elEnvDot.className = `env-dot ${st.daemon_online ? 'online' : 'offline'}`;
    }
  } catch (_) {
    if (epoch !== state.envSwitchEpoch) return;
    applyControlMode('standalone');
  }
}

async function switchEnv(nextEnv) {
  const cleaned = String(nextEnv || '').trim();
  if (!cleaned || cleaned === state.activeEnv) return;

  state.envSwitchEpoch += 1;
  const epoch = state.envSwitchEpoch;

  clearTimeout(state.reconnectTimer);
  clearTimeout(state.eventsReconnectTimer);
  state.vncConnected = false;

  if (state.rfb) {
    try { state.rfb.disconnect(); } catch (_) {}
    state.rfb = null;
  }
  if (state.eventsWs) {
    try { state.eventsWs.close(); } catch (_) {}
    state.eventsWs = null;
  }

  state.elements = [];
  state.trajectory = [];
  elOverlayBoxes.replaceChildren();
  elOverlayTraj.replaceChildren();
  if (elTraceVideo) {
    elTraceVideo.pause?.();
    elTraceVideo.removeAttribute('src');
    elTraceVideo.load?.();
  }

  updateTabEnvMetadata(cleaned);
  renderEnvSelector();

  await loadActiveEnvState(epoch);
  if (epoch !== state.envSwitchEpoch) return;

  connectVnc(epoch);
  connectEventsWs(epoch);
  refreshEnvs();

  if (!elDrawerFiles.classList.contains('hidden')) {
    refreshFiles();
  }
  if (!elDrawerTraces.classList.contains('hidden')) {
    refreshTraces();
  }
  showToast(`已切换当前标签页至环境：${cleaned}`);
}

elSelectEnv.addEventListener('change', () => {
  switchEnv(elSelectEnv.value);
});
elSelectEnv.addEventListener('focus', () => {
  refreshEnvs();
});
elBtnEnvNewTab.addEventListener('click', () => {
  const targetUrl = `/ui?env=${encodeURIComponent(state.activeEnv)}`;
  window.open(targetUrl, '_blank', 'noopener');
});

/* ------------------------------------------------------------------
 * 1. ActionLock Three-State / HITL Mode Enforcement & RFB.viewOnly
 * ------------------------------------------------------------------ */

function applyControlMode(mode, reason = '') {
  const normalized = MODE_LABELS[mode] ? mode : 'standalone';
  state.controlMode = normalized;
  state.needsHumanReason = reason || '';

  elStatusBadge.className = `status-badge mode-${normalized}`;
  elStatusBadge.dataset.mode = normalized;
  elStatusText.textContent = MODE_LABELS[normalized];

  // Enforce RFB.viewOnly automatically:
  // - ai_auto -> viewOnly = true (spectator mode)
  // - standalone, human_takeover, needs_human -> viewOnly = false (human interactive)
  const shouldViewOnly = normalized === 'ai_auto';
  if (state.rfb) {
    state.rfb.viewOnly = shouldViewOnly;
    state.rfb.scaleViewport = true;
    state.rfb.resizeSession = false;
  }

  if (normalized === 'human_takeover' || normalized === 'needs_human') {
    elBtnTakeover.textContent = '交还 AI';
    elBtnTakeover.classList.add('btn-success');
    elBtnTakeover.classList.remove('btn-primary');
  } else {
    elBtnTakeover.textContent = '接管桌面';
    elBtnTakeover.classList.add('btn-primary');
    elBtnTakeover.classList.remove('btn-success');
  }

  if (normalized === 'needs_human') {
    elNhReason.textContent =
      reason || 'AI 请求人工协助，已自动解除画面只读。';
    elNhBanner.classList.remove('hidden');
  } else {
    elNhBanner.classList.add('hidden');
  }
}

async function switchControlMode(targetMode, reason = '') {
  try {
    const res = await apiFetch('/api/ui/control', {
      method: 'POST',
      body: JSON.stringify({ mode: targetMode, reason }),
    });
    applyControlMode(res.control_mode || targetMode, reason);
    showToast(`已切换至：${MODE_LABELS[res.control_mode || targetMode]}`);
  } catch (err) {
    applyControlMode(targetMode, reason);
    showToast(`控制权本地切换 (${err.message})`);
  }
}

/* ------------------------------------------------------------------
 * 2. noVNC RFB Connection (`scaleViewport=true`, `resizeSession=false`)
 * ------------------------------------------------------------------ */

function connectVnc(epoch = state.envSwitchEpoch) {
  if (epoch !== state.envSwitchEpoch) return;
  if (state.rfb) {
    try { state.rfb.disconnect(); } catch (_) {}
    state.rfb = null;
  }
  elConnDot.className = 'conn-dot connecting';
  elConnDot.title = `正在连接 ${state.activeEnv} VNC...`;

  try {
    const rfb = new RFB(elVncScreen, wsUrl('/ws/vnc'), {
      shared: true,
      wsProtocols: ['binary'],
    });
    // Strict GhostDesk resolution rules: scale locally, NEVER mutate container physical screen size
    rfb.scaleViewport = true;
    rfb.resizeSession = false;
    rfb.clipViewport = false;
    rfb.viewOnly = state.controlMode === 'ai_auto';

    rfb.addEventListener('connect', () => {
      if (epoch !== state.envSwitchEpoch) {
        try { rfb.disconnect(); } catch (_) {}
        return;
      }
      state.vncConnected = true;
      elConnDot.className = 'conn-dot online';
      elConnDot.title = `${state.activeEnv} VNC 已连接`;
      rfb.scaleViewport = true;
      rfb.resizeSession = false;
      rfb.viewOnly = state.controlMode === 'ai_auto';
      observeCanvasGeometry();
      syncOverlayGeometry();
    });

    rfb.addEventListener('disconnect', () => {
      if (epoch !== state.envSwitchEpoch) return;
      state.vncConnected = false;
      elConnDot.className = 'conn-dot offline';
      elConnDot.title = `${state.activeEnv} VNC 已断开，3秒后重连...`;
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = setTimeout(() => connectVnc(epoch), 3000);
    });

    state.rfb = rfb;
    observeCanvasGeometry();
  } catch (err) {
    if (epoch !== state.envSwitchEpoch) return;
    elConnDot.className = 'conn-dot offline';
    clearTimeout(state.reconnectTimer);
    state.reconnectTimer = setTimeout(() => connectVnc(epoch), 4000);
  }
}

/* ------------------------------------------------------------------
 * 3. Pixel-Aligned SVG `@eN` Perception Overlay & Mouse Trajectory
 * ------------------------------------------------------------------ */

function getActiveCanvas() {
  return elVncScreen.querySelector('canvas');
}

function syncOverlayGeometry() {
  const canvas = getActiveCanvas();
  const stageRect = elStage.getBoundingClientRect();
  if (!canvas || stageRect.width === 0 || stageRect.height === 0) return;

  const cRect = canvas.getBoundingClientRect();
  if (cRect.width <= 0 || cRect.height <= 0) return;

  const fbW = canvas.width > 0 ? canvas.width : state.screenSize[0];
  const fbH = canvas.height > 0 ? canvas.height : state.screenSize[1];
  state.screenSize = [fbW, fbH];

  elSvgOverlay.setAttribute('viewBox', `0 0 ${fbW} ${fbH}`);
  elSvgOverlay.style.left = `${cRect.left - stageRect.left}px`;
  elSvgOverlay.style.top = `${cRect.top - stageRect.top}px`;
  elSvgOverlay.style.width = `${cRect.width}px`;
  elSvgOverlay.style.height = `${cRect.height}px`;
}

let canvasResizeObs = null;
function observeCanvasGeometry() {
  if (canvasResizeObs) canvasResizeObs.disconnect();
  canvasResizeObs = new ResizeObserver(() => syncOverlayGeometry());
  canvasResizeObs.observe(elStage);
  canvasResizeObs.observe(elVncScreen);
  const c = getActiveCanvas();
  if (c) canvasResizeObs.observe(c);
}
window.addEventListener('resize', syncOverlayGeometry);

function renderOverlay() {
  if (!state.overlayEnabled) return;
  syncOverlayGeometry();

  const NS = 'http://www.w3.org/2000/svg';
  elOverlayBoxes.replaceChildren();

  for (const elem of state.elements) {
    const bbox = elem.bbox_screen || [0, 0, 0, 0];
    const [x, y, w, h] = bbox;
    if (w <= 0 || h <= 0) continue;

    const src = elem.source || 'cdp_ax';
    const color = SOURCE_COLORS[src] || '#64d2ff';

    const g = document.createElementNS(NS, 'g');

    const rect = document.createElementNS(NS, 'rect');
    rect.setAttribute('x', String(x));
    rect.setAttribute('y', String(y));
    rect.setAttribute('width', String(w));
    rect.setAttribute('height', String(h));
    rect.setAttribute('fill', color);
    rect.setAttribute('fill-opacity', '0.08');
    rect.setAttribute('stroke', color);
    rect.setAttribute('stroke-width', '2');

    const labelStr = `${elem.ref || ''} ${elem.role ? `(${elem.role})` : ''}`.trim();
    const tagW = Math.max(36, Math.min(220, labelStr.length * 7.5 + 10));
    const tagY = y >= 18 ? y - 18 : y;

    const tagBg = document.createElementNS(NS, 'rect');
    tagBg.setAttribute('x', String(x));
    tagBg.setAttribute('y', String(tagY));
    tagBg.setAttribute('width', String(tagW));
    tagBg.setAttribute('height', '18');
    tagBg.setAttribute('rx', '4');
    tagBg.setAttribute('fill', color);
    tagBg.setAttribute('fill-opacity', '0.92');

    const text = document.createElementNS(NS, 'text');
    text.setAttribute('x', String(x + 4));
    text.setAttribute('y', String(tagY + 13));
    text.setAttribute('fill', '#0a0a0d');
    text.setAttribute('font-size', '11');
    text.setAttribute('font-weight', '700');
    text.setAttribute('font-family', 'ui-monospace, "SF Mono", monospace');
    text.textContent = labelStr.slice(0, 28);

    g.appendChild(rect);
    g.appendChild(tagBg);
    g.appendChild(text);
    elOverlayBoxes.appendChild(g);
  }

  renderTrajectory();
}

function renderTrajectory() {
  const NS = 'http://www.w3.org/2000/svg';
  elOverlayTraj.replaceChildren();
  if (!state.overlayEnabled || !state.trajectory || state.trajectory.length < 2) return;

  const pts = state.trajectory
    .map((pt) => (Array.isArray(pt) ? `${pt[0]},${pt[1]}` : `${pt.x},${pt.y}`))
    .join(' ');

  const poly = document.createElementNS(NS, 'polyline');
  poly.setAttribute('points', pts);
  poly.setAttribute('fill', 'none');
  poly.setAttribute('stroke', '#ff375f');
  poly.setAttribute('stroke-width', '2.5');
  poly.setAttribute('stroke-linecap', 'round');
  poly.setAttribute('stroke-linejoin', 'round');
  poly.setAttribute('stroke-opacity', '0.9');

  const last = state.trajectory[state.trajectory.length - 1];
  const lx = Array.isArray(last) ? last[0] : last.x;
  const ly = Array.isArray(last) ? last[1] : last.y;

  const dot = document.createElementNS(NS, 'circle');
  dot.setAttribute('cx', String(lx));
  dot.setAttribute('cy', String(ly));
  dot.setAttribute('r', '6');
  dot.setAttribute('fill', '#ff375f');
  dot.setAttribute('stroke', '#ffffff');
  dot.setAttribute('stroke-width', '2');

  elOverlayTraj.appendChild(poly);
  elOverlayTraj.appendChild(dot);
}

async function fetchOverlaySnapshot() {
  try {
    const data = await apiFetch('/api/ui/observe_overlay', {
      method: 'POST',
      body: JSON.stringify({ mode: 'auto', max_elements: 120 }),
    });
    if (Array.isArray(data.screen_size) && data.screen_size.length === 2) {
      state.screenSize = data.screen_size;
    }
    state.elements = Array.isArray(data.elements) ? data.elements : [];
    renderOverlay();
    showToast(`已加载 ${state.elements.length} 个 @eN 感知框`);
  } catch (err) {
    showToast(`获取感知框失败: ${err.message}`);
  }
}

/* ------------------------------------------------------------------
 * 4. Real-Time Events Stream (`/ws/events`)
 * ------------------------------------------------------------------ */

function connectEventsWs(epoch = state.envSwitchEpoch) {
  if (epoch !== state.envSwitchEpoch) return;
  if (state.eventsWs) {
    try { state.eventsWs.close(); } catch (_) {}
  }
  const ws = new WebSocket(wsUrl('/ws/events'));
  state.eventsWs = ws;

  ws.addEventListener('message', (ev) => {
    if (epoch !== state.envSwitchEpoch) return;
    let msg;
    try {
      msg = JSON.parse(ev.data);
    } catch (_) {
      return;
    }
    const type = msg.type || '';
    if (type === 'gateway_connected') {
      if (elEnvDot) elEnvDot.className = 'env-dot online';
    } else if (type === 'daemon_status') {
      if (elEnvDot) elEnvDot.className = `env-dot ${msg.daemon_online ? 'online' : 'offline'}`;
    } else if (type === 'state_changed' || type === 'needs_human') {
      applyControlMode(
        msg.control_mode || (type === 'needs_human' ? 'needs_human' : state.controlMode),
        msg.reason || msg.needs_human_reason || ''
      );
      if (Array.isArray(msg.screen_size) && msg.screen_size.length === 2) {
        state.screenSize = msg.screen_size;
        const resStr = `${msg.screen_size[0]}x${msg.screen_size[1]}`;
        if ([...elSelectResolution.options].some((o) => o.value === resStr)) {
          elSelectResolution.value = resStr;
        }
        syncOverlayGeometry();
      }
    } else if (type === 'overlay_elements') {
      if (Array.isArray(msg.screen_size)) state.screenSize = msg.screen_size;
      state.elements = Array.isArray(msg.elements) ? msg.elements : [];
      renderOverlay();
    } else if (type === 'mouse_trajectory') {
      state.trajectory = Array.isArray(msg.points) ? msg.points : [];
      renderTrajectory();
    } else if (type === 'trace_added') {
      if (!elDrawerTraces.classList.contains('hidden')) {
        refreshTraces();
      }
    }
  });

  ws.addEventListener('close', (ev) => {
    if (epoch !== state.envSwitchEpoch) return;
    if (ev && ev.code === 4401) {
      elConnDot.className = 'conn-dot offline';
      elConnDot.title = '桌面控制台鉴权已失效，请重新运行 ghostdesk ui 登录';
      showToast('会话鉴权已失效（4401），请刷新并使用 ghostdesk ui 重新登录', 6000);
      return;
    }
    clearTimeout(state.eventsReconnectTimer);
    state.eventsReconnectTimer = setTimeout(() => connectEventsWs(epoch), 3500);
  });
}

/* ------------------------------------------------------------------
 * 5. Toolbar Actions (Window Chrome, Chinese Direct Input, Clipboard, Chrome, Files, Traces)
 * ------------------------------------------------------------------ */

function collapseTopbar() {
  elTopbar.classList.add('hidden');
  elBtnExpand.classList.remove('hidden');
  setTimeout(syncOverlayGeometry, 50);
}
function expandTopbar() {
  elTopbar.classList.remove('hidden');
  elBtnExpand.classList.add('hidden');
  setTimeout(syncOverlayGeometry, 50);
}

elBtnCollapse.addEventListener('click', collapseTopbar);
if (elBtnTlCollapse) elBtnTlCollapse.addEventListener('click', collapseTopbar);
elBtnExpand.addEventListener('click', expandTopbar);

if (elBtnTlFullscreen) {
  elBtnTlFullscreen.addEventListener('click', () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  });
}

elBtnTakeover.addEventListener('click', () => {
  if (state.controlMode === 'human_takeover' || state.controlMode === 'needs_human') {
    switchControlMode('ai_auto');
  } else {
    switchControlMode('human_takeover', 'Human operator initiated takeover from Web Console');
  }
});

elBtnStandalone.addEventListener('click', () => switchControlMode('standalone'));
elBtnNhTakeover.addEventListener('click', () => switchControlMode('human_takeover'));
elBtnNhHandback.addEventListener('click', () => switchControlMode('ai_auto'));

// Chinese lossless direct input (safe with browser IME composition!)
let isImeComposing = false;
elChineseInput.addEventListener('compositionstart', () => { isImeComposing = true; });
elChineseInput.addEventListener('compositionend', () => { isImeComposing = false; });

elChineseForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (isImeComposing) return;
  const text = elChineseInput.value;
  if (!text) return;
  try {
    const res = await apiFetch('/api/ui/chinese_input', {
      method: 'POST',
      body: JSON.stringify({
        text,
        submit: elChineseSubmitEnter.checked,
        strategy: 'auto',
      }),
    });
    if (!res || res.ok === false || res.needs_human === true || res.error_code === 'needs_human' || res.error_code === 'desktop_locked') {
      throw new Error(
        (res && (res.error || res.error_code)) || '中文输入未注入；接管期间请用 noVNC 键盘直接输入'
      );
    }
    elChineseInput.value = '';
    showToast('中文已无损注入当前焦点控件');
  } catch (err) {
    showToast(`中文输入失败: ${err.message}`);
  }
});

// Perception Overlay Toggle
elBtnOverlay.addEventListener('click', () => {
  state.overlayEnabled = !state.overlayEnabled;
  elBtnOverlay.setAttribute('aria-pressed', String(state.overlayEnabled));
  elSvgOverlay.classList.toggle('hidden', !state.overlayEnabled);
  elOverlayLegend.classList.toggle('hidden', !state.overlayEnabled);
  if (state.overlayEnabled) {
    fetchOverlaySnapshot();
  }
});
elBtnRefreshOverlay.addEventListener('click', fetchOverlaySnapshot);

// Chrome & Terminal Launchers
elBtnChrome.addEventListener('click', async () => {
  try {
    const res = await apiFetch('/api/ui/chrome', {
      method: 'POST',
      body: JSON.stringify({ action: 'toggle' }),
    });
    showToast(res.action === 'stop' ? '已停止 Chrome' : '已启动有头 Google Chrome');
  } catch (err) {
    showToast(`Chrome 操作失败: ${err.message}`);
  }
});

elBtnTerminal.addEventListener('click', async () => {
  try {
    await apiFetch('/api/ui/terminal', { method: 'POST', body: '{}' });
    showToast('已在桌面启动 foot 终端');
  } catch (err) {
    showToast(`启动终端失败: ${err.message}`);
  }
});

// 2-Way Clipboard Sync
elBtnClipboard.addEventListener('click', async () => {
  const opening = elClipPopover.classList.contains('hidden');
  elClipPopover.classList.toggle('hidden', !opening);
  if (opening) {
    try {
      const res = await apiFetch('/api/ui/clipboard');
      elClipTextarea.value = res.text || '';
    } catch (_) {}
  }
});

document.getElementById('btn-close-clipboard').addEventListener('click', () => {
  elClipPopover.classList.add('hidden');
});

document.getElementById('btn-clip-pull').addEventListener('click', async () => {
  try {
    const res = await apiFetch('/api/ui/clipboard');
    elClipTextarea.value = res.text || '';
    showToast('已读取容器剪贴板');
  } catch (err) {
    showToast(`读取剪贴板失败: ${err.message}`);
  }
});

document.getElementById('btn-clip-copy-local').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(elClipTextarea.value);
    showToast('已复制到宿主机剪贴板');
  } catch (err) {
    elClipTextarea.select();
    document.execCommand('copy');
    showToast('已复制到剪贴板');
  }
});

document.getElementById('btn-clip-push').addEventListener('click', async () => {
  try {
    await apiFetch('/api/ui/clipboard', {
      method: 'POST',
      body: JSON.stringify({ text: elClipTextarea.value }),
    });
    showToast('已写入容器 wl-copy 剪贴板');
  } catch (err) {
    showToast(`写入剪贴板失败: ${err.message}`);
  }
});

// Preset Physical Resolution Switcher
elSelectResolution.addEventListener('change', async () => {
  const resolution = elSelectResolution.value;
  const previousResolution = `${state.screenSize[0]}x${state.screenSize[1]}`;
  try {
    const res = await apiFetch('/api/ui/resolution', {
      method: 'POST',
      body: JSON.stringify({ resolution }),
    });
    if (!res || res.ok === false) {
      throw new Error((res && (res.error || res.error_code)) || '分辨率切换未生效');
    }
    const [w, h] = resolution.split('x').map(Number);
    state.screenSize = [w, h];
    setTimeout(syncOverlayGeometry, 250);
    showToast(`容器物理分辨率已切换为 ${resolution}`);
  } catch (err) {
    if ([...elSelectResolution.options].some((o) => o.value === previousResolution)) {
      elSelectResolution.value = previousResolution;
    }
    showToast(`切换分辨率失败: ${err.message}`);
  }
});

// Screenshot Download
elBtnScreenshot.addEventListener('click', () => {
  const a = document.createElement('a');
  const somFlag = state.overlayEnabled ? '1' : '0';
  a.href = withEnv(`/api/ui/screenshot?som=${somFlag}&t=${Date.now()}`);
  a.download = `ghostdesk-${state.activeEnv}-${Date.now()}.png`;
  document.body.appendChild(a);
  a.click();
  a.remove();
});

/* ------------------------------------------------------------------
 * 6. Workspace File Drawer (`/workspace/uploads` & `/workspace/downloads`)
 * ------------------------------------------------------------------ */

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes || 0} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function renderFileList(containerEl, files, box) {
  containerEl.replaceChildren();
  if (!files || files.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'fmeta';
    empty.textContent = '暂无文件';
    containerEl.appendChild(empty);
    return;
  }
  for (const f of files) {
    const li = document.createElement('li');
    li.className = 'file-item';

    const nameSpan = document.createElement('span');
    nameSpan.className = 'fname';
    nameSpan.title = f.container_path || f.name;
    nameSpan.textContent = f.name;

    const metaSpan = document.createElement('span');
    metaSpan.className = 'fmeta';
    metaSpan.textContent = formatBytes(f.size_bytes);

    const actions = document.createElement('div');
    actions.className = 'file-item-actions';

    const dlLink = document.createElement('a');
    dlLink.href = withEnv(`/api/ui/files?box=${encodeURIComponent(box)}&download=${encodeURIComponent(f.name)}`);
    dlLink.textContent = '下载';
    dlLink.setAttribute('download', f.name);

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.textContent = '删除';
    delBtn.addEventListener('click', async () => {
      try {
        await apiFetch(
          `/api/ui/files?box=${encodeURIComponent(box)}&filename=${encodeURIComponent(f.name)}`,
          { method: 'DELETE' }
        );
        refreshFiles();
      } catch (err) {
        showToast(`删除失败: ${err.message}`);
      }
    });

    actions.appendChild(dlLink);
    actions.appendChild(delBtn);
    li.appendChild(nameSpan);
    li.appendChild(metaSpan);
    li.appendChild(actions);
    containerEl.appendChild(li);
  }
}

async function refreshFiles() {
  try {
    const data = await apiFetch('/api/ui/files');
    renderFileList(document.getElementById('downloads-list'), data.downloads || [], 'downloads');
    renderFileList(document.getElementById('uploads-list'), data.uploads || [], 'uploads');
  } catch (err) {
    showToast(`加载文件列表失败: ${err.message}`);
  }
}

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

async function uploadFilesToWorkspace(fileList) {
  for (const file of fileList) {
    try {
      const buf = await file.arrayBuffer();
      const content_b64 = arrayBufferToBase64(buf);
      await apiFetch('/api/ui/files', {
        method: 'POST',
        body: JSON.stringify({
          box: 'uploads',
          filename: file.name,
          content_b64,
        }),
      });
      showToast(`已上传: ${file.name}`);
    } catch (err) {
      showToast(`上传 ${file.name} 失败: ${err.message}`);
    }
  }
  refreshFiles();
}

elBtnFiles.addEventListener('click', () => {
  const opening = elDrawerFiles.classList.contains('hidden');
  elDrawerTraces.classList.add('hidden');
  if (elDrawerCredentials) elDrawerCredentials.classList.add('hidden');
  elDrawerFiles.classList.toggle('hidden', !opening);
  if (opening) refreshFiles();
});
document.getElementById('btn-close-files').addEventListener('click', () => {
  elDrawerFiles.classList.add('hidden');
});
document.getElementById('btn-refresh-files').addEventListener('click', refreshFiles);

const elUploadInput = document.getElementById('file-upload-input');
const elDropzone = document.getElementById('upload-dropzone');
elUploadInput.addEventListener('change', () => {
  if (elUploadInput.files?.length) {
    uploadFilesToWorkspace(elUploadInput.files);
    elUploadInput.value = '';
  }
});
elDropzone.addEventListener('dragover', (ev) => {
  ev.preventDefault();
  elDropzone.classList.add('dragover');
});
elDropzone.addEventListener('dragleave', () => elDropzone.classList.remove('dragover'));
elDropzone.addEventListener('drop', (ev) => {
  ev.preventDefault();
  elDropzone.classList.remove('dragover');
  if (ev.dataTransfer?.files?.length) {
    uploadFilesToWorkspace(ev.dataTransfer.files);
  }
});

/* ------------------------------------------------------------------
 * 7. Trace Drawer & 60s Failure MP4 Replay
 * ------------------------------------------------------------------ */

const elRecSelect = document.getElementById('recording-select');
const elTraceVideo = document.getElementById('trace-video');
const elTraceList = document.getElementById('trace-list');

async function refreshTraces() {
  try {
    const data = await apiFetch('/api/ui/traces');
    const recs = Array.isArray(data.recordings) ? data.recordings : [];
    const prevVal = elRecSelect.value;
    elRecSelect.replaceChildren();
    const defaultOpt = document.createElement('option');
    defaultOpt.value = '';
    defaultOpt.textContent = recs.length ? '-- 选择 60s 失败录屏片段 --' : '-- 暂无失败录屏 --';
    elRecSelect.appendChild(defaultOpt);
    for (const r of recs) {
      const name = typeof r === 'string' ? r : r.name;
      if (!name) continue;
      const opt = document.createElement('option');
      opt.value = name;
      opt.textContent = name;
      elRecSelect.appendChild(opt);
    }
    if (prevVal && recs.includes(prevVal)) {
      elRecSelect.value = prevVal;
    } else if (recs.length > 0 && !elTraceVideo.src) {
      const latest = typeof recs[recs.length - 1] === 'string' ? recs[recs.length - 1] : recs[recs.length - 1].name;
      if (latest) {
        elRecSelect.value = latest;
        elTraceVideo.src = withEnv(`/api/ui/recordings/${encodeURIComponent(latest)}`);
      }
    }

    elTraceList.replaceChildren();
    const traces = Array.isArray(data.traces) ? [...data.traces].reverse() : [];
    if (traces.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'trace-detail';
      empty.textContent = '暂无动作执行记录';
      elTraceList.appendChild(empty);
      return;
    }

    for (const tr of traces.slice(0, 60)) {
      const card = document.createElement('div');
      card.className = 'trace-card';

      const top = document.createElement('div');
      top.className = 'trace-card-top';

      const opLabel = tr.op || tr.tool || tr.action || 'step';
      const toolSpan = document.createElement('span');
      toolSpan.className = 'trace-tool';
      const latency = tr.latency_ms ?? tr.duration_ms ?? 0;
      toolSpan.textContent = `${opLabel} (${latency} ms)`;

      const statusText = tr.status || tr.hit_layer || tr.source || 'ok';
      const statusKind = (tr.status === 'error' || tr.error) ? 'error' : statusText;
      const pill = document.createElement('span');
      pill.className = `layer-pill layer-${statusKind}`;
      pill.textContent = statusText;

      top.appendChild(toolSpan);
      top.appendChild(pill);

      const detail = document.createElement('div');
      detail.className = 'trace-detail';
      const detailParts = [];
      if (tr.resolved_target) {
        detailParts.push(
          typeof tr.resolved_target === 'string'
            ? tr.resolved_target
            : JSON.stringify(tr.resolved_target)
        );
      }
      if (tr.error) {
        detailParts.push(`错误: ${tr.error}`);
      }
      const detailFallback = tr.summary || JSON.stringify(tr.verify || tr.args || {});
      detail.textContent = (detailParts.length ? detailParts.join(' | ') : detailFallback).slice(0, 180);

      card.appendChild(top);
      card.appendChild(detail);

      if (tr.recording) {
        const playBtn = document.createElement('button');
        playBtn.type = 'button';
        playBtn.className = 'btn-mini';
        playBtn.style.marginTop = '5px';
        playBtn.textContent = `▶ 回放 ${tr.recording}`;
        playBtn.addEventListener('click', () => {
          elRecSelect.value = tr.recording;
          elTraceVideo.src = withEnv(`/api/ui/recordings/${encodeURIComponent(tr.recording)}`);
          elTraceVideo.play().catch(() => {});
        });
        card.appendChild(playBtn);
      }
      elTraceList.appendChild(card);
    }
  } catch (err) {
    showToast(`加载 Trace 失败: ${err.message}`);
  }
}

elRecSelect.addEventListener('change', () => {
  const val = elRecSelect.value;
  if (val) {
    elTraceVideo.src = withEnv(`/api/ui/recordings/${encodeURIComponent(val)}`);
    elTraceVideo.play().catch(() => {});
  }
});

elBtnTraces.addEventListener('click', () => {
  const opening = elDrawerTraces.classList.contains('hidden');
  elDrawerFiles.classList.add('hidden');
  if (elDrawerCredentials) elDrawerCredentials.classList.add('hidden');
  elDrawerTraces.classList.toggle('hidden', !opening);
  if (opening) refreshTraces();
});
document.getElementById('btn-close-traces').addEventListener('click', () => {
  elDrawerTraces.classList.add('hidden');
});
document.getElementById('btn-refresh-traces').addEventListener('click', refreshTraces);

/* ------------------------------------------------------------------
 * 7b. Credential Vault Drawer (Cross-Env Login Reuse)
 * ------------------------------------------------------------------ */

const elCredForm = document.getElementById('cred-save-form');
const elCredTitle = document.getElementById('cred-title');
const elCredAccount = document.getElementById('cred-account');
const elCredSite = document.getElementById('cred-site');
const elCredNotes = document.getElementById('cred-notes');
const elCredIncludeLs = document.getElementById('cred-include-ls');
const elCredSearch = document.getElementById('cred-search');
const elCredList = document.getElementById('cred-list');

const CRED_STATUS_LABELS = {
  valid: '有效',
  expiring_soon: '即将过期',
  expired: '已过期',
  session_only: '仅会话',
  empty: '空',
};

function formatCredTime(ts) {
  if (!ts) return '—';
  try {
    return new Date(Number(ts) * 1000).toLocaleString('zh-CN', { hour12: false });
  } catch {
    return '—';
  }
}

function renderCredentialList(items) {
  if (!elCredList) return;
  elCredList.replaceChildren();
  if (!items || items.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'trace-detail';
    empty.textContent = '暂无已保存凭证，可在登录成功后点击上方“抢救保存”。';
    elCredList.appendChild(empty);
    return;
  }
  for (const item of items) {
    const card = document.createElement('div');
    card.className = 'cred-card';

    const top = document.createElement('div');
    top.className = 'cred-card-top';

    const titleEl = document.createElement('span');
    titleEl.className = 'cred-title';
    titleEl.textContent = item.title || item.site || item.id;

    const statusKey = item.expiry_status || 'valid';
    const badge = document.createElement('span');
    badge.className = `cred-badge cred-${statusKey}`;
    badge.textContent = CRED_STATUS_LABELS[statusKey] || statusKey;

    top.appendChild(titleEl);
    top.appendChild(badge);
    card.appendChild(top);

    const meta = document.createElement('div');
    meta.className = 'cred-meta';
    const parts = [];
    if (item.site) parts.push(`网站: ${item.site}`);
    if (item.account) parts.push(`用户: ${item.account}`);
    if (Array.isArray(item.domains) && item.domains.length) {
      parts.push(`域名: ${item.domains.join(', ')}`);
    }
    parts.push(`Cookie: ${item.cookie_count || 0} | Storage: ${item.storage_origin_count || 0}`);
    parts.push(`抓取: ${formatCredTime(item.captured_at)} (来源 ${item.source_env || '—'})`);
    if (item.last_used_at) {
      parts.push(`上次注入: ${formatCredTime(item.last_used_at)} (共 ${item.use_count || 0} 次)`);
    }
    if (item.notes) parts.push(`备注: ${item.notes}`);
    meta.textContent = parts.join('\n');
    card.appendChild(meta);

    const actions = document.createElement('div');
    actions.className = 'cred-actions';

    const applyBtn = document.createElement('button');
    applyBtn.type = 'button';
    applyBtn.className = 'btn btn-primary btn-sm';
    applyBtn.textContent = '注入当前环境';
    applyBtn.addEventListener('click', async () => {
      applyBtn.disabled = true;
      try {
        const res = await apiFetch(`/api/ui/credentials/${encodeURIComponent(item.id)}/apply`, {
          method: 'POST',
          body: JSON.stringify({ open_site: true }),
        });
        showToast(`已注入 ${res.cookies_applied || 0} 条 Cookie 到 ${state.activeEnv}`);
        refreshCredentials();
      } catch (err) {
        showToast(`注入失败: ${err.message}`);
      } finally {
        applyBtn.disabled = false;
      }
    });

    const refreshItemBtn = document.createElement('button');
    refreshItemBtn.type = 'button';
    refreshItemBtn.className = 'btn btn-sm';
    refreshItemBtn.textContent = '刷新覆盖';
    refreshItemBtn.title = '用当前环境的登录态覆盖此凭证';
    refreshItemBtn.addEventListener('click', async () => {
      try {
        await apiFetch('/api/ui/credentials/save', {
          method: 'POST',
          body: JSON.stringify({
            credential_id: item.id,
            include_local_storage: Boolean(elCredIncludeLs?.checked ?? true),
          }),
        });
        showToast(`已用当前环境刷新凭证: ${item.title}`);
        refreshCredentials();
      } catch (err) {
        showToast(`刷新失败: ${err.message}`);
      }
    });

    const editBtn = document.createElement('button');
    editBtn.type = 'button';
    editBtn.className = 'btn btn-sm';
    editBtn.textContent = '编辑';

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-sm btn-danger-ghost';
    delBtn.textContent = '删除';
    delBtn.addEventListener('click', async () => {
      try {
        await apiFetch(`/api/ui/credentials/${encodeURIComponent(item.id)}`, { method: 'DELETE' });
        showToast(`已删除凭证: ${item.title}`);
        refreshCredentials();
      } catch (err) {
        showToast(`删除失败: ${err.message}`);
      }
    });

    actions.appendChild(applyBtn);
    actions.appendChild(refreshItemBtn);
    actions.appendChild(editBtn);
    actions.appendChild(delBtn);
    card.appendChild(actions);

    const editBox = document.createElement('div');
    editBox.className = 'cred-edit-box hidden';

    const inTitle = document.createElement('input');
    inTitle.type = 'text';
    inTitle.placeholder = '标题';
    inTitle.value = item.title || '';

    const inAccount = document.createElement('input');
    inAccount.type = 'text';
    inAccount.placeholder = '用户/账号';
    inAccount.value = item.account || '';

    const inSite = document.createElement('input');
    inSite.type = 'text';
    inSite.placeholder = '网站 URL';
    inSite.value = item.site || '';

    const inNotes = document.createElement('input');
    inNotes.type = 'text';
    inNotes.placeholder = '备注';
    inNotes.value = item.notes || '';

    const saveEditBtn = document.createElement('button');
    saveEditBtn.type = 'button';
    saveEditBtn.className = 'btn btn-primary btn-sm';
    saveEditBtn.textContent = '保存修改';
    saveEditBtn.addEventListener('click', async () => {
      try {
        await apiFetch(`/api/ui/credentials/${encodeURIComponent(item.id)}`, {
          method: 'PATCH',
          body: JSON.stringify({
            title: inTitle.value,
            account: inAccount.value,
            site: inSite.value,
            notes: inNotes.value,
          }),
        });
        showToast('凭证元信息已更新');
        refreshCredentials();
      } catch (err) {
        showToast(`更新失败: ${err.message}`);
      }
    });

    editBox.appendChild(inTitle);
    editBox.appendChild(inAccount);
    editBox.appendChild(inSite);
    editBox.appendChild(inNotes);
    editBox.appendChild(saveEditBtn);
    card.appendChild(editBox);

    editBtn.addEventListener('click', () => {
      editBox.classList.toggle('hidden');
    });

    elCredList.appendChild(card);
  }
}

async function refreshCredentials() {
  try {
    const q = (elCredSearch?.value || '').trim();
    const qs = q ? `?query=${encodeURIComponent(q)}` : '';
    const data = await apiFetch(`/api/ui/credentials${qs}`);
    renderCredentialList(data.credentials || []);
  } catch (err) {
    showToast(`加载凭证库失败: ${err.message}`);
  }
}

if (elBtnCredentials) {
  elBtnCredentials.addEventListener('click', () => {
    const opening = elDrawerCredentials.classList.contains('hidden');
    elDrawerFiles.classList.add('hidden');
    elDrawerTraces.classList.add('hidden');
    elDrawerCredentials.classList.toggle('hidden', !opening);
    if (opening) refreshCredentials();
  });
}
document.getElementById('btn-close-credentials')?.addEventListener('click', () => {
  elDrawerCredentials?.classList.add('hidden');
});
document.getElementById('btn-refresh-credentials')?.addEventListener('click', refreshCredentials);
elCredSearch?.addEventListener('input', () => {
  refreshCredentials();
});
elCredForm?.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = document.getElementById('btn-cred-save');
  if (btn) btn.disabled = true;
  try {
    const payload = {
      title: elCredTitle?.value.trim() || undefined,
      account: elCredAccount?.value.trim() || '',
      site: elCredSite?.value.trim() || undefined,
      notes: elCredNotes?.value.trim() || '',
      include_local_storage: Boolean(elCredIncludeLs?.checked ?? true),
    };
    const res = await apiFetch('/api/ui/credentials/save', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    const cred = res.credential || {};
    showToast(`已抢救凭证「${cred.title || cred.id}」(${cred.cookie_count || 0} 条 Cookie)`);
    if (elCredTitle) elCredTitle.value = '';
    if (elCredAccount) elCredAccount.value = '';
    if (elCredSite) elCredSite.value = '';
    if (elCredNotes) elCredNotes.value = '';
    refreshCredentials();
  } catch (err) {
    showToast(`抢救凭证失败: ${err.message}`);
  } finally {
    if (btn) btn.disabled = false;
  }
});

/* ------------------------------------------------------------------
 * 8. Bootstrap Initialization
 * ------------------------------------------------------------------ */

async function initConsole() {
  const epoch = state.envSwitchEpoch;
  if (state.activeEnv) updateTabEnvMetadata(state.activeEnv);
  await Promise.all([loadActiveEnvState(epoch), refreshEnvs()]);
  connectVnc(epoch);
  connectEventsWs(epoch);
  setInterval(refreshEnvs, 30000);
}

initConsole();
