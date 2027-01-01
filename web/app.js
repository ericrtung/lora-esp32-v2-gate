'use strict';

// All device-supplied strings (peer names, payloads, notes) are rendered with
// textContent only: they come from other radios and are untrusted.

const $ = (id) => document.getElementById(id);
const POLL_MS = 1500;
const SESSION_RENEW_MS = 24 * 60 * 60 * 1000;

const ui = {
  state: null,
  chat: [],
  version: null,
  tab: 'messages',
  channel: 'public',
  lastMessageId: null,
  pollTimer: null,
  sessionCheckedAt: 0,
  copyTimer: null,
  offline: false,
  forceScroll: false,
  notify: 'Notification' in window && Notification.permission === 'granted',
};

class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function api(method, path, body) {
  const opts = { method, credentials: 'same-origin', headers: {} };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch (_) { /* empty body */ }
  if (!res.ok) {
    const err = (data && data.error) || {};
    throw new ApiError(res.status, err.code || 'http_' + res.status, err.message || res.statusText);
  }
  return data;
}

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? '' : v);
    }
  }
  for (const c of children) {
    if (c !== null && c !== undefined && c !== false) node.append(c);
  }
  return node;
}

function kv(dl, rows) {
  dl.replaceChildren();
  for (const [k, v, cls] of rows) {
    dl.append(el('dt', { text: k }), el('dd', { class: cls }, v instanceof Node ? v : String(v ?? '—')));
  }
}

function ago(ms) {
  if (ms === null || ms === undefined) return 'never';
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 5) return 'just now';
  if (s < 60) return s + 's ago';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm ago';
  return Math.floor(s / 86400) + 'd ago';
}

function duration(ms) {
  const s = Math.floor(ms / 1000);
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return (d ? d + 'd ' : '') + (d || h ? h + 'h ' : '') + m + 'm ' + (s % 60) + 's';
}

// Device timestamps are milliseconds since boot; map them onto the browser clock.
function clockAt(atMs) {
  return formatTime(Date.now() - (ui.state.now_ms - atMs));
}

function formatTime(timestamp) {
  return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function signal(rssi, snr) {
  if (rssi === null || rssi === undefined) return '—';
  return rssi + ' dBm / ' + Number(snr).toFixed(1) + ' dB SNR';
}

function fingerprintGroups(fp) {
  return fp.match(/.{1,4}/g).join(' ');
}

function fingerprintButton(device, id) {
  const fp = device.fingerprint;
  return el('button', {
    id,
    type: 'button',
    class: 'fingerprint',
    text: device.short_id,
    title: fp,
    'aria-label': 'Copy signing-key fingerprint ending in ' + device.short_id,
    onclick: async () => {
      const status = $('copy-status');
      clearTimeout(ui.copyTimer);
      status.textContent = '';
      try {
        if (!navigator.clipboard) throw new Error('Clipboard access is unavailable.');
        await navigator.clipboard.writeText(fp);
        status.textContent = 'Fingerprint copied.';
      } catch (e) {
        status.textContent = 'Could not copy fingerprint: ' + e.message;
      }
      ui.copyTimer = setTimeout(() => { status.textContent = ''; }, 4000);
    },
  });
}

function peerById(id) {
  return ui.state ? ui.state.peers.find((p) => p.id === id) : undefined;
}

function peerLabel(id, fallbackName) {
  const p = peerById(id);
  return (p && p.name) || fallbackName || id.slice(-4);
}

// ---------------------------------------------------------------- views

function show(view) {
  $('login-view').hidden = view !== 'login';
  $('app-view').hidden = view !== 'app';
  tabs.hidden = view !== 'app';
  $('top-actions').hidden = view !== 'app';
  $('chips').hidden = view !== 'app';
  if (view === 'app') ui.sessionCheckedAt = Date.now();
  updateChatViewport();
}

async function checkSession() {
  try {
    const s = await api('GET', '/api/v1/session');
    if (s.authenticated) {
      show('app');
      startPolling();
    } else {
      showLogin(s.password_set);
    }
  } catch (e) {
    showLogin(true, 'Could not reach the device: ' + e.message);
  }
}

function showLogin(passwordSet, error) {
  stopPolling();
  closeMobilePanels();
  ui.state = null;
  ui.offline = false;
  ui.chat = [];
  ui.version = null;
  ui.lastMessageId = null;
  $('device-sub').replaceChildren();
  $('thread').replaceChildren();
  $('channel-list').replaceChildren();
  $('chat-options').open = false;
  $('history-status').textContent = '';
  $('log-body').replaceChildren();
  $('copy-status').textContent = '';
  show('login');
  renderChips();
  renderTitle();
  $('login-hint').textContent = passwordSet
    ? 'Enter the dashboard password set over USB serial.'
    : 'No dashboard password is set yet. Connect the board over USB and run "make password", then sign in.';
  $('login-error').textContent = error || '';
  $('password').focus();
}

$('login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const button = $('login-form').querySelector('button');
  button.disabled = true;
  $('login-error').textContent = '';
  try {
    await api('POST', '/api/v1/login', { password: $('password').value });
    $('password').value = '';
    show('app');
    startPolling();
  } catch (e) {
    $('login-error').textContent = e.message;
  } finally {
    button.disabled = false;
  }
});

$('logout').addEventListener('click', async () => {
  const button = $('logout');
  button.disabled = true;
  try {
    await api('POST', '/api/v1/logout');
    showLogin(true);
  } catch (e) {
    alert('Could not sign out: ' + e.message);
  } finally {
    button.disabled = false;
  }
});

// -------------------------------------------------------------- polling

function startPolling() {
  stopPolling();
  ui.pollTimer = setTimeout(poll, 0);
}

function stopPolling() {
  clearTimeout(ui.pollTimer);
  ui.pollTimer = null;
}

async function poll() {
  ui.pollTimer = null;
  const app = $('app-view');
  try {
    if (Date.now() - ui.sessionCheckedAt >= SESSION_RENEW_MS) {
      const session = await api('GET', '/api/v1/session');
      if (app.hidden) return;
      if (!session.authenticated) {
        showLogin(session.password_set, 'Your session ended. Sign in again.');
        return;
      }
      ui.sessionCheckedAt = Date.now();
    }
    const boot = ui.state?.boot_id;
    const q = ui.version === null ? '' : '?since=' + ui.version +
      (boot ? '&boot_id=' + encodeURIComponent(boot) : '');
    const data = await api('GET', '/api/v1/state' + q);
    if (app.hidden) return;
    setOffline(false);
    const focusedId = document.activeElement?.id;
    if (data.changed) {
      ui.version = data.version;
      const previous = ui.state;
      ui.state = data;
      if (previous?.self.id !== data.self.id) ui.chat = [];
      syncChat(data);
      notifyNew(previous?.boot_id === data.boot_id && previous?.self.id === data.self.id ? previous : null, data);
      render();
    } else if (ui.state) {
      ui.state.now_ms = data.now_ms;
      renderTimes();
    }
    if (focusedId && document.activeElement === document.body) $(focusedId)?.focus({ preventScroll: true });
  } catch (e) {
    if (app.hidden) return;
    if (e instanceof ApiError && e.status === 401) {
      showLogin(true, 'Your session ended. Sign in again.');
      return;
    }
    setOffline(true);
  }
  if (ui.pollTimer === null && !app.hidden) {
    ui.pollTimer = setTimeout(poll, document.hidden ? POLL_MS * 4 : POLL_MS);
  }
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && !$('app-view').hidden) {
    startPolling();
    markChannelRead();
  }
});

function setOffline(offline) {
  if (ui.offline === offline) return;
  ui.offline = offline;
  renderChips();
}

// ---------------------------------------------------------- notifications

function notifyNew(previous, next) {
  const maxId = next.messages.reduce((a, m) => Math.max(a, m.id), 0);
  if (previous && ui.lastMessageId !== null && ui.notify) {
    for (const m of next.messages) {
      if (m.direction !== 'in' || m.id <= ui.lastMessageId) continue;
      const viewing = !document.hidden && ui.tab === 'messages' && channelOf(m) === ui.channel;
      if (viewing) continue;
      const title = peerLabel(m.from, m.from_name) + (m.channel === 'public' ? ' · Public' : ' · Direct');
      try {
        new Notification(title, { body: summary(m.payload).slice(0, 140), tag: 'lora-' + m.id });
      } catch (_) { /* notifications unsupported in this context */ }
    }
  }
  ui.lastMessageId = maxId;
}

$('notify').addEventListener('click', async () => {
  if (!('Notification' in window)) {
    alert('This browser does not support notifications.');
    return;
  }
  if (Notification.permission === 'granted') {
    ui.notify = !ui.notify;
  } else {
    ui.notify = (await Notification.requestPermission()) === 'granted';
  }
  renderNotifyButton();
});

function renderNotifyButton() {
  const b = $('notify');
  b.textContent = ui.notify ? 'Notifications on' : 'Notifications off';
  b.classList.toggle('ghost', !ui.notify);
}

// ---------------------------------------------------------------- render

function render() {
  const st = ui.state;
  if (!st) return;
  $('device-name').textContent = st.self.name;
  $('menu-device-name').textContent = st.self.name;
  $('device-sub').replaceChildren('key ', fingerprintButton(st.self, 'key-self'), ' · ' + (st.wifi.ip || 'no IP'));
  renderChips();
  renderChannels();
  renderThread();
  renderComposer();
  renderPeers();
  renderLog();
  renderDevice();
  renderApi();
  renderTitle();
}

function renderTimes() {
  renderChannels();
  if (ui.tab === 'peers') renderPeers();
  if (ui.tab === 'log') renderLog();
  if (ui.tab === 'device') renderDevice();
}

function renderChips() {
  const st = ui.state;
  const chips = $('chips');
  chips.replaceChildren();
  $('mobile-offline').hidden = !ui.offline;
  if (ui.offline) chips.append(el('span', { class: 'chip bad', text: 'Device unreachable' }));
  if (!st) return;
  chips.append(el('span', {
    class: 'chip ' + (st.radio.ready ? 'good' : 'bad'),
    text: st.radio.ready ? 'LoRa ' + (st.radio.frequency_hz / 1e6).toFixed(1) + ' MHz' : 'LoRa offline',
  }));
  const active = st.peers.filter((p) => p.active).length;
  chips.append(el('span', { class: 'chip', text: active + ' active peer' + (active === 1 ? '' : 's') }));
  chips.append(el('span', { class: 'chip', text: st.self.heard + ' heard' }));
  if (st.radio.queued) chips.append(el('span', { class: 'chip warn', text: st.radio.queued + ' queued' }));
}

function totalUnread() {
  const st = ui.state;
  if (!st) return 0;
  return st.self.public_unread + st.peers.reduce((a, p) => a + p.unread, 0);
}

function renderTitle() {
  const n = totalUnread();
  document.title = (n ? '(' + n + ') ' : '') + (ui.state ? ui.state.self.name + ' · ' : '') + 'LoRa Gate';
  const badge = $('unread-count');
  badge.hidden = n === 0;
  badge.textContent = n;
  const menuBadge = $('menu-unread-count');
  menuBadge.hidden = n === 0;
  menuBadge.textContent = n > 99 ? '99+' : n;
  $('menu-toggle').setAttribute('aria-label', n ? 'Menu, ' + n + ' unread' : 'Menu');
  $('peer-count').textContent = ui.state ? ui.state.peers.length : '';
}

function channelOf(m) {
  if (m.channel === 'public') return 'public';
  return m.direction === 'in' ? m.from : m.to;
}

function chatStorageKey(st) {
  return 'lora-gate.chat.v1:' + st.self.id;
}

function readChat(key) {
  const raw = localStorage.getItem(key);
  const value = raw === null ? [] : JSON.parse(raw);
  const { messages, clearedThrough } = Array.isArray(value)
    ? { messages: value, clearedThrough: {} }
    : value ?? {};
  if (!Array.isArray(messages) ||
      messages.some((m) => typeof m?.chatKey !== 'string' || !Number.isFinite(m.timestamp)) ||
      !clearedThrough || typeof clearedThrough !== 'object' || Array.isArray(clearedThrough) ||
      Object.values(clearedThrough).some((id) => !Number.isSafeInteger(id) || id < 1)) {
    throw new Error('Invalid chat history');
  }
  return { raw, messages, clearedThrough };
}

function chatCutoffKey(m) {
  return channelOf(m) + ':' + m.chatKey.split(':', 1)[0];
}

function isCleared(m, clearedThrough) {
  return m.id <= (clearedThrough[chatCutoffKey(m)] ?? 0);
}

function syncChat(st, persist = true) {
  const status = $('history-status');
  const records = new Map(st.boot_id ? ui.chat.map((m) => [m.chatKey, m]) : []);
  const key = chatStorageKey(st);
  let saved = null;
  let clearedThrough = {};
  let warning = '';
  if (st.boot_id) {
    try {
      const history = readChat(key);
      saved = history.raw;
      clearedThrough = history.clearedThrough;
      for (const m of history.messages) records.set(m.chatKey, m);
    } catch (e) {
      warning = 'Could not load saved chat: ' + e.message;
    }
  } else {
    warning = 'Update the device firmware to save chat history in this browser.';
  }
  const bootStartedAt = Date.now() - st.now_ms;
  for (const m of st.messages) {
    const chatKey = st.boot_id + ':' + m.id;
    const stored = records.get(chatKey);
    if (!persist && stored) continue;
    const timestamp = stored?.timestamp ?? bootStartedAt + m.at_ms;
    records.set(chatKey, { ...m, chatKey, timestamp });
  }
  ui.chat = [...records.values()].filter((m) => !isCleared(m, clearedThrough))
    .sort((a, b) => a.timestamp - b.timestamp);
  if (persist && !warning) {
    try {
      const next = JSON.stringify(Object.keys(clearedThrough).length
        ? { messages: ui.chat, clearedThrough }
        : ui.chat);
      if (next !== saved && ui.chat.length) localStorage.setItem(key, next);
    } catch (e) {
      warning = 'Could not save chat in this browser: ' + e.message;
    }
  }
  if (status.textContent !== warning) status.textContent = warning;
}

window.addEventListener('storage', (event) => {
  const st = ui.state;
  if (!st || (event.key !== null && event.key !== chatStorageKey(st))) return;
  ui.chat = [];
  syncChat(st, false);
  renderChannels();
  renderThread();
  renderComposer();
});

const chatOptions = $('chat-options');
const chatOptionsToggle = chatOptions.querySelector('summary');

document.addEventListener('pointerdown', (event) => {
  if (chatOptions.open && !chatOptions.contains(event.target)) chatOptions.open = false;
});

chatOptions.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && chatOptions.open) {
    event.preventDefault();
    chatOptions.open = false;
    chatOptionsToggle.focus();
  }
});

$('clear-chat').addEventListener('click', () => {
  const st = ui.state;
  if (!st?.boot_id || !ui.chat.some((m) => channelOf(m) === ui.channel)) return;
  const channel = ui.channel;
  chatOptions.open = false;
  chatOptionsToggle.focus();
  if (!confirm("Clear this chat's history in this browser? Messages on the device and in other browsers won't be deleted.")) return;
  const key = chatStorageKey(st);
  try {
    const { messages, clearedThrough } = readChat(key);
    const records = new Map([...ui.chat, ...messages].map((m) => [m.chatKey, m]));
    // Remember cleared message IDs so future snapshots cannot re-add them.
    for (const m of records.values()) {
      if (channelOf(m) !== channel) continue;
      const cutoff = chatCutoffKey(m);
      clearedThrough[cutoff] = Math.max(clearedThrough[cutoff] ?? 0, m.id);
      records.delete(m.chatKey);
    }
    const remaining = [...records.values()].filter((m) => !isCleared(m, clearedThrough))
      .sort((a, b) => a.timestamp - b.timestamp);
    localStorage.setItem(key, JSON.stringify({ messages: remaining, clearedThrough }));
    ui.chat = remaining;
  } catch (e) {
    alert('Could not clear local chat history: ' + e.message);
    return;
  }
  $('history-status').textContent = '';
  renderChannels();
  renderThread();
  renderComposer();
});

function savedChannels() {
  const channels = new Map();
  for (const m of ui.chat) {
    const id = channelOf(m);
    if (m.channel === 'direct' && !peerById(id)) {
      channels.set(id, (m.direction === 'in' ? m.from_name : m.to_name) || id.slice(-4));
    }
  }
  return channels;
}

function renderChannels() {
  const st = ui.state;
  const archived = savedChannels();
  if (ui.channel !== 'public' && !peerById(ui.channel) && !archived.has(ui.channel)) ui.channel = 'public';
  const list = $('channel-list');
  list.replaceChildren();
  const item = (key, name, sub, unread, dotClass, tag, peer) => {
    const selected = ui.channel === key;
    list.append(el('li', { class: 'channel' + (selected ? ' selected' : '') },
      el('button', {
        id: 'channel-' + key,
        type: 'button',
        class: 'channel-select',
        'aria-pressed': String(selected),
        onclick: () => selectChannel(key),
      },
      el('span', { class: 'dot ' + dotClass }),
      el('span', { class: 'channel-line' },
        el('span', { class: 'channel-name', text: name }),
        tag,
        unread ? el('span', { class: 'badge', text: unread }) : null),
      sub ? el('span', { class: 'channel-sub muted small', text: sub }) : null),
      peer ? fingerprintButton(peer, 'key-channel-' + key) : null));
  };
  item('public', '# Public', null, st.self.public_unread, 'public', null);
  const peers = [...st.peers].sort((a, b) => (b.active - a.active) || ((b.last_seen_ms ?? -1) - (a.last_seen_ms ?? -1)));
  for (const p of peers) {
    const seen = p.last_seen_ms === null ? null : st.now_ms - p.last_seen_ms;
    const sub = p.active ? 'active · ' + ago(seen) : 'last heard ' + (seen === null ? 'before reboot' : ago(seen));
    const tag = p.name_conflict
      ? el('span', { class: 'tag warn', title: 'Another peer uses the same name', text: 'dup name' })
      : p.verified ? el('span', { class: 'tag good', title: 'Fingerprint verified', text: '✓' }) : null;
    item(p.id, p.name, sub, p.unread, p.active ? 'on' : 'off', tag, p);
  }
  for (const [id, name] of archived) item(id, name, 'Saved history', 0, 'off', null);
}

function selectChannel(key) {
  ui.channel = key;
  ui.forceScroll = true;
  showTab('messages');
  renderChannels();
  renderComposer();
  if (mobilePortrait.matches) $('channels-toggle').focus({ preventScroll: true });
  else if (!$('composer').hidden) $('compose').focus();
}

async function markChannelRead() {
  const st = ui.state;
  if (!st || document.hidden || ui.tab !== 'messages') return;
  const unread = ui.channel === 'public' ? st.self.public_unread : (peerById(ui.channel) || {}).unread;
  if (!unread) return;
  try { await api('POST', '/api/v1/read', { channel: ui.channel }); } catch (_) { /* next poll retries */ }
}

function isTextPayload(payload) {
  return payload !== null && typeof payload === 'object' && !Array.isArray(payload) &&
    Object.keys(payload).length === 1 && typeof payload.text === 'string';
}

function summary(payload) {
  return isTextPayload(payload) ? payload.text : JSON.stringify(payload);
}

function renderThread() {
  const thread = $('thread');
  const atBottom = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 40;
  const peer = ui.channel === 'public' ? null : peerById(ui.channel);
  const name = el('span', { class: 'conversation-name' });
  const title = $('conv-title');
  title.replaceChildren(name);

  if (ui.channel === 'public') {
    name.textContent = '# Public';
    $('conv-sub').hidden = true;
  } else if (peer) {
    name.textContent = peer.name;
    title.append(' ', fingerprintButton(peer, 'key-conversation-' + peer.id));
    $('conv-sub').hidden = false;
    $('conv-sub').textContent = 'End-to-end encrypted · ' +
      (peer.verified ? 'fingerprint verified' : 'fingerprint not verified') +
      (peer.name_conflict ? ' · WARNING: another peer uses this name' : '') +
      ' · ' + signal(peer.rssi, peer.snr);
  } else {
    name.textContent = savedChannels().get(ui.channel);
    $('conv-sub').hidden = false;
    $('conv-sub').textContent = 'Saved history · peer unavailable';
  }

  const msgs = ui.chat.filter((m) => channelOf(m) === ui.channel);
  $('clear-chat').disabled = !ui.state.boot_id || !msgs.length;
  thread.replaceChildren();
  if (!msgs.length) {
    thread.append(el('li', {
      class: 'empty muted',
      text: peer ? 'No direct messages yet.' : 'No public messages yet.',
    }));
  }
  for (const m of msgs) {
    const out = m.direction === 'out';
    const p = out ? null : peerById(m.from);
    const body = isTextPayload(m.payload)
      ? el('div', { class: 'text', text: m.payload.text })
      : el('pre', { class: 'json', text: JSON.stringify(m.payload, null, 2) });
    const status = out
      ? m.state + (m.channel === 'direct' && m.attempts > 1 ? ' · ' + m.attempts + ' tries' : '')
      : signal(m.rssi, m.snr);
    thread.append(el('li', { class: 'msg ' + (out ? 'out' : 'in') + ' state-' + m.state },
      el('div', { class: 'msg-head' },
        el('span', { class: 'msg-who', text: out ? 'You' : peerLabel(m.from, m.from_name) }),
        p ? fingerprintButton(p, 'key-message-' + m.chatKey) : null,
        p && p.name_conflict ? el('span', { class: 'tag warn', text: 'dup name' }) : null,
        p && p.verified ? el('span', { class: 'tag good', text: '✓' }) : null,
        el('span', { class: 'muted small msg-meta' },
          el('span', { class: 'msg-status', text: status }),
          ' ',
          el('span', { class: 'msg-time', text: '· ' + formatTime(m.timestamp),
            title: new Date(m.timestamp).toLocaleString() }))),
      body));
  }
  if (atBottom || ui.forceScroll) {
    thread.scrollTop = thread.scrollHeight;
    ui.forceScroll = false;
  }
  markChannelRead();
}

// ------------------------------------------------------------- composer

function composerMode() {
  return document.querySelector('input[name="mode"]:checked').value;
}

function composerPayload() {
  const raw = $('compose').value;
  if (!raw.trim()) return {};
  if (composerMode() === 'text') return { payload: { text: raw } };
  try {
    return { payload: JSON.parse(raw) };
  } catch (e) {
    return { error: 'Invalid JSON: ' + e.message };
  }
}

function renderComposer() {
  const st = ui.state;
  if (!st) return;
  $('composer').hidden = ui.channel !== 'public' && !peerById(ui.channel);
  const limit = ui.channel === 'public' ? st.self.limits.public : st.self.limits.direct;
  const r = composerPayload();
  const bytes = r.payload === undefined ? 0 : new TextEncoder().encode(JSON.stringify(r.payload)).length;
  const counter = $('byte-count');
  counter.textContent = bytes + '/' + limit + ' bytes';
  counter.classList.toggle('error', bytes > limit);
  const err = $('send-error');
  if (r.error) err.textContent = r.error;
  else if (!st.radio.ready) err.textContent = 'LoRa radio unavailable';
  else if (err.dataset.sticky !== '1') err.textContent = '';
  $('send').disabled = !st.radio.ready || r.payload === undefined || bytes > limit;
  $('compose').placeholder = composerMode() === 'json'
    ? 'Any JSON value, e.g. {"temp": 21.5}'
    : (ui.channel === 'public' ? 'Message everyone in range' : 'Encrypted message to this peer');
}

$('compose').addEventListener('input', () => { $('send-error').dataset.sticky = ''; renderComposer(); });
for (const r of document.querySelectorAll('input[name="mode"]')) r.addEventListener('change', renderComposer);
$('compose').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey && composerMode() === 'text') {
    e.preventDefault();
    $('composer').requestSubmit();
  }
});

$('composer').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const r = composerPayload();
  if (r.payload === undefined || $('send').disabled) return;
  $('send').disabled = true;
  try {
    await api('POST', '/api/v1/messages', { to: ui.channel, payload: r.payload });
    $('compose').value = '';
    $('send-error').dataset.sticky = '';
    ui.forceScroll = true;
    startPolling();
  } catch (e) {
    $('send-error').textContent = e.message;
    $('send-error').dataset.sticky = '1';
  } finally {
    renderComposer();
  }
});

// ----------------------------------------------------------------- peers

function renderPeers() {
  const st = ui.state;
  const grid = $('peer-list');
  grid.replaceChildren();
  if (!st.peers.length) {
    grid.append(el('p', { class: 'muted', text: 'No peers yet. Power up another board in range or press Discover.' }));
    return;
  }
  const tpl = $('peer-card');
  for (const p of st.peers) {
    const card = tpl.content.firstElementChild.cloneNode(true);
    card.querySelector('.dot').classList.add(p.active ? 'on' : 'off');
    card.querySelector('.peer-name').textContent = p.name;
    const tags = card.querySelector('.tags');
    tags.before(fingerprintButton(p, 'key-peer-' + p.id));
    if (p.verified) tags.append(el('span', { class: 'tag good', text: 'verified' }));
    if (p.name_conflict) tags.append(el('span', { class: 'tag warn', text: 'duplicate name' }));
    if (p.unread) tags.append(el('span', { class: 'badge', text: p.unread }));
    card.querySelector('.peer-id').textContent = p.id;
    card.querySelector('.peer-fp').textContent = fingerprintGroups(p.fingerprint);
    card.querySelector('.peer-seen').textContent = p.last_seen_ms === null
      ? 'not since this device rebooted'
      : ago(st.now_ms - p.last_seen_ms) + (p.active ? ' (active)' : '');
    card.querySelector('.peer-signal').textContent = signal(p.rssi, p.snr);
    card.querySelector('.peer-heard').textContent = p.heard + ' received';
    card.querySelector('.peer-message').addEventListener('click', () => selectChannel(p.id));
    const verify = card.querySelector('.peer-verify');
    verify.textContent = p.verified ? 'Unverify' : 'Mark verified';
    verify.addEventListener('click', async () => {
      if (!p.verified && !confirm('Only mark this peer verified after comparing its full fingerprint with ' +
        "the one on that device's own dashboard or serial status output:\n\n" + fingerprintGroups(p.fingerprint))) return;
      await action(() => api('POST', '/api/v1/peers/' + p.id + '/verify', { verified: !p.verified }));
    });
    card.querySelector('.peer-forget').addEventListener('click', async () => {
      if (!confirm('Forget ' + p.name + ' (' + p.short_id + ')? Its pinned keys are deleted and re-learned from its next beacon.')) return;
      if (ui.channel === p.id) ui.channel = 'public';
      await action(() => api('DELETE', '/api/v1/peers/' + p.id));
    });
    grid.append(card);
  }
}

async function action(fn) {
  try {
    await fn();
    startPolling();
  } catch (e) {
    alert(e.message);
  }
}

// ------------------------------------------------------------------- log

function renderLog() {
  const st = ui.state;
  const r = st.radio;
  const stats = $('radio-stats');
  stats.replaceChildren();
  const stat = (label, value) => stats.append(el('div', { class: 'stat' },
    el('div', { class: 'stat-value', text: value }),
    el('div', { class: 'muted small', text: label })));
  stat('RX packets', r.rx_packets);
  stat('CRC errors', r.rx_crc_errors);
  stat('TX packets', r.tx_packets);
  stat('TX dropped', r.tx_dropped);
  stat('Airtime', (r.airtime_ms / 1000).toFixed(1) + ' s');
  stat('Queued', r.queued);

  const body = $('log-body');
  const openMessages = new Set(Array.from(body.querySelectorAll('details[open]'), (detail) => detail.id));
  const messages = new Map(st.messages.filter((m) => m.channel === 'public').map((m) => [m.id, m]));
  body.replaceChildren();
  if (!st.log.length) {
    body.append(el('tr', {}, el('td', { colspan: '8', class: 'muted', text: 'No radio traffic yet.' })));
  }
  for (const [i, e] of st.log.entries()) {
    const peer = peerById(e.peer);
    const message = e.type === 'public' || e.type === 'public_fragment' ? messages.get(e.message_id) : undefined;
    const matching = message && (e.dir === 'rx' ? message.direction === 'in' : message.direction === 'out');
    const detailId = 'log-message-' + e.message_id + '-' + e.at_ms;
    const detail = matching ? el('details', { id: detailId, class: 'log-message', open: openMessages.has(detailId) },
      el('summary', { id: detailId + '-toggle', text: 'Message' }),
      el('pre', { text: isTextPayload(message.payload) ? message.payload.text : JSON.stringify(message.payload, null, 2) })) : null;
    body.prepend(el('tr', { class: e.dir },
      el('td', { text: clockAt(e.at_ms) }),
      el('td', { text: e.dir.toUpperCase() }),
      el('td', { text: e.type }),
      el('td', {}, e.peer ? peerLabel(e.peer) : '—',
        peer ? ' ' : null, peer ? fingerprintButton(peer, 'key-log-' + e.at_ms + '-' + i) : null),
      el('td', { text: e.len }),
      el('td', { text: e.rssi ?? '' }),
      el('td', { text: e.snr === undefined ? '' : Number(e.snr).toFixed(1) }),
      el('td', {}, e.note, detail)));
  }
}

// ---------------------------------------------------------------- device

const devicePanel = $('tab-device');
const deviceTiles = Array.from(devicePanel.children);

function sizeDeviceTiles() {
  if (devicePanel.hidden || $('app-view').hidden) return;
  devicePanel.style.removeProperty('--device-tile-height');
  const tallest = Math.max(...deviceTiles.map((tile) => tile.getBoundingClientRect().height));
  devicePanel.style.setProperty('--device-tile-height', tallest + 'px');
}

let deviceWidth;
new ResizeObserver(([entry]) => {
  if (entry.contentRect.width !== deviceWidth) {
    deviceWidth = entry.contentRect.width;
    requestAnimationFrame(sizeDeviceTiles);
  }
}).observe(devicePanel);

function renderDevice() {
  const st = ui.state;
  const rename = $('rename');
  if (document.activeElement !== rename) rename.value = st.self.name;
  kv($('identity'), [
    ['Device ID', st.self.id, 'mono'],
    ['Short key', fingerprintButton(st.self, 'key-device')],
    ['Signing key fingerprint', fingerprintGroups(st.self.fingerprint), 'mono wrap'],
    ['Messages heard', st.self.heard],
  ]);
  kv($('network'), [
    ['Wi-Fi', st.wifi.connected ? st.wifi.ssid : 'disconnected'],
    ['IP address', st.wifi.ip || '—', 'mono'],
    ['Certificate SHA-256', st.tls.cert_sha256, 'mono wrap'],
    ['Public-key pin (curl)', 'sha256//' + st.tls.spki_pin, 'mono wrap'],
  ]);
  const r = st.radio;
  kv($('radio'), [
    ['Status', r.ready ? 'ready' : 'unavailable'],
    ['Frequency', (r.frequency_hz / 1e6).toFixed(3) + ' MHz'],
    ['Bandwidth', r.bandwidth_hz / 1000 + ' kHz'],
    ['Spreading factor', 'SF' + r.spreading_factor],
    ['Coding rate', r.coding_rate],
    ['TX power', r.tx_power_dbm + ' dBm'],
    ['Payload limits', 'public ' + st.self.limits.public + ' B · direct ' + st.self.limits.direct + ' B'],
  ]);
  kv($('system'), [
    ['Uptime', duration(st.system.uptime_ms)],
    ['Free heap', (st.system.free_heap / 1024).toFixed(1) + ' KiB'],
    ['Minimum free heap', (st.system.min_free_heap / 1024).toFixed(1) + ' KiB'],
    ['API token', st.system.api_token_set ? 'set' : 'not set (run "make token")'],
  ]);
  sizeDeviceTiles();
}

$('rename-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const status = $('rename-status');
  status.className = 'small';
  try {
    await api('POST', '/api/v1/self', { name: $('rename').value });
    status.textContent = 'Saved and announced to peers.';
    $('rename').blur();
    startPolling();
  } catch (e) {
    status.textContent = e.message;
    status.className = 'small error';
  }
  sizeDeviceTiles();
});

$('discover').addEventListener('click', async () => {
  const b = $('discover');
  b.disabled = true;
  try {
    await api('POST', '/api/v1/discover');
    b.textContent = 'Beacon sent';
    startPolling();
  } catch (e) {
    alert(e.message);
  }
  setTimeout(() => { b.textContent = 'Discover'; b.disabled = false; }, 3000);
});

// ------------------------------------------------------------------- api

function renderApi() {
  const st = ui.state;
  const base = 'https://' + location.host;
  const peer = st.peers[0] ? st.peers[0].id : 'PEER_ID';
  $('api-example').textContent = [
    '# Token comes from the serial "token" command (shown once).',
    'export LORA_TOKEN=lg_...',
    "export LORA_PIN='sha256//" + st.tls.spki_pin + "'",
    'lora() { curl -sk --pinnedpubkey "$LORA_PIN" -H "Authorization: Bearer $LORA_TOKEN" "$@"; }',
    '',
    '# Device, peers, recent messages and radio log',
    'lora ' + base + '/api/v1/state',
    '',
    '# Signed public broadcast',
    'lora -X POST ' + base + "/api/v1/messages -H 'Content-Type: application/json' \\",
    "  -d '{\"to\":\"public\",\"payload\":{\"text\":\"hello\"}}'",
    '',
    '# Encrypted direct message (any JSON payload)',
    'lora -X POST ' + base + "/api/v1/messages -H 'Content-Type: application/json' \\",
    "  -d '{\"to\":\"" + peer + "\",\"payload\":{\"temp\":21.5}}'",
    '',
    '# Messages newer than a known id',
    'lora "' + base + '/api/v1/messages?after=0"',
  ].join('\n');
}

// ------------------------------------------------------------------ tabs

function showTab(tab) {
  chatOptions.open = false;
  closeMobilePanels();
  ui.tab = tab;
  for (const b of document.querySelectorAll('[role="tab"]')) b.setAttribute('aria-selected', String(b.dataset.tab === tab));
  for (const p of document.querySelectorAll('.tab-panel')) p.hidden = p.id !== 'tab-' + tab;
  updateChatViewport();
  if (ui.state) {
    renderTimes();
    if (tab === 'messages') {
      ui.forceScroll = true;
      renderThread();
    }
  }
}

for (const b of document.querySelectorAll('[role="tab"]')) b.addEventListener('click', () => showTab(b.dataset.tab));

// ------------------------------------------------------------- mobile layout

const mobilePortrait = matchMedia('(max-width: 720px) and (orientation: portrait)');
const topbar = document.querySelector('.topbar');
const tabs = document.querySelector('.tabs');
const deviceSub = $('device-sub');
const apiDocs = topbar.querySelector('.api-docs');
const channels = document.querySelector('.channels');
const mobileMenu = $('mobile-menu');
const channelDrawer = $('channel-drawer');
const copyStatus = $('copy-status');
const mobilePanels = [[mobileMenu, $('menu-toggle')], [channelDrawer, $('channels-toggle')]];

function closeMobilePanels() {
  for (const [panel] of mobilePanels) if (panel.open) panel.close();
}

for (const [panel, trigger] of mobilePanels) {
  trigger.addEventListener('click', () => {
    if (mobilePanels.some(([other]) => other.open)) return;
    chatOptions.open = false;
    trigger.focus({ preventScroll: true });
    panel.showModal();
    trigger.setAttribute('aria-expanded', 'true');
    panel.append(copyStatus);
  });
  panel.querySelector('.mobile-dialog-head button').addEventListener('click', () => panel.close());
  panel.addEventListener('close', () => {
    if (panel.open) return;
    trigger.setAttribute('aria-expanded', 'false');
    if (panel.contains(copyStatus)) topbar.after(copyStatus);
  });
  let pressedBackdrop = false;
  panel.addEventListener('pointerdown', (event) => {
    const bounds = panel.getBoundingClientRect();
    pressedBackdrop = event.target === panel && (event.clientX < bounds.left || event.clientX > bounds.right ||
      event.clientY < bounds.top || event.clientY > bounds.bottom);
  });
  panel.addEventListener('click', (event) => {
    if (pressedBackdrop && event.target === panel) panel.close();
    pressedBackdrop = false;
  });
}

function updateChatViewport() {
  const viewport = window.visualViewport;
  const style = document.body.style;
  const chatOpen = mobilePortrait.matches && ui.tab === 'messages' && !$('app-view').hidden;
  // The keyboard may shrink and pan only the visual viewport, not the CSS viewport.
  if (chatOpen && viewport?.scale === 1 && viewport.height < window.innerHeight - 1) {
    style.setProperty('--chat-height', viewport.height + 'px');
    style.setProperty('--chat-top', viewport.offsetTop + 'px');
  } else {
    style.removeProperty('--chat-height');
    style.removeProperty('--chat-top');
  }
}

function syncMobileLayout() {
  closeMobilePanels();
  if (mobilePortrait.matches) {
    $('mobile-menu-content').append(deviceSub, $('chips'), tabs, apiDocs, $('top-actions'));
    channelDrawer.querySelector('.mobile-dialog-body').append(channels);
    tabs.setAttribute('aria-orientation', 'vertical');
  } else if (mobileMenu.contains(tabs)) {
    $('device-name').after(deviceSub);
    topbar.append($('chips'), apiDocs, $('top-actions'));
    $('app-view').prepend(tabs);
    $('tab-messages').prepend(channels);
    tabs.removeAttribute('aria-orientation');
  }
  updateChatViewport();
}

tabs.addEventListener('keydown', (event) => {
  if (!mobilePortrait.matches || event.target.getAttribute('role') !== 'tab') return;
  const buttons = Array.from(tabs.querySelectorAll('[role="tab"]'));
  const index = buttons.indexOf(event.target);
  let next;
  switch (event.key) {
    case 'ArrowDown': next = (index + 1) % buttons.length; break;
    case 'ArrowUp': next = (index + buttons.length - 1) % buttons.length; break;
    case 'Home': next = 0; break;
    case 'End': next = buttons.length - 1; break;
    default: return;
  }
  event.preventDefault();
  buttons[next].focus();
});

mobilePortrait.addEventListener('change', syncMobileLayout);
window.visualViewport?.addEventListener('resize', updateChatViewport);
window.visualViewport?.addEventListener('scroll', updateChatViewport);
syncMobileLayout();
tabs.hidden = true;

renderNotifyButton();
checkSession();
