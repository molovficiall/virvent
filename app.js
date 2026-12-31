const $ = id => document.getElementById(id);
const el = (tag, cls = '', text = '') => Object.assign(document.createElement(tag), { className: cls, textContent: text });
const TTL = 300_000, enc = new TextEncoder(), dec = new TextDecoder();

const b64 = bytes => {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const pick = a => a[rand(1)[0] % a.length];
const fmt = p => p.toUpperCase().replace(/[^A-Z0-9]/g, '').replace(/(.{4})(?!$)/g, '$1-');
const makePassword = () => fmt(Array.from(rand(16), b => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[b % 32]).join(''));

const sid = b64(rand(9));

let seen=new Set();let room,since='',offset=0,timer,busy=false,tickTimer,watermarkTimer;
let alias=sessionStorage.getItem('virvent.alias')||'Quiet Fox';const sessions=new Map();let activeId='',pendingMeta=null,switchEpoch=0;
const STORAGE_KEY='virvent.savedRooms.v1';
function readSaved(){try{const v=JSON.parse(localStorage.getItem(STORAGE_KEY)||'[]');return Array.isArray(v)?v.filter(x=>x&&typeof x.id==='string'&&typeof x.link==='string'):[]}catch{return[]}}
let savedRooms=readSaved();
function saveSaved(){localStorage.setItem(STORAGE_KEY,JSON.stringify(savedRooms.map(({id,nickname,link,pinned,updatedAt})=>({id,nickname,link,pinned:!!pinned,updatedAt:updatedAt||Date.now()}))))}
function roomId(link){return(link.split('#')[1]||'').split('.')[0]}
function rememberRoom(link,nickname){const id=roomId(link);if(!id)return;const old=savedRooms.find(x=>x.id===id);if(old){old.link=link;if(nickname)old.nickname=nickname;old.updatedAt=Date.now()}else savedRooms.unshift({id,link,nickname:nickname||'New chat',pinned:false,updatedAt:Date.now()});saveSaved();renderRooms()}
function renderRooms(){const host=$('roomItems');if(!host)return;host.replaceChildren();const sorted=[...savedRooms].sort((a,b)=>Number(!!b.pinned)-Number(!!a.pinned)||(b.updatedAt||0)-(a.updatedAt||0));for(const item of sorted){const row=el('div','room-row'),open=el('button','room-open',item.nickname||'Saved chat');open.type='button';open.onclick=()=>openSaved(item.id);const pin=el('button','room-pin',item.pinned?'★':'☆');pin.type='button';pin.title=item.pinned?'Unpin chat':'Pin chat';pin.onclick=()=>{item.pinned=!item.pinned;saveSaved();renderRooms()};const remove=el('button','room-remove','×');remove.type='button';remove.title='Remove saved chat';remove.onclick=()=>{if(!confirm('Remove this chat from this device? This does not delete the remote room.'))return;savedRooms=savedRooms.filter(x=>x.id!==item.id);sessions.delete(item.id);saveSaved();renderRooms();if(activeId===item.id)location.href=location.pathname};row.append(open,pin,remove);host.append(row)}}
function openSaved(id){const live=sessions.get(id);if(live){activateSession(id);return}const meta=savedRooms.find(x=>x.id===id);if(!meta)return;pendingMeta=meta;const p=(meta.link.split('#')[1]||'').split('.');if(p.length<2)return toast('Saved invite is invalid.');history.replaceState(null,'',`#${p[0]}.${p[1]}`);$('pw').value='';$('gateError').textContent='';show('gate')}
function captureActive(){if(!activeId||!sessions.has(activeId))return;Object.assign(sessions.get(activeId),{room,since,offset,seen,listHTML:$('list').innerHTML,scrollTop:$('list').scrollTop,alias})}
function activateSession(id){if(!sessions.has(id))return;switchEpoch++;clearTimeout(timer);captureActive();const s=sessions.get(id);activeId=id;room=s.room;since=s.since||'';offset=s.offset||0;seen=s.seen||new Set();alias=s.alias||alias;$('list').innerHTML=s.listHTML||'';$('list').scrollTop=s.scrollTop||0;$('roomTitle').textContent=s.nickname||'Private chat';$('roomNickname').value=s.nickname||'Private chat';$('displayName').value=alias;show('chat');initWatermark();initVerification();renderRooms();poll();tick()}

/* ---------- crypto ---------- */
async function derive(password, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(fmt(password)), 'PBKDF2', false, ['deriveBits']);
  const master = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(salt), iterations: 600_000 }, base, 256);
  const hkdf = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
  const expand = async (info, n) => new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: enc.encode(info) }, hkdf, n * 8));
  return {
    key: await crypto.subtle.importKey('raw', await expand('enc', 32), 'AES-GCM', false, ['encrypt', 'decrypt']),
    channel: b64(await expand('channel', 32)),
    check: b64(await expand('check', 9))
  };
}
const gcm = iv => ({ name: 'AES-GCM', iv, additionalData: enc.encode(room.channel) });

async function seal(obj) {
  const raw = enc.encode(JSON.stringify(obj));
  const data = new Uint8Array(Math.ceil(raw.length / 1024) * 1024).fill(32); // pad to hide length
  data.set(raw);
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt(gcm(iv), room.key, data));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return b64(out);
}
async function unseal(text){if(typeof text!=='string'||text.length<38||text.length>900000||!/^[A-Za-z0-9_-]+$/.test(text))throw new Error('Invalid encrypted payload');const b=unb64(text);if(b.length<28||b.length>675000)throw new Error('Invalid encrypted payload');const plain=await crypto.subtle.decrypt(gcm(b.slice(0,12)),room.key,b.slice(12));const value=JSON.parse(dec.decode(plain));if(!value||typeof value!=='object'||Array.isArray(value)||!['text','image','join'].includes(value.type)||typeof value.id!=='string'||typeof value.from!=='string'||typeof value.name!=='string'||typeof value.body!=='string'||!Number.isFinite(value.ts))throw new Error('Invalid message');return value}

/* ---------- screens ---------- */
const show = id => ['home', 'gate', 'chat'].forEach(s => $(s).hidden = s !== id);

$('create').onclick = async e => {
  e.target.disabled = true;
  const salt = b64(rand(16)), password = makePassword();
  const keys = await derive(password, salt);
  history.replaceState(null, '', `#${salt}.${keys.check}`);
  enter(keys, salt, password);
};

$('gateForm').onsubmit = async e => {
  e.preventDefault();
  const button = e.target.querySelector('button');
  button.disabled = true;
  $('gateError').textContent = '';
  try {
    const [salt, check] = location.hash.slice(1).split('.');
    const keys = await derive($('pw').value, salt);
    if (keys.check !== check) throw 0;
    enter(keys, salt, fmt($('pw').value));
  } catch {
    $('gateError').textContent = 'That password doesn’t match this link.';
  }
  button.disabled = false;
};

function enter(keys,salt,password){switchEpoch++;const link=`${location.origin}/#${salt}.${keys.check}`;room={...keys,password,link};const id=salt;const meta=pendingMeta&&pendingMeta.id===id?pendingMeta:savedRooms.find(x=>x.id===id);const nickname=meta?.nickname||'Private chat';if(sessions.has(id)){pendingMeta=null;activateSession(id);return}const s={room,since:'',offset:0,seen:new Set(),listHTML:'',scrollTop:0,nickname,alias};sessions.set(id,s);activeId=id;since='';offset=0;seen=s.seen;rememberRoom(link,nickname);pendingMeta=null;$('pw').value='';$('roomTitle').textContent=nickname;$('roomNickname').value=nickname;$('displayName').value=alias;show('chat');initWatermark();$('text').focus();poll();send('join','').catch(()=>toast('Could not announce your arrival.'));clearInterval(tickTimer);tickTimer=setInterval(tick,500);initVerification();renderRooms()}

/* ---------- transport ---------- */
async function api(msg) {
  const res = await fetch('/api/room', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ c: room.channel, since, msg })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Connection lost');
  offset = data.now - Date.now();
  return data.messages;
}

function setStatus(text, off = false) {
  $('status').textContent = text;
  $('status').classList.toggle('off', off);
}

async function poll() {
  if (busy) return;
  busy = true;
  const epoch = switchEpoch;
  clearTimeout(timer);
  let wait = document.hidden ? 8000 : 1500;
  try {
    const list = await api();
    if (epoch !== switchEpoch) { busy = false; timer = setTimeout(poll, 0); return; }
    for (const [id, data] of list) {
      since = id;
      try { add(await unseal(data), parseInt(id), data); } catch { /* reject tampered data */ }
      if (epoch !== switchEpoch) { busy = false; timer = setTimeout(poll, 0); return; }
    }
    if (list.length === 5) wait = 0;
    setStatus('End-to-end encrypted');
  } catch (e) {
    if (epoch === switchEpoch) { setStatus(e.message, true); wait = 4000; }
  }
  busy = false;
  timer = setTimeout(poll, wait);
}

async function send(type, body, mime) {
  await api(await seal({ type, body, mime, id: b64(rand(12)), from: sid, name: alias, ts: Date.now() + offset }));
  poll();
}

/* ---------- messages ---------- */
function add(m, sentAt, encryptedPayload = '') {
  const expires = Math.min(sentAt, m.ts) + TTL - offset;
  const image = m.type === 'image' && ['image/webp', 'image/jpeg'].includes(m.mime) && /^[A-Za-z0-9+/=]+$/.test(m.body);
  const joined = m.type === 'join';
  if (!(image || m.type === 'text' || joined) || typeof m.body !== 'string' || seen.has(m.id) || !(expires > Date.now())) return;
  seen.add(m.id);

  const list = $('list');
  const stick = m.from === sid || list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  const scroll = () => { if (stick) list.scrollTop = list.scrollHeight; };
  if (joined) {
    const notice = el('li', 'join-notice', `${String(m.name).slice(0, 24)} joined at ${new Date(m.ts).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', second: '2-digit' })}`);
    notice.expires = expires;
    $('list').append(notice);
    if (m.from === sid || $('list').scrollHeight - $('list').scrollTop - $('list').clientHeight < 80) $('list').scrollTop = $('list').scrollHeight;
    return;
  }
  const li = el('li', m.from === sid ? 'msg me' : 'msg'), bubble = el('div', 'bubble'), meta = el('div', 'meta');
  li.expires = expires;
  li.left = el('time');
  meta.append(el('span', '', String(m.name).slice(0, 24) + (image ? ' sent an image' : '')), li.left);
  bubble.append(meta);
  if (image) {
    const img = el('img');
    img.alt = 'Encrypted image';
    img.onload = scroll;
    img.src = `data:${m.mime};base64,${m.body}`; // rebuild the picture from its text form
    bubble.append(img);
  } else bubble.append(el('div', 'body', m.body));
  if (encryptedPayload) {
    const details = el('details', 'cipher-details');
    details.append(el('summary', '', 'View encrypted payload'));
    details.append(el('div', 'cipher-note', 'Base64 · 12-byte random IV followed by AES-256-GCM ciphertext and authentication tag.'));
    const pre = el('pre', 'cipher-payload', encryptedPayload);
    details.append(pre);
    const copyButton = el('button', 'cipher-copy', 'Copy encrypted payload');
    copyButton.type = 'button';
    copyButton.onclick = () => copy(encryptedPayload, 'Encrypted payload');
    details.append(copyButton);
    bubble.append(details);
  }
  li.append(bubble);
  list.append(li);
  tick();
  scroll();
}

function tick() {
  for (const li of [...$('list').children]) {
    if (li.classList.contains('gone')) continue;
    const s = Math.ceil((li.expires - Date.now()) / 1000);
    if (s <= 0) {
      if (li.classList.contains('join-notice')) li.remove();
      else dissolve(li);
    } else if (li.left) li.left.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  }
}

/* ---------- shared-key verification ---------- */
async function initVerification() {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(room.channel)));
  const fingerprint = [...digest.slice(0, 8)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase().match(/.{1,4}/g).join(' ');
  const panel = $('verifyPanel');
  $('verifyCode').textContent = fingerprint;
  $('verifyToggle').onclick = () => { panel.hidden = !panel.hidden; $('verifyToggle').setAttribute('aria-expanded', String(!panel.hidden)); };
  $('copyVerify').onclick = () => copy(fingerprint, 'Verification code');
}

/* ---------- privacy deterrents ---------- */
function initWatermark() {
  let mark = $('watermark');
  if (!mark) {
    mark = el('div');
    mark.id = 'watermark';
    mark.setAttribute('aria-hidden', 'true');
    $('chat').append(mark);
    for (let i = 0; i < 18; i++) mark.append(el('span'));
  }
  const roomTag = room.channel.slice(0, 10).toUpperCase();
  const update = () => {
    const stamp = new Date().toLocaleString([], { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    for (const item of mark.children) item.textContent = `${alias} · ROOM ${roomTag} · ${stamp}`;
  };
  update();
  clearInterval(watermarkTimer); watermarkTimer=setInterval(update,1000);
}

function coverWhenInactive() {
  $('chat').classList.toggle('privacy-hidden', document.hidden || !document.hasFocus());
}
addEventListener('blur', coverWhenInactive);
addEventListener('focus', coverWhenInactive);
document.addEventListener('visibilitychange', coverWhenInactive);

/* ---------- pixel dissolve ---------- */
function snapshot(bubble, box) {
  const canvas = el('canvas');
  canvas.width = Math.ceil(box.width);
  canvas.height = Math.ceil(box.height);
  const g = canvas.getContext('2d');
  g.fillStyle = getComputedStyle(bubble).backgroundColor;
  g.beginPath();
  if (g.roundRect) g.roundRect(0, 0, box.width, box.height, 16);
  else g.rect(0, 0, box.width, box.height);
  g.fill();
  const img = bubble.querySelector('img');
  if (img?.complete && img.naturalWidth) {
    const r = img.getBoundingClientRect();
    g.drawImage(img, r.x - box.x, r.y - box.y, r.width, r.height);
  }
  const walker = document.createTreeWalker(bubble, NodeFilter.SHOW_TEXT), range = document.createRange();
  g.textBaseline = 'middle';
  for (let node; (node = walker.nextNode());) {
    const cs = getComputedStyle(node.parentElement);
    g.font = `${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
    g.fillStyle = cs.color;
    let i = 0;
    for (const ch of node.data) {
      range.setStart(node, i);
      range.setEnd(node, i += ch.length);
      const r = range.getBoundingClientRect();
      if (r.width) g.fillText(ch, r.x - box.x, r.y - box.y + r.height / 2);
    }
  }
  return canvas;
}

function dissolve(li) {
  li.classList.add('gone');
  if (document.hidden || matchMedia('(prefers-reduced-motion: reduce)').matches) return li.remove();

  const bubble = li.firstChild, box = bubble.getBoundingClientRect(), { width: w, height: h } = box;
  const src = snapshot(bubble, box), pad = 40, size = 5, dpr = devicePixelRatio || 1;

  const tiny = el('canvas');
  tiny.width = Math.ceil(w / size);
  tiny.height = Math.ceil(h / size);
  const t2d = tiny.getContext('2d', { willReadFrequently: true });
  t2d.drawImage(src, 0, 0, src.width / size, src.height / size);
  const px = t2d.getImageData(0, 0, tiny.width, tiny.height).data, parts = [];
  for (let y = 0; y < tiny.height; y++) for (let x = 0; x < tiny.width; x++) {
    const i = (y * tiny.width + x) * 4;
    if (px[i + 3] > 20) parts.push({
      x: x * size, y: y * size,
      color: `rgba(${px[i]},${px[i + 1]},${px[i + 2]},${px[i + 3] / 255})`,
      delay: x / tiny.width * .35 + Math.random() * .25,
      vx: (Math.random() - .5) * 34, vy: -10 - Math.random() * 30
    });
  }

  const canvas = el('canvas', 'dust');
  canvas.width = (w + pad * 2) * dpr;
  canvas.height = (h + pad * 2) * dpr;
  canvas.style.width = `${w + pad * 2}px`;
  canvas.style.height = `${h + pad * 2}px`;
  const c = canvas.getContext('2d');
  c.scale(dpr, dpr);
  c.imageSmoothingEnabled = false;
  const mosaic = el('canvas'), m = mosaic.getContext('2d');
  li.append(canvas);
  bubble.style.visibility = 'hidden';

  const collapse = () => {
    li.style.height = `${li.offsetHeight}px`;
    li.offsetHeight; // force reflow
    li.style.height = '0px';
    li.style.marginTop = '-12px';
    setTimeout(() => li.remove(), 320);
  };
  let start;
  const frame = now => {
    start ??= now;
    const t = (now - start) / 1000;
    c.clearRect(0, 0, w + pad * 2, h + pad * 2);
    if (t < .4) { // blocks grow
      const b = 1 + (size - 1) * t / .4;
      mosaic.width = Math.ceil(w / b);
      mosaic.height = Math.ceil(h / b);
      m.drawImage(src, 0, 0, src.width / b, src.height / b);
      c.drawImage(mosaic, pad, pad, mosaic.width * b, mosaic.height * b);
    } else { // blocks drift away
      for (const p of parts) {
        const k = Math.max(0, (t - .4 - p.delay) / .65);
        if (k >= 1) continue;
        c.globalAlpha = 1 - k;
        c.fillStyle = p.color;
        const s = (size + .4) * (1 - k * .6);
        c.fillRect(pad + p.x + p.vx * k, pad + p.y + p.vy * k * k, s, s);
      }
      c.globalAlpha = 1;
    }
    if (t < 1.65) requestAnimationFrame(frame);
    else collapse();
  };
  requestAnimationFrame(frame);
  setTimeout(() => li.remove(), 3000); // fallback if the tab is backgrounded
}

/* ---------- images ---------- */
async function sendImage(file) {
  if (!file?.type.startsWith('image/')) return;
  toast('Encrypting image…');
  try {
    // Re-drawing on a canvas also strips EXIF data such as GPS location
    const bmp = await createImageBitmap(file);
    const canvas = el('canvas'), g = canvas.getContext('2d');
    const webp = canvas.toDataURL('image/webp').startsWith('data:image/webp');
    const mime = webp ? 'image/webp' : 'image/jpeg';
    const longest = Math.max(bmp.width, bmp.height);
    let url, max = Math.min(1280, longest), quality = .82;
    do {
      canvas.width = Math.max(1, Math.round(bmp.width * max / longest));
      canvas.height = Math.max(1, Math.round(bmp.height * max / longest));
      if (!webp) { g.fillStyle = '#fff'; g.fillRect(0, 0, canvas.width, canvas.height); }
      g.drawImage(bmp, 0, 0, canvas.width, canvas.height);
      url = canvas.toDataURL(mime, quality);
      max *= .8;
      quality = Math.max(.5, quality - .08);
    } while (url.length > 500_000);
    await send('image', url.split(',')[1], mime); // the image travels as encrypted text
  } catch {
    toast('Couldn’t send that image. Try another.');
  }
}

/* ---------- UI ---------- */
function toast(text) {
  $('toast').textContent = text;
  $('toast').classList.add('on');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => $('toast').classList.remove('on'), 2000);
}
const copy = (value, label) => navigator.clipboard.writeText(value)
  .then(() => toast(`${label} copied`), () => prompt('Copy this:', value));
$('cInvite').onclick = () => copy(`${room.link}.${room.password}`, 'Invite');
$('cLink').onclick = () => copy(room.link, 'Link');
$('cPw').onclick=()=>copy(room.password,'Password');
$('showQr').onclick=()=>{$('qrOutput').replaceChildren();new QRCode($('qrOutput'),{text:room.link,width:220,height:220,colorDark:'#17111d',colorLight:'#ffffff',correctLevel:QRCode.CorrectLevel.M});$('qrDialog').showModal()};
$('closeQr').onclick=()=>$('qrDialog').close();$('copyQrLink').onclick=()=>copy(room.link,'QR invite link');
$('saveRoomName').onclick=()=>{const name=$('roomNickname').value.trim().slice(0,40)||'Private chat';const item=savedRooms.find(x=>x.id===activeId);if(item){item.nickname=name;item.updatedAt=Date.now();saveSaved()}const s=sessions.get(activeId);if(s)s.nickname=name;$('roomTitle').textContent=name;renderRooms();toast('Chat renamed on this device')};
$('saveDisplayName').onclick=()=>{alias=$('displayName').value.trim().slice(0,24)||'Anonymous';const s=sessions.get(activeId);if(s)s.alias=alias;sessionStorage.setItem('virvent.alias',alias);initWatermark();toast('Display name updated')};
$('addInviteForm').onsubmit=e=>{e.preventDefault();let u;try{u=new URL($('inviteUrl').value.trim(),location.origin)}catch{return toast('Enter a valid invite link.')}const p=u.hash.slice(1).split('.');if(p.length<2||!/^[A-Za-z0-9_-]{22}$/.test(p[0])||!/^[A-Za-z0-9_-]{12}$/.test(p[1]))return toast('That invite link is not valid.');pendingMeta=null;history.replaceState(null,'',`#${p[0]}.${p[1]}`);$('pw').value=p[2]||'';$('inviteDialog').close();show('gate')};
$('newChat').onclick=()=>{$('inviteUrl').value='';$('inviteDialog').showModal()};$('closeInvite').onclick=()=>$('inviteDialog').close();$('createAnother').onclick=()=>{$('inviteDialog').close();$('create').click()};

$('composer').onsubmit = async e => {
  e.preventDefault();
  const box = $('text'), text = box.value.trim();
  if (!text) return;
  box.value = '';
  box.style.height = '';
  try { await send('text', text); }
  catch (err) { box.value = text; toast(err.message); }
};
$('text').onkeydown = e => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); $('composer').requestSubmit(); }
};
$('text').oninput = e => {
  e.target.style.height = 'auto';
  e.target.style.height = `${Math.min(e.target.scrollHeight + 2, 120)}px`;
};
$('attach').onclick = () => $('file').click();
$('file').onchange = e => { sendImage(e.target.files[0]); e.target.value = ''; };
addEventListener('paste', e => { if (room) sendImage(e.clipboardData.files[0]); });
document.addEventListener('visibilitychange', () => { if (room && !document.hidden) { tick(); poll(); } coverWhenInactive(); });
addEventListener('hashchange', () => location.reload());

/* ---------- start ---------- */
renderRooms();
const [salt, check, password] = location.hash.slice(1).split('.');
if (salt && check) {
  history.replaceState(null, '', `#${salt}.${check}`); // drop password from the address bar
  show('gate');
  if (password) { $('pw').value = password; $('gateForm').requestSubmit(); }
}
