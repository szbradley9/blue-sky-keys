'use strict';

// Blue Sky Keys — painel estatico. A chave privada Ed25519 fica cifrada
// (AES-256-GCM, chave derivada da senha por PBKDF2-SHA256) neste arquivo.
// O APK valida a assinatura das keys com a chave publica correspondente,
// sem servidor.
const ENC = {
  salt: 'tdVQAhe55seX4HldgMMR_w',
  iv: 'OvW2nS5g_yRAZgOA',
  ct: 'zffWudg11GukG5QbAaB9eA5BH22J_nXLqCJIzM6NxXWHcUQ2HPTviP7KTzdKkvMwh3MSmjpqaSHyoRDto4-CVA',
  iter: 150000
};
const LS_KEYS = 'bs2_keys';
const SS_PRIV = 'bs2_priv';
const PREFIX = 'BSK1-';

let privKey = null;
let list = [];

function el(id) { return document.getElementById(id); }
function te(s) { return new TextEncoder().encode(s); }

function b64uToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64u(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function pad2(n) { return n < 10 ? '0' + n : '' + n; }

function ymd(d) {
  return '' + d.getFullYear() + pad2(d.getMonth() + 1) + pad2(d.getDate());
}

function isoFromYmd(s) {
  return s.slice(0, 4) + '-' + s.slice(4, 6) + '-' + s.slice(6, 8);
}

function ymdFromIso(s) {
  return String(s || '').replace(/-/g, '');
}

function todayYmd() { return ymd(new Date()); }

function expiresYmd(days) {
  const d = new Date();
  d.setDate(d.getDate() + days);
  return ymd(d);
}

async function unlockWith(pw) {
  const salt = b64uToBytes(ENC.salt);
  const iv = b64uToBytes(ENC.iv);
  const ct = b64uToBytes(ENC.ct);
  const base = await crypto.subtle.importKey('raw', te(pw), 'PBKDF2', false, ['deriveKey']);
  const aes = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt, iterations: ENC.iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
  );
  const der = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, aes, ct));
  const key = await crypto.subtle.importKey('pkcs8', der, 'Ed25519', false, ['sign']);
  return { key: key, der: der };
}

async function makePayload(days, nonceBytes) {
  const nb = nonceBytes || crypto.getRandomValues(new Uint8Array(4));
  let nonce = '';
  for (let i = 0; i < nb.length; i++) nonce += ('0' + nb[i].toString(16)).slice(-2);
  const exp = expiresYmd(days);
  return { payload: 'v1:' + exp + ':' + nonce, expires: isoFromYmd(exp) };
}

async function signPayload(key, payload) {
  const data = te(payload);
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', key, data));
  return PREFIX + bytesToB64u(data) + '.' + bytesToB64u(sig);
}

function cleanOwner(v) { return typeof v === 'string' ? v.trim().slice(0, 40) : ''; }

function loadList() {
  try {
    const raw = localStorage.getItem(LS_KEYS);
    const v = raw ? JSON.parse(raw) : [];
    list = Array.isArray(v) ? v.filter(function (x) { return x && typeof x.key === 'string'; }).map(function (x) {
      return {
        key: x.key,
        owner: cleanOwner(x.owner),
        created: typeof x.created === 'string' ? x.created : '',
        expires: typeof x.expires === 'string' ? x.expires : ''
      };
    }) : [];
  } catch (e) { list = []; }
  return list;
}

function saveList() {
  try { localStorage.setItem(LS_KEYS, JSON.stringify(list)); } catch (e) {}
}

function msg(s) { el('m').textContent = s; }

function toastCopy(text, label) {
  function fallback() {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
    msg(ok ? 'copiado: ' + label : 'nao foi possivel copiar');
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () { msg('copiado: ' + label); }, fallback);
  } else { fallback(); }
}

function statusOf(k) {
  return ymdFromIso(k.expires) < todayYmd() ? 'expirada' : 'ativa';
}

function render() {
  const tb = el('t');
  tb.innerHTML = '';
  if (list.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.textContent = 'nenhuma key ainda';
    tr.appendChild(td);
    tb.appendChild(tr);
    return;
  }
  for (const k of list) {
    const tr = document.createElement('tr');

    const tdKey = document.createElement('td');
    tdKey.className = 'key';
    tdKey.textContent = k.key;
    tr.appendChild(tdKey);

    const tdOwner = document.createElement('td');
    const oi = document.createElement('input');
    oi.type = 'text';
    oi.className = 'owner';
    oi.placeholder = 'sem dono';
    oi.maxLength = 40;
    oi.value = k.owner || '';
    oi.addEventListener('change', function () {
      k.owner = cleanOwner(oi.value);
      oi.value = k.owner;
      saveList();
      msg(k.owner ? 'dono: ' + k.owner : 'dono removido');
    });
    tdOwner.appendChild(oi);
    tr.appendChild(tdOwner);

    const tdC = document.createElement('td');
    tdC.textContent = k.created || '';
    tr.appendChild(tdC);

    const tdE = document.createElement('td');
    tdE.textContent = k.expires || '';
    tr.appendChild(tdE);

    const tdS = document.createElement('td');
    const sp = document.createElement('span');
    const st = statusOf(k);
    sp.className = st === 'ativa' ? 'ok' : 'bad';
    sp.textContent = st;
    tdS.appendChild(sp);
    tr.appendChild(tdS);

    const tdA = document.createElement('td');
    const bc = document.createElement('button');
    bc.type = 'button';
    bc.className = 'sm';
    bc.textContent = 'Copiar';
    bc.onclick = function () { toastCopy(k.key, k.key.slice(0, 24) + '...'); };
    tdA.appendChild(bc);

    const bd = document.createElement('button');
    bd.type = 'button';
    bd.className = 'del';
    bd.textContent = 'Apagar';
    bd.onclick = function () {
      if (!confirm('apagar esta key?')) return;
      list = list.filter(function (x) { return x.key !== k.key; });
      saveList();
      render();
      msg('key apagada');
    };
    tdA.appendChild(bd);
    tr.appendChild(tdA);

    tb.appendChild(tr);
  }
}

async function create() {
  if (!privKey) { msg('faca login primeiro'); return; }
  const days = parseInt(el('d').value, 10);
  const qty = parseInt(el('q').value, 10);
  if (!(days >= 1 && days <= 36500)) { msg('dias invalidos (1 a 36500)'); return; }
  if (!(qty >= 1 && qty <= 100)) { msg('qtd invalida (1 a 100)'); return; }
  el('create').disabled = true;
  msg('criando...');
  const owner = cleanOwner(el('owner').value);
  try {
    const made = [];
    const created = isoFromYmd(todayYmd());
    for (let i = 0; i < qty; i++) {
      const p = await makePayload(days);
      const key = await signPayload(privKey, p.payload);
      const row = { key: key, owner: owner, created: created, expires: p.expires };
      list.unshift(row);
      made.push(key);
    }
    saveList();
    render();
    msg('criadas: ' + made.join(', '));
  } catch (e) {
    msg('erro ao criar: ' + e.message);
  } finally {
    el('create').disabled = false;
  }
}

function copyAll() {
  if (list.length === 0) { msg('nenhuma key'); return; }
  toastCopy(list.map(function (k) { return k.key; }).join('\n'), list.length + ' keys');
}

function exportList() {
  const blob = new Blob([JSON.stringify(list, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'blue-sky-keys.json';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  msg('lista baixada (' + list.length + ')');
}

function importList(file) {
  const fr = new FileReader();
  fr.onload = function () {
    try {
      const v = JSON.parse(String(fr.result));
      const arr = Array.isArray(v) ? v : (v && Array.isArray(v.keys) ? v.keys : null);
      if (!arr) throw new Error('formato invalido');
      const have = new Set(list.map(function (k) { return k.key; }));
      let added = 0;
      for (const r of arr) {
        if (!r || typeof r.key !== 'string' || !r.key.startsWith(PREFIX) || have.has(r.key)) continue;
        list.unshift({ key: r.key, owner: cleanOwner(r.owner), created: String(r.created || ''), expires: String(r.expires || '') });
        have.add(r.key);
        added++;
      }
      saveList();
      render();
      msg('importadas: ' + added);
    } catch (e) {
      msg('erro ao importar: ' + e.message);
    }
  };
  fr.readAsText(file);
}

function wipe() {
  if (!confirm('apagar TODAS as keys da lista? as keys ja emitidas continuam validas no app.')) return;
  list = [];
  saveList();
  render();
  msg('lista apagada');
}

function showApp() {
  el('lock').style.display = 'none';
  el('app').style.display = 'block';
  render();
}

function showLock() {
  el('app').style.display = 'none';
  el('lock').style.display = 'block';
  el('pw').focus();
}

async function tryLogin() {
  const pw = el('pw').value;
  if (!pw) { el('err').textContent = 'digite a senha'; return; }
  el('enter').disabled = true;
  el('err').textContent = 'verificando...';
  try {
    if (!(crypto && crypto.subtle)) throw new Error('abra em HTTPS');
    const u = await unlockWith(pw);
    privKey = u.key;
    try { sessionStorage.setItem(SS_PRIV, bytesToB64u(u.der)); } catch (e) {}
    el('pw').value = '';
    el('err').textContent = '';
    showApp();
  } catch (e) {
    el('err').textContent = 'senha invalida';
    el('pw').select();
  } finally {
    el('enter').disabled = false;
  }
}

async function logout() {
  privKey = null;
  try { sessionStorage.removeItem(SS_PRIV); } catch (e) {}
  list = [];
  msg('');
  showLock();
}

async function restoreSession() {
  let saved = null;
  try { saved = sessionStorage.getItem(SS_PRIV); } catch (e) {}
  if (!saved) { showLock(); return; }
  try {
    const der = b64uToBytes(saved);
    privKey = await crypto.subtle.importKey('pkcs8', der, 'Ed25519', false, ['sign']);
    showApp();
  } catch (e) {
    try { sessionStorage.removeItem(SS_PRIV); } catch (e2) {}
    showLock();
  }
}

function init() {
  loadList();
  el('enter').onclick = tryLogin;
  el('pw').addEventListener('keydown', function (e) { if (e.key === 'Enter') tryLogin(); });
  el('out').onclick = logout;
  el('create').onclick = create;
  el('copyall').onclick = copyAll;
  el('exp').onclick = exportList;
  el('wipe').onclick = wipe;
  el('imp').addEventListener('change', function (e) {
    const f = e.target.files && e.target.files[0];
    if (f) importList(f);
    e.target.value = '';
  });
  restoreSession();
}

if (typeof document !== 'undefined') init();
