// PerisaiKids – parent dashboard (Firebase Auth + Firestore, no server of our own).
import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js';
import {
  getAuth, onAuthStateChanged, signInWithEmailAndPassword, createUserWithEmailAndPassword,
  sendPasswordResetEmail, signOut, updatePassword, reauthenticateWithCredential, EmailAuthProvider,
  verifyPasswordResetCode, confirmPasswordReset,
} from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js';
import {
  initializeFirestore, persistentLocalCache, persistentMultipleTabManager, memoryLocalCache, doc, getDoc, setDoc, updateDoc, deleteDoc, collection, onSnapshot, query, orderBy, limit,
  serverTimestamp, runTransaction, writeBatch,
} from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js';

const app = initializeApp({
  apiKey: 'AIzaSyCXjxI5ggY9YLukZh_qon1AHzCCjKwCrX0',
  authDomain: 'perisaikids.firebaseapp.com',
  projectId: 'perisaikids',
  storageBucket: 'perisaikids.firebasestorage.app',
  messagingSenderId: '43952667231',
  appId: '1:43952667231:web:91d4c572197ba6b64039ea',
});
const auth = getAuth(app);
auth.languageCode = 'ms';
// Local cache (IndexedDB): the dashboard opens instantly with the last data, then updates live.
let db;
try { db = initializeFirestore(app, { localCache: persistentLocalCache({ tabManager: persistentMultipleTabManager() }) }); }
catch { db = initializeFirestore(app, { localCache: memoryLocalCache() }); }
const RESET_SETTINGS = { url: location.origin + '/dashboard/' };

// ---------------------------------------------------------------- helpers
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = (m) => (m >= 60 ? Math.floor(m / 60) + 'j' + (m % 60 ? ' ' + String(m % 60).padStart(2, '0') + 'm' : '') : (m || 0) + 'm');
const nonce = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
function toast(t) { const e = $('#toast'); e.textContent = t; e.classList.add('on'); clearTimeout(e._t); e._t = setTimeout(() => e.classList.remove('on'), 2600); }
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));

// Same as the Android app: PBKDF2-HMAC-SHA256, 20 000 iterations, 256-bit, 16-byte salt, Base64.
async function pbkdf2(secret, saltB64) {
  const salt = Uint8Array.from(atob(saltB64), (c) => c.charCodeAt(0));
  const pw = new TextEncoder().encode(secret);
  if (globalThis.crypto?.subtle) {
    const key = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
    return b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 20000 }, key, 256));
  }
  return b64(pbkdf2js(pw, salt, 20000)); // page opened without HTTPS: same result, computed in plain JS
}

// ---- Plain-JS SHA-256 / HMAC / PBKDF2 (fallback when crypto.subtle is unavailable)
const K256 = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(msg) {
  const l = msg.length, nb = ((l + 9 + 63) >> 6) << 6, m = new Uint8Array(nb);
  m.set(msg); m[l] = 0x80;
  const dv = new DataView(m.buffer); dv.setUint32(nb - 4, l * 8); dv.setUint32(nb - 8, Math.floor(l / 0x20000000));
  const h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]), w = new Uint32Array(64);
  const rr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < nb; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rr(w[i-15], 7) ^ rr(w[i-15], 18) ^ (w[i-15] >>> 3), s1 = rr(w[i-2], 17) ^ rr(w[i-2], 19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
      const t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i]);
  return out;
}
function hmac(key, data) {
  if (key.length > 64) key = sha256(key);
  const k = new Uint8Array(64); k.set(key);
  const ip = new Uint8Array(64 + data.length), op = new Uint8Array(96);
  for (let i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
  ip.set(data, 64); op.set(sha256(ip), 64);
  return sha256(op);
}
function pbkdf2js(pw, salt, iter) {
  const s = new Uint8Array(salt.length + 4); s.set(salt); s[salt.length + 3] = 1;
  let u = hmac(pw, s); const t = u.slice();
  for (let i = 1; i < iter; i++) { u = hmac(pw, u); for (let j = 0; j < 32; j++) t[j] ^= u[j]; }
  return t;
}
async function hashNew(secret) {
  const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
  return { salt, hash: await pbkdf2(secret, salt) };
}
function errMsg(e) {
  const c = e?.code || '';
  if (c.includes('invalid-credential') || c.includes('wrong-password') || c.includes('user-not-found')) return 'Emel atau kata laluan salah.';
  if (c.includes('email-already-in-use')) return 'Emel ini sudah didaftarkan. Sila log masuk.';
  if (c.includes('weak-password')) return 'Kata laluan terlalu lemah. Guna sekurang-kurangnya 8 aksara.';
  if (c.includes('invalid-email')) return 'Format emel tidak sah.';
  if (c.includes('too-many-requests')) return 'Terlalu banyak cubaan. Cuba lagi sebentar.';
  if (c.includes('network')) return 'Tiada sambungan internet.';
  if (c.includes('permission-denied')) return 'Tiada kebenaran. Cuba log keluar dan masuk semula.';
  return 'Ralat: ' + (e?.message || e);
}

// ---------------------------------------------------------------- state
const SEL_KEY = 'pk_sel';
function loadSel() { try { return JSON.parse(localStorage.getItem(SEL_KEY) || 'null'); } catch { return null; } }
function saveSel() { try { localStorage.setItem(SEL_KEY, JSON.stringify(S.sel)); } catch {} }
const S = { sel: loadSel(), reset: null, tab: 'home', user: null, family: null, devices: [], events: [], kid: null, actKid: 'all', modal: null, busy: false, authMode: 'login', authErr: '', showPin: false };
let unsubs = [];
function stopListeners() { unsubs.forEach((u) => u()); unsubs = []; if (evUnsub) { evUnsub(); evUnsub = null; } }

const ONLINE_MS = 35 * 60 * 1000; // phones report every 15 min (and at once on any change)
function devState(d) {
  const st = d.status || {};
  const seen = st.lastSeen?.toMillis ? st.lastSeen.toMillis() : 0;
  const online = seen && Date.now() - seen < ONLINE_MS;
  const webOff = !!(st.webOffUntil && st.webOffUntil > Date.now());
  const locked = !!st.locked && (!st.lockedUntil || st.lockedUntil > Date.now());
  return { st, seen, online, webOff, locked, protectedOk: st.protected !== false && !webOff };
}
const MISSING = { usage: 'Akses penggunaan', accessibility: 'Kebolehcapaian (Accessibility)', web: 'Penapis web keluarga (VPN)', admin: 'Pentadbir peranti' };
function missingText(st) {
  const m = (st.missing || []).map((k) => MISSING[k] || k);
  return m.length ? 'Belum ON: ' + m.join(', ') + '. Buka PerisaiKids di telefon anak dan tekan item yang merah.' : 'Ada kebenaran yang dimatikan pada telefon anak';
}
function seenText(ms) {
  if (!ms) return 'Belum bersambung · buka PerisaiKids di telefon anak (perlu internet)';
  const m = Math.round((Date.now() - ms) / 60000);
  if (m < 2) return 'Dilihat sekarang';
  if (m < 60) return `Dilihat ${m} min lalu`;
  const h = Math.round(m / 60);
  if (h < 24) return `Dilihat ${h} jam lalu`;
  return 'Dilihat ' + new Date(ms).toLocaleDateString('ms-MY');
}
function pill(d) {
  const { st, online, seen, webOff } = devState(d);
  if (!seen) return '<span class="pill off">● Menunggu</span>';
  if (webOff) return '<span class="pill bad">● Penapis OFF</span>';
  if (devState(d).locked) return '<span class="pill" style="color:#fff;background:#1E1B4B">● Dikunci</span>';
  if (st.paused) return '<span class="pill" style="color:#92400E;background:#FEF3C7">● App dibuka</span>';
  if (st.protected === false) return '<span class="pill bad">● Tidak lengkap</span>';
  if (!online) return '<span class="pill off">● Luar talian</span>';
  return '<span class="pill ok">● Dilindungi</span>';
}
const AVC = ['#E0E7FF;color:#4338CA', '#FFEDD5;color:#C2410C', '#DCFCE7;color:#15803D', '#DBEAFE;color:#1D4ED8', '#FCE7F3;color:#BE185D'];
const back = '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#1E1B4B" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 18l-6-6 6-6"/></svg>';
const shield = '<svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true"><path fill="#fff" d="M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/></svg>';

// ---------------------------------------------------------------- auth views
function authView() {
  const m = S.authMode;
  const title = m === 'register' ? 'Daftar akaun ibu bapa' : m === 'reset' ? 'Lupa kata laluan' : 'Log masuk';
  return `<div class="authwrap">
    <div class="logo"><i>${shield}</i>PerisaiKids</div>
    <h1 style="margin:8px 0 0;font-size:26px;font-weight:800">${title}</h1>
    ${m === 'register' ? '<div class="info">Kata laluan yang anda cipta di sini ialah <b>kata laluan utama</b>. Ia diperlukan untuk buka tetapan PerisaiKids dan buang app dari telefon anak. Jangan beri kepada anak.</div>' : ''}
    ${m === 'reset' ? '<div class="info">Kami akan hantar pautan untuk set kata laluan baru ke emel anda. Semak juga folder <b>Spam</b>. Pautan membawa anda terus ke dashboard.</div>' : ''}
    ${S.authErr ? `<div class="err">${esc(S.authErr)}</div>` : ''}
    <form id="authform" style="display:flex;flex-direction:column;gap:14px">
      <div class="field"><label for="em">Emel</label><input id="em" type="email" autocomplete="email" required></div>
      ${m !== 'reset' ? `<div class="field"><label for="pw">${m === 'register' ? 'Kata laluan utama' : 'Kata laluan'}</label><input id="pw" type="password" autocomplete="${m === 'register' ? 'new-password' : 'current-password'}" minlength="${m === 'register' ? 8 : 1}" required>${m === 'register' ? '<small>Sekurang-kurangnya 8 aksara.</small>' : ''}</div>` : ''}
      ${m === 'register' ? '<div class="field"><label for="pw2">Taip semula kata laluan utama</label><input id="pw2" type="password" autocomplete="new-password" required></div>' : ''}
      <button class="cta" type="submit" ${S.busy ? 'disabled' : ''}>${S.busy ? 'Sila tunggu…' : m === 'register' ? 'Daftar' : m === 'reset' ? 'Hantar pautan' : 'Log masuk'}</button>
    </form>
    ${m === 'login' ? '<button class="link" data-auth="reset">Lupa kata laluan?</button><button class="link" data-auth="register">Belum ada akaun? Daftar percuma</button>' : '<button class="link" data-auth="login">Kembali ke log masuk</button>'}
    <p style="font-size:12px;color:#64748B;text-align:center;margin:8px 0 0"><a href="/privacy/">Dasar Privasi</a> · <a href="/">Laman utama</a></p>
  </div>`;
}

async function submitAuth() {
  const email = $('#em').value.trim();
  const pw = $('#pw')?.value || '';
  S.authErr = '';
  if (S.authMode === 'register' && pw !== $('#pw2').value) { S.authErr = 'Kata laluan tidak sama.'; return render(); }
  S.busy = true; render();
  try {
    if (S.authMode === 'reset') {
      await sendPasswordResetEmail(auth, email, RESET_SETTINGS);
      S.authMode = 'login'; toast('Pautan dihantar. Semak emel anda (juga folder Spam).');
    } else if (S.authMode === 'register') {
      const cred = await createUserWithEmailAndPassword(auth, email, pw);
      await syncMaster(cred.user, pw, true);
    } else {
      const cred = await signInWithEmailAndPassword(auth, email, pw);
      await syncMaster(cred.user, pw, false);
    }
  } catch (e) { S.authErr = errMsg(e); }
  S.busy = false; render();
}

// The master password is the account password. Phones get only a hash of it, so they can check
// it offline. After a password reset by email, the next login refreshes that hash.
function maskEmail(e) {
  const [u, d] = String(e || '').split('@');
  if (!d) return '';
  return (u.length <= 2 ? u[0] + '*' : u.slice(0, 2) + '***' + u.slice(-1)) + '@' + d;
}
async function syncMaster(user, pw, isNew) {
  const fref = doc(db, 'families', user.uid);
  const lref = doc(db, 'families', user.uid, 'meta', 'lock');
  if (isNew) await setDoc(fref, { email: user.email, createdAt: serverTimestamp() }, { merge: true });
  const lock = (await getDoc(lref)).data() || {};
  // Shown on the child's phone under "Forgot the master password?" so the parent knows which email to use.
  if (lock.emailHint !== maskEmail(user.email)) await setDoc(lref, { emailHint: maskEmail(user.email) }, { merge: true });
  if (!lock.masterSalt || (await pbkdf2(pw, lock.masterSalt)) !== lock.masterHash) {
    const h = await hashNew(pw);
    await setDoc(lref, { masterSalt: h.salt, masterHash: h.hash, masterAt: Date.now() }, { merge: true });
  }
}

// ---------------------------------------------------------------- data
function listen(uid) {
  stopListeners();
  unsubs.push(onSnapshot(doc(db, 'families', uid), (s) => { const first = S.family === null; S.loadErr = ''; S.family = s.data() || {}; first ? render() : liveRender(); },
    (e) => { S.loadErr = errMsg(e); render(); }));
  unsubs.push(onSnapshot(collection(db, 'families', uid, 'devices'), (s) => {
    S.devices = s.docs.map((d) => ({ id: d.id, ...d.data() })).sort((a, b) => (a.pairedAt?.toMillis?.() || 0) - (b.pairedAt?.toMillis?.() || 0));
    liveRender();
  }, (e) => toast(errMsg(e))));
}
let evUnsub = null;
function listenEvents(on) {
  if (on && !evUnsub && S.user) {
    evUnsub = onSnapshot(query(collection(db, 'families', S.user.uid, 'events'), orderBy('at', 'desc'), limit(40)), (s) => {
      S.events = s.docs.map((d) => ({ id: d.id, ...d.data() })); if (S.tab === 'act') liveRender();
    }, () => {});
  } else if (!on && evUnsub) { evUnsub(); evUnsub = null; }
}
const devRef = (id) => doc(db, 'families', S.user.uid, 'devices', id);
async function sendCmd(id, key, value, msg) {
  try { await updateDoc(devRef(id), { ['cmd.' + key]: { ...value, n: nonce(), at: Date.now() } }); toast(msg); }
  catch (e) { toast(errMsg(e)); }
}

// Phones ticked in the "several phones" card (all by default, remembered on this browser).
function selected() { return S.sel ? S.devices.filter((d) => S.sel.includes(d.id)) : S.devices; }
async function sendCmdAll(key, value, msg) {
  const ds = selected();
  if (!ds.length) return toast('Tandakan sekurang-kurangnya satu telefon');
  try {
    const b = writeBatch(db);
    const v = { ...value, n: nonce(), at: Date.now() };
    ds.forEach((d) => b.update(devRef(d.id), { ['cmd.' + key]: v }));
    await b.commit(); toast(msg);
  } catch (e) { toast(errMsg(e)); }
}

async function setFamilyPin(pin) {
  const h = await hashNew(pin);
  const uid = S.user.uid;
  await runTransaction(db, async (tx) => {
    const lref = doc(db, 'families', uid, 'meta', 'lock');
    const cur = (await tx.get(lref)).data() || {};
    tx.set(lref, { pinSalt: h.salt, pinHash: h.hash, pinVersion: (cur.pinVersion || 0) + 1, pinAt: Date.now() }, { merge: true });
    tx.set(doc(db, 'families', uid), { pin, pinAt: serverTimestamp() }, { merge: true });
  });
}

async function pairDevice(code, name) {
  const pref = doc(db, 'pairings', code);
  const p = await getDoc(pref);
  if (!p.exists()) throw new Error('Kod tidak dijumpai. Semak semula kod pada telefon anak.');
  const d = p.data();
  if (d.fid) throw new Error('Kod ini sudah digunakan. Minta kod baru pada telefon anak.');
  if ((d.expiresAt || 0) < Date.now()) throw new Error('Kod sudah tamat tempoh. Tekan "Kod baru" pada telefon anak.');
  await setDoc(devRef(d.did), { name: name || d.model || 'Telefon anak', model: d.model || '', pairedAt: serverTimestamp(), cmd: {} });
  await updateDoc(pref, { fid: S.user.uid, claimedAt: Date.now() });
}

// ---------------------------------------------------------------- password reset (link from email)
// Firebase "action URL" points here: ?mode=resetPassword&oobCode=…
function resetView() {
  const r = S.reset;
  return `<div class="authwrap">
    <div class="logo"><i>${shield}</i>PerisaiKids</div>
    <h1 style="margin:8px 0 0;font-size:26px;font-weight:800">Set kata laluan baru</h1>
    ${r.err ? `<div class="err">${esc(r.err)}</div>` : ''}
    ${r.email ? `<div class="info">Akaun: <b>${esc(r.email)}</b><br>Kata laluan baru ini akan jadi <b>kata laluan utama</b> untuk semua telefon anak.</div>
    <form id="resetform" style="display:flex;flex-direction:column;gap:14px">
      <div class="field"><label for="rp">Kata laluan baru</label><input id="rp" type="password" autocomplete="new-password" minlength="8" required><small>Sekurang-kurangnya 8 aksara.</small></div>
      <div class="field"><label for="rp2">Taip semula</label><input id="rp2" type="password" autocomplete="new-password" required></div>
      <button class="cta" type="submit" ${S.busy ? 'disabled' : ''}>${S.busy ? 'Sila tunggu…' : 'Simpan &amp; masuk dashboard'}</button>
    </form>` : r.err ? '<button class="cta" data-endreset>Ke halaman log masuk</button>' : '<div class="center" style="min-height:120px"><div class="spin"></div></div>'}
  </div>`;
}
async function startReset(code) {
  S.reset = { code, email: null, err: '' };
  render();
  try { S.reset.email = await verifyPasswordResetCode(auth, code); }
  catch (e) { S.reset.err = 'Pautan ini sudah digunakan atau tamat tempoh. Minta pautan baru melalui "Lupa kata laluan".'; }
  render();
}
async function submitReset() {
  const pw = $('#rp').value;
  if (pw !== $('#rp2').value) { S.reset.err = 'Kata laluan tidak sama.'; return render(); }
  S.busy = true; S.reset.err = ''; render();
  try {
    await confirmPasswordReset(auth, S.reset.code, pw);
    const cred = await signInWithEmailAndPassword(auth, S.reset.email, pw);
    await syncMaster(cred.user, pw, false);
    S.reset = null; history.replaceState(null, '', location.pathname);
    toast('Kata laluan utama ditukar untuk semua telefon');
  } catch (e) { S.reset.err = errMsg(e); }
  S.busy = false; render();
}

// ---------------------------------------------------------------- views
function needPinView() {
  return `<div class="authwrap">
    <div class="logo"><i>${shield}</i>PerisaiKids</div>
    <h1 style="margin:8px 0 0;font-size:24px;font-weight:800">Tetapkan PIN keluarga</h1>
    <div class="info">Satu PIN untuk <b>semua telefon anak</b>. PIN hanya untuk <b>buka semua aplikasi yang disekat selama 30 minit</b> (boleh diulang). Tukar PIN bila-bila masa untuk kunci semula semua telefon. Tetapan PerisaiKids, OFF dan buang app pada telefon perlukan <b>kata laluan utama</b>.</div>
    <form id="pinform" style="display:flex;flex-direction:column;gap:14px;align-items:center">
      <div class="field" style="align-items:center"><label for="np">PIN (4–6 nombor)</label><input id="np" class="pin" inputmode="numeric" pattern="[0-9]{4,6}" maxlength="6" required></div>
      <button class="cta" type="submit">Simpan PIN</button>
    </form>
  </div>`;
}

function home() {
  const ds = S.devices;
  const off = ds.filter((d) => devState(d).webOff || devState(d).st.protected === false);
  const sel = selected();
  const anyPaused = sel.some((d) => devState(d).st.paused);
  const anyLocked = sel.some((d) => devState(d).locked);
  const allSel = sel.length === ds.length;
  return `<div class="hdr"><div class="top"><span style="display:flex;align-items:center;gap:8px">${shield}PerisaiKids</span></div><h1>Telefon anak</h1>
    <p>${ds.length ? `${ds.length} telefon · ${ds.filter((d) => devState(d).online && devState(d).protectedOk).length} dilindungi` : 'Belum ada telefon disambung'}</p></div>
  <div class="body lift">
    ${off.map((d) => `<div class="alert"><span class="grow"><b>${esc(d.name)}</b>: ${devState(d).webOff ? 'penapis web keluarga OFF sementara' : 'perlindungan tidak lengkap'}.</span><button data-kid="${d.id}">Lihat</button></div>`).join('')}
    ${ds.length ? `<div class="card"><div style="display:flex;justify-content:space-between;align-items:center"><div class="lbl" style="margin:0">KAWAL BEBERAPA TELEFON SERENTAK</div>
        <button class="link" style="min-height:36px;font-size:13px" data-selall>${allSel ? 'Kosongkan' : 'Pilih semua'}</button></div>
      <div class="kids" style="flex-wrap:wrap">${ds.map((d) => `<button aria-pressed="${sel.includes(d)}" data-sel="${d.id}">${sel.includes(d) ? '✓ ' : ''}${esc(d.name)}</button>`).join('')}</div>
      <span style="font-size:13px;color:#475569;line-height:1.5">${sel.length ? `${sel.length} telefon dipilih.` : 'Tiada telefon dipilih.'} Penapis web keluarga sentiasa ON.</span>
      <div class="g2"><button class="tile p" style="min-height:64px" data-modal="pauseall" ${sel.length ? '' : 'disabled'}>Buka sekatan app…</button><button class="tile" style="min-height:64px" data-cmdall="resume" ${anyPaused ? '' : 'disabled'}>ON semula sekatan</button></div>
      <div class="g2"><button class="tile" style="min-height:64px;background:#1E1B4B;color:#fff;border:0" data-modal="lockall" ${sel.length ? '' : 'disabled'}>Kunci telefon…</button><button class="tile" style="min-height:64px" data-cmdall="unlock" ${anyLocked ? '' : 'disabled'}>Buka kunci</button></div></div>` : ''}
    ${ds.length ? '' : `<div class="empty"><b style="font-size:17px">Sambung telefon anak pertama</b><p>Pasang PerisaiKids versi terbaru pada telefon anak, buka <b>Tetapan › Sambung ke dashboard</b>, kemudian masukkan kod 6 digit di sini.</p></div>`}
    ${ds.map((d, i) => {
      const { st, seen } = devState(d);
      const lim = st.limitMin || 0, used = st.usedMin || 0, pct = lim ? Math.min(100, Math.round(used / lim * 100)) : 0, full = lim && used >= lim;
      return `<button class="card" data-kid="${d.id}"><div class="kid"><div class="av" style="background:${AVC[i % AVC.length]}">${esc((d.name || '?')[0].toUpperCase())}</div>
        <div class="nm"><b>${esc(d.name)}</b><span>${seenText(seen)}${st.battery != null ? ' · bateri ' + st.battery + '%' : ''}</span></div>${pill(d)}</div>
        ${lim ? `<div class="meter"><div class="l"><span>Hiburan hari ini</span><span><b style="color:${full ? '#B91C1C' : '#1E1B4B'}">${fmt(used)}</b> / ${fmt(lim)}${full ? ' · habis' : ''}</span></div><div class="track"><div class="fill" style="width:${pct}%;background:${full ? '#DC2626' : '#4F46E5'}"></div></div></div>` : ''}
      </button>`;
    }).join('')}
    <button class="add" data-modal="pair">+ Sambung telefon anak</button>
  </div>`;
}

function kid() {
  const d = S.devices.find((x) => x.id === S.kid);
  if (!d) { S.tab = 'home'; return home(); }
  const { st, seen } = devState(d);
  const paused = !!st.paused;
  const until = st.pausedUntil && st.pausedUntil < 4e12 ? new Date(st.pausedUntil).toLocaleTimeString('ms-MY', { hour: '2-digit', minute: '2-digit' }) : null;
  return `<div class="bar"><button class="back" aria-label="Kembali" data-tab="home">${back}</button><div class="grow"><h1>${esc(d.name)}</h1><small>${seenText(seen)}${st.battery != null ? ' · bateri ' + st.battery + '%' : ''}${st.appVersion ? ' · v' + esc(st.appVersion) : ''}</small></div></div>
  <div class="body">
    ${!seen ? '<div class="info"><b>Menunggu telefon ini bersambung.</b><br>1. Pastikan telefon anak ada internet.<br>2. Buka app PerisaiKids pada telefon anak sekali.<br>Telefon akan muncul di sini dalam 1 minit. Jika masih menunggu selepas 5 minit, tekan <b>Putuskan dari dashboard</b> di bawah dan sambung semula dengan kod baru.</div>' : ''}
    ${devState(d).locked ? `<div class="hero" style="background:#1E1B4B"><div><b>Telefon dikunci</b><br><span>${st.lockedUntil ? 'Semua app dibuka semula pada ' + new Date(st.lockedUntil).toLocaleTimeString('ms-MY', { hour: '2-digit', minute: '2-digit' }) : 'Sehingga anda buka kunci'} · panggilan &amp; app "Sentiasa dibenarkan" masih boleh</span></div><button style="color:#1E1B4B" data-cmd="unlock">Buka kunci sekarang</button></div>` : ''}
    ${paused ? `<div class="hero" style="background:#B45309"><div><b>Sekatan aplikasi dibuka</b><br><span>${until ? 'ON semula secara automatik pada ' + until : 'Dibuka sehingga dihidupkan semula'} · penapis web keluarga kekal ON</span></div><button style="color:#B45309" data-cmd="resume">ON sekarang</button></div>`
      : `<div class="hero" style="background:${st.protected === false ? '#B45309' : '#15803D'}"><div><b>${st.protected === false ? 'Perlindungan tidak lengkap' : 'Sekatan aplikasi ON'}</b><br><span>${st.protected === false ? esc(missingText(st)) : 'Had masa, jadual dan senarai sekat sedang berjalan'}</span></div><button style="color:#15803D" data-modal="pause">Buka sekatan app…</button></div>`}
    ${(() => { const w = devState(d).webOff; const wu = w ? new Date(st.webOffUntil).toLocaleTimeString('ms-MY', { hour: '2-digit', minute: '2-digit' }) : '';
      return `<div class="card" style="flex-direction:row;align-items:center;${w ? 'border:1.5px solid #FCA5A5' : ''}"><div class="grow"><div class="lbl" style="margin:0">PENAPIS WEB KELUARGA</div>
      <b style="font-size:17px;color:${w ? '#B91C1C' : '#15803D'}">${w ? 'OFF hingga ' + wu : 'ON'}</b></div>
      ${w ? '<button class="sec" style="border:0;background:#15803D;color:#fff;padding:0 16px" data-cmd="webon">ON sekarang</button>' : '<button class="sec" style="border:1px solid #FCA5A5;background:#fff;color:#B91C1C;padding:0 14px" data-modal="weboff">Matikan…</button>'}</div>`; })()}
    <div class="g2"><button class="tile p" data-go="pin">Tukar PIN &amp; kunci semua telefon</button><button class="tile" data-cmd="relock">Kunci semula telefon ini</button></div>
    <div class="card"><div class="lbl" style="margin:0">BERI MASA HIBURAN TAMBAHAN HARI INI</div><div class="chips">${[15, 30, 60].map((m) => `<button data-extra="${m}">+${m < 60 ? m + ' min' : '1 jam'}</button>`).join('')}</div>
      ${st.limitMin ? `<span style="font-size:13px;color:#64748B">Digunakan ${fmt(st.usedMin || 0)} daripada ${fmt(st.limitMin)}${st.extraMin ? ' (termasuk tambahan ' + st.extraMin + ' min)' : ''}</span>` : ''}</div>
    ${(st.topApps || []).length ? `<div class="lbl">PALING BANYAK DIGUNAKAN HARI INI</div><div class="card">${st.topApps.map((a) => `<div class="meter" style="font-size:14px"><div class="l"><b style="font-weight:600;color:#1E1B4B">${esc(a.label)}</b><span>${fmt(a.min)}</span></div><div class="track"><div class="fill" style="width:${Math.min(100, Math.round(a.min / Math.max(...st.topApps.map((x) => x.min), 1) * 100))}%"></div></div></div>`).join('')}</div>` : ''}
    <div class="lbl">TELEFON INI</div>
    <div class="list">
      ${devState(d).locked ? '' : '<button class="li" data-modal="lock"><span class="t"><b>Kunci telefon ini</b><span>Semua app ditutup kecuali panggilan &amp; app dibenarkan</span></span></button>'}
      <button class="li" data-modal="rename"><span class="t"><b>Tukar nama</b><span>${esc(d.name)}</span></span></button>
      <button class="li" data-modal="remove"><span class="t"><b style="color:#991B1B">Benarkan buang PerisaiKids</b><span>Dari jauh, sah 10 minit · atau masukkan kata laluan utama pada telefon</span></span></button>
      <button class="li" data-modal="unpair"><span class="t"><b style="color:#991B1B">Putuskan dari dashboard</b><span>Telefon tidak lagi dikawal dari sini</span></span></button>
    </div>
    <p style="font-size:12px;color:#64748B;margin:0 4px;line-height:1.5">Had masa, aplikasi disekat dan jadual masih ditetapkan dalam app pada telefon anak. Tetapan ini akan boleh diubah dari dashboard dalam versi akan datang.</p>
  </div>`;
}

function pinView() {
  const n = S.devices.length;
  return `<div class="bar"><button class="back" aria-label="Kembali" data-tab="${S.kid ? 'kid' : 'acc'}">${back}</button><h1>Tukar PIN keluarga</h1></div>
  <div class="body"><p style="margin:0;font-size:14px;line-height:1.5;color:#475569">Satu PIN untuk <b>semua telefon anak</b>${n ? ` (${n} telefon)` : ''}. Anak dah tahu PIN? Set PIN baru di sini. Bila menerima PIN baru, semua telefon <b>dikunci semula dan kembali ke tetapan asal</b>: sekatan app yang dibuka ditutup, masa tambahan dibatalkan dan penapis web keluarga ON.</p>
  <form id="pinform" style="display:flex;flex-direction:column;gap:14px">
    <div class="card" style="align-items:center"><label for="np" class="lbl" style="margin:0">PIN BARU (4–6 NOMBOR)</label><input id="np" class="pin" inputmode="numeric" pattern="[0-9]{4,6}" maxlength="6" required>
    <button type="button" class="sec" style="border:1px solid #E2E8F0;background:#fff;color:#4338CA;padding:0 18px" data-rand>Jana PIN rawak</button></div>
    <button class="cta" type="submit">Simpan &amp; hantar ke semua telefon</button></form></div>`;
}

function act() {
  const names = Object.fromEntries(S.devices.map((d) => [d.id, d.name]));
  const ev = S.events.filter((e) => S.actKid === 'all' || e.did === S.actKid);
  const color = { remove: '#DC2626', tamper: '#DC2626', off: '#DC2626', adult: '#DC2626', limit: '#D97706', pin: '#D97706', on: '#15803D' };
  return `<div class="bar" style="flex-direction:column;align-items:stretch;padding:20px 16px 14px;gap:12px"><h1 style="font-size:26px">Aktiviti</h1>
    <div class="kids"><button aria-pressed="${S.actKid === 'all'}" data-act="all">Semua</button>${S.devices.map((d) => `<button aria-pressed="${d.id === S.actKid}" data-act="${d.id}">${esc(d.name)}</button>`).join('')}</div></div>
  <div class="body">
    ${ev.length ? `<div class="list">${ev.map((e) => `<div class="li"><span class="dot" style="background:${color[e.type] || '#64748B'}"></span><span class="t"><b>${esc(e.text)}</b><span>${esc(names[e.did] || 'Telefon')}</span></span><span style="font-size:12px;color:#64748B;text-align:right">${e.at?.toDate ? e.at.toDate().toLocaleString('ms-MY', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : ''}</span></div>`).join('')}</div>`
      : '<div class="empty"><p>Belum ada aktiviti. Cubaan buang app, perlindungan dimatikan dan PIN dimasukkan akan dipaparkan di sini.</p></div>'}
  </div>`;
}

function acc() {
  const pin = S.family?.pin;
  return `<div class="bar" style="padding:20px 16px"><div class="av" style="width:56px;height:56px;border-radius:28px;background:#E0E7FF;color:#4338CA;font-size:22px">${esc((S.user.email || '?')[0].toUpperCase())}</div><div style="margin-left:8px"><h1>Akaun saya</h1><small>${esc(S.user.email)}</small></div></div>
  <div class="body">
    <div class="card" style="flex-direction:row;align-items:center"><div class="grow"><div class="lbl" style="margin:0">PIN KELUARGA</div><div style="font-size:26px;font-weight:800;letter-spacing:6px">${pin ? (S.showPin ? esc(pin) : '••••') : '—'}</div></div>
      <button class="sec" style="border:1px solid #E2E8F0;background:#fff;color:#4338CA;padding:0 14px" data-showpin>${S.showPin ? 'Sorok' : 'Tunjuk'}</button>
      <button class="sec" style="border:1px solid #C7D2FE;background:#EEF2FF;color:#3730A3;padding:0 14px" data-go="pin">Tukar</button></div>
    <div class="card" style="background:#EEF2FF"><b style="font-size:16px">Kata laluan utama</b><span style="font-size:13px;line-height:1.5;color:#3730A3">Kata laluan akaun ini. Diperlukan untuk <b>buka tetapan PerisaiKids, OFF dan buang app</b> pada telefon anak. Jangan beri kepada anak.</span>
      <button class="sec" style="border:0;background:#4338CA;color:#fff" data-modal="master">Tukar kata laluan utama</button>
      <button class="sec" style="border:0;background:none;color:#4338CA;height:44px" data-resetpw>Lupa? Hantar pautan reset ke emel</button></div>
    <div class="card"><b style="font-size:16px">Elak terkunci</b>
      <div style="font-size:14px;line-height:1.6;color:#334155">
      • <b>Lupa PIN?</b> Lihat di atas (Tunjuk). Tukar bila-bila masa.<br>
      • <b>Lupa kata laluan utama?</b> Tekan "Lupa? Hantar pautan reset ke emel". Selepas set kata laluan baru, semua telefon menerimanya dalam 1 minit.<br>
      • <b>Telefon terkunci?</b> Buka telefon itu di Utama dan tekan <b>Buka kunci sekarang</b>. Kunci juga tamat sendiri bila cukup masa.<br>
      • Pastikan anda sentiasa boleh buka emel <b>${esc(S.user.email)}</b>. Benarkan browser <b>simpan kata laluan</b> ini.<br>
      • Jangan pasang PerisaiKids pada telefon anda sendiri.</div></div>
    <div class="list"><a class="li" href="/privacy/"><span class="t"><b>Dasar Privasi</b></span></a><button class="li" data-logout><span class="t"><b style="color:#B91C1C">Log keluar</b></span></button></div>
  </div>`;
}

function modalView() {
  const m = S.modal; if (!m) return '';
  const d = S.devices.find((x) => x.id === S.kid);
  let inner = '';
  if (m === 'pair') inner = `<h2>Sambung telefon anak</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Pada telefon anak: buka PerisaiKids › masukkan PIN › <b>Tetapan › Sambung ke dashboard</b>. Masukkan kod 6 digit yang dipaparkan.</p><div class="info" style="font-size:13px">Selepas disambung, PIN lama pada telefon digantikan dengan <b>PIN keluarga (${esc(S.family?.pin || '')})</b>, dan tetapan app hanya dibuka dengan <b>kata laluan utama</b>.</div>
    <form id="pairform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="pc">Kod 6 digit</label><input id="pc" class="pin" style="width:100%" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required></div>
    <div class="field"><label for="pn">Nama telefon</label><input id="pn" placeholder="Contoh: Telefon Abbas" maxlength="30"></div><button class="cta" type="submit">Sambung</button></form>`;
  const opts = (attr) => `<div class="opts"><button ${attr}="30">30 minit</button><button ${attr}="60">1 jam</button><button ${attr}="120">2 jam</button><button ${attr}="-1">Sehingga ON semula</button></div>`;
  if (m === 'paired') inner = `<h2>Telefon disambung ✓</h2>
    <div class="info" style="font-size:15px">Mulai sekarang, telefon ini guna:<br>• <b>PIN keluarga: ${esc(S.family?.pin || '')}</b> (PIN lama pada telefon tidak lagi berfungsi)<br>• <b>Kata laluan utama</b> = kata laluan akaun dashboard ini, untuk buka tetapan PerisaiKids dan buang app</div>
    <p style="margin:0;color:#475569;font-size:13px;line-height:1.5">PIN keluarga sentiasa boleh dilihat dan ditukar di Akaun.</p><button class="cta" data-close>Faham</button>`;
  if (m === 'pause') inner = `<h2>Buka sekatan aplikasi · ${esc(d?.name)}</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Semua app yang disekat boleh dibuka. Penapis web keluarga kekal ON. Sekatan ON semula secara automatik selepas:</p>${opts('data-pause')}`;
  const lockTxt = 'Semua app ditutup kecuali panggilan, SMS dan app "Sentiasa dibenarkan". PIN tidak boleh membukanya; hanya anda di dashboard. Kunci dibuka secara automatik selepas:';
  if (m === 'lock') inner = `<h2>Kunci ${esc(d?.name)}</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">${lockTxt}</p>${opts('data-lock')}`;
  const selNames = selected().map((x) => esc(x.name)).join(', ');
  if (m === 'lockall') inner = `<h2>Kunci ${selected().length} telefon</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5"><b>${selNames}</b>. ${lockTxt}</p>${opts('data-lockall')}`;
  if (m === 'pauseall') inner = `<h2>Buka sekatan aplikasi · ${selected().length} telefon</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5"><b>${selNames}</b>. Penapis web keluarga kekal ON. Sekatan ON semula secara automatik selepas:</p>${opts('data-pauseall')}`;
  if (m === 'weboff') inner = `<h2>Matikan penapis web keluarga</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Hanya pada <b>${esc(d?.name)}</b>, untuk sementara. Penapis ON semula secara automatik. Masukkan kata laluan utama untuk sahkan.</p>
    <form id="webform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="wp">Kata laluan utama</label><input id="wp" type="password" autocomplete="current-password" required></div>
    <div class="opts" style="grid-template-columns:repeat(3,minmax(0,1fr))"><button type="submit" data-webmin="15">15 min</button><button type="submit" data-webmin="30">30 min</button><button type="submit" data-webmin="60">1 jam</button></div></form>`;
  if (m === 'rename') inner = `<h2>Tukar nama</h2><form id="renameform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="rn">Nama telefon</label><input id="rn" value="${esc(d?.name)}" maxlength="30" required></div><button class="cta" type="submit">Simpan</button></form>`;
  if (m === 'remove') inner = `<h2>Benarkan buang PerisaiKids</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Selepas ini, PerisaiKids boleh dibuang dari <b>${esc(d?.name)}</b> dalam masa 10 minit (Tetapan › Buang PerisaiKids). Telefon perlu ada internet.</p>
    <form id="removeform" style="display:flex;flex-direction:column;gap:12px"><div class="field"><label for="mp">Kata laluan utama</label><input id="mp" type="password" autocomplete="current-password" required></div><button class="cta" style="background:#B91C1C" type="submit">Benarkan 10 minit</button></form>`;
  if (m === 'unpair') inner = `<h2>Putuskan ${esc(d?.name)}?</h2><p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Telefon ini tidak lagi dikawal dari dashboard. Perlindungan pada telefon tetap berjalan dengan tetapan terakhir.</p><button class="cta" style="background:#B91C1C" data-unpair>Putuskan</button>`;
  if (m === 'master') inner = `<h2>Tukar kata laluan utama</h2><form id="masterform" style="display:flex;flex-direction:column;gap:12px">
    <div class="field"><label for="op">Kata laluan sekarang</label><input id="op" type="password" autocomplete="current-password" required></div>
    <div class="field"><label for="nw">Kata laluan baru</label><input id="nw" type="password" autocomplete="new-password" minlength="8" required><small>Sekurang-kurangnya 8 aksara.</small></div>
    <div class="field"><label for="nw2">Taip semula</label><input id="nw2" type="password" autocomplete="new-password" required></div><button class="cta" type="submit">Simpan</button></form>`;
  return `<div class="modal" data-close><div class="sheet" role="dialog" aria-modal="true">${inner}<button class="link" data-close>Batal</button></div></div>`;
}

let lastHtml = '';
// Live data arrives while a form may be open: never wipe what the parent is typing.
function liveRender() { if (S.modal || S.tab === 'pin' || (S.family && !S.family.pin)) return; render(); }

function render() {
  const nav = $('#nav');
  if (S.reset) { nav.hidden = true; $('#view').innerHTML = resetView(); lastHtml = ''; return; }
  if (S.user === null) { nav.hidden = true; $('#view').innerHTML = authView(); lastHtml = ''; return; }
  if (S.loadErr && S.family === null) {
    nav.hidden = true;
    $('#view').innerHTML = `<div class="authwrap"><div class="logo"><i>${shield}</i>PerisaiKids</div><div class="err">${esc(S.loadErr)}</div>
      <p style="margin:0;color:#475569;font-size:14px;line-height:1.5">Data akaun tidak dapat dibaca. Jika anda pemilik sistem: pastikan peraturan Firestore (Rules) sudah diterbitkan.</p>
      <button class="cta" onclick="location.reload()">Cuba lagi</button><button class="link" data-logout>Log keluar</button></div>`;
    lastHtml = '';
    return;
  }
  if (S.user === undefined || S.family === null) return;
  if (!S.family.pin) { nav.hidden = true; $('#view').innerHTML = needPinView(); lastHtml = ''; return; }
  nav.hidden = false;
  listenEvents(S.tab === 'act');
  const v = S.tab === 'kid' ? kid() : S.tab === 'pin' ? pinView() : S.tab === 'act' ? act() : S.tab === 'acc' ? acc() : home();
  const html = v + modalView();
  if (html === lastHtml) return; // nothing changed: no repaint, no flicker
  lastHtml = html;
  const focus = document.activeElement?.id;
  $('#view').innerHTML = html;
  if (focus && document.getElementById(focus)) document.getElementById(focus).focus();
  const cur = ['act', 'acc'].includes(S.tab) ? S.tab : 'home';
  nav.querySelectorAll('button').forEach((b) => (b.dataset.tab === cur ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current')));
}

// ---------------------------------------------------------------- events
document.addEventListener('submit', async (e) => {
  e.preventDefault();
  const id = e.target.id;
  try {
    if (id === 'authform') return submitAuth();
    if (id === 'resetform') return submitReset();
    if (id === 'pinform') {
      const v = $('#np').value.trim();
      if (!/^\d{4,6}$/.test(v)) return toast('PIN mesti 4 hingga 6 nombor');
      await setFamilyPin(v); S.tab = S.kid ? 'kid' : 'home'; render(); toast('PIN keluarga disimpan dan dihantar ke semua telefon');
    }
    if (id === 'pairform') {
      const code = $('#pc').value.trim();
      if (!/^\d{6}$/.test(code)) return toast('Kod mesti 6 nombor');
      await pairDevice(code, $('#pn').value.trim()); S.modal = 'paired'; render();
    }
    if (id === 'webform') {
      const min = +(e.submitter?.dataset.webmin || 15);
      await reauthenticateWithCredential(auth.currentUser, EmailAuthProvider.credential(S.user.email, $('#wp').value));
      S.modal = null; render();
      await sendCmd(S.kid, 'web', { min }, `Penapis web keluarga OFF ${min} minit pada telefon ini`);
    }
    if (id === 'renameform') { await updateDoc(devRef(S.kid), { name: $('#rn').value.trim() }); S.modal = null; render(); }
    if (id === 'removeform') {
      await reauthenticateWithCredential(auth.currentUser, EmailAuthProvider.credential(S.user.email, $('#mp').value));
      await syncMaster(auth.currentUser, $('#mp').value, false);
      S.modal = null; render();
      await sendCmd(S.kid, 'allowRemove', {}, 'Dibenarkan 10 minit. Buang PerisaiKids dari Tetapan dalam app pada telefon anak.');
    }
    if (id === 'masterform') {
      const nw = $('#nw').value;
      if (nw !== $('#nw2').value) return toast('Kata laluan baru tidak sama');
      await reauthenticateWithCredential(auth.currentUser, EmailAuthProvider.credential(S.user.email, $('#op').value));
      await updatePassword(auth.currentUser, nw);
      await syncMaster(auth.currentUser, nw, false);
      S.modal = null; render(); toast('Kata laluan utama ditukar untuk semua telefon');
    }
  } catch (err) { toast(err.code ? errMsg(err) : err.message); }
});

document.addEventListener('click', async (e) => {
  const b = e.target.closest('button,[data-close]');
  if (!b) return;
  if (b.matches('.modal') && e.target !== b) return;
  const d = b.dataset;
  if ('close' in d) { S.modal = null; return render(); }
  if (d.auth) { S.authMode = d.auth; S.authErr = ''; return render(); }
  if ('endreset' in d) { S.reset = null; history.replaceState(null, '', location.pathname); return render(); }
  if (d.tab) { S.tab = d.tab; if (d.tab !== 'kid') S.kid = d.tab === 'home' ? null : S.kid; window.scrollTo(0, 0); return render(); }
  if (d.kid) { S.kid = d.kid; S.tab = 'kid'; window.scrollTo(0, 0); return render(); }
  if (d.go === 'pin') { S.tab = 'pin'; return render(); }
  if (d.modal) { S.modal = d.modal; render(); setTimeout(() => document.querySelector('.sheet input')?.focus(), 50); return; }
  if (d.act) { S.actKid = d.act; return render(); }
  if (d.sel) { const ids = selected().map((x) => x.id); S.sel = ids.includes(d.sel) ? ids.filter((x) => x !== d.sel) : [...ids, d.sel]; saveSel(); return render(); }
  if ('selall' in d) { S.sel = selected().length === S.devices.length ? [] : null; saveSel(); return render(); }
  if ('showpin' in d) { S.showPin = !S.showPin; return render(); }
  if ('rand' in d) { $('#np').value = String(Math.floor(1000 + Math.random() * 9000)); return; }
  if (d.pause) { const m = +d.pause; S.modal = null; render(); return sendCmd(S.kid, 'pause', { min: m }, m < 0 ? 'Sekatan app dibuka sehingga ON semula' : `Sekatan app dibuka ${m} minit`); }
  if (d.cmd === 'resume') return sendCmd(S.kid, 'pause', { min: 0 }, 'Sekatan aplikasi ON semula');
  if (d.cmd === 'webon') return sendCmd(S.kid, 'web', { min: 0 }, 'Penapis web keluarga ON semula');
  if (d.pauseall) { const m = +d.pauseall; S.modal = null; render(); return sendCmdAll('pause', { min: m }, m < 0 ? 'Sekatan app dibuka pada telefon dipilih sehingga ON semula' : `Sekatan app dibuka ${m} minit pada telefon dipilih`); }
  if (d.lock) { const m = +d.lock; S.modal = null; render(); return sendCmd(S.kid, 'lock', { min: m }, m < 0 ? 'Telefon dikunci sehingga anda buka' : `Telefon dikunci ${m} minit`); }
  if (d.lockall) { const m = +d.lockall; S.modal = null; render(); return sendCmdAll('lock', { min: m }, m < 0 ? 'Telefon dipilih dikunci sehingga anda buka' : `Telefon dipilih dikunci ${m} minit`); }
  if (d.cmd === 'unlock') return sendCmd(S.kid, 'lock', { min: 0 }, 'Kunci telefon dibuka');
  if (d.cmdall === 'unlock') return sendCmdAll('lock', { min: 0 }, 'Kunci telefon dipilih dibuka');
  if (d.cmdall === 'resume') return sendCmdAll('pause', { min: 0 }, 'Sekatan aplikasi ON semula pada telefon dipilih');
  if (d.cmd === 'relock') return sendCmd(S.kid, 'relock', {}, 'Telefon dikunci semula');
  if (d.extra) return sendCmd(S.kid, 'extra', { min: +d.extra, day: new Date().toISOString().slice(0, 10) }, `+${d.extra} min diberi`);
  if ('unpair' in d) { try { await deleteDoc(devRef(S.kid)); S.modal = null; S.tab = 'home'; S.kid = null; render(); toast('Telefon diputuskan'); } catch (err) { toast(errMsg(err)); } return; }
  if ('resetpw' in d) { try { await sendPasswordResetEmail(auth, S.user.email, RESET_SETTINGS); toast('Pautan reset dihantar ke ' + S.user.email); } catch (err) { toast(errMsg(err)); } return; }
  if ('logout' in d) { stopListeners(); await signOut(auth); }
});

{
  const q = new URLSearchParams(location.search);
  if (q.get('mode') === 'resetPassword' && q.get('oobCode')) startReset(q.get('oobCode'));
}

onAuthStateChanged(auth, (u) => {
  if (!u || u.isAnonymous) { stopListeners(); S.user = null; S.family = null; S.devices = []; S.tab = 'home'; render(); return; }
  S.user = u; S.family = null; listen(u.uid); render();
});
// Refresh "dilihat x min lalu" labels.
setInterval(() => { if (S.user && ['home', 'kid'].includes(S.tab)) liveRender(); }, 60000);
