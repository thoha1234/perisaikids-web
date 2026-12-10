// PerisaiKids – admin: approve customer accounts (7-day trial by default).
import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js';
import { getAuth, onAuthStateChanged, signInWithEmailAndPassword, signOut } from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js';
import { getFirestore, collection, onSnapshot, doc, updateDoc, setDoc } from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js';

const ADMIN = 'uruspay.sistem@gmail.com';
const app = initializeApp({
  apiKey: 'AIzaSyCXjxI5ggY9YLukZh_qon1AHzCCjKwCrX0', authDomain: 'perisaikids.firebaseapp.com', projectId: 'perisaikids',
  storageBucket: 'perisaikids.firebasestorage.app', messagingSenderId: '43952667231', appId: '1:43952667231:web:91d4c572197ba6b64039ea',
});
const auth = getAuth(app), db = getFirestore(app);
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const DAY = 86400000;
function toast(t) { const e = $('#toast'); e.textContent = t; e.classList.add('on'); clearTimeout(e._t); e._t = setTimeout(() => e.classList.remove('on'), 2600); }
const S = { user: undefined, fams: [], tab: 'pending', q: '', err: '', busy: false, unsub: null, cfg: null, unsubCfg: null };
const PRICE_DEF = { price: 30, oldPrice: 0, tagline: 'Langganan tahunan · telefon anak tanpa had',
  benefits: ['Telefon anak tanpa had', 'Penapis web keluarga (Wi-Fi & data)', 'Kunci & buka telefon dari jauh', 'Had masa skrin & jadual', 'Kawal internet telefon anak', 'Lihat app yang sedang dibuka (live)', 'Kemas kini percuma', 'Sokongan terus melalui WhatsApp'] };
const YEAR = 365 * 86400000;
const paidUntil = (f) => (f?.approvedAt ? f.approvedAt + YEAR : 0);

// Tell the customer by e-mail (FormSubmit auto-reply goes to `email`; the admin inbox gets a copy as a record).
function mailCustomer(f, kind) {
  if (!f?.email) return;
  const SITE = 'https://perisaikids.ktlabs.my';
  const hi = `Assalamualaikum dan salam sejahtera${f.name ? ' ' + f.name : ''},`;
  const end = `Sebarang pertanyaan, hubungi kami di WhatsApp 014-964 5969.\n\nSalam hormat,\nPasukan PerisaiKids\n${SITE}`;
  const text = kind === 'approve'
    ? `${hi}\n\nTahniah! Langganan tahunan PerisaiKids anda (${f.email}) telah DIAKTIFKAN. Terima kasih atas pembayaran dan sokongan anda.\n\nAktif hingga: ${new Date(paidUntil(f)).toLocaleDateString('ms-MY', { day: 'numeric', month: 'long', year: 'numeric' })}\nTelefon anak: tanpa had\n\nSemua fungsi boleh digunakan sepenuhnya:\n- Kunci dan buka telefon anak dari jauh\n- Had masa skrin dan jadual\n- Penapis web keluarga dan kawalan internet\n- Lihat app yang sedang dibuka secara live\n\nDashboard: ${SITE}/dashboard/\nTambah telefon anak: tekan "+ Tambah telefon" di dashboard.\n\n${end}`
    : `${hi}\n\nTempoh percubaan percuma akaun PerisaiKids anda (${f.email}) telah dilanjutkan 7 hari lagi. Semua fungsi boleh terus digunakan.\n\nUntuk langganan tahunan (RM${({ ...PRICE_DEF, ...(S.cfg?.yearly ? S.cfg : {}) }).price} setahun, telefon anak tanpa had), sila rujuk "Cara bayar (DuitNow QR)" di dashboard: ${SITE}/dashboard/\n\n${end}`;
  fetch('https://formsubmit.co/ajax/66f564d6991d1d5837d2093ff74e88eb', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ _subject: kind === 'approve' ? `PerisaiKids: langganan aktif · ${f.email}` : `PerisaiKids: percubaan dilanjutkan · ${f.email}`,
      _template: 'table', _captcha: 'false', _autoresponse: text, email: f.email, Nama: f.name || '-', Tindakan: kind === 'approve' ? 'Diluluskan' : 'Percubaan +7 hari' }),
  }).catch(() => {});
}

function state(f) {
  const st = f.status || 'approved';
  if (st === 'approved') { const e = paidUntil(f); return e && e < Date.now() ? 'lapsed' : 'approved'; }
  if (st !== 'trial') return st;
  return (f.trialEnds || 0) > Date.now() ? 'trial' : 'expired';
}
const CHIP = {
  trial: ['#3730A3', '#EEF2FF', 'Percubaan'], expired: ['#92400E', '#FEF3C7', 'Percubaan tamat'],
  approved: ['#15803D', '#DCFCE7', 'Aktif'], lapsed: ['#92400E', '#FEF3C7', 'Langganan tamat'], rejected: ['#991B1B', '#FEE2E2', 'Ditolak'],
};

function loginView() {
  return `<div class="authwrap"><div class="logo"><i><img src="/img/logo-mark.svg" alt="" width="40" height="40"></i><span>Perisai<em>Kids</em></span>&nbsp;<small>Admin</small></div>
    ${S.err ? `<div class="err">${esc(S.err)}</div>` : ''}
    <form id="lf" style="display:flex;flex-direction:column;gap:14px">
      <div class="field"><label for="em">Emel admin</label><input id="em" type="email" value="${ADMIN}" autocomplete="email" required></div>
      <div class="field"><label for="pw">Kata laluan</label><input id="pw" type="password" autocomplete="current-password" required></div>
      <button class="cta" ${S.busy ? 'disabled' : ''}>${S.busy ? 'Sila tunggu…' : 'Log masuk'}</button></form>
      <p class="sub" style="text-align:center;line-height:1.6">Sudah log masuk sebagai admin di <a href="/dashboard/">dashboard</a> pada browser ini? Halaman ini akan terus terbuka.<br>Lupa kata laluan? Reset di <a href="/dashboard/">dashboard</a> › Lupa kata laluan.</p></div>`;
}

function tabs() {
  const all = S.fams.map((f) => ({ ...f, st: state(f) }));
  const n = (k) => all.filter((f) => k === 'pending' ? (f.st === 'trial' || f.st === 'expired' || f.st === 'lapsed') : f.st === k).length;
  const t = (k, label) => `<button aria-pressed="${S.tab === k}" data-tab="${k}">${label}${k === 'price' ? '' : k === 'all' ? ` (${all.length})` : ` (${n(k)})`}</button>`;
  return `<div class="tabs">${t('pending', 'Menunggu')}${t('approved', 'Diluluskan')}${t('rejected', 'Ditolak')}${t('all', 'Semua')}${t('price', '💰 Harga')}</div>`;
}
function priceView(tabsHtml) {
  const P = { ...PRICE_DEF, ...(S.cfg?.yearly ? S.cfg : {}) };
  return `<div class="v2h"><a class="iconbtn" href="/dashboard/" aria-label="Ke dashboard"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#1E1B4B" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 11l9-7 9 7v9a1 1 0 01-1 1h-5v-6H9v6H4a1 1 0 01-1-1z"/></svg></a>
    <div class="grow"><span>Admin</span><h1>Harga & kelebihan</h1></div><button class="link" data-logout>Log keluar</button></div>
  <div class="body" style="padding-top:4px">${tabsHtml}
    <form id="pf" class="card" style="gap:14px">
      <div class="field"><label for="pp">Harga (RM)</label><input id="pp" type="number" min="0" step="1" value="${esc(P.price)}" required></div>
      <div class="field"><label for="po">Harga asal (RM) – pilihan, dipaparkan berpalang</label><input id="po" type="number" min="0" step="1" value="${P.oldPrice ? esc(P.oldPrice) : ''}" placeholder="Kosongkan jika tiada"></div>
      <div class="field"><label for="pt">Ayat ringkas</label><input id="pt" maxlength="60" value="${esc(P.tagline)}"></div>
      <div class="field"><label for="pb">Kelebihan (satu baris = satu kelebihan)</label><textarea id="pb" rows="8" style="border:1.5px solid #CBD5E1;border-radius:12px;padding:12px 14px;font:500 15px Inter,sans-serif;line-height:1.5">${esc((P.benefits || []).join('\n'))}</textarea></div>
      <button class="cta">Simpan · terus dipaparkan kepada pelanggan</button>
    </form>
    <p class="sub" style="margin:0 4px">Pelanggan nampak harga ini dalam dashboard (kad Premium) dan dalam mesej WhatsApp kepada admin.</p>
  </div>`;
}
function listView() {
  const all = S.fams.map((f) => ({ ...f, st: state(f) }));
  const n = (k) => all.filter((f) => k === 'pending' ? (f.st === 'trial' || f.st === 'expired' || f.st === 'lapsed') : f.st === k).length;
  const q = S.q.trim().toLowerCase();
  const rows = all.filter((f) => S.tab === 'all' || (S.tab === 'pending' ? (f.st === 'trial' || f.st === 'expired' || f.st === 'lapsed') : f.st === S.tab))
    .filter((f) => !q || `${f.email || ''} ${f.name || ''} ${f.phone || ''}`.toLowerCase().includes(q))
    .sort((a, b) => (b.createdAt?.toMillis?.() || 0) - (a.createdAt?.toMillis?.() || 0));
  if (S.tab === 'price') return priceView(tabs());
  const tab = (k, label) => `<button aria-pressed="${S.tab === k}" data-tab="${k}">${label}${k !== 'all' ? ` (${n(k)})` : ` (${all.length})`}</button>`;
  return `<div class="v2h"><a class="iconbtn" href="/dashboard/" aria-label="Ke dashboard" title="Ke dashboard"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#1E1B4B" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 11l9-7 9 7v9a1 1 0 01-1 1h-5v-6H9v6H4a1 1 0 01-1-1z"/></svg></a>
    <div class="grow"><span>Admin</span><h1>Kelulusan pelanggan</h1></div><button class="link" data-logout>Log keluar</button></div>
  <div class="stats"><div><b style="color:#3730A3">${n('pending')}</b><span>Menunggu</span></div><div><b style="color:#15803D">${n('approved')}</b><span>Diluluskan</span></div><div><b style="color:#991B1B">${n('rejected')}</b><span>Ditolak</span></div></div>
  <div class="body" style="padding-top:4px">
    ${tabs()}
    <input class="search" id="q" placeholder="Cari nama, emel atau telefon…" value="${esc(S.q)}">
    ${rows.length ? rows.map((f) => {
      const [c, bg, label] = CHIP[f.st];
      const pe = paidUntil(f), dd = (t) => new Date(t).toLocaleDateString('ms-MY', { day: 'numeric', month: 'short', year: 'numeric' });
      const left = f.st === 'trial' ? ` · ${Math.ceil((f.trialEnds - Date.now()) / DAY)} hari lagi` : (f.st === 'approved' && pe) ? ` hingga ${dd(pe)}` : f.st === 'lapsed' ? ` ${dd(pe)}` : '';
      const made = f.createdAt?.toDate ? f.createdAt.toDate().toLocaleDateString('ms-MY', { day: 'numeric', month: 'short', year: 'numeric' }) : '—';
      const wa = f.phone ? `https://wa.me/${String(f.phone).replace(/^0/, '60').replace(/\D/g, '')}` : '';
      return `<div class="row"><div class="who">${f.name ? `<b>${esc(f.name)}</b>` : ''}<b style="${f.name ? 'font-weight:500;font-size:14px' : ''}">${esc(f.email || f.id)}</b>
        ${f.phone ? `<a class="sub" href="${wa}" target="_blank" rel="noopener" style="color:#15803D;font-weight:700;text-decoration:none">📞 ${esc(f.phone)} · WhatsApp</a>` : ''}
        <span class="sub">Daftar ${made} · <span style="color:${c};background:${bg};border-radius:999px;padding:2px 8px;font-weight:700">${label}${left}</span></span></div>
        <div class="acts">
          ${f.st === 'approved' || f.st === 'lapsed' ? `<button class="ab ok" data-do="approve" data-id="${f.id}">↻ +1 tahun</button>` : `<button class="ab ok" data-do="approve" data-id="${f.id}">✓ Luluskan (1 tahun)</button>`}
          ${f.st === 'trial' || f.st === 'expired' ? `<button class="ab" data-do="extend" data-id="${f.id}">+7 hari</button>` : ''}
          ${f.st !== 'rejected' ? `<button class="ab no" data-do="reject" data-id="${f.id}">✕ Tolak</button>` : ''}
        </div></div>`;
    }).join('') : '<div class="empty"><p>Tiada akaun dalam senarai ini.</p></div>'}
  </div>`;
}

function render() {
  if (S.user === undefined) return;
  const v = $('#view');
  if (!S.user) { v.innerHTML = loginView(); return; }
  if ((S.user.email || '').toLowerCase() !== ADMIN) {
    v.innerHTML = `<div class="authwrap"><div class="err">Akaun ${esc(S.user.email)} bukan akaun admin.</div><button class="cta" data-logout>Log keluar</button></div>`; return;
  }
  const focus = document.activeElement?.id, pos = $('#q')?.selectionStart;
  v.innerHTML = listView();
  if (focus === 'q') { const i = $('#q'); i.focus(); i.setSelectionRange(pos, pos); }
}

document.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (e.target.id === 'pf') {
    const v = {
      price: Math.max(0, Math.round(+$('#pp').value || 0)), oldPrice: Math.max(0, Math.round(+$('#po').value || 0)),
      tagline: $('#pt').value.trim() || PRICE_DEF.tagline,
      benefits: $('#pb').value.split('\n').map((x) => x.trim()).filter(Boolean).slice(0, 12),
      updatedAt: Date.now(), yearly: true,
    };
    try { await setDoc(doc(db, 'config', 'public'), v); toast('Harga disimpan ✓'); }
    catch (err) { toast('Gagal: ' + (err.code || err.message) + '. Pastikan peraturan Firestore terbaru diterbitkan.'); }
    return;
  }
  // Read the fields BEFORE re-rendering: render() rebuilds the form and empties them.
  const email = $('#em').value.trim().toLowerCase(), pw = $('#pw').value;
  S.busy = true; S.err = ''; render();
  try { await signInWithEmailAndPassword(auth, email, pw); }
  catch (e) {
    const c = e?.code || '';
    S.err = c.includes('invalid-credential') || c.includes('wrong-password') || c.includes('user-not-found') ? 'Emel atau kata laluan salah. (' + c + ')'
      : c.includes('too-many-requests') ? 'Terlalu banyak cubaan. Tunggu beberapa minit atau reset kata laluan.'
      : c.includes('network') ? 'Tiada sambungan internet.'
      : 'Ralat log masuk: ' + (c || e?.message || e);
  }
  S.busy = false; render();
});
document.addEventListener('input', (e) => { if (e.target.id === 'q') { S.q = e.target.value; render(); } });
document.addEventListener('click', async (e) => {
  const b = e.target.closest('button'); if (!b) return;
  const d = b.dataset;
  if ('logout' in d) { S.unsub?.(); return signOut(auth); }
  if (d.tab) { S.tab = d.tab; return render(); }
  if (d.do) {
    const f = S.fams.find((x) => x.id === d.id);
    if (d.do === 'reject' && !confirm(`Tolak akaun ${f?.email}? Dashboard mereka akan disekat (telefon anak tetap dilindungi).`)) return;
    // Yearly plan: still active → add a year from the current end; otherwise a year from today.
    const pe = f?.status === 'approved' ? paidUntil(f) : 0;
    const ch = d.do === 'approve' ? { status: 'approved', approvedAt: pe > Date.now() ? f.approvedAt + YEAR : Date.now() }
      : d.do === 'reject' ? { status: 'rejected' }
      : { status: 'trial', trialEnds: Math.max(Date.now(), f?.trialEnds || 0) + 7 * DAY };
    try { await updateDoc(doc(db, 'families', d.id), ch); if (d.do !== 'reject') mailCustomer({ ...f, ...ch }, d.do); toast(d.do === 'approve' ? 'Diluluskan ✓' : d.do === 'reject' ? 'Ditolak' : 'Percubaan dilanjutkan 7 hari'); }
    catch (err) { toast('Gagal: ' + (err.code || err.message)); }
  }
});

onAuthStateChanged(auth, (u) => {
  S.unsub?.(); S.unsub = null; S.unsubCfg?.(); S.unsubCfg = null; S.user = u || null; S.fams = [];
  if (u && (u.email || '').toLowerCase() === ADMIN) {
    S.unsubCfg = onSnapshot(doc(db, 'config', 'public'), (x) => { S.cfg = x.data() || null; if (S.tab === 'price' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') render(); }, () => {});
    S.unsub = onSnapshot(collection(db, 'families'), (s) => { S.fams = s.docs.map((x) => ({ id: x.id, ...x.data() })); if (S.tab !== 'price') render(); },
      (err) => { $('#view').innerHTML = `<div class="authwrap"><div class="err">Tiada kebenaran membaca senarai (${esc(err.code)}). Pastikan peraturan Firestore terbaru sudah diterbitkan.</div><button class="cta" data-logout>Log keluar</button></div>`; });
  }
  render();
});
