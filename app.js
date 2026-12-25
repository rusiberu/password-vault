'use strict';

// ===================================================
// 設定
// ===================================================
const ITERATIONS = 600000;          // PBKDF2の繰り返し回数(多いほど総当たりに強い)
const MIN_LENGTH = 12;              // マスターパスワードの最低文字数
const AUTO_LOCK_MS = 3 * 60 * 1000; // 3分操作がなければロック
const CLIP_CLEAR_MS = 30 * 1000;    // コピーから30秒でクリップボードを消す(style.css のバーも30秒)
const DOTS = '●●●●●●●●●●';

// ===================================================
// アプリの状態(ロック中は key と entries を空にする)
// ===================================================
let vault = null;     // IndexedDBに保存している暗号化データ { salt, iterations, iv, data }
let key = null;       // マスターパスワードから作った鍵(メモリ上だけ。保存しない)
let entries = [];     // 復号した一覧 [{ id, site, uid, pw, memo }]
let currentId = null; // 詳細で見ている項目のid
let editingId = null; // 編集中の項目のid(新規追加ならnull)
let pwShown = false;  // 詳細でパスワードを表示中か
let pendingRestore = null; // 復元ファイルの中身。正しいパスワードで開けるまで今の金庫と入れ替えない
let loadFailed = false;    // 起動時にデータを読めなかったか(読めないときは初回設定を出さない)

const $ = (id) => document.getElementById(id);

// ===================================================
// アイコン(線画SVG。外部のアイコン集は使わない)
// <i data-icon="lock"> の中身をSVGに差し替える
// ===================================================
const ICONS = {
  lock: '<rect x="5" y="11" width="14" height="9" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  copy: '<rect x="8" y="8" width="11" height="12" rx="2.5"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><path d="M4 4l16 16"/>',
  list: '<path d="M8 7h12M8 12h12M8 17h12M4 7h.01M4 12h.01M4 17h.01"/>',
  save: '<path d="M12 4v11M7.5 10.5L12 15l4.5-4.5M5 20h14"/>',
  back: '<path d="M15 5l-7 7 7 7"/>',
  chev: '<path d="M9 5l7 7-7 7"/>',
  shield: '<path d="M12 3l7 3v5.5c0 4.5-3 8-7 9.5-4-1.5-7-5-7-9.5V6z"/><path d="M9 12l2.2 2.2L15.5 10"/>',
};
const svg = (name) => `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]}</svg>`;

function setIcon(el, name) {
  el.innerHTML = svg(name); // 中身は上の決まった文字だけ(登録データは入れない)
}
document.querySelectorAll('[data-icon]').forEach((el) => setIcon(el, el.dataset.icon));

// ===================================================
// IndexedDB(スマホ内のデータ置き場)
// 「store」という箱に、"vault" という名前で暗号化データを1つだけ入れる
// ===================================================
function openDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('password-vault', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('store');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
    req.onblocked = () => reject(new Error('blocked')); // ほかのタブがじゃまをして開けないとき
  });
}

// 使い終わったら接続を閉じる(close は書き込みの完了を待ってから閉じるので、保存は途中で止まらない)
// 開きっぱなしだと、将来DBの形を変える日に古い接続がじゃまをする
async function dbGet(name) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('store');
    const req = tx.objectStore('store').get(name);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
    tx.onabort = () => reject(tx.error || new Error('abort')); // 途中で取りやめになったときも待ち続けない
  }).finally(() => db.close());
}

async function dbPut(name, value) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('store', 'readwrite');
    tx.objectStore('store').put(value, name);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    // 容量不足などで書き込みが取りやめになると、エラーではなく「中止」の合図だけが来る。
    // これを受けないと保存が終わらず、画面が固まる
    tx.onabort = () => reject(tx.error || new Error('abort'));
  }).finally(() => db.close());
}

// ===================================================
// 暗号化(ブラウザ標準の Web Crypto API だけを使う。外部ライブラリなし)
//  - PBKDF2: マスターパスワード → 鍵 を、わざと時間をかけて作る
//  - AES-GCM: 鍵でデータを暗号化。鍵が違うと復号が「失敗」するので、
//             パスワードが正しいかの確認にもなる
// ===================================================
function toBase64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function fromBase64(text) {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

async function deriveKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false, // 鍵を取り出せないようにする
    ['encrypt', 'decrypt']
  );
}

async function encryptEntries(k, list) {
  const iv = crypto.getRandomValues(new Uint8Array(12)); // 毎回新しい乱数
  const plain = new TextEncoder().encode(JSON.stringify(list));
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, plain);
  return { iv: toBase64(iv), data: toBase64(new Uint8Array(cipher)) };
}

async function decryptEntries(k, v) {
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(v.iv) }, k, fromBase64(v.data)
  );
  return JSON.parse(new TextDecoder().decode(plain));
}

// 一覧を暗号化して保存する
async function save() {
  // 保存の直前に、ほかの画面(タブ・ホーム画面のアプリ)が先に保存していないか見る(12/10 夜勤報告の採用)
  // 保存のたびに iv が変わるので、手元と違えば「ほかで更新された」と分かる。古い一覧で上書きしないよう止める
  if (vault && vault.iv) {
    let latest = null;
    try { latest = await dbGet('vault'); } catch (e) { /* 読めなければそのまま保存 */ }
    if (latest && latest.iv !== vault.iv) {
      alert('ほかの画面で金庫が更新されていました。\nこの変更は保存せずにロックします。開き直してから、もう一度やってください。');
      lock();
      throw new Error('stale');
    }
  }
  const enc = await encryptEntries(key, entries);
  const next = { ...vault, ...enc };
  await dbPut('vault', next);
  vault = next; // 保存に成功してから差し替える
}

// ===================================================
// 画面切り替え・お知らせ
// ===================================================
function show(screenId) {
  document.querySelectorAll('.screen').forEach((el) => { el.hidden = el.id !== screenId; });
  window.scrollTo(0, 0);
}

let toastTimer = null;
// copy: true のときはコピー用(アイコン+30秒で縮むバー付き)
function toast(text, copy = false) {
  $('toast-text').textContent = text;
  $('toast-sub').textContent = copy ? '30秒後に消去(ほかをコピーしても)' : '';
  $('toast-icon').hidden = !copy;
  $('toast').classList.toggle('copy', copy); // コピーのときだけ見出しを1行に保つ(style.css)
  const bar = $('toast-bar');
  bar.hidden = !copy;
  bar.classList.remove('run');
  if (copy) {
    void bar.offsetWidth; // アニメーションを最初からやり直すためのおまじない
    bar.classList.add('run');
  }
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(hideToast, copy ? CLIP_CLEAR_MS : 2500);
}
function hideToast() {
  $('toast').hidden = true;
}

// 文字数(絵文字なども1文字と数える)
const charCount = (s) => [...s].length;

// 「表示」ボタン:入力欄の ●●● と文字を切り替える
document.querySelectorAll('.peek').forEach((btn) => {
  btn.addEventListener('click', () => {
    const input = $(btn.dataset.for);
    const hide = input.type === 'text';
    input.type = hide ? 'password' : 'text';
    btn.textContent = hide ? '表示' : '隠す';
  });
});
function hideAllInputs() {
  document.querySelectorAll('.peek').forEach((btn) => {
    $(btn.dataset.for).type = 'password';
    btn.textContent = '表示';
  });
}

// サイト名の頭文字と、名前から決まる色(c0〜c5)
function setAvatar(el, site) {
  const first = [...site][0] || '?';
  let sum = 0;
  for (const ch of site) sum += ch.codePointAt(0);
  el.textContent = first.toUpperCase();
  el.className = `av c${sum % 6}`;
}

// ===================================================
// ① 初回設定
// ===================================================
$('setup-pw1').addEventListener('input', () => {
  const n = charCount($('setup-pw1').value);
  const bars = Math.min(4, Math.floor(n / 3)); // 3文字ごとに1本、12文字で4本
  $('setup-seg').querySelectorAll('i').forEach((el, i) => el.classList.toggle('on', i < bars));
  $('setup-count').textContent = `${n} / ${MIN_LENGTH}`;
});

$('setup-btn').addEventListener('click', async () => {
  const pw1 = $('setup-pw1').value;
  const pw2 = $('setup-pw2').value;
  const msg = $('setup-msg');

  if (charCount(pw1) < MIN_LENGTH) { msg.textContent = `${MIN_LENGTH}文字以上にしてください`; return; }
  if (pw1 !== pw2) { msg.textContent = '2回の入力が一致しません'; return; }

  msg.textContent = '準備中…';
  $('setup-btn').disabled = true;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  try {
    key = await deriveKey(pw1, salt, ITERATIONS);
    // 鍵の計算中に別の画面が先に金庫を作っていたら、上書きせずロック画面へ(12/15 夜勤報告の採用)
    const existing = await dbGet('vault');
    if (existing) {
      key = null;
      vault = existing;
      $('setup-pw1').value = '';
      $('setup-pw2').value = '';
      $('setup-btn').disabled = false;
      msg.textContent = '';
      hideAllInputs();
      $('lock-msg').textContent = 'もう金庫があります。マスターパスワードで開いてください';
      show('screen-lock');
      return;
    }
    vault = { version: 1, salt: toBase64(salt), iterations: ITERATIONS };
    entries = [];
    await save();
  } catch (e) {
    key = null;
    vault = null;
    msg.textContent = '保存できませんでした';
    $('setup-btn').disabled = false;
    // 途中で裏に回してロック画面になっていても、設定画面に戻す(12/16 夜勤報告の採用)
    // ただし計算中に復元ファイルを選んでいたら、復元のロック画面のままにする
    if (!pendingRestore) show('screen-setup');
    return;
  }

  $('setup-pw1').value = '';
  $('setup-pw2').value = '';
  $('setup-btn').disabled = false;
  msg.textContent = '';
  hideAllInputs();
  // 鍵の計算中にアプリを裏へ回していたら、開かずにロック画面へ(ロック解除と同じ守り・12/10 夜勤報告の採用)
  if (document.hidden) { key = null; entries = []; show('screen-lock'); return; }
  openList();
});

// ===================================================
// ② ロック解除・ロック
// ===================================================
// 鍵の計算中は「復元をやめる」「バックアップから復元」を押せなくする
// (計算中に復元ファイルが変わると、ちがう鍵と中身が組み合わさって金庫が開けなくなるため)
let unlocking = false;
function setUnlocking(on) {
  unlocking = on;
  $('restore-cancel').disabled = on;
  document.querySelectorAll('.restore-btn').forEach((b) => { b.disabled = on; });
}

async function unlock() {
  const pw = $('lock-pw').value;
  const msg = $('lock-msg');
  if (!pw || unlocking || $('unlock-btn').disabled) return; // Enter連打で二重に走らないように

  msg.textContent = '確認中…';
  $('unlock-btn').disabled = true;
  setUnlocking(true);
  const restoring = pendingRestore; // 計算を始めた時の復元ファイルを控える(途中で変わっても取り違えない)
  // 開く直前に最新を読み直す。別のタブ・ホーム画面のアプリで保存した分を、古い控えで上書きしないように(12/9 夜勤報告の採用)
  if (!restoring) {
    try {
      const latest = await dbGet('vault');
      if (latest) vault = latest;
    } catch (e) { /* 読めなければ手元の控えで続ける */ }
  }
  const target = restoring || vault; // 復元中なら、復元ファイルの方で試す
  let k;
  try {
    k = await deriveKey(pw, fromBase64(target.salt), target.iterations);
    entries = await decryptEntries(k, target); // 鍵が違うとここで失敗する
  } catch (e) {
    entries = [];
    $('unlock-btn').disabled = false;
    setUnlocking(false);
    if (e.name !== 'OperationError') { // 鍵違い以外(データがこわれている など)
      msg.textContent = '開けませんでした。データがこわれているかもしれません';
    } else {
      msg.textContent = restoring
        ? 'バックアップのマスターパスワードが違います(今の金庫はそのままです)'
        : 'マスターパスワードが違います';
    }
    return;
  }
  // ここから先はパスワードは合っている。失敗しても「パスワード違い」とは出さない
  let restored = false;
  try {
    // 計算中に復元をやめた・別のファイルにした → 何も保存せず、開かずに抜ける
    if (restoring !== pendingRestore) {
      entries = [];
      $('lock-pw').value = '';
      msg.textContent = pendingRestore ? 'バックアップ時のマスターパスワードを入れてください' : '復元をやめました';
      return;
    }
    if (restoring) {
      // 開けたので、ここで初めて入れ替える(前の金庫は、復元の確認で書き出しをすすめている)
      try {
        await dbPut('vault', restoring);
      } catch (err) {
        entries = [];
        msg.textContent = '復元できませんでした(今の金庫はそのままです)';
        return;
      }
      vault = restoring;
      loadFailed = false; // 読めなかった金庫は、復元で入れ替わった
      pendingRestore = null;
      $('restore-cancel').hidden = true;
      restored = true;
      toast('復元しました');
    }
    // 鍵の強さ(繰り返し回数)が今より弱い金庫は、開けたついでに今の強さで作り直す(12/19 夜勤報告の採用)
    // 失敗しても古い鍵のまま開く(弱いだけで、開けなくなるわけではない)。ほかの画面が保存していたら作り直さない
    let strengthened = false;
    if (!(target.iterations >= ITERATIONS)) {
      msg.textContent = '鍵を強くしています…';
      try {
        const newSalt = crypto.getRandomValues(new Uint8Array(16));
        const newKey = await deriveKey(pw, newSalt, ITERATIONS);
        const latest = await dbGet('vault');
        if (latest && latest.iv === vault.iv) {
          const next = { ...vault, salt: toBase64(newSalt), iterations: ITERATIONS, ...(await encryptEntries(newKey, entries)) };
          await dbPut('vault', next);
          vault = next; // 保存に成功してから鍵と一緒に差し替える
          k = newKey;
          strengthened = true;
          // 前の控えは弱い鍵のままなので、一覧の「バックアップ済み」を「まだ」に戻して書き出しを促す(12/21 夜勤報告の採用)
          localStorage.removeItem('vault-last-export');
        }
      } catch (e) { /* 古い鍵のまま開く */ }
    }
    // 計算中にアプリを裏へ回していたら、開けずにロックのまま(戻ったらもう一度入れてもらう)
    if (document.hidden) {
      entries = [];
      $('lock-pw').value = '';
      msg.textContent = restored ? '復元しました。もう一度マスターパスワードを入れてください' : '';
      return; // finally で「開ける」は押せるように戻る
    }
    key = k;
    $('lock-pw').value = '';
    msg.textContent = '';
    hideAllInputs();
    openList();
    if (strengthened) toast('鍵を強くしました。書き出しで新しい控えを取ってね');
  } catch (e) {
    key = null;
    entries = []; // ロック画面に中身を残さない
    $('list').replaceChildren();
    show('screen-lock');
    msg.textContent = '開けませんでした。もう一度お試しください';
  } finally {
    $('unlock-btn').disabled = false;
    setUnlocking(false);
  }
}
$('unlock-btn').addEventListener('click', unlock);
$('lock-pw').addEventListener('keydown', (e) => { if (e.key === 'Enter') unlock(); });

// ロックする:鍵と中身をメモリから消し、画面に出ていた文字も消す
function lock() {
  if (!key) return;
  key = null;
  entries = [];
  currentId = null;
  editingId = null;
  pwShown = false;
  $('list').replaceChildren();
  ['f-site', 'f-id', 'f-pw', 'f-memo', 'search'].forEach((id) => { $(id).value = ''; });
  editOriginal = null; // 編集を開いた時の控え(パスワード入り)も消す
  ['d-site', 'd-uid', 'd-pw', 'd-memo', 'd-av'].forEach((id) => { $(id).textContent = ''; });
  hideAllInputs();
  hideToast();
  clearTimeout(idleTimer);
  clearTimeout(pwTimer);
  // 金庫がまだ無い(初回設定の途中)ならロック画面は行き止まりなので、設定画面へ(12/16 夜勤報告の採用)
  show(vault ? 'screen-lock' : 'screen-setup');
}
$('lock-btn').addEventListener('click', lock);

// ===================================================
// ③ 一覧・検索
// ===================================================
function openList() {
  if (!key) { show(vault ? 'screen-lock' : 'screen-setup'); return; } // 保存中にロックされたとき
  clearTimeout(pwTimer);
  currentId = null;
  pwShown = false;
  show('screen-list');
  renderList();
  resetIdleTimer();
}

// 検索で比べるときだけ文字をそろえる(全角→半角・大文字→小文字・ひらがな→カタカナ)(12/15 夜勤報告の採用)
// 登録した文字そのものは変えない
function norm(s) {
  return s.normalize('NFKC').toLowerCase()
    .replace(/[ぁ-ゖ]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 0x60));
}

function renderList() {
  const word = norm($('search').value.trim());
  const list = entries
    .filter((e) => norm(e.site).includes(word))
    .sort((a, b) => a.site.localeCompare(b.site, 'ja'));

  // 登録した文字は textContent で入れる
  // (変なタグが入っていても、プログラムとして動かないようにするため)
  const ul = $('list');
  ul.replaceChildren();
  for (const e of list) {
    const li = document.createElement('li');
    const row = document.createElement('button');
    row.className = 'item';

    const av = document.createElement('div');
    setAvatar(av, e.site);

    const meta = document.createElement('div');
    meta.className = 'meta';
    const site = document.createElement('div');
    site.className = 'site';
    site.textContent = e.site;
    const uid = document.createElement('div');
    uid.className = 'uid';
    uid.textContent = e.uid;
    meta.append(site, uid);

    const chev = document.createElement('span');
    chev.className = 'chev';
    setIcon(chev, 'chev');

    row.append(av, meta, chev);
    row.addEventListener('click', () => openDetail(e.id));
    li.append(row);
    ul.append(li);
  }

  $('count').textContent = entries.length;
  // いつも出すのは「最後のバックアップ」だけ。保存の保護はオフのときだけ出す(12/5 夜勤報告の採用・外すもの)
  const last = localStorage.getItem('vault-last-export');
  let backupText = '最後のバックアップ:まだ';
  if (last) {
    const [y, m, d] = last.split('-').map(Number);
    const days = Math.floor((Date.now() - new Date(y, m - 1, d).getTime()) / 86400000);
    // 日付がこわれている・未来の日付なら「まだ」のまま(「NaN日前」と出さない)(12/16 夜勤報告の採用)
    if (Number.isFinite(days) && days >= 0) {
      backupText = `最後のバックアップ:${m}/${d}(${days}日前)` + (days >= 14 ? ' そろそろ書き出しを' : '');
    }
  }
  $('persist-text').textContent = persisted ? backupText : '保存の保護:オフ(バックアップをおすすめ)・' + backupText;
  const empty = $('empty');
  empty.hidden = list.length > 0;
  empty.textContent = entries.length === 0
    ? 'まだ登録がありません。下の ＋ から追加できます。'
    : '見つかりませんでした。';
}

$('search').addEventListener('input', renderList);
$('add-btn').addEventListener('click', () => openEdit(null));
$('add-btn-top').addEventListener('click', () => openEdit(null));

// ===================================================
// ④ 詳細(見る・コピー・削除)
// ===================================================
// 目のボタンで出したパスワードは15秒で自動で隠す(出しっぱなしを防ぐ)(12/16 夜勤報告の採用)
const PW_SHOW_MS = 15 * 1000;
let pwTimer = null;

function openDetail(id) {
  clearTimeout(pwTimer);
  currentId = id;
  pwShown = false;
  renderDetail();
  show('screen-detail');
}

function renderDetail() {
  const e = entries.find((x) => x.id === currentId);
  setAvatar($('d-av'), e.site);
  $('d-site').textContent = e.site;
  $('d-uid').textContent = e.uid || '—';
  $('d-pw').textContent = pwShown ? e.pw : DOTS;
  setIcon($('d-eye'), pwShown ? 'eyeOff' : 'eye');
  $('d-eye').setAttribute('aria-label', pwShown ? 'パスワードを隠す' : 'パスワードを表示');
  $('d-memo').textContent = e.memo;
  $('d-memo-row').hidden = !e.memo;
}

$('d-eye').addEventListener('click', () => {
  pwShown = !pwShown;
  clearTimeout(pwTimer);
  if (pwShown) {
    pwTimer = setTimeout(() => {
      pwShown = false;
      if (key && currentId && !$('screen-detail').hidden) renderDetail();
    }, PW_SHOW_MS);
  }
  renderDetail();
});
// 空のときはコピーしない(前にコピーしていた文を消さないため)(12/15 夜勤報告の採用)
$('d-copy-pw').addEventListener('click', () => {
  const pw = entries.find((x) => x.id === currentId).pw;
  if (!pw) { toast('パスワードが空です'); return; }
  copyPassword(pw);
});
$('d-copy-id').addEventListener('click', async () => {
  const uid = entries.find((x) => x.id === currentId).uid;
  if (!uid) { toast('IDが空です'); return; }
  try {
    await navigator.clipboard.writeText(uid);
    // パスワードはもう上書きされて消えたので、予約していた消去はやめる(IDが途中で消えないように・12/19 夜勤報告の採用)
    clipPending = false;
    clearTimeout(clipTimer);
    toast('IDをコピーしました');
  } catch (e) {
    toast('コピーできませんでした');
  }
});
$('detail-back').addEventListener('click', openList);
$('detail-edit').addEventListener('click', () => openEdit(currentId));

$('delete-btn').addEventListener('click', async () => {
  const e = entries.find((x) => x.id === currentId);
  if (!confirm(`「${e.site}」を削除しますか?`)) return;
  const backup = entries;
  entries = entries.filter((x) => x.id !== currentId);
  $('delete-btn').disabled = true; // 処理中の二度押しを防ぐ
  try {
    await save();
  } catch (err) {
    if (!key) return; // 途中で自動ロックされた → 中身をメモリに戻さず静かに抜ける
    entries = backup;
    toast('保存できませんでした(削除されていません)');
    return;
  } finally {
    $('delete-btn').disabled = false;
  }
  toast('削除しました');
  openList();
});

// ===================================================
// ⑤ 追加・編集
// ===================================================
function openEdit(id) {
  editingId = id;
  const e = entries.find((x) => x.id === id) || { site: '', uid: '', pw: '', memo: '' };
  $('edit-title').textContent = id ? '編集' : '追加';
  $('f-site').value = e.site;
  $('f-id').value = e.uid;
  $('f-pw').value = e.pw;
  $('f-memo').value = e.memo;
  hideAllInputs();
  $('edit-msg').textContent = '';
  editOriginal = formValues(); // キャンセルのとき、書きかけがあるか比べる用
  show('screen-edit');
}

// 編集を開いた時の4項目(パスワードも入るので、閉じるときは必ず消す)
let editOriginal = null;
const formValues = () => ['f-site', 'f-id', 'f-pw', 'f-memo'].map((id) => $(id).value).join('\u0000');

function clearForm() {
  ['f-site', 'f-id', 'f-pw', 'f-memo'].forEach((id) => { $(id).value = ''; });
  editOriginal = null;
  hideAllInputs();
}

async function saveEntry() {
  const data = {
    site: $('f-site').value.trim(),
    uid: $('f-id').value.trim(), // 貼り付けで付いた前後の空白を消す(パスワードは空白も本物かもしれないので消さない)(12/5 夜勤報告の採用)
    pw: $('f-pw').value,
    memo: $('f-memo').value,
  };
  if (!data.site) { $('edit-msg').textContent = 'サイト名を入れてください'; return; }

  // 連打で二重登録しないよう、処理中は両方の保存ボタンを押せなくする
  $('save-btn').disabled = true;
  $('save-btn-top').disabled = true;
  const backup = structuredClone(entries); // 失敗したときに元へ戻す用
  let id = editingId;
  try {
    if (id) {
      Object.assign(entries.find((x) => x.id === id), data);
    } else {
      id = crypto.randomUUID();
      entries.push({ id, ...data });
    }
    await save();
  } catch (e) {
    if (!key) return; // 途中で自動ロックされた → 中身をメモリに戻さず静かに抜ける
    entries = backup;
    $('edit-msg').textContent = '保存できませんでした';
    toast('保存できませんでした');
    return;
  } finally {
    $('save-btn').disabled = false;
    $('save-btn-top').disabled = false;
  }
  // 保存できたあとの画面の切り替え(ここでエラーが出ても「保存失敗」とは扱わない)
  if (!key) return; // 保存中に自動ロックされた → ロック画面のまま
  clearForm();
  editingId = null;
  toast('保存しました');
  openDetail(id);
}
$('save-btn').addEventListener('click', saveEntry);
$('save-btn-top').addEventListener('click', saveEntry);

// キャンセル:編集なら詳細へ、新規なら一覧へ戻る
$('cancel-btn').addEventListener('click', () => {
  // 書きかけがあるときだけ聞く(12/19 夜勤報告の採用)
  if (editOriginal !== null && formValues() !== editOriginal && !confirm('書きかけを捨てますか?')) return;
  const id = editingId;
  clearForm();
  editingId = null;
  if (id) openDetail(id);
  else openList();
});

// ===================================================
// パスワードのコピー(30秒後に消す)
// ※ アプリが裏にいる間はブラウザの制限で消せないので、戻ってきた時に消す
// ===================================================
let clipTimer = null;
let clipPending = false; // まだ消せていないコピーがあるか
let clipDeadline = 0;     // 消す予定の時刻

async function copyPassword(pw) {
  try {
    await navigator.clipboard.writeText(pw);
  } catch (e) {
    toast('コピーできませんでした');
    return;
  }
  clipPending = true;
  clipDeadline = Date.now() + CLIP_CLEAR_MS;
  clearTimeout(clipTimer);
  clipTimer = setTimeout(clearClipboard, CLIP_CLEAR_MS);
  toast('パスワードをコピー', true);
}

async function clearClipboard() {
  if (!clipPending) return;
  try {
    await navigator.clipboard.writeText('');
    clipPending = false;
  } catch (e) {
    // 裏にいる・画面に焦点がない時は失敗する → 次に戻ってきた時に再挑戦
  }
}

// ===================================================
// 自動ロック(3分操作なし / アプリを裏に回した)
// ===================================================
let idleTimer = null;

function resetIdleTimer() {
  if (!key) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(lockByIdle, AUTO_LOCK_MS);
}

// 3分放置のロック。編集中だったら、書きかけが消えたことを一言知らせる
function lockByIdle() {
  if (!key) return;
  const editing = !$('screen-edit').hidden; // lock() が編集画面を隠す前に控える
  lock();
  if (editing) $('lock-msg').textContent = 'ロックしました。編集中の内容は破棄されました';
}

['pointerdown', 'keydown', 'input', 'scroll'].forEach((type) => {
  document.addEventListener(type, resetIdleTimer, { passive: true, capture: true });
});

// アプリに戻ってきた時、30秒が過ぎていれば消し残しを消す
// (スマホでは focus が来ないことがあるので、visibilitychange からも呼ぶ)
function clearIfExpired() {
  if (clipPending && Date.now() >= clipDeadline) setTimeout(clearClipboard, 300);
}

// 裏に回したらロック。ただし編集中だけは15秒待つ(メールを見に行って戻る、などで書いた分が消えないように)
// スマホは裏にいる間タイマーが止まることがあるので、戻ってきた時にも時刻で確かめる
const EDIT_GRACE_MS = 15 * 1000;
let hiddenAt = 0;
let graceTimer = null;

// 15秒過ぎてロックしたときは、書きかけが消えたことを一言知らせる(lockByIdle と同じ)
const lockAfterGrace = lockByIdle;

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (key && !$('screen-edit').hidden) {
      hideAllInputs(); // アプリ切替の小さな画面にパスワードが映らないよう●に戻す
      document.body.classList.add('away'); // サイト名・ID・メモも映らないよう、画面ごと隠す(12/5 夜勤報告の採用)
      hiddenAt = Date.now();
      graceTimer = setTimeout(lockAfterGrace, EDIT_GRACE_MS);
    } else {
      lock();
    }
  } else {
    document.body.classList.remove('away');
    clearTimeout(graceTimer);
    if (hiddenAt && Date.now() - hiddenAt >= EDIT_GRACE_MS) lockAfterGrace();
    hiddenAt = 0;
    clearIfExpired();
  }
});
window.addEventListener('focus', clearIfExpired);

// ===================================================
// バックアップ(暗号化したまま書き出す / 読み込む)
// ===================================================
$('export-btn').addEventListener('click', async () => {
  // 書き出す直前に最新を読み直す。別の画面で保存した分も入るように(12/15 夜勤報告の採用)
  let latest = null;
  try { latest = await dbGet('vault'); } catch (e) { /* 読めなければ手元の控えで書き出す */ }
  const text = JSON.stringify({ app: 'password-vault', ...(latest || vault) }, null, 2);
  const blob = new Blob([text], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  const d = new Date(); // 端末の時刻(日本時間)で 2026-11-14 の形にする
  const today = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  a.href = url;
  a.download = `password-vault-${today}.json`;
  // 画面に付けてから押す(付けないとダウンロードが始まらないブラウザがある)。取り消しは遅い端末も考えて30秒後(12/19)
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
  localStorage.setItem('vault-last-export', today); // 書き出した日だけ覚える(秘密ではない)(12/5 夜勤報告の採用)
  toast('書き出しました。ファイルが保存されたか確認してください');
});

document.querySelectorAll('.restore-btn').forEach((btn) => {
  btn.addEventListener('click', () => $('restore-file').click());
});

// 中身が base64 として読めるか・iv が12バイトか(こわれたファイルを「パスワード違い」と出さないため)
function looksIntact(d) {
  try {
    return fromBase64(d.iv).length === 12
      && fromBase64(d.salt).length >= 16
      && fromBase64(d.data).length > 16;
  } catch (e) {
    return false;
  }
}

$('restore-file').addEventListener('change', async (ev) => {
  const file = ev.target.files[0];
  ev.target.value = '';
  if (!file || unlocking) return; // 鍵の計算中は受け付けない

  let data;
  try {
    data = JSON.parse(await file.text());
  } catch (e) {
    alert('ファイルを読み込めませんでした');
    return;
  }
  const ok = data && data.app === 'password-vault'
    && typeof data.salt === 'string' && typeof data.iv === 'string'
    && typeof data.data === 'string' && Number.isInteger(data.iterations)
    && data.iterations >= 100000
    && data.iterations <= ITERATIONS * 2; // 大きすぎる数は、計算が終わらず固まるので断る(12/9 ×10→×2。自分の書き出しは ITERATIONS ちょうど)
  if (!ok || !looksIntact(data)) { alert('パスワード金庫のバックアップファイルではないか、こわれています'); return; }

  if (vault && !confirm('バックアップのマスターパスワードで開けたら、今のデータと入れ替えます。いまの金庫は先に書き出しておくと安心です。よろしいですか?')) return;
  // 起動で読めなかったときは vault が空なので、上の確認が出ない。別の確認で止める
  if (loadFailed && !confirm('読み込めなかった金庫は上書きされ、元に戻せません。まずアプリを開き直してみてください。それでも復元しますか?')) return;

  // まだ保存しない。ロック画面でパスワードが合ったときに入れ替える(unlock の中)
  lock();
  pendingRestore = { version: 1, salt: data.salt, iterations: data.iterations, iv: data.iv, data: data.data };
  $('unlock-btn').disabled = false; // 起動で読めず押せなくなっていても、復元ファイルなら開けられる
  show('screen-lock');
  $('lock-msg').textContent = 'バックアップ時のマスターパスワードを入れてください';
  $('restore-cancel').hidden = false;
});

// 復元をやめる:復元ファイルを捨てて、元の画面に戻る(今の金庫は何も変わっていない)
$('restore-cancel').addEventListener('click', () => {
  pendingRestore = null;
  $('restore-cancel').hidden = true;
  $('lock-pw').value = '';
  if (loadFailed) {
    // 起動で読めなかったときは、初回設定を出さない(出すと今の金庫を上書きしてしまう)
    $('lock-msg').textContent = 'データを読み込めませんでした。アプリを開き直してください';
    $('unlock-btn').disabled = true;
    show('screen-lock');
    return;
  }
  $('lock-msg').textContent = '';
  show(vault ? 'screen-lock' : 'screen-setup');
});

// ===================================================
// 永続ストレージ(容量不足のとき勝手に消されにくくする)
// ===================================================
// 起動時に1回だけ。結果は一覧の上に「保存の保護:オン/オフ」と出す
let persisted = false;
async function requestPersist() {
  try {
    if (navigator.storage && navigator.storage.persist) {
      persisted = await navigator.storage.persisted();
      if (!persisted) persisted = await navigator.storage.persist();
    }
  } catch (e) {
    persisted = false;
  }
}

// ===================================================
// 起動
// ===================================================
(async function start() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
  requestPersist(); // 待たない(結果は一覧を開いたときに出す)
  try {
    vault = await dbGet('vault');
  } catch (e) {
    // 読み込めないときは、初回設定を出さない(出すと今の金庫を上書きしてしまう)
    loadFailed = true;
    show('screen-lock');
    $('lock-msg').textContent = 'データを読み込めませんでした。アプリを開き直してください';
    $('unlock-btn').disabled = true;
    return;
  }
  // 金庫が無いのに書き出した記録がある＝消えた金庫かもしれない。新品と思って作り直す前に復元をすすめる(12/19 夜勤報告の採用)
  if (!vault && localStorage.getItem('vault-last-export')) $('setup-warn').hidden = false;
  show(vault ? 'screen-lock' : 'screen-setup');
})();
