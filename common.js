/* 欣莘考核系統 — 前台共用程式（主管頁 index.html 與後台 admin.html 共用） */

// ★ 部署 Apps Script 後，把網址貼在這裡
const API_URL = 'https://script.google.com/macros/s/AKfycbypFZWVVe5yVYox4S-DP9jsCYlCeZbWSn9JqixLACbZqHqtHt1QFRBlVCem9CSWvh9r/exec';

// 版本號：每次更新都會改，後台右上角會顯示
const APP_VERSION = '2026-12-16.2';

/* ---------------- API ---------------- */
async function api(action, data = {}, { retries = 2, timeout = 30000, noReload = false } = {}) {
  const body = JSON.stringify({ action, token: sessionStorage.getItem('xs_token') || '', ...data });
  let lastErr;
  for (let i = 0; i <= retries; i++) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeout);
    try {
      const res = await fetch(API_URL, { method: 'POST', body, signal: ctrl.signal, headers: { 'Content-Type': 'text/plain;charset=utf-8' } });
      clearTimeout(t);
      const j = await res.json();
      if (j.relogin && !noReload) { sessionStorage.removeItem('xs_token'); location.reload(); }
      return j;
    } catch (e) {
      clearTimeout(t);
      lastErr = e;
      await new Promise(r => setTimeout(r, 800 * (i + 1)));
    }
  }
  return { ok: false, error: '連線失敗，請檢查網路後再試一次' + (lastErr ? '' : '') };
}

/* ---------------- 加密（瀏覽器 Web Crypto） ----------------
 * 主管送出：隨機 AES-256-GCM 金鑰加密內容，再用管理者 RSA 公鑰包住 AES 金鑰。
 * 管理者解鎖：解密密碼 → PBKDF2 → 解開 RSA 私鑰 → 解開每筆資料。 */
const b64 = {
  enc: (buf) => { const a = new Uint8Array(buf); let s = ''; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); },
  dec: (str) => Uint8Array.from(atob(str), c => c.charCodeAt(0))
};
const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };
const PBKDF2_ITER = 310000;

async function deriveKey(pass, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function createKeys(pass) {
  const kp = await crypto.subtle.generateKey({ ...RSA, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['encrypt', 'decrypt']);
  const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const priv = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const k = await deriveKey(pass, salt);
  const c = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, priv);
  return { publicKey: JSON.stringify(pub), bundle: JSON.stringify({ s: b64.enc(salt), i: b64.enc(iv), c: b64.enc(c), n: PBKDF2_ITER }) };
}

async function unlockPrivateKey(pass, bundleStr) {
  const b = JSON.parse(bundleStr);
  const k = await deriveKey(pass, b64.dec(b.s));
  const pkcs8 = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64.dec(b.i) }, k, b64.dec(b.c)); // 密碼錯誤會在這裡失敗
  return crypto.subtle.importKey('pkcs8', pkcs8, RSA, false, ['decrypt']);
}

async function encryptFor(publicKeyStr, obj) {
  const pub = await crypto.subtle.importKey('jwk', JSON.parse(publicKeyStr), RSA, false, ['encrypt']);
  const aes = crypto.getRandomValues(new Uint8Array(32)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ak = await crypto.subtle.importKey('raw', aes, 'AES-GCM', false, ['encrypt']);
  const c = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, ak, new TextEncoder().encode(JSON.stringify(obj)));
  const wk = await crypto.subtle.encrypt(RSA, pub, aes);
  return JSON.stringify({ k: b64.enc(wk), i: b64.enc(iv), c: b64.enc(c) });
}

async function decryptWith(privKey, str) {
  const o = JSON.parse(str);
  const aes = await crypto.subtle.decrypt(RSA, privKey, b64.dec(o.k));
  const ak = await crypto.subtle.importKey('raw', aes, 'AES-GCM', false, ['decrypt']);
  const p = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64.dec(o.i) }, ak, b64.dec(o.c));
  return JSON.parse(new TextDecoder().decode(p));
}

/* ---------------- 計分規則 ---------------- */
const BANDS = [
  { tag: 'A 優異', lo: 18, hi: 20, color: '#1E3A5F', need: true },
  { tag: 'B 良好', lo: 15, hi: 17, color: '#3F6E9E', need: false },
  { tag: 'C 符合', lo: 11, hi: 14, color: '#6B7A8F', need: false },
  { tag: 'D 待加強', lo: 6, hi: 10, color: '#B45309', need: true },
  { tag: 'E 不符', lo: 0, hi: 5, color: '#C62828', need: true }
];
const ADJ_ITEM_MAX = 5, ADJ_CAP = 5;

function behaviorItems(tpl) { return (tpl?.items || []).filter(i => i.type === '行為'); }
function otherItems(tpl) { return (tpl?.items || []).filter(i => i.type !== '行為'); }

// 業績達成率 → 1~10 分：<75% 5 分、75% 6、80% 7、85% 8、90% 9、95% 以上 10
// 美容師、美容主管另用一套：<60% 4、60% 5、65% 6、70% 6.5、75% 7、80% 8、85% 9、90% 以上 10
const TIERS_BY_TPL = { '美容師': [[90, 10], [85, 9], [80, 8], [75, 7], [70, 6.5], [65, 6], [60, 5], [-Infinity, 4]] };
TIERS_BY_TPL['美容主管'] = TIERS_BY_TPL['美容師']; // 美容主管與美容師同一套級距
function tierFromPct(p, tplName) {
  p = Number(p);
  if (!isFinite(p)) return null;
  const T = TIERS_BY_TPL[tplName]; if (T) return T.find(x => p >= x[0])[1];
  if (p >= 95) return 10; if (p >= 90) return 9; if (p >= 85) return 8; if (p >= 80) return 7; if (p >= 75) return 6; return 5;
}
function otherPoints(item, input, tplName) {
  if (input === '' || input == null) return null;
  if (item.conv === '達成率') { const t = tierFromPct(input, tplName); return t == null ? null : round1(t / 10 * item.w); }
  const n = Number(input); if (!isFinite(n)) return null;
  return round1(Math.max(0, Math.min(item.w, n)));
}
function round1(n) { return Math.round(n * 10) / 10; }
function behaviorScore(tpl, payload) {
  let sum = 0;
  behaviorItems(tpl).forEach((it, i) => { const c = catOf(payload, it, i); if (c && c.score != null) sum += c.score / 20 * it.w; });
  return round1(sum);
}
// 依大類名稱對應分數（題目順序改了也不會錯），找不到才用順序
function catOf(payload, it, i) {
  const cs = payload?.cats || [];
  return cs.find(c => c && c.name === it.name) || (cs[i] && !cs[i].name ? cs[i] : null) || null;
}
function adjOf(payload) {
  const b = Math.min(ADJ_CAP, (payload?.bonus || []).reduce((s, x) => s + (Number(x.pts) || 0), 0));
  const m = Math.min(ADJ_CAP, (payload?.minus || []).reduce((s, x) => s + (Number(x.pts) || 0), 0));
  return { bonus: b, minus: m, net: b - m };
}
function gradeOf(t) { return t >= 90 ? '優' : t >= 80 ? '甲' : t >= 70 ? '乙' : t >= 60 ? '丙' : '丁'; }

/* emp: 員工；tpl: 模板；r1/r2: 解密後的評核內容（或 null）；kpi: 解密後的 {項目: 輸入值} */
function computeEmployee(emp, tpl, r1, r2, kpi) {
  const out = { b1: null, b2: null, behavior: null, others: [], adj: { bonus: 0, minus: 0, net: 0 }, total: null, grade: '—', complete: false, missing: [] };
  if (!tpl) { out.missing.push('找不到模板'); return out; }
  const two = !!emp.r2;
  if (r1) out.b1 = behaviorScore(tpl, r1); else out.missing.push('第一評核未送出');
  if (two) { if (r2) out.b2 = behaviorScore(tpl, r2); else out.missing.push('第二評核未送出'); }
  if (out.b1 != null && (!two || out.b2 != null)) {
    if (two) { const p1 = emp.p1 || 70, p2 = emp.p2 || 30, s = p1 + p2; out.behavior = round1((out.b1 * p1 + out.b2 * p2) / s); }
    else out.behavior = out.b1;
  }
  if (r1) out.adj = adjOf(r1);
  let otherSum = 0, otherOk = true;
  // KPI 值為 'NA'（無法計算，例如觀察期不足）時不計分，該項配分按比例分給其他 KPI 項目
  const oi = otherItems(tpl), isNA = it => kpi && kpi[it.name] === 'NA';
  const naW = oi.filter(isNA).reduce((s, it) => s + it.w, 0), kW = oi.filter(it => it.type === 'KPI' && !isNA(it)).reduce((s, it) => s + it.w, 0);
  const scale = it => (naW && it.type === 'KPI' && kW) ? (kW + naW) / kW : 1;
  oi.forEach(it => {
    if (isNA(it)) { out.others.push({ name: it.name, w: it.w, input: 'NA', pts: 0, na: true }); return; }
    let pts = otherPoints(it, kpi ? kpi[it.name] : null, tpl.name); if (pts != null) pts = round1(pts * scale(it));
    out.others.push({ name: it.name, w: it.w, input: kpi ? kpi[it.name] : null, pts });
    if (pts == null) otherOk = false; else otherSum += pts;
  });
  if (!otherOk) out.missing.push('業績／KPI 未匯入');
  if (out.behavior != null && otherOk) {
    out.total = round1(out.behavior + otherSum + out.adj.net);
    out.grade = gradeOf(out.total);
    out.complete = true;
  }
  return out;
}

/* ---------------- 新人升正 ---------------- */
const PB_BANDS = [
  { tag: 'A', lo: 18, hi: 20, color: '#1E3A5F' },
  { tag: 'B', lo: 16, hi: 17, color: '#3F6E9E' },
  { tag: 'C', lo: 11, hi: 15, color: '#6B7A8F' },
  { tag: 'D', lo: 0, hi: 10, color: '#C62828' }
];
// 錄音轉成 16kHz（長錄音 11kHz）單聲道 WAV，讓 Gemini 一定讀得懂
async function audioToWav(blob) {
  const buf = await blob.arrayBuffer();
  const AC = window.AudioContext || window.webkitAudioContext;
  const ctx = new AC();
  const decoded = await new Promise((res, rej) => ctx.decodeAudioData(buf.slice(0), res, rej));
  ctx.close && ctx.close();
  const rate = decoded.duration > 600 ? 11025 : 16000;
  const len = Math.ceil(decoded.duration * rate);
  const off = new OfflineAudioContext(1, len, rate);
  const src = off.createBufferSource(); src.buffer = decoded; src.connect(off.destination); src.start();
  const rendered = await off.startRendering();
  const pcm = rendered.getChannelData(0);
  const out = new DataView(new ArrayBuffer(44 + pcm.length * 2));
  const w = (o, str) => { for (let i = 0; i < str.length; i++) out.setUint8(o + i, str.charCodeAt(i)); };
  w(0, 'RIFF'); out.setUint32(4, 36 + pcm.length * 2, true); w(8, 'WAVE'); w(12, 'fmt ');
  out.setUint32(16, 16, true); out.setUint16(20, 1, true); out.setUint16(22, 1, true); out.setUint32(24, rate, true);
  out.setUint32(28, rate * 2, true); out.setUint16(32, 2, true); out.setUint16(34, 16, true); w(36, 'data'); out.setUint32(40, pcm.length * 2, true);
  for (let i = 0; i < pcm.length; i++) { const v = Math.max(-1, Math.min(1, pcm[i])); out.setInt16(44 + i * 2, v < 0 ? v * 0x8000 : v * 0x7fff, true); }
  return { b64: b64.enc(out.buffer), seconds: decoded.duration };
}
function round05(n) { return Math.round(n * 2) / 2; }

/* ---------------- 小工具 ---------------- */
function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function $(sel, root = document) { return root.querySelector(sel); }
function toast(msg, type = '') {
  let t = $('#toast');
  if (!t) { t = document.createElement('div'); t.id = 'toast'; document.body.appendChild(t); }
  t.textContent = msg; t.className = 'show ' + type;
  clearTimeout(t._h); t._h = setTimeout(() => t.className = '', 3200);
}
function setBusy(btn, busy, text) {
  if (!btn) return;
  if (busy) { btn._t = btn.textContent; btn.textContent = text || '處理中…'; btn.disabled = true; }
  else { btn.textContent = btn._t || btn.textContent; btn.disabled = false; }
}

if (typeof module !== 'undefined') module.exports = { catOf, round05, tierFromPct, otherPoints, behaviorScore, adjOf, gradeOf, computeEmployee, createKeys, unlockPrivateKey, encryptFor, decryptWith, BANDS };
