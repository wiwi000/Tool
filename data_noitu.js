/**
 * data_noitu.js — WynDev Auto Noitu Logic Module
 * @wynd2k | t.me/wyndevtool
 *
 * Đặt file này cùng cấp với worker.js và dictionary_data.js trên Cloudflare Worker.
 * Import trong worker.js:
 *   import { suggestLocal, solveVtvAll } from './data_noitu.js';
 *
 * Module này export:
 *   - suggestLocal(lastSyl, usedWords, invalidWords, handicap?)  → suggestion object | null
 *   - solveVtvAll(scrambled)  → string[]  (danh sách đáp án VTV)
 *   - isValidSyl(syl)         → boolean
 */

import { FIRST_MAP, CONT_COUNT } from './dictionary_data.js';

// ─── VTV INDEX ────────────────────────────────────────────────────────────────
const vtvIndex = new Map();
let   dictLoaded = false;

const nfc = s => (s ? s.normalize('NFC') : s);

/**
 * Xây dựng index anagram cho chế độ Vua Tiếng Việt.
 * Mỗi từ hai âm tiết được đại diện bởi signature = các ký tự sắp xếp tăng dần.
 * Gọi một lần khi module load — tự động chạy bên dưới.
 */
export function buildVtvIndex() {
  for (const first of Object.keys(FIRST_MAP)) {
    for (const second of FIRST_MAP[first]) {
      const sig  = [...(nfc(first) + nfc(second))].sort().join('');
      const word = `${nfc(first)} ${nfc(second)}`;
      const arr  = vtvIndex.get(sig) ?? [];
      if (!arr.includes(word)) arr.push(word);
      vtvIndex.set(sig, arr);
    }
  }
  for (const [sig, arr] of vtvIndex) {
    arr.sort(
      (a, b) =>
        (CONT_COUNT[a.split(' ')[1] ?? ''] ?? 999) -
        (CONT_COUNT[b.split(' ')[1] ?? ''] ?? 999),
    );
    vtvIndex.set(sig, arr);
  }
  dictLoaded = true;
}
buildVtvIndex();

/** Trả về trạng thái từ điển đã load chưa — dùng cho /api/healthz. */
export function isDictLoaded() { return dictLoaded; }

// ─── BLOCKED SYLLABLES ────────────────────────────────────────────────────────
const BLOCKED = new Set([
  'ad','hoc','ion','ohm','volt','kali','oxy','axit','big','hip','linux','logic',
  'radio','video','money','credit','voice','totem','ping','pull','top','chat',
  'club','code','app','web','blog','shop','brand','fan','link','mail','file',
  'a','b','c','d','e','f','g','h','i','k','l','m','n','o','p','q','r','s','t','u','v','x','y',
]);

// ─── VALIDATION ───────────────────────────────────────────────────────────────
/**
 * Kiểm tra âm tiết hợp lệ theo âm vị học tiếng Việt.
 * Loại bỏ: ký tự Latin thuần, từ viết tắt, cụm phụ âm không Việt.
 */
export function isValidSyl(s) {
  if (!s) return false;
  const l = nfc(s.toLowerCase().trim());
  if (l.length < 2 || BLOCKED.has(l)) return false;
  if (/[jfwz]/.test(l)) return false;
  if (/^(bl|br|cl|cr|dr|fl|fr|gl|gr|pl|pr|sl|sm|sn|sp|st|sw|vl|vr|tl|dl)/.test(l)) return false;
  if (/[bdđklrsvx]$/.test(l)) return false;
  if (l.endsWith('h') && !/(ch|nh|ph|th|kh)$/.test(l)) return false;
  if (l.endsWith('g') && !l.endsWith('ng')) return false;
  if (/^[a-z]+$/.test(l) && l.length > 5) return false;
  return true;
}

// ─── SUGGEST LOCAL ────────────────────────────────────────────────────────────
/**
 * Đề xuất từ nối tiếp theo âm tiết cuối bằng từ điển nội tại.
 *
 * @param {string}   lastSyl     — Âm tiết cần nối
 * @param {string[]} usedWords   — Từ đã dùng trong ván
 * @param {string[]} invalidWords — Từ bị từ chối (blacklist vĩnh viễn)
 * @param {boolean}  handicap    — Chế độ handicap: random hơn để bảo vệ ELO
 * @returns {{ suggestion, partToType, reasoning, isTactical, totalAvailable, source } | null}
 */
export function suggestLocal(lastSyl, usedWords, invalidWords, handicap = false) {
  if (!dictLoaded) return null;
  const syl = nfc(lastSyl.trim().toLowerCase());
  if (!isValidSyl(syl)) return null;
  const seconds = FIRST_MAP[syl] ?? FIRST_MAP[nfc(syl)];
  if (!seconds?.length) return null;

  const usedSet    = new Set(usedWords.map(w => w.toLowerCase()));
  const invalidSet = new Set(invalidWords.map(w => w.toLowerCase()));
  const avail      = seconds
    .filter(s => isValidSyl(s))
    .map(s    => ({ word: `${syl} ${s}`, second: s }))
    .filter(({ word }) => !usedSet.has(word) && !invalidSet.has(word));
  if (!avail.length) return null;

  // ─── 2-PLY TRAP SEARCH (max-level) ───────────────────────────────────────
  // For every candidate `(syl → second)`, look one ply ahead: assume opponent
  // picks their *best* legal answer starting with `second` — that is, the one
  // whose own second-syllable has the HIGHEST continuation count (their safest
  // escape). The smaller that number is, the deeper our trap. The bot then
  // picks the candidate that minimises opponent's best-case position.
  //
  // Complexity: O(|avail| × |FIRST_MAP[second]|). Capped per branch to keep
  // worst-case under ~30k ops even on hub syllables.
  const OPP_BRANCH_CAP = 64;
  const enriched = avail.map(({ word, second }) => {
    const ownScore   = CONT_COUNT[second] ?? 500; // legacy heuristic
    const oppSeconds = FIRST_MAP[second];
    if (!oppSeconds || !oppSeconds.length) {
      // Opponent is dead → ultimate trap.
      return { word, second, ownScore, oppBest: -1, oppCount: 0, isKill: true };
    }
    const sample = oppSeconds.length > OPP_BRANCH_CAP
      ? oppSeconds.slice(0, OPP_BRANCH_CAP)
      : oppSeconds;
    let oppBest = -1;
    let oppCount = 0;
    for (const os of sample) {
      const oppWord = `${second} ${os}`;
      if (usedSet.has(oppWord) || invalidSet.has(oppWord)) continue;
      if (!isValidSyl(os)) continue;
      oppCount++;
      const oppNext = CONT_COUNT[os] ?? 500;
      if (oppNext > oppBest) oppBest = oppNext;
    }
    // No legal opponent reply at all → kill.
    if (oppCount === 0) return { word, second, ownScore, oppBest: -1, oppCount: 0, isKill: true };
    return { word, second, ownScore, oppBest, oppCount, isKill: false };
  });

  // Sort: kills first → smallest opponent best-case → smallest opp option count → own legacy score.
  enriched.sort((a, b) => {
    if (a.isKill !== b.isKill) return a.isKill ? -1 : 1;
    if (a.oppBest !== b.oppBest) return a.oppBest - b.oppBest;
    if (a.oppCount !== b.oppCount) return a.oppCount - b.oppCount;
    return a.ownScore - b.ownScore;
  });

  // Selection policy: in handicap mode soften choice to disguise the bot.
  const roll   = Math.random();
  const chosen = handicap
    ? (roll < 0.30
        ? enriched[0]
        : roll < 0.60
          ? enriched[Math.floor(Math.random() * Math.min(6, enriched.length))]
          : enriched[Math.floor(Math.random() * enriched.length)])
    : (roll < 0.80
        ? enriched[0]                                       // 80%: optimal trap
        : roll < 0.95
          ? enriched[Math.floor(Math.random() * Math.min(3, enriched.length))]
          : enriched[Math.floor(Math.random() * Math.min(8, enriched.length))]);

  const score = chosen.ownScore;
  const isKill = chosen.isKill;
  return {
    suggestion:     chosen.word,
    partToType:     chosen.second,
    reasoning:
      isKill
        ? `"${chosen.second}" không có từ tiếp theo — đối thủ thua!`
        : chosen.oppBest <= 3
          ? `"${chosen.second}" → đối thủ chỉ còn ${chosen.oppCount} đường, max ${chosen.oppBest} nhánh — bẫy chặt`
          : chosen.oppBest <= 20
            ? `"${chosen.second}" → đối thủ ${chosen.oppCount} đường, max ${chosen.oppBest} nhánh — khó`
            : `"${chosen.second}" → ${chosen.oppCount} đường, max ${chosen.oppBest} nhánh`,
    isTactical:     isKill || chosen.oppBest <= 10,
    totalAvailable: enriched.length,
    source:         'server',
  };
}

// ─── SOLVE VTV ────────────────────────────────────────────────────────────────
/**
 * Giải mã anagram Vua Tiếng Việt.
 * Input: chuỗi scramble dạng "âm1/âm2" (ví dụ: "trường/hội")
 * Output: mảng từ hợp lệ sắp xếp theo độ khó đối thủ (ưu tiên bẫy nhất)
 *
 * @param {string} scrambled — Scramble từ game VTV
 * @returns {string[]}
 */
export function solveVtvAll(scrambled) {
  if (!dictLoaded) return [];
  const parts = scrambled
    .split('/')
    .map(c => nfc(c.trim().toLowerCase()))
    .filter(Boolean);
  if (!parts.length) return [];

  const sig = [...parts].sort().join('');
  const m1  = vtvIndex.get(sig);
  if (m1?.length) return [...m1];

  // Fallback: thử signature từ toàn bộ chuỗi (một số game dùng format khác)
  const sig2 = [...scrambled.replace(/\//g, '').toLowerCase().normalize('NFC')]
    .sort()
    .join('');
  if (sig2 !== sig) {
    const m2 = vtvIndex.get(sig2);
    if (m2?.length) return [...m2];
  }
  return [];
}
