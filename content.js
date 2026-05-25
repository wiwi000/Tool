(function () {
  "use strict";

  let autoPlay         = false;
  let delayMs          = 1200;
  let isThinking       = false;
  let isSubmitting     = false;
  let pendingSubmitTimer    = null;
  let postSubmitGuardTimer  = null;
  let lastProcessedWord     = "";
  let lastSubmittedWord     = "";
  let thinkingForWord       = "";
  let observer         = null;
  let panelCollapsed   = false;
  let settingsOpen     = false;
  let isDragging       = false;
  let dragOffsetX      = 0;
  let dragOffsetY      = 0;
  let usedWords        = new Set();
  let invalidWords     = new Set();
  let infoOverlayVisible = false;
  let autoRetryTimer   = null;
  let connRetryTimer   = null;
  let observerDebounce = null;
  let activeGameMode   = 'solo-rank';

  let wasGameActive    = false;

  let vtvAutoPlay       = false;
  let vtvIsProcessing   = false;
  let vtvLastScramble   = "";
  let vtvProcessTimer   = null;
  let vtvPendingAnswers = [];
  let vtvRetryTimer     = null;
  let vtvRetryAttempt   = 0;

  let syllableStats    = {};
  let _saveStatsTimer  = null;

  let gamesInSession        = 0;
  let sessionCooldownUntil  = 0;
  let cooldownEvery         = randBetween(6, 9);
  let connErrorActive       = false;
  let connErrorSince        = 0;
  let cooldownCountdownTimer = null;
  let panelCountdownInterval = null;
  let panelBuilt             = false;

  let winStreak             = 0;
  let loseStreak            = 0;
  let sessionStartTime      = Date.now();

  const SESSION_TYPE_SPEED  = randBetween(80, 200);
  const SESSION_THINK_BIAS  = Math.random();

  let eloCeiling   = 0;
  let handicapMode = false;

  function resetGameState(reason) {
    isSubmitting      = false;
    isThinking        = false;
    lastProcessedWord = "";
    lastSubmittedWord = "";
    thinkingForWord   = "";
    cancelPendingSubmit();
    usedWords = new Set();
    updateUsedCount();
    if (reason) addLog("info", `[Hệ thống] ${reason}`);
  }

  function jitter(ms, pct = 0.35) {
    const delta = ms * pct;
    return Math.max(150, Math.round(ms + (Math.random() * 2 - 1) * delta));
  }

  function randBetween(minMs, maxMs) {
    return Math.round(minMs + Math.random() * (maxMs - minMs));
  }

  function lognormalDelay(meanMs, sigma = 0.40) {
    const u1 = Math.max(Math.random(), 1e-9);
    const u2 = Math.random();
    const z  = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
    const logMean = Math.log(Math.max(meanMs, 1)) - (sigma * sigma) / 2;
    return Math.max(150, Math.round(Math.exp(logMean + sigma * z)));
  }

  function getCircadianMultiplier() {
    let h = -1;
    try {
      const fmt = new Intl.DateTimeFormat("vi-VN", { timeZone: "Asia/Ho_Chi_Minh", hour: "numeric", hour12: false });
      const parsed = parseInt(fmt.format(new Date()), 10);
      if (!isNaN(parsed) && parsed >= 0 && parsed <= 23) h = parsed;
    } catch (_) {}
    if (h < 0) {
      try {
        const str = new Date().toLocaleString("en-US", { timeZone: "Asia/Ho_Chi_Minh", hour: "numeric", hour12: false });
        const parsed = parseInt(str, 10);
        if (!isNaN(parsed) && parsed >= 0 && parsed <= 23) h = parsed;
      } catch (_) {}
    }
    if (h < 0) h = ((new Date().getUTCHours() + 7) % 24 + 24) % 24;
    if (h >= 2  && h < 6)  return 3.5;
    if (h >= 6  && h < 8)  return 1.8;
    if (h >= 22 || h < 2)  return 1.4;
    return 1.0;
  }

  function buildPanel() {
    const root = document.createElement("div");
    root.id = "noitu-helper-root";

    root.innerHTML = `
      <div id="noitu-panel" class="locked">
        <div id="noitu-header">
          <div id="noitu-title">
            <div class="logo">W</div>
            <span>WynDev Auto</span>
            <div id="noitu-license-badge">LOCKED</div>
          </div>
          <div id="noitu-header-btns">
            <button class="noitu-btn-icon" id="noitu-info-btn" title="Thông tin trận">&#9432;</button>
            <button class="noitu-btn-icon" id="noitu-settings-btn" title="Cài đặt">&#9881;</button>
            <button class="noitu-btn-icon" id="noitu-collapse-btn" title="Thu gọn">&#8722;</button>
          </div>
        </div>

        <div id="noitu-key-gate">
          <div class="noitu-kg-header">
            <div class="noitu-kg-lock-icon">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#818cf8" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2"/>
                <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
              </svg>
            </div>
            <div class="noitu-kg-title-group">
              <div class="noitu-kg-title">Activation Required</div>
              <div class="noitu-kg-sub">Enter your WN- key to unlock all features</div>
            </div>
          </div>
          <div class="noitu-kg-row">
            <div class="noitu-kg-input-wrap">
              <input id="noitu-key-input" type="text" placeholder="WN-XXXXXXXX-XXXXXXXX" spellcheck="false" autocomplete="off" />
              <button id="noitu-paste-btn" title="Dán từ bộ nhớ tạm">
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>
                  <rect x="8" y="2" width="8" height="4" rx="1" ry="1"/>
                </svg>
              </button>
            </div>
            <button id="noitu-key-activate">Activate</button>
          </div>
          <div id="noitu-key-status"></div>
          <div class="noitu-kg-footer">
            <a id="noitu-get-key-link" href="#" target="_blank">&#128273; Get Key</a>
            &nbsp;&middot;&nbsp;
            <a href="https://t.me/wyndevtool" target="_blank">&#9992; Telegram</a>
          </div>
        </div>

        <div id="noitu-license-bar">
          <div class="noitu-lb-dot"></div>
          <span id="noitu-lb-text">Active</span>
        </div>

        <div id="noitu-settings-section">
          <div style="margin-top:4px">
            <div class="noitu-settings-label">ELO Ceiling (0 = off)</div>
            <div class="noitu-url-row">
              <input id="noitu-elo-ceiling-input" type="number" min="0" max="9999" step="50" value="0" placeholder="e.g. 1800" style="width:100%; padding:6px 8px; background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.12); border-radius:6px; color:#e0e7ff; font-size:11px;" />
              <button id="noitu-elo-save-btn">Save</button>
            </div>
            <div class="noitu-settings-hint">Khi ELO đạt ngưỡng, handicap mode bật — chọn từ ngẫu nhiên hơn để bảo vệ tài khoản.</div>
            <div id="noitu-elo-saved-msg"></div>
          </div>
        </div>

        <div id="noitu-body">
          <div id="noitu-dict-badge">WynDev Auto &middot; Từ điển máy chủ &#9729;</div>

          <div id="noitu-status-row">
            <div id="noitu-status-dot"></div>
            <div id="noitu-status-text">Waiting for game...</div>
          </div>

          <div id="noitu-cooldown-bar" style="display:none">
            <div class="noitu-cd-label">Anti-ban: <span id="noitu-cd-secs">0</span>s</div>
            <div class="noitu-cd-track"><div class="noitu-cd-fill" id="noitu-cd-fill"></div></div>
          </div>

          <div class="noitu-sep"></div>

          <div id="noitu-gamemode-section">
            <div class="noitu-gamemode-label">Chế độ chơi</div>
            <div class="noitu-gamemode-row">
              <button class="noitu-gamemode-btn active" id="noitu-gm-solo">
                <span class="noitu-gm-icon">&#9654;</span>
                <span class="noitu-gm-name">Solo Rank</span>
              </button>
              <button class="noitu-gamemode-btn" id="noitu-gm-vtv">
                <span class="noitu-gm-icon">&#127381;</span>
                <span class="noitu-gm-name">Vua T.Việt</span>
              </button>
            </div>
          </div>

          <div id="noitu-autoplay-row">
            <div class="noitu-autoplay-label-group">
              <span id="noitu-autoplay-label">Auto Play</span>
              <span class="noitu-autoplay-sub">Tự động chơi liên tục</span>
            </div>
            <button id="noitu-autoplay-toggle" title="Bật/tắt Auto Play"></button>
          </div>

          <div id="noitu-vtv-row" style="display:none">
            <div class="noitu-autoplay-label-group">
              <span id="noitu-vtv-label">Auto Solve</span>
              <span class="noitu-autoplay-sub">Tự động giải Vua T.Việt</span>
            </div>
            <button id="noitu-vtv-toggle" title="Bật/tắt Auto Solve VTV"></button>
          </div>

          <div id="noitu-delay-row">
            <span id="noitu-delay-label">Delay (ms)</span>
            <input id="noitu-delay-input" type="number" min="500" max="10000" step="100" value="1200" />
          </div>

          <div id="noitu-suggestion-card">
            <div id="noitu-suggestion-label">Suggested Word</div>
            <div id="noitu-suggestion-word"></div>
            <div id="noitu-suggestion-reasoning"></div>
          </div>

          <div class="noitu-sep"></div>

          <div id="noitu-used-row">
            <span id="noitu-used-label">Words used: <span id="noitu-used-count">0</span></span>
            <button id="noitu-reset-btn" title="Clear word history">&#8635;</button>
          </div>

          <div id="noitu-blacklist-row">
            <span id="noitu-blacklist-label">Blocked words: <span id="noitu-invalid-count">0</span></span>
          </div>

          <div id="noitu-learn-row">
            <span id="noitu-learn-label">Learned: <span id="noitu-learn-count">0</span> syllables</span>
            <button id="noitu-clear-learn-btn" title="Clear learning data">&#215;</button>
          </div>

        </div>
      </div>

      <div id="noitu-info-overlay">
        <div class="noitu-info-header-row">
          <span class="noitu-info-title">MATCH INFO</span>
          <button class="noitu-info-close" id="noitu-info-close-btn">&#215;</button>
        </div>
        <div class="noitu-info-vs-row">
          <div class="noitu-info-side">
            <div class="noitu-info-name" id="noitu-info-my-name">&#8212;</div>
            <div class="noitu-info-elo me" id="noitu-info-my-elo">&#8212;</div>
            <div class="noitu-info-diff" id="noitu-info-my-diff"></div>
          </div>
          <div class="noitu-info-badge">VS</div>
          <div class="noitu-info-side">
            <div class="noitu-info-name" id="noitu-info-opp-name">&#8212;</div>
            <div class="noitu-info-elo opp" id="noitu-info-opp-elo">&#8212;</div>
          </div>
        </div>
        <div class="noitu-info-footer">Blocked: <strong id="noitu-info-bl-count">0</strong> &middot; Game #<strong id="noitu-info-session">0</strong></div>
      </div>
    `;

    document.body.appendChild(root);
    attachEvents();
    loadSettings();
    loadInvalidWords();
    loadSyllableStats();
    startObserver();
    addLog("info", "WynDev Auto v3.9.1 — Đã tích hợp Fix kẹt vòng mới");
  }

  function addLog(level, message) {
    const container = document.getElementById("noitu-log-container");
    if (!container) return;
    const time = new Date().toTimeString().slice(0, 8);
    const entry = document.createElement("div");
    entry.className = `noitu-log-entry ${level}`;
    entry.innerHTML = `<span class="noitu-log-time">${time}</span>${escapeHtml(message)}`;
    container.appendChild(entry);
    container.scrollTop = container.scrollHeight;
    while (container.children.length > 120) container.removeChild(container.firstChild);
  }

  function escapeHtml(str) {
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function setStatus(dotState, text) {
    const dot    = document.getElementById("noitu-status-dot");
    const textEl = document.getElementById("noitu-status-text");
    if (dot) { dot.className = ""; if (dotState) dot.classList.add(dotState); }
    if (textEl) textEl.textContent = text;
  }

  function showSuggestion(data) {
    const card    = document.getElementById("noitu-suggestion-card");
    const wordEl  = document.getElementById("noitu-suggestion-word");
    const reasonEl = document.getElementById("noitu-suggestion-reasoning");
    if (!card || !wordEl || !reasonEl) return;
    const parts   = data.suggestion.split(" ");
    const first   = parts.slice(0, -1).join(" ");
    const last    = parts[parts.length - 1];
    const tBadge  = data.isTactical ? '<span class="tactical-badge">TACTICAL</span>' : "";
    const sBadge  = data.source === "local" ? '<span class="local-badge">LOCAL</span>' : "";
    wordEl.innerHTML = `${escapeHtml(first)} <span class="highlight">${escapeHtml(last)}</span>${tBadge}${sBadge}`;
    reasonEl.textContent = data.reasoning || "";
    card.classList.add("visible");
  }

  function hideSuggestion() {
    document.getElementById("noitu-suggestion-card")?.classList.remove("visible");
  }

  function addUsedWord(word) {
    const w = (word || "").trim().toLowerCase();
    if (w) { usedWords.add(w); updateUsedCount(); }
  }
  function updateUsedCount() {
    const el = document.getElementById("noitu-used-count");
    if (el) el.textContent = usedWords.size;
  }
  function resetUsedWords() {
    resetGameState("Đã xóa lịch sử từ (Thủ công)");
  }

  function loadInvalidWords() {
    chrome.storage.local.get({ invalidWords: [] }, (s) => {
      invalidWords = new Set(Array.isArray(s.invalidWords) ? s.invalidWords : []);
      updateInvalidCount();
      if (invalidWords.size > 0)
        addLog("warn", `Blacklist: ${invalidWords.size} words blocked`);
    });
  }

  function addInvalidWord(word) {
    const w = (word || "").trim().toLowerCase();
    if (!w || w.length < 3) return;
    if (!invalidWords.has(w)) {
      invalidWords.add(w);
      chrome.storage.local.set({ invalidWords: [...invalidWords] });
      updateInvalidCount();
      addLog("warn", `Blacklist +1: "${w}" (total: ${invalidWords.size})`);
    }
  }

  function updateInvalidCount() {
    const n = invalidWords.size;
    const el  = document.getElementById("noitu-invalid-count");
    const el2 = document.getElementById("noitu-info-bl-count");
    if (el)  el.textContent  = n;
    if (el2) el2.textContent = n;
  }

  function getSecondSyllable(twoSyllableWord) {
    const parts = (twoSyllableWord || "").trim().toLowerCase().split(/\s+/);
    return parts.length >= 2 ? parts[1] : null;
  }

  function loadSyllableStats() {
    chrome.storage.local.get({ syllableStats: {} }, (s) => {
      syllableStats = (s.syllableStats && typeof s.syllableStats === "object") ? s.syllableStats : {};
      updateLearnCount();
      const n = Object.keys(syllableStats).length;
      if (n > 0) addLog("info", `Learning: ${n} syllables loaded`);
    });
  }

  const MAX_SYLLABLE_ENTRIES   = 300;
  const SAVE_STATS_DEBOUNCE_MS = 30000;

  function _flushSyllableStats() {
    _saveStatsTimer = null;
    const keys = Object.keys(syllableStats);
    if (keys.length > MAX_SYLLABLE_ENTRIES) {
      const score = k => { const s = syllableStats[k]; return (s.wins || 0) * 3 - (s.rejections || 0) * 5 - (s.losses || 0); };
      keys.sort((a, b) => score(a) - score(b));
      const removeCount = keys.length - MAX_SYLLABLE_ENTRIES;
      keys.slice(0, removeCount).forEach(k => delete syllableStats[k]);
      addLog("warn", `Learning data pruned: ${removeCount} entries removed`);
    }
    chrome.storage.local.set({ syllableStats });
  }

  function saveSyllableStats() {
    if (_saveStatsTimer) clearTimeout(_saveStatsTimer);
    _saveStatsTimer = setTimeout(_flushSyllableStats, SAVE_STATS_DEBOUNCE_MS);
  }

  window.addEventListener("beforeunload", () => {
    if (_saveStatsTimer) { clearTimeout(_saveStatsTimer); _flushSyllableStats(); }
  });

  function recordSyllableOutcome(word, outcome) {
    const syllable = getSecondSyllable(word);
    if (!syllable) return;
    if (!syllableStats[syllable]) syllableStats[syllable] = { wins: 0, losses: 0, rejections: 0, oppPlays: 0 };
    syllableStats[syllable][outcome] = (syllableStats[syllable][outcome] || 0) + 1;
    saveSyllableStats();
    updateLearnCount();
    addLog("info", `Learned: "${syllable}" → ${outcome} (wins:${syllableStats[syllable].wins} rej:${syllableStats[syllable].rejections})`);
  }

  function recordOpponentSuccess(syllable) {
    if (!syllable) return;
    const s = syllable.toLowerCase();
    if (!syllableStats[s]) syllableStats[s] = { wins: 0, losses: 0, rejections: 0, oppPlays: 0 };
    syllableStats[s].oppPlays = (syllableStats[s].oppPlays || 0) + 1;
    saveSyllableStats();
    addLog("info", `oppPlays +1 for "${s}"`);
  }

  function updateLearnCount() {
    const n = Object.keys(syllableStats).length;
    const el = document.getElementById("noitu-learn-count");
    if (el) el.textContent = n;
  }

  function clearSyllableStats() {
    syllableStats = {};
    chrome.storage.local.set({ syllableStats: {} });
    updateLearnCount();
    addLog("info", "Learning data cleared");
  }

  function startCooldownBar(totalMs) {
    const bar    = document.getElementById("noitu-cooldown-bar");
    const secsEl = document.getElementById("noitu-cd-secs");
    const fillEl = document.getElementById("noitu-cd-fill");
    if (!bar || !secsEl || !fillEl) return;
    bar.style.display = "block";
    const start = Date.now();
    if (cooldownCountdownTimer) clearInterval(cooldownCountdownTimer);
    cooldownCountdownTimer = setInterval(() => {
      const elapsed   = Date.now() - start;
      const remaining = Math.max(0, totalMs - elapsed);
      const pct = (remaining / totalMs) * 100;
      secsEl.textContent = Math.ceil(remaining / 1000);
      fillEl.style.width = pct + "%";
      if (remaining <= 0) { clearInterval(cooldownCountdownTimer); cooldownCountdownTimer = null; bar.style.display = "none"; }
    }, 500);
  }

  function detectConnectionError() {
    const turnLock = document.querySelector(".turn-lock");
    if (turnLock && (turnLock.classList.contains("show") || turnLock.offsetParent !== null)) {
      const txt = (turnLock.textContent || "").toLowerCase();
      if (txt.includes("kết nối") || txt.includes("máy chủ") || txt.includes("lost connection")) return true;
    }
    const statusCard = document.getElementById("statusCard");
    if (statusCard && statusCard.classList.contains("show")) {
      const txt = (statusCard.textContent || "").toLowerCase();
      if (txt.includes("kết nối") || txt.includes("máy chủ")) return true;
    }
    const bodyHtml = document.body?.innerHTML || "";
    return bodyHtml.includes("kết nối được máy chủ") || bodyHtml.includes("Không thể kết nối") || bodyHtml.includes("Lost connection");
  }

  function handleConnectionError() {
    if (connErrorActive) return;
    connErrorActive = true;
    connErrorSince  = Date.now();
    cancelPendingSubmit();
    if (autoRetryTimer) { clearTimeout(autoRetryTimer); autoRetryTimer = null; }
    isSubmitting = false;
    isThinking   = false;
    const waitMs = randBetween(120000, 240000);
    addLog("error", `Server connection lost! Pausing ${Math.round(waitMs/1000)}s...`);
    setStatus("error", `Connection lost — waiting ${Math.round(waitMs/1000)}s`);
    startCooldownBar(waitMs);
    connRetryTimer = setTimeout(() => {
      connRetryTimer  = null;
      connErrorActive = false;
      addLog("info", "Retrying connection after cooldown...");
      setStatus(null, "Attempting reconnect...");
      const retryBtn = document.getElementById("goRetry");
      if (retryBtn && retryBtn.offsetHeight > 0) { resetGameState("Reconnect retry"); retryBtn.click(); addLog("info", "Clicked Play Again"); return; }
      const rankLink = document.querySelector('a[href*="solo"], a[href*="rank"], button[class*="rank"]');
      if (rankLink) { rankLink.click(); addLog("info", "Navigating to rank"); }
    }, waitMs);
  }

  function readPlayerInfoFromDOM() {
    const card = document.querySelector(".go-card");
    if (card) {
      const n = card.querySelector("#goMyName");
      const nameText = n?.textContent?.trim();
      if (nameText && nameText !== "tên của tôi" && nameText !== "—") {
        return { myName: nameText, myElo: card.querySelector("#goMyElo")?.textContent?.trim() || "", myDiff: card.querySelector("#goMyDiff")?.textContent?.trim() || "", oppName: card.querySelector("#goOppName")?.textContent?.trim() || "", oppElo: card.querySelector("#goOppElo")?.textContent?.trim() || "" };
      }
    }
    const gn = document.getElementById("goMyName");
    const nameText = gn?.textContent?.trim();
    if (nameText && nameText !== "tên của tôi" && nameText !== "—") {
      return { myName: nameText, myElo: document.getElementById("goMyElo")?.textContent?.trim() || "", myDiff: document.getElementById("goMyDiff")?.textContent?.trim() || "", oppName: document.getElementById("goOppName")?.textContent?.trim() || "", oppElo: document.getElementById("goOppElo")?.textContent?.trim() || "" };
    }
    return null;
  }

  function updateInfoOverlay(info) {
    if (!info) return;
    const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val || "—"; };
    set("noitu-info-my-name",  info.myName);
    set("noitu-info-my-elo",   info.myElo);
    set("noitu-info-opp-name", info.oppName);
    set("noitu-info-opp-elo",  info.oppElo);
    const diffEl = document.getElementById("noitu-info-my-diff");
    if (diffEl) {
      diffEl.textContent = info.myDiff || "";
      diffEl.className = "noitu-info-diff";
      if ((info.myDiff || "").startsWith("-")) diffEl.classList.add("down");
      else if ((info.myDiff || "").startsWith("+")) diffEl.classList.add("up");
    }
    updateInvalidCount();
  }

  function toggleInfoOverlay() {
    infoOverlayVisible = !infoOverlayVisible;
    const overlay = document.getElementById("noitu-info-overlay");
    const btn     = document.getElementById("noitu-info-btn");
    if (!overlay) return;
    if (infoOverlayVisible) {
      const info = readPlayerInfoFromDOM();
      if (info) updateInfoOverlay(info);
      overlay.classList.add("visible");
      if (btn) btn.classList.add("active");
    } else {
      overlay.classList.remove("visible");
      if (btn) btn.classList.remove("active");
    }
  }

  function checkGameOverCard() {
    const card = document.querySelector(".go-card");
    if (!card) return;
    const cs  = window.getComputedStyle(card);
    const vis = card.offsetHeight > 0 && card.offsetWidth > 0 && cs.display !== "none" && cs.visibility !== "hidden" && parseFloat(cs.opacity) > 0;
    if (vis && !card.dataset.noituHandled) { card.dataset.noituHandled = "1"; handleGameOver(card); }
    if (!vis && card.dataset.noituHandled) { delete card.dataset.noituHandled; }
  }

  function extractInvalidWordFromText(text) {
    if (!text) return "";
    const patterns = [
      /Từ cuối[:\s]+(.+?)\s*[·•\|]/i, /Từ cuối[:\s]+(.+?)$/im,
      /cuối[:\s]+(.+?)\s*[·•\|]/i,    /cuối[:\s]+(.+?)$/im,
      /không hợp lệ[:\s]+[""]?(.+?)[""]?\s*[·•\|]?$/im,
      /không tồn tại[:\s]+[""]?(.+?)[""]?\s*[·•\|]?$/im,
    ];
    for (const p of patterns) {
      const m = text.match(p);
      const candidate = m?.[1]?.trim();
      if (candidate && candidate.length >= 3 && candidate.length <= 40) return candidate.toLowerCase();
    }
    return "";
  }

  function handleGameOver(card) {
    const capturedSubmitted = lastSubmittedWord;
    const headerEl  = card.querySelector("#goHeader");
    const titleEl   = card.querySelector("#goTitle");
    const reasonEl  = card.querySelector("#goReason");
    const finalEl   = card.querySelector("#goFinalWord");
    const titleText  = (titleEl?.textContent  || "").trim().toUpperCase();
    const reasonText = (reasonEl?.textContent || "").trim();
    const finalText  = (finalEl?.textContent  || "").trim();
    const isLose = headerEl?.classList.contains("lose") || titleText.includes("THUA") || titleText.includes("THẤT");

    const info = readPlayerInfoFromDOM();
    if (info) {
      updateInfoOverlay(info);
      chrome.storage.local.set({ lastPlayerInfo: info });
      if (eloCeiling > 0) {
        const myEloNum = parseInt((info.myElo || "").replace(/[^\d]/g, ""), 10) || 0;
        if (myEloNum >= eloCeiling) { if (!handicapMode) { handicapMode = true; addLog("warn", `ELO Ceiling reached (${myEloNum}>=${eloCeiling}) — handicap mode ON`); } }
        else if (myEloNum > 0 && myEloNum < eloCeiling - 150) { if (handicapMode) { handicapMode = false; addLog("info", `ELO (${myEloNum}) dropped below ceiling — handicap mode OFF`); } }
      }
    }

    if (isLose) {
      addLog("error", `LOSE — ${reasonText}`);
      setStatus("error", `Lost — ${reasonText}`);
      winStreak  = 0; loseStreak++;
      const wordInvalid = reasonText.includes("không tồn tại") || reasonText.includes("không hợp lệ") || reasonText.includes("không chính xác") || finalText.includes("không chính xác") || finalText.includes("không tồn tại");
      if (wordInvalid) {
        let extracted = extractInvalidWordFromText(finalText);
        if (!extracted) extracted = extractInvalidWordFromText(reasonText);
        if (extracted) addInvalidWord(extracted);
        if (capturedSubmitted && capturedSubmitted.toLowerCase() !== extracted) addInvalidWord(capturedSubmitted);
        if (capturedSubmitted) recordSyllableOutcome(capturedSubmitted, "rejections");
      } else {
        if (capturedSubmitted) recordSyllableOutcome(capturedSubmitted, "losses");
      }
    } else {
      addLog("success", "WIN!");
      setStatus("active", "Victory!");
      winStreak++; loseStreak = 0;
      if (capturedSubmitted) recordSyllableOutcome(capturedSubmitted, "wins");
    }

    resetGameState("Đã dọn dẹp bộ nhớ ván cũ");

    if (autoPlay) {
      if (connErrorActive) return;
      const isConnErr = detectConnectionError();
      if (isConnErr) { handleConnectionError(); return; }
      gamesInSession++;
      const sessionEl = document.getElementById("noitu-info-session");
      if (sessionEl) sessionEl.textContent = gamesInSession;

      const needsScheduledCooldown = (gamesInSession % cooldownEvery === 0);
      const winStreakTrigger  = winStreak >= 5 && Math.random() < 0.40;
      const loseStreakPause   = loseStreak >= 3 && Math.random() < 0.60;
      const sessionMins       = (Date.now() - sessionStartTime) / 60000;
      const longSessionTrigger= sessionMins > 30 && Math.random() < 0.25;
      const circadianMult     = getCircadianMultiplier();

      if (needsScheduledCooldown || winStreakTrigger || longSessionTrigger) {
        cooldownEvery = randBetween(5, 10);
        const baseCool = needsScheduledCooldown ? randBetween(35000, 75000) : randBetween(45000, 120000);
        const sessionMult = sessionMins > 30 ? 1.4 : 1.0;
        const coolMs = Math.round(baseCool * sessionMult * circadianMult);
        sessionCooldownUntil = Date.now() + coolMs;
        const reason = winStreakTrigger ? `${winStreak} win streak` : longSessionTrigger ? `session ${Math.round(sessionMins)}min` : `game #${gamesInSession}`;
        winStreak = 0; loseStreak = 0;
        const circadianNote = circadianMult > 1.5 ? ` x${circadianMult} night` : "";
        addLog("warn", `Anti-ban: resting ${Math.round(coolMs/1000)}s (${reason}${circadianNote})`);
        startCooldownBar(coolMs);
        setStatus("thinking", `Anti-ban: resting ${Math.round(coolMs/1000)}s...`);
        if (autoRetryTimer) clearTimeout(autoRetryTimer);
        autoRetryTimer = setTimeout(() => { autoRetryTimer = null; clickRetry(); }, coolMs);
        return;
      }

      if (loseStreakPause) {
        const pauseMs = lognormalDelay(10000, 0.5);
        addLog("warn", `Anti-ban: short pause ${Math.round(pauseMs/1000)}s (${loseStreak} loss streak)`);
        setStatus("thinking", "Taking a short break...");
        if (autoRetryTimer) clearTimeout(autoRetryTimer);
        autoRetryTimer = setTimeout(() => { autoRetryTimer = null; clickRetry(); }, pauseMs);
        return;
      }

      const delay = lognormalDelay(randBetween(300, 700), 0.35);
      addLog("info", `Playing again in ${delay}ms...`);
      setStatus("thinking", "Preparing next game...");
      if (autoRetryTimer) clearTimeout(autoRetryTimer);
      autoRetryTimer = setTimeout(() => { autoRetryTimer = null; clickRetry(); }, delay);
    }
  }

  function clickRetry(attempt) {
    const MAX_ATTEMPTS   = 12;
    const RETRY_INTERVAL = 350;
    if (attempt === undefined) attempt = 0;
    const btn = document.getElementById("goRetry");
    if (btn && btn.offsetHeight > 0 && btn.offsetParent !== null) { btn.click(); addLog("info", "Click Play Again"); return; }
    const fallback = Array.from(document.querySelectorAll("button")).find(b => /ch\u01a1i l\u1ea1i|play again|retry/i.test(b.textContent) && b.offsetParent !== null && b.offsetHeight > 0);
    if (fallback) { fallback.click(); addLog("info", "Click Play Again (fallback)"); return; }
    if (attempt < MAX_ATTEMPTS) {
      if (attempt === 0) addLog("warn", "#goRetry not visible yet — will retry...");
      autoRetryTimer = setTimeout(() => { autoRetryTimer = null; clickRetry(attempt + 1); }, RETRY_INTERVAL);
    } else {
      addLog("error", "Play Again button not found after " + MAX_ATTEMPTS + " attempts — auto-play paused");
      setStatus(null, "Auto-play paused — retry button not found");
    }
  }

  function loadSettings() {
    chrome.storage.sync.get(
      { autoPlay: false, delayMs: 1200, panelCollapsed: false, eloCeiling: 0, activeGameMode: 'solo-rank', vtvAutoPlay: false },
      (s) => {
        autoPlay       = s.autoPlay;
        delayMs        = s.delayMs;
        panelCollapsed = s.panelCollapsed;
        eloCeiling     = typeof s.eloCeiling === "number" ? s.eloCeiling : 0;
        activeGameMode = s.activeGameMode || 'solo-rank';
        vtvAutoPlay    = !!s.vtvAutoPlay;

        updateToggleUI();
        updateVtvToggleUI();
        updateCollapseUI();
        updateGameModeUI();

        const delayInput = document.getElementById("noitu-delay-input");
        if (delayInput) delayInput.value = delayMs;
        const eloInput = document.getElementById("noitu-elo-ceiling-input");
        if (eloInput) eloInput.value = eloCeiling;

        chrome.storage.local.get({ lastPlayerInfo: null }, (ls) => {
          if (ls.lastPlayerInfo) updateInfoOverlay(ls.lastPlayerInfo);
        });
      }
    );
  }

  function saveSettings() {
    chrome.storage.sync.set({ autoPlay, delayMs, panelCollapsed, eloCeiling, activeGameMode, vtvAutoPlay });
  }

  function updateToggleUI() {
    document.getElementById("noitu-autoplay-toggle")?.classList.toggle("on", autoPlay);
  }

  function updateVtvToggleUI() {
    document.getElementById("noitu-vtv-toggle")?.classList.toggle("on", vtvAutoPlay);
  }

  const SOLO_ONLY_IDS = ["noitu-delay-row", "noitu-suggestion-card", "noitu-used-row", "noitu-blacklist-row", "noitu-learn-row"];

  function updateGameModeUI() {
    const soloBtn     = document.getElementById("noitu-gm-solo");
    const vtvBtn      = document.getElementById("noitu-gm-vtv");
    const autoplayRow = document.getElementById("noitu-autoplay-row");
    const vtvRow      = document.getElementById("noitu-vtv-row");
    [soloBtn, vtvBtn].forEach(b => b?.classList.remove("active"));
    if (autoplayRow) autoplayRow.style.display = "none";
    if (vtvRow)      vtvRow.style.display      = "none";
    SOLO_ONLY_IDS.forEach(id => { const el = document.getElementById(id); if (el) el.style.display = "none"; });

    if (activeGameMode === 'solo-rank') {
      soloBtn?.classList.add("active");
      if (autoplayRow) autoplayRow.style.display = "";
      SOLO_ONLY_IDS.forEach(id => { const el = document.getElementById(id); if (el) el.style.display = ""; });
    } else if (activeGameMode === 'vtv') {
      vtvBtn?.classList.add("active");
      if (vtvRow) vtvRow.style.display = "";
      if (autoPlay) { autoPlay = false; updateToggleUI(); saveSettings(); }
    }
  }

  function updateCollapseUI() {
    const panel = document.getElementById("noitu-panel");
    const btn   = document.getElementById("noitu-collapse-btn");
    if (!panel || !btn) return;
    panel.classList.toggle("collapsed", panelCollapsed);
    btn.textContent = panelCollapsed ? "+" : "\u2212";
    btn.title = panelCollapsed ? "Expand" : "Collapse";
  }

  function openSettings() {
    settingsOpen = true;
    document.getElementById("noitu-settings-section")?.classList.add("visible");
    document.getElementById("noitu-settings-btn")?.classList.add("active");
  }

  function closeSettings() {
    settingsOpen = false;
    document.getElementById("noitu-settings-section")?.classList.remove("visible");
    document.getElementById("noitu-settings-btn")?.classList.remove("active");
  }

  function toggleAutoPlay() {
    if (activeGameMode !== 'solo-rank') {
      addLog("warn", "Auto Play chỉ hoạt động ở chế độ Solo Rank");
      return;
    }
    autoPlay = !autoPlay;
    updateToggleUI();
    saveSettings();
    addLog("info", autoPlay ? "Auto Play enabled (Solo Rank)" : "Auto Play disabled");
    if (!autoPlay) {
      if (autoRetryTimer) { clearTimeout(autoRetryTimer); autoRetryTimer = null; }
      if (connRetryTimer) { clearTimeout(connRetryTimer); connRetryTimer = null; }
      connErrorActive = false;
    }
    if (autoPlay) {
      chrome.runtime.sendMessage({ type: 'CHECK_LICENSE' }, () => {
        if (!autoPlay) return;
        const cur = getCurrentWord();
        if (cur && cur !== lastProcessedWord) processWord(cur);
      });
    }
  }

  function toggleVtvAutoPlay() {
    if (activeGameMode !== 'vtv') {
      addLog("warn", "Auto Solve chỉ hoạt động ở chế độ Vua Tiếng Việt");
      return;
    }
    vtvAutoPlay = !vtvAutoPlay;
    updateVtvToggleUI();
    saveSettings();
    addLog("info", vtvAutoPlay ? "VTV Auto Solve: BẬT" : "VTV Auto Solve: TẮT");
    if (vtvAutoPlay) {
      chrome.runtime.sendMessage({ type: 'CHECK_LICENSE' }, () => {
        if (!vtvAutoPlay) return;
        const scramble = getVtvScramble();
        if (scramble && scramble !== vtvLastScramble && !vtvIsProcessing) processVtvRound(scramble);
      });
    } else {
      if (vtvProcessTimer)  { clearTimeout(vtvProcessTimer);  vtvProcessTimer  = null; }
      if (vtvRetryTimer)    { clearTimeout(vtvRetryTimer);    vtvRetryTimer    = null; }
      vtvIsProcessing   = false;
      vtvPendingAnswers = [];
    }
  }

  function attachEvents() {
    document.getElementById("noitu-collapse-btn")?.addEventListener("click", () => {
      panelCollapsed = !panelCollapsed; updateCollapseUI(); saveSettings();
    });

    document.getElementById("noitu-settings-btn")?.addEventListener("click", () => {
      if (settingsOpen) closeSettings(); else openSettings();
    });

    document.getElementById("noitu-autoplay-toggle")?.addEventListener("click", toggleAutoPlay);
    document.getElementById("noitu-vtv-toggle")?.addEventListener("click", toggleVtvAutoPlay);

    document.getElementById("noitu-gm-solo")?.addEventListener("click", () => {
      if (activeGameMode === 'solo-rank') return;
      activeGameMode = 'solo-rank'; saveSettings(); updateGameModeUI();
      addLog("info", "Chế độ: Solo Rank");
    });
    document.getElementById("noitu-gm-vtv")?.addEventListener("click", () => {
      if (activeGameMode === 'vtv') return;
      activeGameMode = 'vtv'; saveSettings(); updateGameModeUI(); updateVtvToggleUI();
      addLog("info", "Chế độ: Vua Tiếng Việt — Auto Solve");
    });

    document.getElementById("noitu-delay-input")?.addEventListener("change", (e) => {
      const val = parseInt(e.target.value, 10);
      if (!isNaN(val) && val >= 300) { delayMs = val; saveSettings(); addLog("info", `Base delay: ${delayMs}ms`); }
    });

    document.getElementById("noitu-reset-btn")?.addEventListener("click", resetUsedWords);
    document.getElementById("noitu-clear-learn-btn")?.addEventListener("click", clearSyllableStats);
    document.getElementById("noitu-info-btn")?.addEventListener("click", toggleInfoOverlay);
    document.getElementById("noitu-info-close-btn")?.addEventListener("click", () => { if (infoOverlayVisible) toggleInfoOverlay(); });

    document.getElementById("noitu-elo-save-btn")?.addEventListener("click", () => {
      const input = document.getElementById("noitu-elo-ceiling-input");
      const msgEl = document.getElementById("noitu-elo-saved-msg");
      if (!input) return;
      const val = parseInt(input.value, 10);
      if (isNaN(val) || val < 0) { if (msgEl) { msgEl.textContent = "Invalid value"; msgEl.style.color = "#f87171"; } return; }
      eloCeiling = val;
      if (eloCeiling === 0) handicapMode = false;
      saveSettings();
      if (msgEl) { msgEl.textContent = val === 0 ? "ELO ceiling: disabled" : `Saved: ${val}`; msgEl.style.color = "#10b981"; setTimeout(() => { msgEl.textContent = ""; }, 2500); }
      addLog("info", val === 0 ? "ELO ceiling: disabled" : `ELO ceiling: ${val} — handicap when reached`);
    });
    document.getElementById("noitu-elo-ceiling-input")?.addEventListener("keydown", (e) => { if (e.key === "Enter") document.getElementById("noitu-elo-save-btn")?.click(); });

    const header = document.getElementById("noitu-header");
    const root   = document.getElementById("noitu-helper-root");
    if (header && root) {
      header.addEventListener("mousedown", (e) => {
        if (e.target.closest(".noitu-btn-icon")) return;
        isDragging  = true;
        const rect  = root.getBoundingClientRect();
        dragOffsetX = e.clientX - rect.left;
        dragOffsetY = e.clientY - rect.top;
        document.body.style.cursor = "grabbing";
      });
      header.addEventListener("touchstart", (e) => {
        if (e.target.closest(".noitu-btn-icon")) return;
        const touch = e.touches[0];
        isDragging  = true;
        const rect  = root.getBoundingClientRect();
        dragOffsetX = touch.clientX - rect.left;
        dragOffsetY = touch.clientY - rect.top;
        e.preventDefault();
      }, { passive: false });
    }
    document.addEventListener("mousemove", (e) => {
      if (!isDragging) return;
      const r = document.getElementById("noitu-helper-root");
      if (!r) return;
      r.style.right = "auto";
      r.style.left  = Math.max(0, Math.min(window.innerWidth  - 300, e.clientX - dragOffsetX)) + "px";
      r.style.top   = Math.max(0, Math.min(window.innerHeight - 60,  e.clientY - dragOffsetY)) + "px";
    });
    document.addEventListener("touchmove", (e) => {
      if (!isDragging) return;
      e.preventDefault();
      const r = document.getElementById("noitu-helper-root");
      if (!r) return;
      const touch = e.touches[0];
      r.style.right = "auto";
      r.style.left  = Math.max(0, Math.min(window.innerWidth  - 300, touch.clientX - dragOffsetX)) + "px";
      r.style.top   = Math.max(0, Math.min(window.innerHeight - 60,  touch.clientY - dragOffsetY)) + "px";
    }, { passive: false });
    document.addEventListener("mouseup", () => { isDragging = false; document.body.style.cursor = ""; });
    document.addEventListener("touchend", () => { isDragging = false; });

    function clampPanel() {
      const r = document.getElementById("noitu-helper-root");
      if (!r) return;
      const rect = r.getBoundingClientRect();
      let left = rect.left, top = rect.top;
      if (left + rect.width  > window.innerWidth)  left = Math.max(0, window.innerWidth  - rect.width);
      if (top  + 60          > window.innerHeight) top  = Math.max(0, window.innerHeight - 60);
      if (left < 0) left = 0;
      if (top  < 0) top  = 0;
      r.style.right = "auto"; r.style.left = left + "px"; r.style.top = top + "px";
    }
    window.addEventListener("resize", clampPanel);

    const getKeyLink = document.getElementById("noitu-get-key-link");
    if (getKeyLink) {
      getKeyLink.href = 'https://wyndev-key-server.nhwi1003.workers.dev/';
    }
    document.getElementById("noitu-key-activate")?.addEventListener("click", doKeyActivate);
    document.getElementById("noitu-key-input")?.addEventListener("keydown", (e) => { if (e.key === "Enter") doKeyActivate(); });
    document.getElementById("noitu-paste-btn")?.addEventListener("click", async () => {
      const input = document.getElementById("noitu-key-input");
      if (!input) return;
      try {
        const text = await navigator.clipboard.readText();
        if (text) { input.value = text.trim().toUpperCase().slice(0, 22); input.focus(); }
      } catch (_) { input.focus(); }
    });
  }

  function doKeyActivate() {
    const input    = document.getElementById("noitu-key-input");
    const btn      = document.getElementById("noitu-key-activate");
    const statusEl = document.getElementById("noitu-key-status");
    if (!input || !btn || !statusEl) return;
    const key = input.value.trim().toUpperCase();
    if (!key) { statusEl.textContent = "Please enter a key"; statusEl.className = "error"; return; }
    btn.disabled     = true;
    btn.textContent  = "Checking...";
    statusEl.textContent = "Verifying key...";
    statusEl.className   = "loading";
    chrome.runtime.sendMessage({ type: "VALIDATE_KEY", key }, (res) => {
      btn.disabled    = false;
      btn.textContent = "Activate";
      if (chrome.runtime.lastError || !res) { statusEl.textContent = "Connection error — try again"; statusEl.className = "error"; return; }
      if (res.valid) {
        statusEl.textContent = "Key activated!";
        statusEl.className   = "success";
        chrome.storage.local.set({ licenseKey: key, licenseExpiry: res.expiresAt, _licenseKey: key, _licenseExpiry: res.expiresAt });
      } else {
        statusEl.textContent = res.error || "Invalid or expired key";
        statusEl.className   = "error";
        input.select();
      }
    });
  }

  function stopPanelCountdown() {
    if (panelCountdownInterval) { clearInterval(panelCountdownInterval); panelCountdownInterval = null; }
  }

  function startPanelCountdown(expiresAt) {
    stopPanelCountdown();
    function tick() {
      const remaining = expiresAt - Date.now();
      const lbText = document.getElementById("noitu-lb-text");
      if (!lbText) { stopPanelCountdown(); return; }
      if (remaining <= 0) { chrome.storage.local.set({ licenseKey: "", licenseExpiry: 0, _licenseKey: "", _licenseExpiry: 0 }); stopPanelCountdown(); return; }
      const h  = Math.floor(remaining / 3600000);
      const m  = Math.floor((remaining % 3600000) / 60000);
      const s  = Math.floor((remaining % 60000) / 1000);
      const pad = n => String(n).padStart(2, "0");
      lbText.textContent = h > 0 ? `Active \u00b7 expires in ${h}h ${pad(m)}m ${pad(s)}s` : `Active \u00b7 expires in ${pad(m)}m ${pad(s)}s`;
      const expiring = remaining < 3600000;
      lbText.classList.toggle("expiring", expiring);
      const dot = lbText.previousElementSibling;
      if (dot) dot.classList.toggle("expiring", expiring);
    }
    tick();
    panelCountdownInterval = setInterval(tick, 1000);
  }

  function applyLicenseState(valid, expiresAt) {
    const panel = document.getElementById("noitu-panel");
    const badge = document.getElementById("noitu-license-badge");
    if (!panel) return;
    if (valid && expiresAt > Date.now()) {
      panel.classList.remove("locked");
      if (badge) badge.textContent = "ACTIVE";
      startPanelCountdown(expiresAt);
      const statusEl = document.getElementById("noitu-key-status");
      if (statusEl) { statusEl.textContent = ""; statusEl.className = ""; }
    } else {
      panel.classList.add("locked");
      if (badge) badge.textContent = "LOCKED";
      stopPanelCountdown();
      const lbText = document.getElementById("noitu-lb-text");
      if (lbText) { lbText.textContent = "Active"; lbText.classList.remove("expiring"); }
      const dot = lbText?.previousElementSibling;
      if (dot) dot.classList.remove("expiring");
    }
  }

  function getCurrentWord() {
    const el = document.getElementById("wordText");
    return el ? el.textContent.trim() : null;
  }

  function getLastSyllableFromHead() {
    const el = document.getElementById("head");
    if (el) {
      const text = el.textContent.trim();
      if (text) { const parts = text.split(/\s+/); return parts[parts.length - 1] || text; }
    }
    const wordEl = document.getElementById("wordText");
    if (wordEl) { const wt = wordEl.textContent.trim(); if (wt) { const parts = wt.split(/\s+/); return parts[parts.length - 1] || null; } }
    return null;
  }

  function getInput() {
    const wrap = document.querySelector(".jig-input-wrap");
    if (wrap) { const el = wrap.querySelector("input, textarea, [contenteditable='true']"); if (el) return el; }
    const answerWrap = document.getElementById("answerWrap");
    if (answerWrap) { const el = answerWrap.querySelector("input[type='text'], input:not([type]), textarea"); if (el) return el; }
    const inputs = document.querySelectorAll("input[type='text'], input:not([type])");
    for (const inp of inputs) { if (inp.offsetParent !== null && !inp.readOnly && !inp.disabled) return inp; }
    return null;
  }

  function getSubmitBtn() {
    const btn = document.getElementById("submitBtn");
    if (btn && btn.offsetParent !== null) return btn;
    const buttons = document.querySelectorAll("button");
    for (const b of buttons) { if (/gửi|submit|send/i.test(b.textContent) && b.offsetParent !== null) return b; }
    const answerWrap = document.getElementById("answerWrap");
    if (answerWrap) { const fallback = answerWrap.querySelector("button"); if (fallback) return fallback; }
    return null;
  }

  function isGameActive() {
    const wordCard = document.getElementById("wordCard");
    const answerWrap = document.getElementById("answerWrap");
    if (wordCard && answerWrap) {
       if (wordCard.offsetParent !== null) return true;
    }
    const inp = getInput(); const btn = document.getElementById("submitBtn");
    return !!(inp && btn && inp.offsetParent !== null);
  }

  function isMyTurn() {
    const turnLock = document.querySelector(".turn-lock");
    if (turnLock) {
      if (turnLock.classList.contains("show")) return false;
      if (turnLock.offsetParent !== null) {
        const s = window.getComputedStyle(turnLock);
        const op = parseFloat(s.opacity || "0");
        if (s.display !== "none" && op > 0.05) return false;
      }
    }
    const btn = document.getElementById("submitBtn");
    if (!btn) return false;
    if (btn.disabled) return false;
    if (btn.offsetParent === null) return false;
    if (window.getComputedStyle(btn).pointerEvents === "none") return false;
    if (/\b(disabled|locked)\b/.test(btn.className || "")) return false;
    const answerWrap = document.getElementById("answerWrap");
    if (answerWrap) {
      const cls = answerWrap.className || "";
      if (/\b(opp|opponent|disabled|locked|waiting|hide|inactive)\b/i.test(cls)) return false;
      const s = window.getComputedStyle(answerWrap);
      if (s.pointerEvents === "none") return false;
      if (parseFloat(s.opacity || "1") < 0.5) return false;
    }
    const input = getInput();
    if (!input) return false;
    const inputWrap = input.closest(".jig-input-wrap");
    if (inputWrap && /\b(disabled|locked|opp)\b/i.test(inputWrap.className || "")) return false;
    return true;
  }

  function setInputValue(input, value) {
    input.focus();
    input.dispatchEvent(new FocusEvent("focus", { bubbles: true }));
    const ns = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")?.set;
    if (ns) ns.call(input, value); else input.value = value;
    input.dispatchEvent(new Event("input",   { bubbles: true }));
    input.dispatchEvent(new Event("change",  { bubbles: true }));
    input.dispatchEvent(new InputEvent("input", { bubbles: true, data: value, inputType: "insertText" }));
  }

  function cancelPendingSubmit() {
    if (pendingSubmitTimer !== null)    { clearTimeout(pendingSubmitTimer);    pendingSubmitTimer    = null; }
    if (postSubmitGuardTimer !== null)  { clearTimeout(postSubmitGuardTimer);  postSubmitGuardTimer  = null; }
  }

  function releaseSubmitLock() {
    isSubmitting = false;
    pendingSubmitTimer   = null;
    postSubmitGuardTimer = null;
  }

  function getVtvScramble() {
    const el = document.getElementById("currentWord");
    if (!el) return null;
    const txt = el.textContent.trim();
    if (!txt || !txt.includes('/')) return null;
    return txt;
  }

  function isVtvGameActive() {
    const wordCard = document.querySelector(".word-card");
    const input    = document.getElementById("text");
    return !!(wordCard && input && input.offsetParent !== null && !input.disabled && !input.readOnly);
  }

  function _vtvSubmitAnswer(answer, scramble) {
    if (!vtvAutoPlay) return;
    const inp = document.getElementById("text");
    if (!inp || !isVtvGameActive()) { addLog("warn", "[VTV] Ô nhập không còn khả dụng"); return; }
    if (vtvRetryTimer) { clearTimeout(vtvRetryTimer); vtvRetryTimer = null; }
    setInputValue(inp, answer);
    stealthType(inp, answer, () => {
      const inp2 = document.getElementById("text");
      if (!inp2) return;
      if (inp2.value !== answer) setInputValue(inp2, answer);
      ["keydown", "keypress", "keyup"].forEach(evtType =>
        inp2.dispatchEvent(new KeyboardEvent(evtType, {
          key: "Enter", code: "Enter", keyCode: 13, which: 13,
          bubbles: true, cancelable: true,
        }))
      );
      addLog("info", `[VTV] Gửi đáp án "${answer}" cho "${scramble}"`);

      const WATCH_MS  = 400;
      const WATCH_MAX = 8;
      let watchAttempt = 0;
      const prevScramble = scramble;

      function vtvWatchdog() {
        watchAttempt++;
        const curScramble = getVtvScramble();
        if (curScramble && curScramble !== prevScramble) {
          addLog("success", `[VTV] ✓ Đáp án "${answer}" được chấp nhận`);
          vtvIsProcessing   = false;
          vtvPendingAnswers = [];
          vtvRetryAttempt   = 0;
          return;
        }
        if (!isVtvGameActive()) { vtvIsProcessing = false; return; }
        if (watchAttempt < WATCH_MAX) {
          vtvRetryTimer = setTimeout(vtvWatchdog, WATCH_MS);
          return;
        }
        if (vtvPendingAnswers.length > 0 && vtvRetryAttempt < 3) {
          const nextAnswer = vtvPendingAnswers.shift();
          vtvRetryAttempt++;
          addLog("warn", `[VTV] Retry #${vtvRetryAttempt} với đáp án "${nextAnswer}"`);
          _vtvSubmitAnswer(nextAnswer, scramble);
        } else {
          addLog("warn", `[VTV] Hết đáp án thử — reset`);
          vtvIsProcessing   = false;
          vtvPendingAnswers = [];
          vtvRetryAttempt   = 0;
        }
      }
      vtvRetryTimer = setTimeout(vtvWatchdog, WATCH_MS);
    });
  }

  function processVtvRound(scramble) {
    if (vtvIsProcessing) return;
    vtvIsProcessing = true;
    vtvLastScramble = scramble;
    addLog("info", `[VTV] Giải: "${scramble}"`);
    setStatus("thinking", `[VTV] Đang giải "${scramble}"...`);

    chrome.runtime.sendMessage({ type: "SOLVE_VTV_ANAGRAM", scrambled: scramble }, (res) => {
      vtvIsProcessing = false;
      if (chrome.runtime.lastError) {
        addLog("error", `[VTV] Runtime error: ${chrome.runtime.lastError.message}`);
        setStatus("error", "[VTV] Extension error");
        return;
      }
      const answers = res?.answers;
      if (!answers || answers.length === 0) {
        const msg = res?.error || "Không có đáp án trong từ điển";
        addLog("warn", `[VTV] "${scramble}" → ${msg}`);
        setStatus("error", `[VTV] ${msg}`);
        return;
      }
      const firstAnswer = answers[0];
      vtvPendingAnswers = answers.slice(1);
      const label = answers.length > 1 ? ` (${answers.length} ứng viên)` : '';
      addLog("success", `[VTV] "${scramble}" → "${firstAnswer}"${label}`);
      setStatus("active", `[VTV] Đáp án: ${firstAnswer}${label}`);
      if (!vtvAutoPlay || !isVtvGameActive()) return;
      const delay = lognormalDelay(jitter(400, 0.25), 0.22);
      vtvProcessTimer = setTimeout(() => {
        vtvProcessTimer = null;
        if (!vtvAutoPlay) return;
        vtvRetryAttempt = 1;
        _vtvSubmitAnswer(firstAnswer, scramble);
      }, delay);
    });
  }

  function processWord(currentWord, manual = false) {
    if (isThinking || isSubmitting) { if (!manual) return; addLog("warn", "Still processing — skipped"); return; }
    if (!manual && Date.now() < sessionCooldownUntil) return;
    if (currentWord === lastSubmittedWord) return;
    if (!manual && activeGameMode !== 'solo-rank') return;
    if (!isGameActive()) { setStatus(null, "Not in a rank game"); if (manual) addLog("warn", "Rank game UI not detected"); return; }
    if (!manual && !isMyTurn()) { addLog("info", `[TurnGuard] Không phải lượt ta — bỏ qua "${currentWord}"`); setStatus(null, "Đợi lượt..."); return; }

    if (lastSubmittedWord && lastSubmittedWord !== currentWord) {
      const prevSecondSyllable = getSecondSyllable(lastSubmittedWord);
      if (prevSecondSyllable) recordOpponentSuccess(prevSecondSyllable);
    }

    const lastSyllable = getLastSyllableFromHead();
    if (!lastSyllable) { addLog("error", "Could not read #head element"); setStatus("error", "Could not read syllable to connect"); return; }

    const syllableClean   = lastSyllable.replace(/\s+/g, "").toLowerCase();
    const syllableDisplay = lastSyllable.trim();

    addLog("info", `"${currentWord}" → need to connect: "${syllableDisplay}"`);
    setStatus("thinking", `Finding word for "${syllableDisplay}"...`);
    thinkingForWord = currentWord;
    isThinking = true;

    document.getElementById("noitu-panel")?.classList.add("is-thinking");
    document.getElementById("noitu-panel")?.classList.remove("is-submitting");
    hideSuggestion();
    addUsedWord(currentWord);

    const _swTimeout = setTimeout(() => {
      if (isThinking && thinkingForWord === currentWord) {
        addLog("error", "[SWTimeout] Service worker không phản hồi sau 13s — reset state.");
        isThinking      = false;
        thinkingForWord = "";
        setStatus("error", "Extension timeout — thử lại");
        document.getElementById("noitu-panel")?.classList.remove("is-thinking");
      }
    }, 13000);

    chrome.runtime.sendMessage(
      { type: "SUGGEST_WORD", currentWord, lastSyllable: syllableClean, usedWords: [...usedWords], invalidWords: [...invalidWords], handicapMode },
      (response) => {
        clearTimeout(_swTimeout);
        thinkingForWord = "";
        isThinking = false;

        const wordAtCallback = getCurrentWord();
        if (wordAtCallback && wordAtCallback !== currentWord) {
          addLog("warn", `[StaleResponse] Bỏ qua response cho "${currentWord}" — game đã sang từ "${wordAtCallback}"`);
          setStatus(null, "Đợi lượt...");
          return;
        }

        if (chrome.runtime.lastError) {
          const err = chrome.runtime.lastError.message || "Extension connection error";
          addLog("error", `Runtime: ${err}`);
          setStatus("error", "Extension error");
          return;
        }

        if (response?.error) {
          addLog("error", response.error);
          setStatus("error", "Error — check key or server");
          return;
        }

        if (!response?.suggestion) {
          addLog("error", "No suggestion received");
          setStatus("error", "No suggestion available");
          return;
        }

        const tag = response.source === "local" ? " [local]" : " [server]";
        addLog("success", `Suggestion: "${response.suggestion}" → type: "${response.partToType}"${tag}`);
        showSuggestion(response);
        setStatus("active", `Suggested: ${response.suggestion}`);
        lastProcessedWord = currentWord;

        if (autoPlay || manual) {
          isSubmitting = true;
          document.getElementById("noitu-panel")?.classList.remove("is-thinking");
          document.getElementById("noitu-panel")?.classList.add("is-submitting");
          cancelPendingSubmit();

          let difficultyFactor = 1.0;
          if (response.isTactical) {
            const contMatch = response.reasoning && response.reasoning.match(/has (\d+) continuation/);
            const contCount = contMatch ? parseInt(contMatch[1], 10) : 0;
            if (contCount === 0) difficultyFactor = 1.50;
            else if (contCount <= 3) difficultyFactor = 1.25;
            else difficultyFactor = 1.12;
          }
          const baseDelay = manual ? 350 : Math.round(delayMs * (handicapMode ? 1.3 : 1.0) * difficultyFactor);
          const sigma     = manual ? 0.20 : (handicapMode ? 0.55 : 0.40);
          const actualDelay = lognormalDelay(baseDelay, sigma);
          const pPart    = response.partToType;
          const pSuggest = response.suggestion;
          pendingSubmitTimer = setTimeout(() => { typeAndSubmit(pPart, pSuggest); }, actualDelay);
        }
      }
    );
  }

  function stealthType(input, text, onDone) {
    input.focus();
    input.dispatchEvent(new FocusEvent("focus", { bubbles: true }));
    setInputValue(input, text);
    const chars = [...text];
    let idx = 0;
    function dispatchNextKey() {
      if (idx >= chars.length) {
        const finalDelay = Math.random() < 0.08 ? randBetween(300, 800) : lognormalDelay(80, 0.30);
        setTimeout(onDone, finalDelay);
        return;
      }
      const ch = chars[idx++];
      input.dispatchEvent(new KeyboardEvent("keydown", { key: ch, bubbles: true, cancelable: true }));
      input.dispatchEvent(new KeyboardEvent("keyup",   { key: ch, bubbles: true, cancelable: true }));
      const keyDelay = Math.random() < 0.03 ? randBetween(250, 600) : lognormalDelay(SESSION_TYPE_SPEED, 0.30);
      setTimeout(dispatchNextKey, keyDelay);
    }
    const startDelay = lognormalDelay(Math.round(80 + SESSION_THINK_BIAS * 120), 0.35);
    setTimeout(dispatchNextKey, startDelay);
  }

  function typeAndSubmit(partToType, fullSuggestion) {
    pendingSubmitTimer = null;
    const input     = getInput();
    const submitBtn = getSubmitBtn();
    if (!input || !submitBtn) { addLog("warn", `Input/submit gone during delay — releasing`); lastProcessedWord = ""; lastSubmittedWord = ""; releaseSubmitLock(); return; }
    if (!isGameActive()) { addLog("warn", "Game no longer active during submit delay — releasing"); lastProcessedWord = ""; lastSubmittedWord = ""; releaseSubmitLock(); return; }
    lastSubmittedWord = fullSuggestion;
    addLog("info", `Typing: "${partToType}" → submitting...`);
    setInputValue(input, partToType);
    stealthType(input, partToType, () => {
      if (input.value !== partToType) { addLog("warn", `Value overwritten during stealth type — correcting`); setInputValue(input, partToType); }
      const clickDelay = jitter(120, 0.35);
      pendingSubmitTimer = setTimeout(() => { pendingSubmitTimer = null; doClick(input, submitBtn, partToType, fullSuggestion); }, clickDelay);
    });
  }

  function humanClick(element) {
    const rect  = element.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) { element.click(); return; }
    const cx = Math.round(rect.left + rect.width  * (0.30 + Math.random() * 0.40) + (Math.random() - 0.5) * 3);
    const cy = Math.round(rect.top  + rect.height * (0.30 + Math.random() * 0.40) + (Math.random() - 0.5) * 3);
    const shared = { bubbles: true, cancelable: true, clientX: cx, clientY: cy, screenX: cx, screenY: cy };
    element.dispatchEvent(new PointerEvent("pointerover",  { ...shared, pointerId: 1 }));
    element.dispatchEvent(new PointerEvent("pointerenter", { ...shared, pointerId: 1, bubbles: false }));
    element.dispatchEvent(new MouseEvent("mouseover",  shared));
    element.dispatchEvent(new PointerEvent("pointerdown", { ...shared, pointerId: 1, button: 0, buttons: 1 }));
    element.dispatchEvent(new MouseEvent("mousedown",  { ...shared, button: 0, buttons: 1 }));
    element.dispatchEvent(new PointerEvent("pointerup",  { ...shared, pointerId: 1, button: 0, buttons: 0 }));
    element.dispatchEvent(new MouseEvent("mouseup",    { ...shared, button: 0, buttons: 0 }));
    element.dispatchEvent(new MouseEvent("click",      { ...shared, button: 0, buttons: 0 }));
  }

  function doClick(input, submitBtn, partToType, fullSuggestion) {
    if (input.value !== partToType) { addLog("warn", `Value mismatch pre-click → correcting`); setInputValue(input, partToType); }
    const wordAtSubmit = getCurrentWord();
    humanClick(submitBtn);
    setTimeout(() => { document.getElementById("noitu-panel")?.classList.remove("is-thinking", "is-submitting"); }, 600);
    addUsedWord(fullSuggestion);
    addLog("success", `Submitted "${fullSuggestion}"`);
    setStatus("active", `Sent "${fullSuggestion}" — waiting for opponent`);

    const WATCH_INTERVAL_MS = 350;
    const WATCH_MAX         = 7;
    let   watchAttempt      = 0;

    function submitWatchdog() {
      watchAttempt++;
      if (!navigator.onLine) {
        addLog("warn", "No internet — watchdog paused");
        if (watchAttempt < WATCH_MAX) { postSubmitGuardTimer = setTimeout(submitWatchdog, WATCH_INTERVAL_MS * 2); return; }
        lastProcessedWord = ""; lastSubmittedWord = ""; releaseSubmitLock(); return;
      }
      const wordNow = getCurrentWord();
      const wordChanged  = wordNow && wordAtSubmit && wordNow !== wordAtSubmit;
      const gameOverVis  = !!(document.querySelector(".go-card")?.offsetHeight);
      const inputCleared = !input.value || input.value.trim() === "";
      if (wordChanged) { addLog("info", `✓ Submit confirmed`); postSubmitGuardTimer = setTimeout(releaseSubmitLock, 200); return; }
      if (gameOverVis)  { addLog("info", "✓ Submit confirmed: game over"); postSubmitGuardTimer = setTimeout(releaseSubmitLock, 200); return; }
      if (inputCleared && watchAttempt >= 2) { addLog("info", "✓ Submit confirmed: input cleared"); postSubmitGuardTimer = setTimeout(releaseSubmitLock, 500); return; }
      if (watchAttempt < WATCH_MAX) { postSubmitGuardTimer = setTimeout(submitWatchdog, WATCH_INTERVAL_MS); return; }

      addLog("warn", `Submit timeout — retrying`);
      const retryInput  = getInput();
      const retrySubmit = getSubmitBtn();
      if (retryInput && retrySubmit && isGameActive()) {
        setInputValue(retryInput, partToType);
        postSubmitGuardTimer = setTimeout(() => {
          if (retryInput.value !== partToType) setInputValue(retryInput, partToType);
          humanClick(retrySubmit);
          addLog("success", `↩ Retry submitted "${fullSuggestion}"`);
          addUsedWord(fullSuggestion);
          let retryWatch = 0;
          function retryWatchdog() {
            retryWatch++;
            const wNow2  = getCurrentWord();
            const goVis2 = !!(document.querySelector(".go-card")?.offsetHeight);
            if ((wNow2 && wNow2 !== wordAtSubmit) || goVis2 || !retryInput.value) { postSubmitGuardTimer = setTimeout(releaseSubmitLock, 200); return; }
            if (retryWatch < 4) { postSubmitGuardTimer = setTimeout(retryWatchdog, 300); return; }
            lastProcessedWord = ""; lastSubmittedWord = ""; releaseSubmitLock();
          }
          postSubmitGuardTimer = setTimeout(retryWatchdog, 350);
        }, 150);
      } else {
        lastProcessedWord = ""; lastSubmittedWord = ""; releaseSubmitLock();
      }
    }
    postSubmitGuardTimer = setTimeout(submitWatchdog, WATCH_INTERVAL_MS);
  }

  function startObserver() {
    const CRITICAL_IDS = new Set(["wordText", "head", "wordCard", "answerWrap", "goTitle", "goHeader", "currentWord"]);
    observer = new MutationObserver((mutations) => {
      let relevant = false;
      for (const m of mutations) {
        const t = m.target;
        if (t.id && CRITICAL_IDS.has(t.id)) { relevant = true; break; }
        if (m.addedNodes.length > 0 || m.removedNodes.length > 0) { relevant = true; break; }
        if (t.classList?.contains("go-card")) { relevant = true; break; }
      }
      if (!relevant) return;

      checkGameOverCard();

      const currentlyActive = isGameActive();
      if (currentlyActive && !wasGameActive) {
        resetGameState("Phát hiện ván mới, làm sạch bộ nhớ tự động!");
      }
      wasGameActive = currentlyActive;

      if (activeGameMode === 'vtv') {
        if (vtvAutoPlay) {
          const scramble = getVtvScramble();
          if (scramble && scramble !== vtvLastScramble && !vtvIsProcessing) {
            clearTimeout(vtvProcessTimer);
            vtvProcessTimer = setTimeout(() => {
              vtvProcessTimer = null;
              const scrNow = getVtvScramble();
              if (scrNow && scrNow !== vtvLastScramble && !vtvIsProcessing) processVtvRound(scrNow);
            }, 150);
          }
        }
        return;
      }

      if (autoPlay && detectConnectionError() && !connErrorActive) { handleConnectionError(); return; }

      if (!autoPlay || connErrorActive) return;
      if (Date.now() < sessionCooldownUntil) return;
      const currentWord = getCurrentWord();
      if (!currentWord) return;
      if (!isGameActive()) return;

      if ((isThinking || isSubmitting) && thinkingForWord && currentWord !== thinkingForWord && currentWord !== lastSubmittedWord) {
        addLog("warn", `[TurnReset] Từ thay đổi trong lúc processing ("${thinkingForWord}" → "${currentWord}") — reset state.`);
        isThinking = false; isSubmitting = false; thinkingForWord = "";
        cancelPendingSubmit(); lastProcessedWord = "";
      }

      if (isThinking || isSubmitting) return;
      if (currentWord === lastProcessedWord || currentWord === lastSubmittedWord) return;

      clearTimeout(observerDebounce);
      observerDebounce = setTimeout(() => {
        const wordNow = getCurrentWord();
        if (!wordNow) return;
        if (isThinking || isSubmitting || connErrorActive) return;
        if (Date.now() < sessionCooldownUntil) return;
        if (!isGameActive()) return;
        if (wordNow === lastProcessedWord || wordNow === lastSubmittedWord) return;
        if (!isMyTurn()) { addLog("info", `[TurnSkip] Không phải lượt ta — đợi...`); return; }
        processWord(wordNow);
      }, 300);
    });

    observer.observe(document.body, { subtree: true, childList: true, characterData: true });
    addLog("info", "Observer watching for game events...");
  }

  function checkLicenseThenBuild() {
    if (!panelBuilt) { buildPanel(); panelBuilt = true; }
    chrome.runtime.sendMessage({ type: "CHECK_LICENSE" }, (res) => {
      if (chrome.runtime.lastError || !res) {
        chrome.storage.local.get({ licenseKey: "", licenseExpiry: 0 }, (s) => {
          applyLicenseState(!!(s.licenseKey && s.licenseExpiry > Date.now()), s.licenseExpiry || 0);
        });
        return;
      }
      applyLicenseState(!!(res.valid), res.expiresAt || 0);
    });
  }

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    if (!changes.licenseKey && !changes.licenseExpiry && !changes._licenseKey && !changes._licenseExpiry) return;
    chrome.runtime.sendMessage({ type: "CHECK_LICENSE" }, (res) => {
      if (chrome.runtime.lastError || !res) {
        chrome.storage.local.get({ licenseKey: "", licenseExpiry: 0 }, (s) => {
          applyLicenseState(!!(s.licenseKey && s.licenseExpiry > Date.now()), s.licenseExpiry || 0);
        });
        return;
      }
      applyLicenseState(!!(res.valid), res.expiresAt || 0);
    });
  });

  setInterval(() => {
    if (!panelBuilt) return;
    chrome.runtime.sendMessage({ type: "CHECK_LICENSE" }, (res) => {
      if (chrome.runtime.lastError || !res) return;
      applyLicenseState(!!(res.valid), res.expiresAt || 0);
    });
  }, 120000);

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", checkLicenseThenBuild);
  } else {
    checkLicenseThenBuild();
  }
})();
