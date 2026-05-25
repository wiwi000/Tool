document.addEventListener('DOMContentLoaded', () => {

  const kgEl          = document.getElementById('kg');
  const mainContent   = document.getElementById('main-content');
  const licenseInput  = document.getElementById('license-input');
  const activateBtn   = document.getElementById('activate-btn');
  const pasteBtn      = document.getElementById('paste-btn');
  const gateStatus    = document.getElementById('gate-status');
  const activatedText = document.getElementById('activated-text');
  const deactivateBtn = document.getElementById('deactivate-btn');
  const kgStatusEl    = document.getElementById('kg-status');
  const kgStatusText  = document.getElementById('kg-status-text');

  let countdownInterval = null;

  function startCountdown(expiresAt) {
    stopCountdown();
    function tick() {
      const remaining = expiresAt - Date.now();
      if (remaining <= 0) {
        stopCountdown();
        chrome.storage.local.set(
          { licenseKey: '', licenseExpiry: 0, _licenseKey: '', _licenseExpiry: 0, _sessionSecret: '' },
          () => showGate('Key hết hạn — lấy key mới.', 'error'),
        );
        return;
      }
      const h   = Math.floor(remaining / 3_600_000);
      const m   = Math.floor((remaining % 3_600_000) / 60_000);
      const s   = Math.floor((remaining % 60_000) / 1_000);
      const str = `${h}h ${String(m).padStart(2,'0')}m ${String(s).padStart(2,'0')}s`;
      const isLow = remaining < 3_600_000;
      if (activatedText) {
        activatedText.innerHTML =
          `Active — hết hạn trong <span class="countdown-timer ${isLow ? 'countdown-warning' : 'countdown-ok'}">${str}</span>`;
      }
    }
    tick();
    countdownInterval = setInterval(tick, 1000);
  }

  function stopCountdown() {
    if (countdownInterval) { clearInterval(countdownInterval); countdownInterval = null; }
  }

  document.addEventListener('visibilitychange', () => { if (document.hidden) stopCountdown(); });

  function showMain(expiresAt) {
    kgEl.style.display = 'none';
    mainContent.classList.add('visible');
    startCountdown(expiresAt);
  }

  function showGate(msg, type) {
    stopCountdown();
    mainContent.classList.remove('visible');
    kgEl.style.display = 'flex';
    setGateStatus(msg || '', type || '');
    setKgStatus(
      type === 'error' ? 'error' : 'locked',
      type === 'error' ? (msg || 'Lỗi key') : 'Chưa kích hoạt — Nhập key WN- để sử dụng',
    );
  }

  function setGateStatus(msg, type) {
    if (!gateStatus) return;
    gateStatus.textContent = msg;
    gateStatus.style.color = type === 'error' ? '#f87171' : type === 'success' ? '#00e676' : '#818cf8';
  }

  function setKgStatus(type, text) {
    if (!kgStatusEl || !kgStatusText) return;
    kgStatusEl.className    = 'status-pill ' + type;
    kgStatusText.textContent = text;
  }

  chrome.runtime.sendMessage({ type: 'CHECK_LICENSE' }, (res) => {
    if (chrome.runtime.lastError || !res) {
      chrome.storage.local.get(
        { licenseKey: '', licenseExpiry: 0, _licenseKey: '', _licenseExpiry: 0 },
        (s) => {
          const key       = s._licenseKey || s.licenseKey || '';
          const expiresAt = s._licenseExpiry || s.licenseExpiry || 0;
          if (key && expiresAt > Date.now()) showMain(expiresAt);
          else showGate('', '');
        },
      );
      return;
    }
    if (res.valid) {
      showMain(res.expiresAt || Date.now() + 86_400_000);
    } else {
      showGate(res.error || '', res.error ? 'error' : '');
    }
  });

  pasteBtn?.addEventListener('click', async () => {
    try {
      const text = await navigator.clipboard.readText();
      const cleaned = text.trim().toUpperCase().replace(/[^A-Z2-7\-]/g, '').slice(0, 22);
      if (licenseInput) licenseInput.value = cleaned;
      licenseInput?.focus();
      const orig = pasteBtn.innerHTML;
      pasteBtn.innerHTML = '✓ Đã dán';
      pasteBtn.style.color = '#00e676';
      setTimeout(() => { pasteBtn.innerHTML = orig; pasteBtn.style.color = ''; }, 1500);
    } catch {
      licenseInput?.focus();
      document.execCommand('paste');
    }
  });

  activateBtn?.addEventListener('click', () => {
    const key = (licenseInput?.value || '').trim().toUpperCase();
    if (!key || key.length < 10) {
      setGateStatus('Vui lòng nhập key hợp lệ.', 'error');
      return;
    }
    if (!/^WN-[A-Z2-7]{8}-[A-Z2-7]{8}$/.test(key)) {
      setGateStatus('Định dạng key không đúng: WN-XXXXXXXX-XXXXXXXX', 'error');
      licenseInput?.classList.add('shake');
      setTimeout(() => licenseInput?.classList.remove('shake'), 400);
      return;
    }
    activateBtn.disabled = true;
    activateBtn.innerHTML = '<span class="spinner"></span> Đang kích hoạt…';
    setGateStatus('Đang kích hoạt…', 'loading');
    setKgStatus('loading', 'Đang xác thực key...');

    chrome.runtime.sendMessage({ type: 'VALIDATE_KEY', key }, (data) => {
      activateBtn.disabled = false;
      activateBtn.innerHTML = 'Kích hoạt';
      if (chrome.runtime.lastError) {
        setGateStatus('Lỗi extension — thử reload lại.', 'error');
        setKgStatus('error', 'Lỗi extension');
        return;
      }
      if (data && data.valid) {
        const expiry = data.expiresAt || (Date.now() + 86_400_000);
        chrome.storage.local.set({
          licenseKey:     key,
          licenseExpiry:  expiry,
          _licenseKey:    key,
          _licenseExpiry: expiry,
        }, () => {
          setGateStatus('Kích hoạt thành công!', 'success');
          setTimeout(() => showMain(expiry), 500);
        });
      } else {
        setGateStatus(data?.error || 'Key không hợp lệ hoặc hết hạn.', 'error');
        setKgStatus('error', data?.error || 'Key không hợp lệ');
      }
    });
  });

  licenseInput?.addEventListener('keydown', (e) => { if (e.key === 'Enter') activateBtn?.click(); });
  licenseInput?.addEventListener('input', () => {
    if (!licenseInput) return;
    const pos = licenseInput.selectionStart;
    licenseInput.value = licenseInput.value.toUpperCase().replace(/[^A-Z2-7\-]/g, '');
    licenseInput.setSelectionRange(pos, pos);
  });

  deactivateBtn?.addEventListener('click', () => {
    if (!confirm('Xóa key? Bạn sẽ cần key mới để dùng tiện ích.')) return;
    chrome.storage.local.set(
      { licenseKey: '', licenseExpiry: 0, _licenseKey: '', _licenseExpiry: 0, _sessionSecret: '' },
      () => showGate('Đã deactivate.', ''),
    );
  });

  const tabSettings   = document.getElementById('tab-settings');
  const tabStats      = document.getElementById('tab-stats');
  const panelSettings = document.getElementById('panel-settings');
  const panelStats    = document.getElementById('panel-stats');

  function switchTab(tab) {
    if (tab === 'settings') {
      tabSettings?.classList.add('active');    tabStats?.classList.remove('active');
      panelSettings?.classList.add('active'); panelStats?.classList.remove('active');
    } else {
      tabStats?.classList.add('active');    tabSettings?.classList.remove('active');
      panelStats?.classList.add('active'); panelSettings?.classList.remove('active');
      loadStats();
    }
  }

  tabSettings?.addEventListener('click', () => switchTab('settings'));
  tabStats?.addEventListener('click',    () => switchTab('stats'));

  const modeLocalBtn = document.getElementById('modeLocal');
  const modeApiBtn   = document.getElementById('modeApi');
  const apiSection   = document.getElementById('api-section');
  const localInfo    = document.getElementById('localInfo');
  const apiUrlInput  = document.getElementById('apiUrl');
  const saveBtn      = document.getElementById('saveBtn');
  const savedNotice  = document.getElementById('savedNotice');
  const statusEl     = document.getElementById('status');
  const eloCeilingEl = document.getElementById('eloCeilingInput');
  const eloSaveBtn   = document.getElementById('eloSaveBtn');
  const eloStatusEl  = document.getElementById('elo-status');

  function applyMode(useLocal) {
    if (useLocal) {
      modeLocalBtn?.classList.add('active');  modeApiBtn?.classList.remove('active');
      apiSection?.classList.remove('visible');
      if (localInfo) localInfo.style.display = 'block';
    } else {
      modeApiBtn?.classList.add('active');   modeLocalBtn?.classList.remove('active');
      apiSection?.classList.add('visible');
      if (localInfo) localInfo.style.display = 'none';
    }
  }

  chrome.storage.sync.get({ apiUrl: '', useLocalDict: true, eloCeiling: 0 }, (s) => {
    if (apiUrlInput)  apiUrlInput.value  = s.apiUrl  || '';
    if (eloCeilingEl) eloCeilingEl.value = s.eloCeiling || 0;
    applyMode(s.useLocalDict !== false);
  });

  modeLocalBtn?.addEventListener('click', () => { applyMode(true);  chrome.storage.sync.set({ useLocalDict: true }); });
  modeApiBtn?.addEventListener('click',   () => { applyMode(false); chrome.storage.sync.set({ useLocalDict: false }); });

  saveBtn?.addEventListener('click', () => {
    const apiUrl = (apiUrlInput?.value || '').trim().replace(/\/+$/, '');
    if (!apiUrl) {
      if (statusEl) { statusEl.style.color = '#f87171'; statusEl.textContent = 'Nhập URL hợp lệ.'; }
      return;
    }
    if (statusEl) statusEl.textContent = 'Đang lưu…';
    chrome.storage.sync.set({ apiUrl }, () => {
      if (savedNotice) { savedNotice.style.display = 'block'; setTimeout(() => { savedNotice.style.display = 'none'; }, 2500); }
      if (statusEl) statusEl.textContent = '';
    });
  });

  apiUrlInput?.addEventListener('keydown', (e) => { if (e.key === 'Enter') saveBtn?.click(); });

  eloSaveBtn?.addEventListener('click', () => {
    const val = parseInt(eloCeilingEl?.value, 10);
    if (isNaN(val) || val < 0) {
      if (eloStatusEl) { eloStatusEl.textContent = 'Giá trị không hợp lệ'; eloStatusEl.style.color = '#f87171'; }
      return;
    }
    chrome.storage.sync.set({ eloCeiling: val }, () => {
      if (eloStatusEl) {
        eloStatusEl.textContent = val === 0 ? 'ELO ceiling: đã tắt' : `Đã lưu: ${val}`;
        eloStatusEl.style.color = val === 0 ? '#9ca3af' : '#fbbf24';
        setTimeout(() => { eloStatusEl.textContent = ''; }, 2500);
      }
    });
  });

  eloCeilingEl?.addEventListener('keydown', (e) => { if (e.key === 'Enter') eloSaveBtn?.click(); });

  function loadStats() {
    const container = document.getElementById('stats-content');
    if (!container) return;
    container.innerHTML = '<div class="stats-empty">Đang tải…</div>';

    chrome.storage.local.get({ syllableStats: {}, invalidWords: [] }, (data) => {
      const stats   = data.syllableStats || {};
      const entries = Object.entries(stats);
      const blCount = (data.invalidWords || []).length;

      if (entries.length === 0) {
        container.innerHTML =
          '<div class="stats-empty">Chưa có dữ liệu học.<br><span style="font-size:10px;color:#374151">Chơi vài ván để bắt đầu học.</span></div>';
        return;
      }

      const byWins = [...entries].sort((a, b) => (b[1].wins || 0) - (a[1].wins || 0)).slice(0, 10);
      const byRej  = [...entries].sort((a, b) => (b[1].rejections || 0) - (a[1].rejections || 0)).slice(0, 5);
      const total  = entries.reduce((acc, [, v]) => {
        acc.wins       += v.wins       || 0;
        acc.losses     += v.losses     || 0;
        acc.rejections += v.rejections || 0;
        acc.oppPlays   += v.oppPlays   || 0;
        return acc;
      }, { wins: 0, losses: 0, rejections: 0, oppPlays: 0 });

      const winRate = total.wins + total.losses + total.rejections > 0
        ? Math.round(total.wins / (total.wins + total.losses + total.rejections) * 100) : 0;

      let html = `
        <div style="display:flex;gap:8px;margin-bottom:10px">
          <div style="flex:1;padding:8px;background:rgba(0,230,118,0.1);border:1px solid rgba(0,230,118,0.2);border-radius:8px;text-align:center">
            <div style="font-size:18px;font-weight:700;color:#00e676">${total.wins}</div>
            <div style="font-size:9px;color:#6b7280;text-transform:uppercase;margin-top:2px">Thắng</div>
          </div>
          <div style="flex:1;padding:8px;background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.2);border-radius:8px;text-align:center">
            <div style="font-size:18px;font-weight:700;color:#f87171">${total.losses}</div>
            <div style="font-size:9px;color:#6b7280;text-transform:uppercase;margin-top:2px">Thua</div>
          </div>
          <div style="flex:1;padding:8px;background:rgba(245,158,11,0.1);border:1px solid rgba(245,158,11,0.2);border-radius:8px;text-align:center">
            <div style="font-size:18px;font-weight:700;color:#fbbf24">${total.rejections}</div>
            <div style="font-size:9px;color:#6b7280;text-transform:uppercase;margin-top:2px">Bị TC</div>
          </div>
          <div style="flex:1;padding:8px;background:rgba(0,229,255,0.1);border:1px solid rgba(0,229,255,0.2);border-radius:8px;text-align:center">
            <div style="font-size:18px;font-weight:700;color:#00e5ff">${winRate}%</div>
            <div style="font-size:9px;color:#6b7280;text-transform:uppercase;margin-top:2px">Win %</div>
          </div>
        </div>
        <div style="font-size:10px;color:#4b5563;margin-bottom:8px">${entries.length} âm tiết · ${blCount} blacklist · ${total.oppPlays} lượt đối thủ</div>
        <div class="stats-section-title">Top âm tiết thắng nhiều nhất</div>
        <table class="stats-table">
          <thead><tr><th>Âm tiết</th><th>T</th><th>B</th><th>TC</th><th>ĐT</th></tr></thead>
          <tbody>`;

      byWins.forEach(([syllable, v]) => {
        const w = v.wins||0, l = v.losses||0, r = v.rejections||0, o = v.oppPlays||0;
        let badge = '';
        if (w >= 5) badge = '<span class="badge-win">TOP</span>';
        else if (r >= 3) badge = '<span class="badge-rej">RỦI RO</span>';
        html += `<tr>
          <td>${esc(syllable)}${badge}</td>
          <td style="color:#00e676">${w}</td>
          <td style="color:#f87171">${l}</td>
          <td style="color:#fbbf24">${r}</td>
          <td style="color:#00e5ff">${o}</td>
        </tr>`;
      });
      html += '</tbody></table>';

      if (byRej.some(([, v]) => (v.rejections || 0) > 0)) {
        html += `<div class="stats-section-title" style="margin-top:10px">Âm tiết bị từ chối nhiều (tránh)</div>
        <table class="stats-table">
          <thead><tr><th>Âm tiết</th><th>Bị TC</th><th>Thắng</th></tr></thead>
          <tbody>`;
        byRej.forEach(([syllable, v]) => {
          if (!(v.rejections || 0)) return;
          html += `<tr>
            <td>${esc(syllable)} <span class="badge-rej">!</span></td>
            <td style="color:#fbbf24">${v.rejections||0}</td>
            <td style="color:#00e676">${v.wins||0}</td>
          </tr>`;
        });
        html += '</tbody></table>';
      }

      container.innerHTML = html;
    });
  }

  function esc(str) {
    return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  document.getElementById('stats-refresh-btn')?.addEventListener('click', loadStats);

  document.getElementById('stats-export-btn')?.addEventListener('click', () => {
    chrome.storage.local.get({ syllableStats: {}, invalidWords: [] }, (data) => {
      const exportData = { version: '3.9.1', exportedAt: new Date().toISOString(), ...data };
      const jsonStr    = JSON.stringify(exportData, null, 2);
      const filename   = `wyndev_stats_${new Date().toISOString().slice(0,10)}.json`;
      if (chrome.downloads?.download) {
        const dataUrl = 'data:application/json;charset=utf-8,' + encodeURIComponent(jsonStr);
        chrome.downloads.download({ url: dataUrl, filename, saveAs: false }, (id) => {
          if (chrome.runtime.lastError || id === undefined) exportViaBlobUrl(jsonStr, filename);
        });
      } else { exportViaBlobUrl(jsonStr, filename); }
    });
  });

  function exportViaBlobUrl(jsonStr, filename) {
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click();
    document.body.removeChild(a); URL.revokeObjectURL(url);
  }

  document.getElementById('stats-clear-btn')?.addEventListener('click', () => {
    if (!confirm('Xóa toàn bộ dữ liệu học? Không thể hoàn tác.')) return;
    chrome.storage.local.set({ syllableStats: {} }, () => loadStats());
  });

});
