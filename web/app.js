(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const state = {
    authenticated: false,
    tls: true,
    hasFfmpeg: false,
    caFingerprint: null,
    roots: [],
    currentRoot: null,
    currentPath: '',
    breadcrumbs: [],
    entries: [],
    filteredEntries: [],
    renderedCount: 0,
    sortBy: localStorage.getItem('lv_sort') || 'name',
    sortOrder: localStorage.getItem('lv_order') || 'asc',
    foldersFirst: localStorage.getItem('lv_ff') !== '0',
    kindFilter: '',
    viewMode: localStorage.getItem('lv_view') || 'grid',
    density: localStorage.getItem('lv_density') || 'm',
    searchQuery: '',
    searchScope: 'folder', // 'folder' | 'deep' | 'all'
    minSize: '',
    splitPreview: false,
    selectedEntry: null,
    lightboxItems: [],
    lightboxIndex: -1,
    peekTarget: null,
    // Video player state
    activeVideo: null,
    scrubHelperVideo: null,
    scrubSeeking: false,
    scrubPendingTime: null,
    spriteInfo: null,
    spriteUrl: null,
    scrubFrameTimer: null,
    speeds: [0.5, 1, 1.25, 1.5, 2],
    speedIdx: 1,
    isZoomed: false,
  };

  let thumbObserver = null;
  let sentinelObserver = null;
  let searchDebounce = null;
  let toastTimer = null;
  const clientPosterCache = new Map();
  const posterQueue = [];
  let activePosterWorkers = 0;

  function enqueueClientVideoPoster(entry, imgEl, onDone) {
    const key = `${entry.root_id}:${entry.rel_path}`;
    if (clientPosterCache.has(key)) {
      const cached = clientPosterCache.get(key);
      if (cached && imgEl.isConnected) {
        imgEl.src = cached;
        onDone(true);
      } else {
        onDone(false);
      }
      return;
    }
    posterQueue.push({ key, url: mediaUrl(entry), imgEl, onDone });
    drainPosterQueue();
  }

  function drainPosterQueue() {
    while (activePosterWorkers < 2 && posterQueue.length > 0) {
      const job = posterQueue.shift();
      if (!job.imgEl.isConnected) continue;
      if (clientPosterCache.has(job.key)) {
        const cached = clientPosterCache.get(job.key);
        if (cached) {
          job.imgEl.src = cached;
          job.onDone(true);
        } else {
          job.onDone(false);
        }
        continue;
      }
      activePosterWorkers++;
      captureVideoPoster(job.url)
        .then((dataUrl) => {
          if (clientPosterCache.size > 400) {
            const firstKey = clientPosterCache.keys().next().value;
            clientPosterCache.delete(firstKey);
          }
          clientPosterCache.set(job.key, dataUrl);
          if (dataUrl && job.imgEl.isConnected) {
            job.imgEl.src = dataUrl;
            job.onDone(true);
          } else {
            job.onDone(false);
          }
        })
        .catch(() => {
          clientPosterCache.set(job.key, null);
          job.onDone(false);
        })
        .finally(() => {
          activePosterWorkers--;
          drainPosterQueue();
        });
    }
  }

  function captureVideoPoster(url) {
    return new Promise((resolve) => {
      const v = document.createElement('video');
      v.muted = true;
      v.playsInline = true;
      v.preload = 'metadata';
      let done = false;
      const finish = (val) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        v.removeAttribute('src');
        v.load();
        resolve(val);
      };
      const timer = setTimeout(() => finish(null), 5000);
      v.addEventListener('loadeddata', () => {
        try {
          if (Number.isFinite(v.duration) && v.duration > 1.5) {
            v.currentTime = Math.min(1.5, v.duration * 0.15);
          } else {
            drawFrame();
          }
        } catch {
          drawFrame();
        }
      }, { once: true });
      const drawFrame = () => {
        if (!v.videoWidth || !v.videoHeight) return finish(null);
        const maxDim = 320;
        const scale = Math.min(1, maxDim / Math.max(v.videoWidth, v.videoHeight));
        const c = document.createElement('canvas');
        c.width = Math.max(1, Math.round(v.videoWidth * scale));
        c.height = Math.max(1, Math.round(v.videoHeight * scale));
        const ctx = c.getContext('2d');
        if (!ctx) return finish(null);
        ctx.drawImage(v, 0, 0, c.width, c.height);
        finish(c.toDataURL('image/jpeg', 0.72));
      };
      v.addEventListener('seeked', drawFrame, { once: true });
      v.addEventListener('error', () => finish(null), { once: true });
      v.src = url;
    });
  }

  // Helpers
  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function encodeRelPath(rel) {
    return rel
      .split('/')
      .filter(Boolean)
      .map((s) => encodeURIComponent(s))
      .join('/');
  }

  function mediaUrl(entry) {
    return `/api/media/${encodeURIComponent(entry.root_id)}/${encodeRelPath(entry.rel_path)}`;
  }

  function downloadUrl(entry) {
    return `/api/download/${encodeURIComponent(entry.root_id)}/${encodeRelPath(entry.rel_path)}`;
  }

  function thumbUrl(entry, size = 360) {
    return `/api/thumb/${encodeURIComponent(entry.root_id)}/${encodeRelPath(entry.rel_path)}?size=${size}`;
  }

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    let v = bytes;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
  }

  function formatDate(unix) {
    if (!unix) return '';
    const d = new Date(unix * 1000);
    return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
  }

  function formatTime(secs) {
    if (!Number.isFinite(secs) || secs < 0) return '0:00';
    const s = Math.floor(secs);
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (h > 0) return `${h}:${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
    return `${m}:${String(r).padStart(2, '0')}`;
  }

  function kindIcon(kind) {
    switch (kind) {
      case 'dir': return '📁';
      case 'video': return '🎬';
      case 'image': return '🖼';
      case 'audio': return '🎵';
      case 'doc': return '📄';
      default: return '📦';
    }
  }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
  }

  async function apiFetch(url, opts = {}) {
    const res = await fetch(url, { credentials: 'same-origin', ...opts });
    if (res.status === 401 && !url.startsWith('/api/auth/')) {
      showAuthScreen('Session expired. Please unlock again.');
      throw new Error('Unauthorized');
    }
    return res;
  }

  // Theme initialization
  function initTheme() {
    if (localStorage.getItem('lv_theme') === 'light') {
      document.documentElement.classList.add('light');
    }
  }

  function toggleTheme() {
    const isLight = document.documentElement.classList.toggle('light');
    localStorage.setItem('lv_theme', isLight ? 'light' : 'dark');
  }

  // Auth flow (including QR #fragment auto-pairing)
  function showAuthScreen(errorMsg = '') {
    state.authenticated = false;
    $('app-shell').classList.add('hidden');
    $('auth-screen').classList.remove('hidden');
    $('auth-error').textContent = errorMsg;
    setTimeout(() => $('passcode-input').focus(), 50);
  }

  function showAppShell() {
    state.authenticated = true;
    $('auth-screen').classList.add('hidden');
    $('app-shell').classList.remove('hidden');
  }

  async function bootstrap() {
    initTheme();
    syncControlUI();
    bindEvents();

    // Check for QR pairing token in URL fragment (#<64-hex>)
    // Fragment is scrubbed immediately so it never stays in browser history!
    const rawHash = window.location.hash ? window.location.hash.slice(1).trim() : '';
    if (rawHash && /^[0-9a-fA-F]{64}$/.test(rawHash)) {
      history.replaceState(null, '', '/');
      try {
        const res = await fetch('/api/auth/pair', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: rawHash }),
        });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          showAuthScreen(data.message || 'QR link expired. Enter passcode.');
          await fetchStatus();
          return;
        }
      } catch {
        showAuthScreen('Network error while pairing.');
        return;
      }
    }

    await fetchStatus();
    if (state.authenticated) {
      showAppShell();
      await loadRoots(false);
    } else {
      showAuthScreen();
    }
  }

  async function fetchStatus() {
    try {
      const res = await fetch('/api/status', { credentials: 'same-origin' });
      const data = await res.json();
      state.authenticated = !!data.authenticated;
      state.tls = !!data.tls;
      state.hasFfmpeg = !!data.has_ffmpeg;
      state.caFingerprint = data.ca_fingerprint || null;

      $('auth-security-badge').textContent = state.tls
        ? 'HTTPS · Read-Only · LAN Only'
        : 'HTTP (Unencrypted) · Read-Only · LAN Only';
      if (!state.tls) {
        $('trust-link').classList.add('hidden');
      }
    } catch {
      $('auth-error').textContent = 'Cannot reach LanVault server.';
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    const input = $('passcode-input');
    const code = input.value.trim();
    if (!code) return;
    $('login-btn').disabled = true;
    $('auth-error').textContent = '';
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passcode: code }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        $('auth-error').textContent = data.message || 'Invalid passcode';
        input.select();
        return;
      }
      input.value = '';
      state.authenticated = true;
      showAppShell();
      await loadRoots(false);
    } catch {
      $('auth-error').textContent = 'Connection error.';
    } finally {
      $('login-btn').disabled = false;
    }
  }

  // Roots & Drives
  async function loadRoots(refresh = false) {
    const res = await apiFetch(`/api/roots${refresh ? '?refresh=1' : ''}`);
    const data = await res.json();
    state.roots = data.roots || [];
    renderRoots();

    if (refresh) {
      toast(`Found ${state.roots.length} location(s) & drives`);
    }

    if (!state.currentRoot && state.roots.length > 0) {
      const savedRoot = localStorage.getItem('lv_last_root');
      const target = state.roots.find((r) => r.id === savedRoot) || state.roots[0];
      await openLocation(target.id, '');
    } else if (state.currentRoot) {
      const stillExists = state.roots.some((r) => r.id === state.currentRoot);
      if (!stillExists && state.roots.length > 0) {
        await openLocation(state.roots[0].id, '');
      }
    }
  }

  function renderRoots() {
    const container = $('roots-list');
    container.innerHTML = '';
    for (const r of state.roots) {
      const btn = document.createElement('div');
      btn.className = `root-item${r.id === state.currentRoot ? ' active' : ''}`;
      btn.setAttribute('role', 'button');
      btn.tabIndex = 0;

      const ico = r.is_removable ? '🔌' : r.kind === 'drive' ? '💾' : r.kind === 'wsl' ? '🐧' : '📂';
      let capHtml = '';
      if (r.total_bytes && r.free_bytes != null) {
        const used = Math.max(0, r.total_bytes - r.free_bytes);
        const pct = Math.min(100, Math.round((used / r.total_bytes) * 100));
        capHtml = `
          <div class="root-cap">${formatBytes(r.free_bytes)} free of ${formatBytes(r.total_bytes)}</div>
          <div class="root-bar"><div class="root-bar-fill" style="width:${pct}%"></div></div>
        `;
      }

      btn.innerHTML = `
        <span class="root-ico">${ico}</span>
        <div class="root-info">
          <div class="root-name">${esc(r.label)}</div>
          ${capHtml}
        </div>
        ${r.is_removable ? '<span class="ext-tag">EXT</span>' : ''}
        <button class="root-peek-btn" title="Preview drive" aria-label="Preview ${esc(r.label)}">👁</button>
      `;

      // Tap eye button -> instant folder preview popover!
      const peekBtn = btn.querySelector('.root-peek-btn');
      peekBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        openNavPeek(r.id, '');
      });

      // Long-press on root item -> instant preview!
      attachLongPress(btn, () => openNavPeek(r.id, ''), () => {
        closeSidebarMobile();
        clearSearchSilently();
        openLocation(r.id, '');
      });

      container.appendChild(btn);
    }
  }

  // Press-and-hold helper for touch & mouse navigation bar preview
  function attachLongPress(el, onLongPress, onTap) {
    let timer = null;
    let fired = false;

    const start = (ev) => {
      if (ev.button && ev.button !== 0) return;
      fired = false;
      timer = setTimeout(() => {
        fired = true;
        onLongPress(ev);
      }, 360);
    };

    const cancel = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    };

    el.addEventListener('pointerdown', start);
    el.addEventListener('pointerup', cancel);
    el.addEventListener('pointerleave', cancel);
    el.addEventListener('pointercancel', cancel);
    el.addEventListener('contextmenu', (ev) => {
      ev.preventDefault();
      cancel();
      onLongPress(ev);
    });
    el.addEventListener('click', (ev) => {
      if (fired) {
        ev.preventDefault();
        fired = false;
        return;
      }
      onTap(ev);
    });
  }

  // Open a folder
  async function openLocation(rootId, relPath) {
    state.currentRoot = rootId;
    state.currentPath = relPath;
    localStorage.setItem('lv_last_root', rootId);
    renderRoots();
    $('status-summary').textContent = 'Loading...';

    const params = new URLSearchParams({
      root: rootId,
      path: relPath,
      sort: state.sortBy,
      order: state.sortOrder,
      folders_first: state.foldersFirst ? 'true' : 'false',
    });

    try {
      const res = await apiFetch(`/api/list?${params}`);
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        toast(err.error || 'Could not open folder');
        return;
      }
      const data = await res.json();
      state.breadcrumbs = data.breadcrumbs || [];
      state.entries = data.entries || [];
      renderBreadcrumbs(data.root_label);
      updateFilterCounts(data.counts);
      applyClientFilterAndRender();
      $('media-stage').scrollTop = 0;
    } catch (e) {
      if (e.message !== 'Unauthorized') toast('Error loading folder');
    }
  }

  function renderBreadcrumbs(rootLabel) {
    const nav = $('breadcrumb-nav');
    nav.innerHTML = '';

    const rootBtn = document.createElement('button');
    rootBtn.className = `crumb-btn${state.breadcrumbs.length === 0 ? ' current' : ''}`;
    rootBtn.textContent = rootLabel || state.currentRoot;
    rootBtn.title = 'Tap to open · Hold to preview';
    attachLongPress(
      rootBtn,
      () => openNavPeek(state.currentRoot, ''),
      () => {
        clearSearchSilently();
        openLocation(state.currentRoot, '');
      }
    );
    nav.appendChild(rootBtn);

    state.breadcrumbs.forEach((crumb, idx) => {
      const sep = document.createElement('span');
      sep.className = 'crumb-sep';
      sep.textContent = '›';
      nav.appendChild(sep);

      const isLast = idx === state.breadcrumbs.length - 1;
      const btn = document.createElement('button');
      btn.className = `crumb-btn${isLast ? ' current' : ''}`;
      btn.textContent = crumb.name;
      btn.title = 'Tap to open · Hold to preview';
      attachLongPress(
        btn,
        () => openNavPeek(state.currentRoot, crumb.rel_path),
        () => {
          if (isLast) {
            // Tapping the current breadcrumb in the navigation bar opens the instant folder preview!
            openNavPeek(state.currentRoot, crumb.rel_path);
          } else {
            clearSearchSilently();
            openLocation(state.currentRoot, crumb.rel_path);
          }
        }
      );
      nav.appendChild(btn);
    });

    nav.scrollLeft = nav.scrollWidth;
    $('btn-back').disabled = state.breadcrumbs.length === 0 && !state.searchQuery;
  }

  // Navigation Bar Folder Peek Preview Popover
  async function openNavPeek(rootId, relPath) {
    if (!rootId) return;
    state.peekTarget = { rootId, relPath };
    const pop = $('nav-peek-popover');
    pop.classList.remove('hidden');
    $('peek-title').textContent = 'Loading preview...';
    $('peek-stats').textContent = '';
    $('peek-thumbs').innerHTML = '';
    $('peek-subfolders').innerHTML = '';

    try {
      const res = await apiFetch(
        `/api/peek?root=${encodeURIComponent(rootId)}&path=${encodeURIComponent(relPath)}`
      );
      if (!res.ok) {
        pop.classList.add('hidden');
        return;
      }
      const data = await res.json();
      $('peek-title').textContent = data.name;
      const parts = [];
      if (data.counts.videos) parts.push(`${data.counts.videos} video${data.counts.videos === 1 ? '' : 's'}`);
      if (data.counts.images) parts.push(`${data.counts.images} photo${data.counts.images === 1 ? '' : 's'}`);
      if (data.counts.audio) parts.push(`${data.counts.audio} audio`);
      if (data.counts.dirs) parts.push(`${data.counts.dirs} folder${data.counts.dirs === 1 ? '' : 's'}`);
      if (data.total_size) parts.push(formatBytes(data.total_size));
      $('peek-stats').textContent = parts.length ? parts.join(' · ') : 'Empty folder';

      const thumbsEl = $('peek-thumbs');
      if (data.sample_media && data.sample_media.length > 0) {
        for (const item of data.sample_media) {
          const tile = document.createElement('div');
          tile.className = 'peek-tile';
          const imgSrc = item.ext === 'svg' ? mediaUrl(item) : thumbUrl(item, 240);
          tile.innerHTML = `
            <img src="${imgSrc}" alt="${esc(item.name)}" loading="lazy" onerror="this.style.display='none'">
            <div class="peek-tile-lbl">${item.kind === 'video' ? '▶ ' : ''}${esc(item.name)}</div>
          `;
          tile.addEventListener('click', () => {
            closeNavPeek();
            openLightboxDirect(data.sample_media, data.sample_media.indexOf(item));
          });
          thumbsEl.appendChild(tile);
        }
      } else {
        thumbsEl.innerHTML = '<div style="grid-column:1/-1;color:var(--text-dim);font-size:12px;padding:8px 0;">No direct media thumbnails in this folder.</div>';
      }

      const subEl = $('peek-subfolders');
      if (data.subfolders && data.subfolders.length > 0) {
        for (const sf of data.subfolders) {
          const chip = document.createElement('button');
          chip.className = 'peek-sub-chip';
          chip.textContent = `📁 ${sf}`;
          const nextPath = relPath ? `${relPath}/${sf}` : sf;
          chip.addEventListener('click', () => {
            closeNavPeek();
            clearSearchSilently();
            openLocation(rootId, nextPath);
          });
          subEl.appendChild(chip);
        }
      }
    } catch {
      pop.classList.add('hidden');
    }
  }

  function closeNavPeek() {
    $('nav-peek-popover').classList.add('hidden');
  }

  function updateFilterCounts(counts) {
    if (!counts) return;
    const total = counts.dirs + counts.images + counts.videos + counts.audio + counts.docs + counts.other;
    const map = {
      '': `All (${total})`,
      video: `Videos (${counts.videos})`,
      image: `Photos (${counts.images})`,
      audio: `Audio (${counts.audio})`,
      dir: `Folders (${counts.dirs})`,
    };
    document.querySelectorAll('#filter-pills .pill').forEach((btn) => {
      const k = btn.dataset.kind;
      if (map[k]) btn.textContent = map[k];
    });
  }

  // Search (Instant Folder Filter OR Deep Recursive Server Search)
  function clearSearchSilently() {
    state.searchQuery = '';
    $('search-input').value = '';
    $('btn-search-clear').classList.add('hidden');
    $('search-extra-filters').classList.add('hidden');
  }

  async function runSearch() {
    const q = state.searchQuery.trim();
    if (state.searchScope === 'folder') {
      applyClientFilterAndRender();
      return;
    }

    if (!q && !state.minSize && !state.kindFilter) {
      await openLocation(state.currentRoot, state.currentPath);
      return;
    }

    $('status-summary').textContent =
      state.searchScope === 'all' ? 'Searching all drives...' : 'Deep searching folder...';

    const params = new URLSearchParams({
      q,
      sort: state.sortBy,
      order: state.sortOrder,
      limit: '300',
    });
    if (state.searchScope === 'deep' && state.currentRoot) {
      params.set('root', state.currentRoot);
      if (state.currentPath) params.set('path', state.currentPath);
    }
    if (state.kindFilter) params.set('kind', state.kindFilter);
    if (state.minSize) params.set('min_size', state.minSize);

    try {
      const res = await apiFetch(`/api/search?${params}`);
      const data = await res.json();
      state.entries = data.entries || [];
      state.filteredEntries = state.entries;
      renderMediaReset(`Found ${data.total} result${data.total === 1 ? '' : 's'}`);
    } catch (e) {
      if (e.message !== 'Unauthorized') toast('Search failed');
    }
  }

  function applyClientFilterAndRender() {
    const q = state.searchScope === 'folder' ? state.searchQuery.trim().toLowerCase() : '';
    const terms = q ? q.split(/\s+/) : [];
    const minSz = state.minSize ? Number(state.minSize) : 0;

    state.filteredEntries = state.entries.filter((e) => {
      if (state.kindFilter && e.kind !== state.kindFilter) return false;
      if (minSz && (e.is_dir || e.size < minSz)) return false;
      if (terms.length) {
        const lower = e.name.toLowerCase();
        if (!terms.every((t) => lower.includes(t))) return false;
      }
      return true;
    });

    const totalSize = state.filteredEntries.reduce((acc, e) => acc + (e.size || 0), 0);
    const label = `${state.filteredEntries.length} item${state.filteredEntries.length === 1 ? '' : 's'}${
      totalSize > 0 ? ` · ${formatBytes(totalSize)}` : ''
    }`;
    renderMediaReset(label);
  }

  // Batched high-FPS rendering + Lazy Thumbnail Loading
  function setupObservers() {
    if (thumbObserver) thumbObserver.disconnect();
    thumbObserver = new IntersectionObserver(
      (entries) => {
        for (const obs of entries) {
          if (!obs.isIntersecting) continue;
          const img = obs.target;
          thumbObserver.unobserve(img);
          const src = img.dataset.src;
          if (src) {
            img.src = src;
            img.removeAttribute('data-src');
          }
        }
      },
      { root: $('media-stage'), rootMargin: '320px 0px' }
    );

    if (sentinelObserver) sentinelObserver.disconnect();
    sentinelObserver = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          renderNextBatch();
        }
      },
      { root: $('media-stage'), rootMargin: '600px 0px' }
    );
    sentinelObserver.observe($('load-more-sentinel'));
  }

  function renderMediaReset(summaryText) {
    $('status-summary').textContent = summaryText;
    const container = $('media-container');
    container.innerHTML = '';
    if (state.viewMode === 'list') {
      container.className = 'media-list';
    } else {
      container.className = `media-grid density-${state.density}`;
    }
    state.renderedCount = 0;

    if (state.filteredEntries.length === 0) {
      $('empty-state').classList.remove('hidden');
      return;
    }
    $('empty-state').classList.add('hidden');
    setupObservers();
    renderNextBatch();
  }

  function renderNextBatch() {
    const batchSize = 80;
    const start = state.renderedCount;
    const end = Math.min(start + batchSize, state.filteredEntries.length);
    if (start >= end) return;

    const frag = document.createDocumentFragment();
    for (let i = start; i < end; i++) {
      const entry = state.filteredEntries[i];
      frag.appendChild(state.viewMode === 'list' ? buildListRow(entry) : buildGridCard(entry));
    }
    $('media-container').appendChild(frag);
    state.renderedCount = end;
  }

  function buildGridCard(entry) {
    const card = document.createElement('div');
    card.className = 'card';
    const showThumb = entry.kind === 'image' || entry.kind === 'video' || entry.kind === 'doc';
    const tSrc = entry.ext === 'svg' ? mediaUrl(entry) : thumbUrl(entry, 360);

    const badge =
      entry.kind === 'video'
        ? `<span class="kind-badge">▶ ${esc(entry.ext.toUpperCase() || 'VIDEO')}</span>`
        : entry.kind === 'audio'
        ? `<span class="kind-badge">♪ ${esc(entry.ext.toUpperCase() || 'AUDIO')}</span>`
        : '';

    const dlBtn = !entry.is_dir
      ? `<a class="card-dl" href="${downloadUrl(entry)}" download title="Download" aria-label="Download ${esc(entry.name)}">↓</a>`
      : '';

    card.innerHTML = `
      <div class="thumb-wrap">
        <div class="thumb-placeholder">
          <span>${kindIcon(entry.kind)}</span>
          ${entry.ext ? `<span class="ext-lbl">${esc(entry.ext)}</span>` : ''}
        </div>
        ${showThumb ? `<img class="thumb-img" data-src="${tSrc}" alt="${esc(entry.name)}" decoding="async">` : ''}
        ${badge}
        ${dlBtn}
      </div>
      <div class="card-meta">
        <div class="card-name" title="${esc(entry.name)}">${esc(entry.name)}</div>
        <div class="card-sub">
          <span>${entry.is_dir ? 'Folder' : formatBytes(entry.size)}</span>
          <span>${formatDate(entry.modified)}</span>
        </div>
      </div>
    `;

    const dl = card.querySelector('.card-dl');
    if (dl) dl.addEventListener('click', (e) => e.stopPropagation());

    const img = card.querySelector('.thumb-img');
    if (img) {
      let fallbackTried = false;
      img.addEventListener('load', () => {
        img.classList.add('loaded');
        const ph = card.querySelector('.thumb-placeholder');
        if (ph) ph.style.display = 'none';
      });
      img.addEventListener('error', () => {
        if (!fallbackTried) {
          fallbackTried = true;
          if (entry.kind === 'image' && entry.ext !== 'svg') {
            img.src = mediaUrl(entry);
            return;
          }
          if (entry.kind === 'video') {
            enqueueClientVideoPoster(entry, img, (ok) => {
              if (!ok) img.remove();
            });
            return;
          }
        }
        img.remove();
      });
      thumbObserver.observe(img);
    }

    card.addEventListener('click', () => handleEntryClick(entry, card));
    return card;
  }

  function buildListRow(entry) {
    const row = document.createElement('div');
    row.className = 'list-row';
    const showThumb = entry.kind === 'image' || entry.kind === 'video' || entry.kind === 'doc';
    const tSrc = entry.ext === 'svg' ? mediaUrl(entry) : thumbUrl(entry, 160);

    row.innerHTML = `
      <div class="list-thumb">
        ${showThumb ? `<img data-src="${tSrc}" alt="" decoding="async">` : kindIcon(entry.kind)}
      </div>
      <div style="min-width:0">
        <div class="list-name">${esc(entry.name)}</div>
        ${state.searchScope !== 'folder' ? `<div class="list-path">${esc(entry.rel_path)}</div>` : ''}
      </div>
      <div class="list-size">${entry.is_dir ? 'Folder' : formatBytes(entry.size)}</div>
      <div class="list-date">${formatDate(entry.modified)}</div>
      ${
        entry.is_dir
          ? '<span></span>'
          : `<a class="list-dl" href="${downloadUrl(entry)}" download title="Download">↓</a>`
      }
    `;

    const dl = row.querySelector('.list-dl');
    if (dl) dl.addEventListener('click', (e) => e.stopPropagation());

    const img = row.querySelector('img');
    if (img) {
      let fallbackTried = false;
      img.addEventListener('error', () => {
        if (!fallbackTried && entry.kind === 'image' && entry.ext !== 'svg') {
          fallbackTried = true;
          img.src = mediaUrl(entry);
          return;
        }
        if (img.parentElement) img.parentElement.textContent = kindIcon(entry.kind);
      });
      thumbObserver.observe(img);
    }

    row.addEventListener('click', () => handleEntryClick(entry, row));
    return row;
  }

  function handleEntryClick(entry, el) {
    if (entry.is_dir) {
      clearSearchSilently();
      openLocation(entry.root_id, entry.rel_path);
      return;
    }

    if (state.splitPreview) {
      document.querySelectorAll('.card.selected, .list-row.selected').forEach((n) => n.classList.remove('selected'));
      el.classList.add('selected');
      if (state.selectedEntry && state.selectedEntry.rel_path === entry.rel_path && state.selectedEntry.root_id === entry.root_id) {
        openLightboxForEntry(entry);
      } else {
        showInQuickPreview(entry);
      }
      return;
    }

    openLightboxForEntry(entry);
  }

  // Quick Preview Split Pane
  function showInQuickPreview(entry) {
    state.selectedEntry = entry;
    $('quick-preview-pane').classList.remove('hidden');
    $('qp-title').textContent = entry.name;
    $('qp-download').href = downloadUrl(entry);

    const body = $('qp-body');
    body.innerHTML = '';
    const src = mediaUrl(entry);

    if (entry.kind === 'image') {
      const img = document.createElement('img');
      img.src = src;
      img.alt = entry.name;
      body.appendChild(img);
    } else if (entry.kind === 'video') {
      const v = document.createElement('video');
      v.src = src;
      v.controls = true;
      v.playsInline = true;
      v.preload = 'metadata';
      body.appendChild(v);
    } else if (entry.kind === 'audio') {
      const a = document.createElement('audio');
      a.src = src;
      a.controls = true;
      body.appendChild(a);
    } else {
      body.innerHTML = `<p class="muted-center">${esc(entry.ext.toUpperCase() || 'FILE')} · ${formatBytes(entry.size)}</p>`;
    }

    $('qp-meta').innerHTML = `
      <div><strong>Type:</strong> ${esc(entry.mime)}</div>
      <div><strong>Size:</strong> ${formatBytes(entry.size)}</div>
      <div><strong>Modified:</strong> ${formatDate(entry.modified)}</div>
      <div><strong>Path:</strong> ${esc(entry.rel_path)}</div>
    `;
  }

  // Fullscreen Lightbox + Custom Video Player with Navigation-Bar Scrub Preview
  function openLightboxForEntry(entry) {
    const mediaItems = state.filteredEntries.filter((e) => !e.is_dir);
    const idx = mediaItems.findIndex(
      (e) => e.root_id === entry.root_id && e.rel_path === entry.rel_path
    );
    openLightboxDirect(mediaItems, Math.max(0, idx));
  }

  function openLightboxDirect(items, index) {
    if (!items || items.length === 0) return;
    state.lightboxItems = items;
    state.lightboxIndex = index;
    $('lightbox').classList.remove('hidden');
    renderFilmstrip();
    showLightboxItem(index);
  }

  function closeLightbox() {
    cleanupVideoPlayer();
    $('lightbox').classList.add('hidden');
    $('lb-content').innerHTML = '';
  }

  function renderFilmstrip() {
    const strip = $('lb-filmstrip');
    strip.innerHTML = '';
    // Keep filmstrip responsive even for huge folders by rendering up to 120 items around current
    const total = state.lightboxItems.length;
    const start = Math.max(0, state.lightboxIndex - 40);
    const end = Math.min(total, start + 100);

    for (let i = start; i < end; i++) {
      const item = state.lightboxItems[i];
      const btn = document.createElement('button');
      btn.className = `film-item${i === state.lightboxIndex ? ' active' : ''}`;
      btn.dataset.idx = String(i);
      btn.title = item.name;
      if (item.kind === 'image' || item.kind === 'video' || item.kind === 'doc') {
        const src = item.ext === 'svg' ? mediaUrl(item) : thumbUrl(item, 140);
        btn.innerHTML = `<img src="${src}" loading="lazy" alt="" onerror="this.remove()">`;
      } else {
        btn.textContent = kindIcon(item.kind);
      }
      btn.addEventListener('click', () => showLightboxItem(i));
      strip.appendChild(btn);
    }
  }

  function cleanupVideoPlayer() {
    if (state.activeVideo) {
      state.activeVideo.pause();
      state.activeVideo.removeAttribute('src');
      state.activeVideo.load();
      state.activeVideo = null;
    }
    if (state.scrubHelperVideo) {
      state.scrubHelperVideo.removeAttribute('src');
      state.scrubHelperVideo.load();
      state.scrubHelperVideo = null;
    }
    state.spriteInfo = null;
    state.spriteUrl = null;
    state.scrubSeeking = false;
    state.scrubPendingTime = null;
    clearTimeout(state.scrubFrameTimer);
    $('scrub-preview').classList.add('hidden');
    $('video-controls').classList.add('hidden');
  }

  function showLightboxItem(idx) {
    if (idx < 0 || idx >= state.lightboxItems.length) return;
    cleanupVideoPlayer();
    state.lightboxIndex = idx;
    state.isZoomed = false;

    const entry = state.lightboxItems[idx];
    $('lb-title').textContent = entry.name;
    $('lb-sub').textContent = `${idx + 1} / ${state.lightboxItems.length} · ${formatBytes(entry.size)} · ${formatDate(entry.modified)}`;
    $('lb-download').href = downloadUrl(entry);

    $('lb-prev').style.visibility = idx > 0 ? 'visible' : 'hidden';
    $('lb-next').style.visibility = idx < state.lightboxItems.length - 1 ? 'visible' : 'hidden';

    // Update filmstrip highlight
    const activeFilm = $('lb-filmstrip').querySelector(`.film-item[data-idx="${idx}"]`);
    if (!activeFilm) {
      renderFilmstrip();
    } else {
      $('lb-filmstrip').querySelectorAll('.film-item.active').forEach((n) => n.classList.remove('active'));
      activeFilm.classList.add('active');
      activeFilm.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' });
    }

    const stage = $('lb-content');
    stage.innerHTML = '';
    const src = mediaUrl(entry);

    if (entry.kind === 'image') {
      const img = document.createElement('img');
      img.src = src;
      img.alt = entry.name;
      img.addEventListener('dblclick', () => {
        state.isZoomed = !state.isZoomed;
        img.style.transform = state.isZoomed ? 'scale(2.1)' : 'scale(1)';
        img.style.cursor = state.isZoomed ? 'zoom-out' : 'zoom-in';
      });
      stage.appendChild(img);
    } else if (entry.kind === 'video') {
      mountCustomVideoPlayer(stage, entry, src);
    } else if (entry.kind === 'audio') {
      const box = document.createElement('div');
      box.className = 'lb-audio-box';
      box.innerHTML = `
        <div class="audio-ico">🎵</div>
        <div style="font-weight:600;word-break:break-word">${esc(entry.name)}</div>
        <div style="font-size:12px;color:#a1a1aa;margin-top:4px">${formatBytes(entry.size)}</div>
        <audio src="${src}" controls autoplay></audio>
      `;
      stage.appendChild(box);
    } else if (entry.ext === 'pdf') {
      const frame = document.createElement('iframe');
      frame.src = src;
      frame.style.width = '92%';
      frame.style.height = '100%';
      frame.style.border = '0';
      frame.style.borderRadius = '10px';
      frame.style.background = '#fff';
      stage.appendChild(frame);
    } else {
      stage.innerHTML = `<div class="lb-audio-box"><div class="audio-ico">📦</div><div>${esc(entry.name)}</div><div style="margin-top:12px"><a class="lb-btn primary" href="${downloadUrl(entry)}" download>Download File</a></div></div>`;
    }
  }

  function mountCustomVideoPlayer(stage, entry, src) {
    const video = document.createElement('video');
    video.src = src;
    video.playsInline = true;
    video.setAttribute('webkit-playsinline', 'true');
    video.preload = 'metadata';
    video.autoplay = true;
    video.addEventListener('click', () => {
      if (video.paused) video.play().catch(() => {});
      else video.pause();
    });
    stage.appendChild(video);
    state.activeVideo = video;
    state.speedIdx = 1;
    $('vc-speed').textContent = '1x';
    $('video-controls').classList.remove('hidden');

    const updateProgressUI = () => {
      const dur = video.duration || 0;
      const cur = video.currentTime || 0;
      const pct = dur > 0 ? (cur / dur) * 100 : 0;
      $('scrub-progress').style.width = `${pct}%`;
      $('scrub-thumb').style.left = `${pct}%`;
      $('vc-time').textContent = `${formatTime(cur)} / ${formatTime(dur)}`;
      $('vc-play').textContent = video.paused ? '▶' : '❚❚';
      $('vc-mute').textContent = video.muted ? '🔇' : '🔊';
      if (video.buffered.length > 0 && dur > 0) {
        const bufEnd = video.buffered.end(video.buffered.length - 1);
        $('scrub-buffered').style.width = `${Math.min(100, (bufEnd / dur) * 100)}%`;
      }
    };

    video.addEventListener('timeupdate', updateProgressUI);
    video.addEventListener('loadedmetadata', updateProgressUI);
    video.addEventListener('progress', updateProgressUI);
    video.addEventListener('play', updateProgressUI);
    video.addEventListener('pause', updateProgressUI);
    video.addEventListener('volumechange', updateProgressUI);

    // Initialize Video Navigation-Bar Scrub Preview Engine!
    initVideoScrubPreviews(entry, src);
  }

  async function initVideoScrubPreviews(entry, src) {
    $('scrub-sprite').classList.add('hidden');
    $('scrub-frame-img').classList.add('hidden');
    $('scrub-canvas').classList.remove('hidden');

    // Tier 1: Server-side ffmpeg 5x5 storyboard sprite (0ms instant scrubbing!)
    if (state.hasFfmpeg) {
      const encPath = `${encodeURIComponent(entry.root_id)}/${encodeRelPath(entry.rel_path)}`;
      try {
        const probeRes = await apiFetch(`/api/probe/${encPath}`);
        if (probeRes.status === 200) {
          const info = await probeRes.json();
          const spUrl = `/api/sprite/${encPath}`;
          // Preload sprite sheet image in background
          const loader = new Image();
          loader.onload = () => {
            if (!state.activeVideo) return;
            state.spriteInfo = info;
            state.spriteUrl = spUrl;
            const spEl = $('scrub-sprite');
            spEl.style.backgroundImage = `url("${spUrl}")`;
            spEl.style.backgroundSize = `${info.sprite_cols * info.tile_w}px ${info.sprite_rows * info.tile_h}px`;
            spEl.classList.remove('hidden');
            $('scrub-canvas').classList.add('hidden');
          };
          loader.src = spUrl;
          return;
        }
      } catch {
        // Fall through to zero-dependency client-side canvas frame previewer
      }
    }

    // Tier 2: Zero-dependency native client-side canvas scrub previewer (works without ffmpeg!)
    const helper = document.createElement('video');
    helper.src = src;
    helper.muted = true;
    helper.playsInline = true;
    helper.preload = 'metadata';
    helper.addEventListener('seeked', () => {
      state.scrubSeeking = false;
      const canvas = $('scrub-canvas');
      const ctx = canvas.getContext('2d');
      if (ctx && helper.videoWidth > 0) {
        ctx.fillStyle = '#000';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        const scale = Math.min(canvas.width / helper.videoWidth, canvas.height / helper.videoHeight);
        const w = helper.videoWidth * scale;
        const h = helper.videoHeight * scale;
        ctx.drawImage(helper, (canvas.width - w) / 2, (canvas.height - h) / 2, w, h);
      }
      if (state.scrubPendingTime !== null) {
        const next = state.scrubPendingTime;
        state.scrubPendingTime = null;
        requestCanvasPreviewFrame(next);
      }
    });
    state.scrubHelperVideo = helper;
  }

  function requestCanvasPreviewFrame(t) {
    const helper = state.scrubHelperVideo;
    if (!helper || !Number.isFinite(helper.duration) || helper.duration <= 0) return;
    const clamped = Math.max(0, Math.min(helper.duration - 0.05, t));
    if (state.scrubSeeking) {
      state.scrubPendingTime = clamped;
      return;
    }
    state.scrubSeeking = true;
    try {
      helper.currentTime = clamped;
    } catch {
      state.scrubSeeking = false;
    }
  }

  function showScrubPreviewAt(clientX) {
    const video = state.activeVideo;
    if (!video || !Number.isFinite(video.duration) || video.duration <= 0) return null;

    const bar = $('scrub-bar-wrap');
    const rect = bar.getBoundingClientRect();
    const ratio = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    const targetTime = ratio * video.duration;

    const preview = $('scrub-preview');
    preview.classList.remove('hidden');
    const halfW = 104;
    const xPos = Math.max(halfW, Math.min(rect.width - halfW, ratio * rect.width));
    preview.style.left = `${xPos}px`;
    $('scrub-time-label').textContent = formatTime(targetTime);

    if (state.spriteInfo && state.spriteUrl) {
      const totalTiles = state.spriteInfo.sprite_cols * state.spriteInfo.sprite_rows;
      const tileIdx = Math.min(totalTiles - 1, Math.floor(ratio * totalTiles));
      const col = tileIdx % state.spriteInfo.sprite_cols;
      const row = Math.floor(tileIdx / state.spriteInfo.sprite_cols);
      const spEl = $('scrub-sprite');
      spEl.style.backgroundPosition = `-${col * state.spriteInfo.tile_w}px -${row * state.spriteInfo.tile_h}px`;
      spEl.classList.remove('hidden');
      $('scrub-frame-img').classList.add('hidden');
    } else if (state.hasFfmpeg) {
      // Fallback exact frame endpoint while sprite loads
      const entry = state.lightboxItems[state.lightboxIndex];
      if (entry) {
        clearTimeout(state.scrubFrameTimer);
        state.scrubFrameTimer = setTimeout(() => {
          const img = $('scrub-frame-img');
          img.src = `/api/frame/${encodeURIComponent(entry.root_id)}/${encodeRelPath(entry.rel_path)}?t=${Math.floor(targetTime)}`;
          img.classList.remove('hidden');
          $('scrub-canvas').classList.add('hidden');
        }, 90);
      }
    } else {
      requestCanvasPreviewFrame(targetTime);
    }

    return targetTime;
  }

  // Security Modal
  async function openSecurityModal() {
    $('security-modal').classList.remove('hidden');
    const tlsChip = $('sec-tls-chip');
    tlsChip.textContent = state.tls ? 'HTTPS Encrypted' : 'HTTP Unencrypted';
    tlsChip.className = `sec-chip ${state.tls ? 'ok' : 'warn'}`;

    if (state.caFingerprint) {
      $('sec-fp-box').classList.remove('hidden');
      $('sec-fp-val').textContent = state.caFingerprint;
    } else {
      $('sec-fp-box').classList.add('hidden');
    }

    const list = $('sessions-list');
    list.innerHTML = '<div style="font-size:12px;color:var(--text-dim)">Loading...</div>';
    try {
      const res = await apiFetch('/api/sessions');
      const data = await res.json();
      list.innerHTML = '';
      for (const s of data.sessions || []) {
        const row = document.createElement('div');
        row.className = 'sess-row';
        row.innerHTML = `
          <div>
            <strong>${esc(s.user_agent)}</strong> ${s.is_current ? '<span style="color:var(--green)">(This device)</span>' : ''}
            <div style="font-size:11px;color:var(--text-dim)">${esc(s.client_ip)}</div>
          </div>
          <span style="font-family:monospace;font-size:11px;color:var(--text-dim)">${esc(s.id_prefix)}</span>
        `;
        list.appendChild(row);
      }
    } catch {
      list.innerHTML = '';
    }
  }

  function closeSidebarMobile() {
    $('sidebar').classList.remove('open');
    $('sidebar-backdrop').classList.add('hidden');
  }

  function syncControlUI() {
    $('sort-select').value = state.sortBy;
    $('btn-sort-order').textContent = state.sortOrder === 'asc' ? '↑' : '↓';
    $('btn-folders-first').classList.toggle('active', state.foldersFirst);
    $('btn-view-mode').textContent = state.viewMode === 'grid' ? '⊞' : '☰';
    $('btn-density').textContent = state.density.toUpperCase();
  }

  function bindEvents() {
    $('login-form').addEventListener('submit', handleLogin);

    // Sidebar toggle
    $('btn-sidebar').addEventListener('click', () => {
      const sb = $('sidebar');
      const open = sb.classList.toggle('open');
      $('sidebar-backdrop').classList.toggle('hidden', !open);
    });
    $('sidebar-backdrop').addEventListener('click', closeSidebarMobile);

    $('btn-refresh-drives').addEventListener('click', () => loadRoots(true));

    // Up one folder
    $('btn-back').addEventListener('click', () => {
      if (state.searchQuery) {
        clearSearchSilently();
        openLocation(state.currentRoot, state.currentPath);
        return;
      }
      if (state.breadcrumbs.length === 0) return;
      const parent =
        state.breadcrumbs.length >= 2
          ? state.breadcrumbs[state.breadcrumbs.length - 2].rel_path
          : '';
      openLocation(state.currentRoot, parent);
    });

    // Top Navigation Bar Preview Eye Button
    $('btn-nav-peek').addEventListener('click', () => {
      const pop = $('nav-peek-popover');
      if (!pop.classList.contains('hidden')) {
        closeNavPeek();
      } else {
        openNavPeek(state.currentRoot, state.currentPath);
      }
    });
    $('peek-close-btn').addEventListener('click', closeNavPeek);
    $('peek-open-btn').addEventListener('click', () => {
      if (state.peekTarget) {
        const { rootId, relPath } = state.peekTarget;
        closeNavPeek();
        clearSearchSilently();
        openLocation(rootId, relPath);
      }
    });

    // Split Quick Preview Pane Toggle
    $('btn-split-preview').addEventListener('click', () => {
      state.splitPreview = !state.splitPreview;
      $('btn-split-preview').classList.toggle('active', state.splitPreview);
      $('quick-preview-pane').classList.toggle('hidden', !state.splitPreview);
    });
    $('qp-close').addEventListener('click', () => {
      state.splitPreview = false;
      $('btn-split-preview').classList.remove('active');
      $('quick-preview-pane').classList.add('hidden');
    });
    $('qp-fullscreen').addEventListener('click', () => {
      if (state.selectedEntry) openLightboxForEntry(state.selectedEntry);
    });

    $('btn-theme').addEventListener('click', toggleTheme);
    $('btn-security').addEventListener('click', openSecurityModal);
    $('sec-close').addEventListener('click', () => $('security-modal').classList.add('hidden'));
    $('security-modal').addEventListener('click', (e) => {
      if (e.target === $('security-modal')) $('security-modal').classList.add('hidden');
    });

    $('btn-logout').addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
      $('security-modal').classList.add('hidden');
      closeLightbox();
      showAuthScreen('Vault locked.');
    });

    $('btn-revoke-others').addEventListener('click', async () => {
      const res = await apiFetch('/api/auth/revoke-others', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      toast(`Signed out ${data.revoked || 0} other device(s)`);
      openSecurityModal();
    });

    // Search & Scope
    const searchInput = $('search-input');
    searchInput.addEventListener('input', () => {
      state.searchQuery = searchInput.value;
      $('btn-search-clear').classList.toggle('hidden', !state.searchQuery);
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(
        runSearch,
        state.searchScope === 'folder' ? 50 : 280
      );
    });

    $('btn-search-clear').addEventListener('click', () => {
      clearSearchSilently();
      if (state.searchScope === 'folder') {
        applyClientFilterAndRender();
      } else {
        openLocation(state.currentRoot, state.currentPath);
      }
    });

    $('btn-search-scope').addEventListener('click', () => {
      const order = ['folder', 'deep', 'all'];
      const labels = { folder: 'Folder', deep: 'Deep', all: 'All Drives' };
      const next = order[(order.indexOf(state.searchScope) + 1) % order.length];
      state.searchScope = next;
      const btn = $('btn-search-scope');
      btn.textContent = labels[next];
      btn.classList.toggle('deep', next !== 'folder');
      $('search-extra-filters').classList.toggle('hidden', next === 'folder');
      if (state.searchQuery.trim() || state.minSize) runSearch();
    });

    $('min-size-select').addEventListener('change', (e) => {
      state.minSize = e.target.value;
      runSearch();
    });

    // Filter pills
    $('filter-pills').addEventListener('click', (e) => {
      const btn = e.target.closest('.pill');
      if (!btn) return;
      document.querySelectorAll('#filter-pills .pill').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      state.kindFilter = btn.dataset.kind || '';
      if (state.searchScope !== 'folder' && state.searchQuery.trim()) {
        runSearch();
      } else {
        applyClientFilterAndRender();
      }
    });

    // Sort controls
    $('sort-select').addEventListener('change', (e) => {
      state.sortBy = e.target.value;
      localStorage.setItem('lv_sort', state.sortBy);
      if (state.searchScope !== 'folder' && state.searchQuery.trim()) runSearch();
      else openLocation(state.currentRoot, state.currentPath);
    });

    $('btn-sort-order').addEventListener('click', () => {
      state.sortOrder = state.sortOrder === 'asc' ? 'desc' : 'asc';
      localStorage.setItem('lv_order', state.sortOrder);
      syncControlUI();
      if (state.searchScope !== 'folder' && state.searchQuery.trim()) runSearch();
      else openLocation(state.currentRoot, state.currentPath);
    });

    $('btn-folders-first').addEventListener('click', () => {
      state.foldersFirst = !state.foldersFirst;
      localStorage.setItem('lv_ff', state.foldersFirst ? '1' : '0');
      syncControlUI();
      openLocation(state.currentRoot, state.currentPath);
    });

    $('btn-view-mode').addEventListener('click', () => {
      state.viewMode = state.viewMode === 'grid' ? 'list' : 'grid';
      localStorage.setItem('lv_view', state.viewMode);
      syncControlUI();
      applyClientFilterAndRender();
    });

    $('btn-density').addEventListener('click', () => {
      const next = { s: 'm', m: 'l', l: 's' }[state.density] || 'm';
      state.density = next;
      localStorage.setItem('lv_density', next);
      syncControlUI();
      if (state.viewMode === 'grid') {
        $('media-container').className = `media-grid density-${next}`;
      }
    });

    // Lightbox navigation & touch swipe
    $('lb-close').addEventListener('click', closeLightbox);
    $('lb-prev').addEventListener('click', () => showLightboxItem(state.lightboxIndex - 1));
    $('lb-next').addEventListener('click', () => showLightboxItem(state.lightboxIndex + 1));

    let touchStartX = 0;
    let touchStartY = 0;
    $('lb-stage').addEventListener('touchstart', (e) => {
      if (e.touches.length !== 1 || state.isZoomed) return;
      touchStartX = e.touches[0].clientX;
      touchStartY = e.touches[0].clientY;
    }, { passive: true });
    $('lb-stage').addEventListener('touchend', (e) => {
      if (state.isZoomed || !e.changedTouches.length) return;
      const dx = e.changedTouches[0].clientX - touchStartX;
      const dy = e.changedTouches[0].clientY - touchStartY;
      if (Math.abs(dx) > 60 && Math.abs(dx) > Math.abs(dy) * 1.4) {
        if (dx < 0) showLightboxItem(state.lightboxIndex + 1);
        else showLightboxItem(state.lightboxIndex - 1);
      }
    }, { passive: true });

    // Custom Video Navigation Bar Press / Drag / Hover Preview!
    const scrubBar = $('scrub-bar-wrap');
    let isScrubbing = false;

    scrubBar.addEventListener('pointerdown', (e) => {
      isScrubbing = true;
      scrubBar.classList.add('scrubbing');
      scrubBar.setPointerCapture(e.pointerId);
      const t = showScrubPreviewAt(e.clientX);
      if (t !== null && state.activeVideo) {
        state.activeVideo.currentTime = t;
      }
    });

    scrubBar.addEventListener('pointermove', (e) => {
      if (isScrubbing) {
        const t = showScrubPreviewAt(e.clientX);
        if (t !== null && state.activeVideo) {
          state.activeVideo.currentTime = t;
        }
      } else if (e.pointerType === 'mouse') {
        showScrubPreviewAt(e.clientX);
      }
    });

    const endScrub = () => {
      isScrubbing = false;
      scrubBar.classList.remove('scrubbing');
      $('scrub-preview').classList.add('hidden');
    };
    scrubBar.addEventListener('pointerup', endScrub);
    scrubBar.addEventListener('pointercancel', endScrub);
    scrubBar.addEventListener('pointerleave', () => {
      if (!isScrubbing) $('scrub-preview').classList.add('hidden');
    });

    // Video control buttons
    $('vc-play').addEventListener('click', () => {
      const v = state.activeVideo;
      if (!v) return;
      if (v.paused) v.play().catch(() => {});
      else v.pause();
    });
    $('vc-rw').addEventListener('click', () => {
      if (state.activeVideo) state.activeVideo.currentTime = Math.max(0, state.activeVideo.currentTime - 10);
    });
    $('vc-ff').addEventListener('click', () => {
      const v = state.activeVideo;
      if (v && Number.isFinite(v.duration)) v.currentTime = Math.min(v.duration, v.currentTime + 10);
    });
    $('vc-speed').addEventListener('click', () => {
      const v = state.activeVideo;
      if (!v) return;
      state.speedIdx = (state.speedIdx + 1) % state.speeds.length;
      const sp = state.speeds[state.speedIdx];
      v.playbackRate = sp;
      $('vc-speed').textContent = `${sp}x`;
    });
    $('vc-mute').addEventListener('click', () => {
      if (state.activeVideo) state.activeVideo.muted = !state.activeVideo.muted;
    });
    $('vc-pip').addEventListener('click', async () => {
      const v = state.activeVideo;
      if (!v) return;
      try {
        if (document.pictureInPictureElement) await document.exitPictureInPicture();
        else if (v.requestPictureInPicture) await v.requestPictureInPicture();
        else if (v.webkitSetPresentationMode) v.webkitSetPresentationMode('picture-in-picture');
      } catch {
        toast('PiP unavailable on this browser');
      }
    });
    $('vc-fs').addEventListener('click', () => {
      const v = state.activeVideo;
      if (!v) return;
      if (v.webkitEnterFullscreen) v.webkitEnterFullscreen();
      else if (v.requestFullscreen) v.requestFullscreen().catch(() => {});
    });

    // Close nav peek when clicking outside
    document.addEventListener('click', (e) => {
      const pop = $('nav-peek-popover');
      if (pop.classList.contains('hidden')) return;
      if (!pop.contains(e.target) && !e.target.closest('#btn-nav-peek') && !e.target.closest('.crumb-btn') && !e.target.closest('.root-peek-btn')) {
        closeNavPeek();
      }
    });

    // Keyboard shortcuts (iPad Magic Keyboard & Desktop)
    document.addEventListener('keydown', (e) => {
      if (!$('lightbox').classList.contains('hidden')) {
        if (e.key === 'Escape') closeLightbox();
        else if (e.key === 'ArrowLeft') showLightboxItem(state.lightboxIndex - 1);
        else if (e.key === 'ArrowRight') showLightboxItem(state.lightboxIndex + 1);
        else if (e.key === ' ' && state.activeVideo) {
          e.preventDefault();
          if (state.activeVideo.paused) state.activeVideo.play().catch(() => {});
          else state.activeVideo.pause();
        } else if (e.key === 'm' && state.activeVideo) {
          state.activeVideo.muted = !state.activeVideo.muted;
        }
      } else if (e.key === 'Escape') {
        closeNavPeek();
        $('security-modal').classList.add('hidden');
      }
    });
  }

  bootstrap();
})();
