// Keeps Elpis working offline: the app files are cached on first visit.
const CACHE = 'elpis-v33';
const SHELL = ['./', './index.html', './app.js', './app.css', './manifest.webmanifest', './apple-touch-icon.png', './icon-192.png', './icon-512.png', './welcome-card.jpg', './campus-model.webp'];
self.addEventListener('install', (e) => {
  // cache: 'reload' skips the browser's own cache, so a new version never stores old files.
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL.map((u) => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  const isFont = url.hostname === 'fonts.googleapis.com' || url.hostname === 'fonts.gstatic.com';
  if (url.origin !== location.origin && !isFont) return;
  // Videos are streamed in pieces (range requests); let the browser handle them directly.
  if (req.headers.has('range') || /\.mp4$/.test(url.pathname)) return;
  // 3D campus models: kept on the phone once downloaded (cache first), so they open instantly next time.
  // A new app version clears the old cache, so an updated model is fetched again.
  if (url.origin === location.origin && /\.glb$/.test(url.pathname)) {
    e.respondWith(caches.open(CACHE).then((c) => c.match(req).then((hit) => hit || fetch(req).then((res) => { if (res.ok) c.put(req, res.clone()); return res; }))));
    return;
  }
  // The app itself (pages, app.js, app.css, manifest): always ask GitHub whether there is a newer copy
  // ('no-cache' checks with the server; unchanged files come back as a tiny "not modified").
  // Without this, browsers may reuse a copy up to 10 minutes old after an upload.
  const isApp = url.origin === location.origin && (req.mode === 'navigate' || /\.(html|js|css|webmanifest)$/.test(url.pathname) || url.pathname.endsWith('/'));
  // Network first, cache as fallback when offline.
  e.respondWith(
    (isApp ? fetch(req.url, { cache: 'no-cache', credentials: 'same-origin' }) : fetch(req)).then((res) => {
      // Pages are saved under one name, so offline always opens the newest saved version.
      if (res.ok || res.type === 'opaque') { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req.mode === 'navigate' ? './index.html' : req, copy)); }
      return res;
    }).catch(() => (req.mode === 'navigate' ? caches.match('./index.html') : caches.match(req))
      .then((hit) => hit || caches.match(req, { ignoreSearch: true }))
      .then((hit) => hit || caches.match('./index.html')))
  );
});
