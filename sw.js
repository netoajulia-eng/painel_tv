'use strict';
// Version the cache whenever the static package changes.
const PREFIX = 'painel-tv-pwa:' + self.registration.scope + ':';
const CACHE = PREFIX + '6.5.0';
const ROOT = new URL('./', self.registration.scope);
const STATIC = ['index.html', 'local-worker.js', 'manifest.json', 'icon-192.png', 'icon-512.png', 'icon-maskable-512.png'];
const ASSETS = new Set(STATIC.map(path => new URL(path, ROOT).href));
const INDEX = new URL('index.html', ROOT).href;

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    // Only public app-shell files. Never include credentials or private API data.
    await cache.addAll([...ASSETS]);
    await self.skipWaiting();
  })());
});
self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter(key => key.startsWith(PREFIX) && key !== CACHE).map(key => caches.delete(key)));
    await self.clients.claim();
  })());
});
self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  // Do not intercept GitHub API requests, remote downloads, other sites or credentials.
  if (url.origin !== ROOT.origin || req.headers.has('Authorization')) return;
  const isPanelNavigation = req.mode === 'navigate' && !url.search &&
    (url.pathname === ROOT.pathname || url.pathname === new URL(INDEX).pathname);
  if (isPanelNavigation) {
    event.respondWith((async () => {
      try {
        // Load the current deployment whenever online; cache the public HTML only.
        const response = await fetch(req, { cache: 'no-store' });
        if (response.ok && response.type === 'basic' && new URL(response.url).origin === ROOT.origin) {
          try {
            const cache = await caches.open(CACHE);
            await cache.put(INDEX, response.clone());
          } catch { /* Online operation still works if caching is unavailable. */ }
        }
        return response;
      } catch {
        return (await caches.open(CACHE)).match(INDEX).then(cached =>
          cached || new Response('Painel indisponível. Conecte-se à internet e tente novamente.', {
            status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' }
          })
        );
      }
    })());
    return;
  }
  if (ASSETS.has(url.href)) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE);
      const cached = await cache.match(req);
      if (cached) return cached;
      return fetch(req);
    })());
  }
});
