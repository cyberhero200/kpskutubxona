// Mutolaaxona service worker: the page opens without internet, and the library list shown is the last one seen.
// Books and chapters saved for offline are kept by the page itself, in the "kps-offline" cache.
const VER = 'kps-v1';
const SHELL = ['/', '/manifest.webmanifest', '/icons/icon-192.png', '/icons/icon-512.png', '/icons/apple-touch-icon.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(VER).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k.startsWith('kps-v') && k !== VER).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

const fresh = async (req, key) => {   // network first; the copy is kept for when the network is gone
  const c = await caches.open(VER);
  try {
    const res = await fetch(req);
    if (res.ok) c.put(key || req, res.clone());
    return res;
  } catch (err) {
    const hit = await c.match(key || req, { ignoreSearch: !key });
    if (hit) return hit;
    throw err;
  }
};
const kept = async (req) => {   // cache first, for files that never change under the same name
  const c = await caches.open(VER), hit = await c.match(req);
  if (hit) return hit;
  const res = await fetch(req);
  if (res.ok) c.put(req, res.clone());
  return res;
};

self.addEventListener('fetch', (e) => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== self.location.origin) return;   // uploads, sign-ins and storage links go straight to the network
  if (url.pathname.startsWith('/offline/')) {   // saved books: only from the page's own cache
    e.respondWith(caches.match(req).then((hit) => hit || new Response('', { status: 404 })));
    return;
  }
  if (req.mode === 'navigate') { e.respondWith(fresh(req, '/')); return; }
  if (url.pathname.startsWith('/vendor/') || url.pathname.startsWith('/icons/')) { e.respondWith(kept(req)); return; }
  // the public library list (never a signed-in or desk answer): last copy when offline
  if (url.pathname === '/api/library' && !url.search && !req.headers.get('authorization')) { e.respondWith(fresh(req)); return; }
});
