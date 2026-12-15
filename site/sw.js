const CACHE='vigirok-v5-rc3-workspace';
const SHELL=['./','./index.html','./app.js','./center.html','./center.js','./center.css','./radar.css','./radar.js','./manifest.webmanifest','./icons/icon-192.png','./icons/icon-512.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('vigirok-')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
// Network first. No offline fallback for alert data: never silently show stale alerts.
self.addEventListener('fetch',e=>{if(e.request.method!=='GET'||new URL(e.request.url).origin!==self.location.origin||/\/(data|center)\.json$/.test(new URL(e.request.url).pathname) || new URL(e.request.url).pathname.includes('/cve-details/') || new URL(e.request.url).pathname.endsWith('.pdf'))return;e.respondWith(fetch(e.request).catch(()=>caches.match(e.request).then(r=>r||(e.request.mode==='navigate'?caches.match('./index.html'):Response.error()))))});
