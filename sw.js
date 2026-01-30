const CACHE_NAME = 'textshare-v5-ultimate-v3';
const ASSETS_TO_CACHE = [
    '/',
    '/index.php',
    '/favicon.ico',
    '/favicon.svg',
    'https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js',
    'https://cdn.jsdelivr.net/npm/marked/marked.min.js',
    'https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/styles/atom-one-dark.min.css',
    'https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/highlight.min.js',
    'https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js',
    'https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.2.0/crypto-js.min.js',
    'https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=Outfit:wght@400;700&family=JetBrains+Mono&display=swap'
];

self.addEventListener('install', (event) => {
    event.waitUntil(
        caches.open(CACHE_NAME).then((cache) => {
            return cache.addAll(ASSETS_TO_CACHE).catch((error) => {
                console.log('Cache install error:', error);
            });
        })
    );
    self.skipWaiting();
});

self.addEventListener('fetch', (event) => {
    // Only cache GET requests
    if (event.request.method !== 'GET') return;

    // Skip caching for _tmp directory and uploads
    if (event.request.url.includes('/_tmp/') || event.request.url.includes('/uploads/')) {
        event.respondWith(
            fetch(event.request, { redirect: 'follow' })
                .catch(() => new Response('Network error', { status: 503 }))
        );
        return;
    }

    // Network first for HTML/PHP to get fresh content, falling back to cache
    if (event.request.headers.get('Accept') && event.request.headers.get('Accept').includes('text/html')) {
        event.respondWith(
            fetch(event.request, { redirect: 'follow' })
                .then((response) => {
                    if (!response || response.status === 0) {
                        throw new Error('Invalid response');
                    }
                    // Cache successful responses (including redirects)
                    if (response.ok || response.type === 'opaque') {
                        const responseClone = response.clone();
                        caches.open(CACHE_NAME).then((cache) => {
                            cache.put(event.request, responseClone).catch(() => {});
                        });
                    }
                    return response;
                })
                .catch(() => caches.match(event.request).then((cached) => {
                    return cached || new Response('Offline - No cached version available', {
                        status: 503,
                        statusText: 'Service Unavailable'
                    });
                }))
        );
        return;
    }

    // Cache first for static assets with better error handling
    event.respondWith(
        caches.match(event.request).then((cachedResponse) => {
            if (cachedResponse) {
                return cachedResponse;
            }
            return fetch(event.request, { redirect: 'follow' })
                .then((response) => {
                    if (!response || response.status === 0) {
                        return response;
                    }
                    // Cache successful responses
                    if (response.ok || response.type === 'opaque') {
                        const responseClone = response.clone();
                        caches.open(CACHE_NAME).then((cache) => {
                            cache.put(event.request, responseClone).catch(() => {});
                        });
                    }
                    return response;
                })
                .catch(() => {
                    // Return a proper error response instead of throwing
                    return new Response('Network error - could not fetch resource', {
                        status: 503,
                        statusText: 'Service Unavailable'
                    });
                });
        })
    );
});

self.addEventListener('activate', (event) => {
    const cacheWhitelist = [CACHE_NAME];
    event.waitUntil(
        caches.keys().then((cacheNames) => {
            return Promise.all(
                cacheNames.map((cacheName) => {
                    if (cacheWhitelist.indexOf(cacheName) === -1) {
                        console.log('Deleting old cache:', cacheName);
                        return caches.delete(cacheName);
                    }
                })
            );
        })
    );
    self.clients.claim();
});
