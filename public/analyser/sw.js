const CACHE='nexa-lmis-shell-v2';
const CORE=['/','/index.html','/manifest.webmanifest','/nexa-logo.svg'];

function isApi(request){
  return new URL(request.url).pathname.startsWith('/api/');
}

function shouldCache(request){
  const url=new URL(request.url);
  if(url.origin!==self.location.origin || request.method!=='GET') return false;
  if(isApi(request)) return false;
  return request.destination==='document' ||
    request.destination==='script' ||
    request.destination==='style' ||
    request.destination==='image' ||
    request.destination==='font' ||
    CORE.includes(url.pathname);
}

self.addEventListener('install',event=>{
  event.waitUntil(
    caches.open(CACHE)
      .then(cache=>cache.addAll(CORE))
      .then(()=>self.skipWaiting())
  );
});

self.addEventListener('activate',event=>{
  event.waitUntil(
    caches.keys()
      .then(keys=>Promise.all(
        keys.filter(key=>key.startsWith('nexa-lmis-') && key!==CACHE)
          .map(key=>caches.delete(key))
      ))
      .then(()=>self.clients.claim())
  );
});

self.addEventListener('fetch',event=>{
  const request=event.request;
  if(!shouldCache(request)) return;

  const url=new URL(request.url);

  if(request.destination==='document' || url.pathname==='/'){
    event.respondWith(
      fetch(request)
        .then(response=>{
          if(response.ok){
            const copy=response.clone();
            caches.open(CACHE).then(cache=>cache.put(request,copy)).catch(()=>{});
          }
          return response;
        })
        .catch(()=>caches.match('/index.html'))
    );
    return;
  }

  event.respondWith(
    caches.match(request)
      .then(cached=>cached || fetch(request).then(response=>{
        if(response.ok){
          const copy=response.clone();
          caches.open(CACHE).then(cache=>cache.put(request,copy)).catch(()=>{});
        }
        return response;
      }))
  );
});
