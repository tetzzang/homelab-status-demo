// A single aggregate is stored. Never log the request, bearer token, or source data.
const PATH = '/api/summary';
const MAX_BYTES = 1024;
const headers = {
  'Cache-Control': 'private, no-store, max-age=0', 'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
  'X-Robots-Tag': 'noindex, nofollow, noarchive', 'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
};
function json(data, status = 200) {
  return Response.json(data, {status, headers:{...headers, 'X-Server-Time': String(Date.now())}});
}
const fail = (status) => json({error:status}, status);
const empty = (checkedAt = null, ttlSeconds = 120) => ({
  version:1, checkedAt, ttlSeconds, status:'unknown', counts:{ok:0, down:0, unknown:0}
});
const hasKeys = (value, keys) => value !== null && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length === keys.length && keys.every(k=>Object.hasOwn(value,k));
function normalize(raw) {
  if (!hasKeys(raw, ['version','checkedAt','ttlSeconds','status','counts']) || raw.version !== 1) return null;
  const {checkedAt,ttlSeconds,counts,status} = raw;
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 30 || ttlSeconds > 900) return null;
  if (!hasKeys(counts, ['ok','down','unknown']) ||
      !Object.values(counts).every(n=>Number.isInteger(n) && n >= 0 && n <= 10000)) return null;
  const {ok,down,unknown} = counts;
  if (status !== (down ? 'down' : unknown || !ok ? 'unknown' : 'ok')) return null;
  if (typeof checkedAt !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(checkedAt)) return null;
  const ms = Date.parse(checkedAt);
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0,19) !== checkedAt.slice(0,19)) return null;
  return {version:1,checkedAt:new Date(ms).toISOString(),ttlSeconds,status,counts:{ok,down,unknown}};
}
function fresh(sample) {
  const age = Date.now() - Date.parse(sample.checkedAt);
  return age >= 0 && age < sample.ttlSeconds * 1000;
}
async function authenticated(request, token) {
  if (typeof token !== 'string' || !/^[A-Za-z0-9._~+\/=-]{32,256}$/.test(token)) return false;
  const h = request.headers.get('Authorization') || '';
  if (!h.startsWith('Bearer ') || h.length > 263) return false;
  const hash = async s => new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)));
  const [a,b] = await Promise.all([hash(h.slice(7)),hash(token)]);
  let mismatch = 0;
  for (let i=0; i<a.length; i++) mismatch |= a[i]^b[i];
  return mismatch === 0;
}
async function parse(request) {
  if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json' ||
      request.headers.has('content-encoding')) return fail(415);
  if (!request.body) return fail(400);
  if (Number(request.headers.get('content-length')) > MAX_BYTES) return fail(413);
  const reader = request.body.getReader();
  const buf = new Uint8Array(MAX_BYTES);
  let length = 0;
  try {
    while (true) {
      const {done,value} = await reader.read();
      if (done) break;
      if (length + value.byteLength > MAX_BYTES) { void reader.cancel().catch(()=>{}); return fail(413); }
      buf.set(value,length);
      length += value.byteLength;
    }
    const raw = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,length)));
    return normalize(raw) || fail(400);
  } catch { return fail(400); }
}
async function receive(request,env) {
  if (!await authenticated(request,env.INGEST_TOKEN)) return fail(403);
  const sample = await parse(request);
  if (sample instanceof Response) return sample;
  if (!fresh(sample)) return fail(422);
  const row = await env.DB.prepare(
    'INSERT INTO latest (id,payload) VALUES (1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload ' +
    "WHERE json_extract(excluded.payload,'$.checkedAt') > json_extract(latest.payload,'$.checkedAt') RETURNING payload"
  ).bind(JSON.stringify(sample)).first();
  return row ? json({accepted:true}) : fail(409);
}
async function summary(env) {
  const row = await env.DB.prepare('SELECT payload FROM latest WHERE id=1').first();
  if (!row) return json(empty());
  const sample = normalize(JSON.parse(row.payload));
  if (!sample) return fail(503);
  return json(fresh(sample) ? sample : empty(sample.checkedAt,sample.ttlSeconds));
}
export default {
  async fetch(request,env) {
    try {
      const url = new URL(request.url);
      if (url.search || !['/',PATH].includes(url.pathname)) return fail(404);
      if (request.method === 'POST' && url.pathname === PATH) return await receive(request,env);
      if (request.method !== 'GET') return fail(405);
      // Sites enforces owner-private access; a service credential is not a person.
      if (!request.headers.get('oai-authenticated-user-id')) return fail(401);
      if (url.pathname === PATH) return await summary(env);
      const nonce = crypto.randomUUID().replaceAll('-','');
      return new Response(page.replaceAll('__NONCE__',nonce),{
        headers:{...headers,'Content-Type':'text/html; charset=utf-8',
          'Content-Security-Policy':"default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}
      });
    } catch { return fail(503); }
  }
};

const page = `<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#091317"><title>홈랩 신호</title>
<style nonce="__NONCE__">
:root{color-scheme:dark;--sub:#a4b5ba;--ok:#6ceac3;--down:#ff967f;--hold:#ffd37d}
*{box-sizing:border-box}
body{margin:0;background:#091317;color:#f2f7f9;font:1rem/1.55 -apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo","Malgun Gothic",sans-serif;word-break:keep-all;letter-spacing:-.02em}
main{width:min(100% - 2.25rem,35rem);margin:auto;padding:max(env(safe-area-inset-top),1.375rem) 0 max(env(safe-area-inset-bottom),2rem)}
header,.row,footer,.brand,button,.reading{display:flex;align-items:center}
header,.row,footer{justify-content:space-between;gap:.65rem}
.brand{font-size:1rem;font-weight:700;gap:.625rem;letter-spacing:-.03em}
svg{display:block;flex:none}
button{font:inherit;font-size:.9rem;color:#dae8eb;border:1px solid #34484d;background:#122227;border-radius:50rem;padding:.6rem .87rem;min-height:44px;gap:.44rem;cursor:pointer}
button:hover{background:#20373b}button:focus-visible,summary:focus-visible{outline:3px solid #74d8df;outline-offset:5px}button:disabled{cursor:wait;color:var(--sub)}
.panel{--tone:#a7c3d1;position:relative;isolation:isolate;overflow:hidden;background:linear-gradient(138deg,#192b32,#102126);border:1px solid #30454d;border-radius:1.5rem;margin:1.55rem 0 1rem;padding:1.32rem 1.25rem 1.45rem}
.panel[data-mode=ok]{--tone:var(--ok)}.panel[data-mode=down]{--tone:var(--down)}.panel[data-mode=unknown]{--tone:var(--hold)}
.radar{position:absolute;top:-3.95rem;right:-4rem;width:16rem;color:var(--tone);opacity:.35;z-index:-1}
.label{color:var(--sub);font-size:.89rem}
h1{font-size:clamp(1.83rem,7vw,2.45rem);line-height:1.28;margin:1.9rem 0 .45rem;font-weight:730;letter-spacing:-.055em}
.reading{font-size:.9rem;font-weight:650;color:var(--tone);gap:.55rem}
.reading:before{content:"";width:.58rem;height:.58rem;border-radius:50%;background:currentColor;box-shadow:0 0 0 .29rem color-mix(in srgb,currentColor 10%,transparent)}
p{margin:0;color:#c1d1d6;font-size:1rem}
.counts{margin-top:1.65rem;padding-top:1.23rem;display:grid;grid-template-columns:repeat(3,1fr);border-top:1px solid #33494f}
.counts div{text-align:center}
.counts div+div{border-left:1px solid #33494f}
.counts b{display:block;font-size:1.88rem;letter-spacing:-.045em;line-height:1.25;font-variant-numeric:tabular-nums}
.counts span{display:block;font-size:.88rem;color:#c3d1d5;margin-top:.25rem}
.has #ok{color:var(--ok)}.has #down:not([data-zero]){color:var(--down)}.has #unknown:not([data-zero]){color:var(--hold)}
.box{background:#101e23;border:1px solid #243a41;border-radius:1.25rem;padding:1.15rem 1.25rem}
.row{align-items:baseline;flex-wrap:wrap}.row+.row{margin-top:.875rem}
time,.value{font-size:.975rem;font-weight:570;letter-spacing:-.01em;font-variant-numeric:tabular-nums}
footer{padding:.9rem .22rem;color:var(--sub);font-size:.84rem}
details{border-top:1px solid #263b42;margin-top:.65rem;padding:.9rem .2rem}
summary{cursor:pointer;font-size:.95rem;color:#c5d4d9;min-height:2.5rem;padding:.45rem 0}
details p{font-size:.93rem;line-height:1.7;color:var(--sub);margin:.25rem 0 .6rem}
@media(min-width:580px){main{padding-top:clamp(2.2rem,10vh,7rem)}.panel{padding:2rem}.box{padding:1.3rem 2rem}.counts{margin-top:2rem;padding-top:1.55rem}}
@media(max-width:340px){main{width:calc(100% - 1.5rem)}.panel,.box{padding:1rem}.brand{gap:.375rem}.radar{opacity:.25}}
</style></head>
<body><main>
<header><div class="brand"><svg width="32" height="32" viewBox="0 0 32 32" fill="none" aria-hidden="true"><rect width="32" height="32" rx="10" fill="#6ceac3"/><path d="M6 17h5l3-8 4 14 3-8h5" stroke="#0a2522" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round"/></svg>홈랩 신호</div>
<button id="refresh" type="button"><svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17 8a7.2 7.2 0 1 0-.9 6M17 3v5h-5"/></svg>새로고침</button></header>
<section class="panel" id="panel" aria-live="polite" aria-atomic="true">
<svg class="radar" viewBox="0 0 250 250" fill="none" stroke="currentColor" aria-hidden="true"><defs><linearGradient id="ray"><stop stop-color="currentColor" stop-opacity="0"/><stop offset="1" stop-color="currentColor" stop-opacity=".44"/></linearGradient></defs><g opacity=".53"><circle cx="125" cy="125" r="110"/><circle cx="125" cy="125" r="80"/><circle cx="125" cy="125" r="50"/><circle cx="125" cy="125" r="20"/><path d="M125 10v230M10 125h230" stroke-dasharray="2 5"/></g><path d="M125 125 32 66a110 110 0 0 1 77-50Z" fill="url(#ray)" stroke="none"/><path d="M125 125 109 16"/><circle cx="125" cy="125" r="5" fill="currentColor"/></svg>
<div id="tag" class="reading">확인 중</div><h1 id="title">상태를 불러오는 중</h1>
<p id="info">최근 수신한 점검 기록을 확인하고 있어요.</p>
<div class="counts" id="counts"><div><b id="ok">—</b><span>정상</span></div><div><b id="down">—</b><span>장애</span></div><div><b id="unknown">—</b><span>확인 불가</span></div></div>
</section>
<section class="box" aria-label="최근 갱신 정보">
<div class="row"><span class="label">마지막 점검</span><time id="checked">—</time></div>
<div class="row"><span class="label">정보 유효 시간</span><span class="value" id="ttl">—</span></div></section>
<footer><span>한국 시간 기준</span><span id="timer">30초마다 자동 조회</span></footer>
<details><summary>상태는 어떻게 판단하나요?</summary>
<p>내부 수집기가 보낸 점검 결과만 표시해요. 응답하지 않는 항목이 있으면 ‘장애’, 수집에 실패하거나 유효 시간이 지나면 ‘확인 불가’로 표시해요. 기록이 끊겼다고 집 전체가 멈춘 건 아니에요.</p>
<p>서버 주소, 로그, 서비스별 정보는 받지 않아요. 자세한 원인은 집 네트워크 또는 WireGuard에 연결한 뒤 내부 상태판에서 확인하세요.</p>
</details><noscript>상태를 보려면 자바스크립트를 켜 주세요.</noscript>
</main>
<script nonce="__NONCE__">
'use strict';
const byId = id=>document.getElementById(id);
const put = (id,value)=>{ if(byId(id).textContent!==String(value))byId(id).textContent=value; };
const date = new Intl.DateTimeFormat('ko-KR',{timeZone:'Asia/Seoul',month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
let snapshot=null, pending=false, next=0, error=false, login=false;
function draw(){
 const sample=snapshot?.sample, ms=Date.parse(sample?.checkedAt);
 const age=sample?snapshot.serverTime-ms+Math.max(0,Date.now()-snapshot.read,performance.now()-snapshot.mono):0;
 const stale=Number.isFinite(ms)&&(age>=sample.ttlSeconds*1000||age<0);
 const current=!error&&Number.isFinite(ms)&&!stale;
 const c=sample?.counts;
 const mode=login?'login':error?'error':!sample?'pending':!Number.isFinite(ms)?'empty':stale?'stale':sample.status;
 const view={
  login:['확인 불가','로그인이 필요해요','이 페이지를 다시 열어 로그인해 주세요.'],
  error:['확인 불가','요약을 읽지 못했어요','연결을 확인한 뒤 다시 시도해 주세요.'],
  pending:['확인 중','상태를 불러오는 중','최근 수신한 점검 기록을 확인하고 있어요.'],
  empty:['확인 불가','첫 신호 대기 중','아직 수집기에서 보낸 점검 기록이 없어요.'],
  stale:['확인 불가','갱신이 멈췄어요','이전 상태는 숨겼어요. 내부 수집기와 연결을 확인하세요.'],
  ok:['정상','모두 정상이에요','점검한 '+c?.ok+'개 항목이 모두 응답했어요.'],
  down:['장애','장애 '+c?.down+'건','내부 상태판에서 영향을 받은 항목을 확인하세요.'],
  unknown:['확인 불가','점검이 필요해요','일부 또는 전체 항목의 상태를 확인할 수 없어요.']
 }[mode];
 const panel=byId('panel');
 panel.dataset.mode=['error','stale','login'].includes(mode)?'unknown':mode;
 put('tag',view[0]);put('title',view[1]);put('info',view[2]);
 const counted=current&&(c.ok+c.down+c.unknown)>0;
 byId('counts').classList.toggle('has',counted);
 for(const k of ['ok','down','unknown']){
   put(k,counted?c[k]:'—');byId(k).toggleAttribute('data-zero',!c?.[k]);
 }
 put('checked',Number.isFinite(ms)?date.format(ms):'—');
 if(Number.isFinite(ms))byId('checked').dateTime=sample.checkedAt;else byId('checked').removeAttribute('datetime');
 put('ttl',Number.isFinite(ms)?(sample.ttlSeconds%60===0?(sample.ttlSeconds/60)+'분':sample.ttlSeconds+'초'):'—');
 put('timer',pending?'조회 중…':Math.max(0,Math.ceil((next-Date.now())/1000))+'초 후 다시 조회');
}
async function refresh(){
 if(pending)return;pending=true;byId('refresh').disabled=true;draw();
 const control=new AbortController(),limit=setTimeout(()=>control.abort(),7000);
 const read=Date.now(),mono=performance.now();
 try{
   const res=await fetch('/api/summary',{cache:'no-store',redirect:'error',signal:control.signal});
   login=[401,403].includes(res.status);
   if(!res.ok)throw Error();
   const sample=await res.json(), serverTime=Number(res.headers.get('X-Server-Time'));
   if(sample?.version!==1||!sample.counts||!['ok','down','unknown'].includes(sample.status)||!Number.isFinite(serverTime)||serverTime<=0)throw Error();
   snapshot={sample,serverTime,read,mono}; error=false;
 }catch{error=true;}
 finally{clearTimeout(limit);next=Date.now()+30000;pending=false;byId('refresh').disabled=false;draw();}
}
byId('refresh').onclick=refresh;
document.addEventListener('visibilitychange',()=>{if(!document.hidden){draw();refresh();}});
window.addEventListener('pageshow',e=>{if(e.persisted){draw();refresh();}});
setInterval(()=>{if(!document.hidden){draw();if(Date.now()>=next)refresh();}},1000);
refresh();
</script></body></html>`;
