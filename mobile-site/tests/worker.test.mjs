import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import vm from 'node:vm';
import worker from '../worker/index.js';

const setup=()=>{
  const db=new DatabaseSync(':memory:');
  db.exec(readFileSync(new URL('../drizzle/0000_latest.sql',import.meta.url),'utf8'));
  const env={INGEST_TOKEN:randomBytes(32).toString('hex'),DB:{prepare(sql){
    const stmt=db.prepare(sql);
    return {first:async()=>stmt.get(),bind:(...args)=>({first:async()=>stmt.get(...args)})};
  }}};
  const url='https://sample.invalid/api/summary';
  const get=(path='/api/summary',headers={'oai-authenticated-user-id':'mock'})=>
    worker.fetch(new Request(new URL(path,url),{headers}),env);
  const post=(data,headers={})=>worker.fetch(new Request(url,{method:'POST',
    headers:{'Content-Type':'application/json',Authorization:'Bearer '+env.INGEST_TOKEN,...headers},
    body:typeof data==='string'?data:JSON.stringify(data)}),env);
  const sample={version:1,checkedAt:new Date(Date.now()-5000).toISOString(),
    ttlSeconds:120,status:'down',counts:{ok:4,down:1,unknown:1}};
  return {db,env,get,post,sample};
};
test('visitor identity, push credential and cache boundaries',async()=>{
 const {get,post,env,sample}=setup();
 assert.equal((await get('/',{})).status,401);
 assert.equal((await get('/api/summary',{Authorization:'Bearer '+env.INGEST_TOKEN})).status,401);
 assert.equal((await get('/api/summary?token=x')).status,404);
 assert.equal((await post(sample,{Authorization:'Bearer invalid'})).status,403);
 delete env.INGEST_TOKEN;
 assert.equal((await post(sample)).status,403);
 const res=await get();
 assert.match(res.headers.get('cache-control'),/no-store/);
 assert.equal((await res.json()).checkedAt,null);
});
test('valid snapshot, idempotent storage, replay refusal and newer recovery',async()=>{
 const {db,get,post,sample}=setup();
 assert.equal((await post(sample)).status,200);
 assert.deepEqual(await (await get()).json(),sample);
 assert.equal((await post(sample)).status,409);
 assert.equal((await post({...sample,checkedAt:new Date(Date.now()-10000).toISOString()})).status,409);
 const next={...sample,checkedAt:new Date(Date.now()-1000).toISOString(),status:'ok',counts:{ok:9,down:0,unknown:0}};
 assert.equal((await post(next)).status,200);
 assert.deepEqual(await (await get()).json(),next);
 assert.equal(db.prepare('SELECT count(*) AS n FROM latest').get().n,1);
});
test('no labels, nested data, invalid timestamps, stale, future, non-JSON or large requests',async()=>{
 const {db,sample,post}=setup();
 for (const input of [
   null,'[]','{', {...sample,origin:'test'}, {...sample,counts:{...sample.counts,ip:'example'}},
   {...sample,checkedAt:null}, {...sample,checkedAt:'2026-02-30T00:00:00Z'}, {...sample,ttlSeconds:901},
   {...sample,status:'ok'}, {...sample,counts:{...sample.counts,down:-1}}, {...sample,counts:{...sample.counts,ok:1.5}}
 ])assert.equal((await post(input)).status,400);
 for(const delta of [-180000,300000])assert.equal((await post({...sample,checkedAt:new Date(Date.now()+delta).toISOString()})).status,422);
 assert.equal((await post('a'.repeat(1025))).status,413);
 assert.equal((await post(sample,{'Content-Type':'text/plain'})).status,415);
 assert.equal(db.prepare('SELECT count(*) AS n FROM latest').get().n,0);
});
test('stale snapshot hides previous counts; missing DB is not healthy',async()=>{
 const {db,get,sample,env}=setup();
 sample.checkedAt=new Date(Date.now()-150000).toISOString();
 db.prepare('INSERT INTO latest VALUES (1,?)').run(JSON.stringify(sample));
 const state=await (await get()).json();
 assert.equal(state.status,'unknown');
 assert.equal(state.checkedAt,sample.checkedAt);
 assert.deepEqual(state.counts,{ok:0,down:0,unknown:0});
 delete env.DB;
 assert.equal((await get()).status,503);
});
test('phone UI refresh, stale timeout, fail closed and recovery with mocked DOM + HTTP',async()=>{
 const {post,sample,get,env}=setup();
 const res=await get('/');
 const html=await res.text();
 const nonce=html.match(/<script nonce="([^"]+)">/)[1];
 assert.ok(res.headers.get('content-security-policy').includes('nonce-'+nonce));
 assert.ok(!html.includes(env.INGEST_TOKEN));
 const script=html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)[1];
 const dom=new Map();
 const byId=id=>{
   if(!dom.has(id))dom.set(id,{_text:'',get textContent(){return this._text;},set textContent(v){this._text=String(v);},dataset:{},classList:{toggle(){}},removeAttribute(){},toggleAttribute(){}});
   return dom.get(id);
 };
 let online=true, ms=0, tick;
 const run={Intl,Date,AbortController,setTimeout,clearTimeout,
   document:{getElementById:byId,hidden:false,addEventListener(){}},window:{addEventListener(){}},
   fetch:async path=>{if(!online)throw Error();return get(path);},performance:{now:()=>ms},setInterval:f=>{tick=f;}};
 await vm.runInNewContext(script,run);
 assert.equal(byId('title').textContent,'첫 신호 대기 중');
 await post(sample); await byId('refresh').onclick();
 assert.equal(byId('down').textContent,'1');
 assert.equal(byId('title').textContent,'장애 1건');
 ms+=130000;tick();assert.equal(byId('tag').textContent,'확인 불가');
 assert.equal(byId('down').textContent,'—');
 online=false;await byId('refresh').onclick();assert.equal(byId('title').textContent,'요약을 읽지 못했어요');
 online=true;await post({...sample,checkedAt:new Date(Date.now()-500).toISOString(),status:'ok',counts:{ok:2,down:0,unknown:0}});
 await byId('refresh').onclick();assert.equal(byId('title').textContent,'모두 정상이에요');
});
