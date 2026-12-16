'use strict';
const $ = id => document.getElementById(id);
const stateText = {ok:'정상', down:'장애', unknown:'확인 불가'};
const probes = {tcp:'TCP',minecraft:'Minecraft Java',http:'HTTP',docker:'Docker',beszel:'Beszel 지표',kuma:'Kuma 모니터',observer:'읽기 전용 관측기',pending:'미설정'};
const rank = {down:0,unknown:1,ok:2};
const clock = iso => iso ? new Date(iso).toLocaleString('ko-KR',{
  timeZone:'Asia/Seoul',month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false
}) : '기록 없음';
const node = (tag, cls, text) => {
  const n=document.createElement(tag);
  if (cls) n.className=cls;
  if (text !== undefined) n.textContent=text;
  return n;
};
let current, loading=false, filter='all', fingerprint;
const expanded=new Set();
function rowElement(row) {
  const el=node('details');
  el.open=expanded.has(row.name);
  el.addEventListener('toggle',()=>{ if(el.isConnected) el.open?expanded.add(row.name):expanded.delete(row.name); });
  const lead=node('summary');
  const title=node('span','name');
  title.append(node('b',null,row.name),node('small',null,row.group+' · '+probes[row.kind]));
  const bars=node('span','bars');
  bars.setAttribute('role','img');
  const split=Object.keys(stateText).map(s=>stateText[s]+' '+row.history.filter(v=>v===s).length+'회').join(' · ');
  bars.setAttribute('aria-label','최근 점검: '+split);
  bars.title=split;
  for(let i=0;i<36;i++) bars.append(node('i',row.history[i-36+row.history.length]));
  lead.append(title,node('span','chip '+row.state,stateText[row.state]),bars,
      node('span','ms',row.ms==null?'—':row.ms+' ms'),node('span','chev'));
  const more=node('div','more');
  more.append(node('p',null,row.hint),node('small',null,row.note+' · '+clock(row.checkedAt)+' · '+split));
  if(row.link){
    const a=node('a',null,'관리 화면 열기');
    a.href=row.link;a.target='_blank';a.rel='noreferrer noopener';
    more.append(a);
  }
  el.append(lead,more);
  return el;
}
function renderRows(){
  if(!current)return;
  const list=current.rows.filter(r=>(!$('groups').value||r.group===$('groups').value)
    &&(filter==='all'||r.state!=='ok')).sort((a,b)=>rank[a.state]-rank[b.state]);
  const children=list.map(rowElement);
  $('rows').replaceChildren(...(list.length?children:[node('p','empty','선택한 조건에 해당하는 항목이 없어요.')]));
}
function render(data){
  current=data;
  const {status,counts,checkedAt}=data.summary;
  $('env').textContent=data.title;
  $('demo').hidden=!data.demo;
  $('mode').textContent=data.demo?'예시 데이터':data.stale?'유효한 데이터 없음':data.title+' · '+data.interval+'초 간격';
  $('lamp').className=status;
  $('headline').textContent=data.stale?'현재 상태를 확인할 수 없어요':counts.down?
    '장애 '+counts.down+'건을 먼저 확인하세요':counts.unknown?
    counts.unknown+'개 항목의 확인이 필요해요':'모든 점검 항목이 정상이에요';
  const first=data.rows.find(r=>r.state==='down')||data.rows.find(r=>r.state==='unknown');
  $('hint').textContent=data.stale?'수집기와 네트워크 연결을 확인하세요.':first?
    first.name+' · '+first.note+' — '+first.hint:'설정된 검사 범위에서 이상이 발견되지 않았어요.';
  for(const key of Object.keys(stateText)) $(key).textContent=counts[key];
  $('updated').textContent='마지막 점검 '+clock(checkedAt)+(data.stale?' · 최신 결과 없음':'');
  $('export').textContent=({sent:'요약 전송 완료',failed:'요약 전송 실패',pending:'요약 전송 대기',off:'외부 전송 꺼짐'})[data.export];
  $('history').textContent='최근 36회 · '+data.interval+'초 간격';
  const groups=[...new Set(data.rows.map(r=>r.group))];
  const selected=$('groups').value;
  $('groups').replaceChildren(new Option('모든 분류',''),...groups.map(g=>new Option(g,g)));
  if(groups.includes(selected))$('groups').value=selected;
  renderRows();
}
function unavailable(){
  fingerprint=null;
  if(current){
    const rows=current.rows.map(r=>({...r,state:'unknown',note:'최신 결과 없음',ms:null}));
    render({...current,stale:true,rows,summary:{...current.summary,status:'unknown',counts:{ok:0,down:0,unknown:rows.length}}});
  } else {
    $('mode').textContent='연결 실패';$('env').textContent='오프라인';
    $('headline').textContent='현재 상태를 확인할 수 없어요';
    $('hint').textContent='수집기와 네트워크 연결을 확인하세요.';
  }
  $('export').textContent='화면 연결 확인 필요';
}
async function refresh(){
  if(loading)return;
  loading=true;
  $('reload').disabled=true;
  const signal=new AbortController();
  const timeout=setTimeout(()=>signal.abort(),6000);
  try{
    const r=await fetch('/api/status',{cache:'no-store',signal:signal.signal});
    if(!r.ok)throw Error();
    const data=await r.json();
    const id=JSON.stringify(data);
    if(id!==fingerprint){render(data);fingerprint=id;}
  }catch{unavailable();}
  finally{loading=false;clearTimeout(timeout);$('reload').disabled=false;}
}
document.querySelectorAll('[data-filter]').forEach(button=>button.addEventListener('click',()=>{
  filter=button.dataset.filter;
  document.querySelectorAll('[data-filter]').forEach(b=>b.setAttribute('aria-pressed',String(b===button)));
  renderRows();
}));
$('groups').addEventListener('change',renderRows);
$('reload').addEventListener('click',refresh);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
window.addEventListener('offline',unavailable);
refresh();
setInterval(()=>{if(!document.hidden)refresh();},10000);
