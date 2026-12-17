/* Conjunction: internet sitesi için bağlantı katmanı.
   window.claude'un db / room / user arayüzünü taklit eder; mesajlar halka açık MQTT
   sunucuları üzerinden, masa koduyla türetilen anahtarla şifrelenerek taşınır.
   DM'in tarayıcısı masanın asıl kaydını tutar (host); oyuncular ona bağlanır. */
(function(){
'use strict';
const BROKERS=(()=>{try{const q=new URLSearchParams(location.search).get('broker');if(q)return q.split(',')}catch(e){}
 return window.__BROKERS||['wss://broker.hivemq.com:8884/mqtt','wss://broker.emqx.io:8084/mqtt']})();
const enc=new TextEncoder(),dec=new TextDecoder();
const rid=(n=10)=>{const a='abcdefghijkmnopqrstuvwxyz23456789';let s='';const r=crypto.getRandomValues(new Uint8Array(n));for(const x of r)s+=a[x%a.length];return s};
const clone=o=>o===undefined?undefined:JSON.parse(JSON.stringify(o));
const LS={get(k){try{return JSON.parse(localStorage.getItem(k))}catch(e){return null}},set(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}};
const ALPH='ABCDEFGHJKLMNPRSTUVWXYZ23456789';
function newCode(){const r=crypto.getRandomValues(new Uint8Array(8));let s='';for(const x of r)s+=ALPH[x%ALPH.length];return s.slice(0,4)+'-'+s.slice(4)}
const normCode=c=>String(c||'').toUpperCase().replace(/[^A-Z0-9]/g,'').replace(/^(.{4})(.+)$/,'$1-$2').slice(0,9);

async function keyFor(code){
 const base=await crypto.subtle.importKey('raw',enc.encode('wtrpg:'+code),'PBKDF2',false,['deriveKey']);
 const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt:enc.encode('witcher-masa-v1'),iterations:60000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode('wtrpg-topic:'+code)));
 const tid=[...h.slice(0,10)].map(b=>b.toString(16).padStart(2,'0')).join('');
 return {key,base:'wtrpg1/'+tid+'/'}}

function Net(code,isHost,name){
 const self=this;this.code=code;this.host=isHost;this.name=name;
 const uidKey=isHost?'wnet-hostuid':'wnet-uid';let uid=LS.get(uidKey);if(!uid){uid=(isHost?'h-':'p-')+rid(10);LS.set(uidKey,uid)}
 this.uid=uid;
 let K=null,B='',clients=[],seen=new Set(),seenQ=[];
 const status=new Set();let connN=0;
 const setStatus=()=>status.forEach(f=>{try{f(self.state())}catch(e){}});
 this.onStatus=f=>{status.add(f);f(self.state());return()=>status.delete(f)};
 let hostSeen=0,gotDocs=false,docWait=[];
 this.state=()=>({brokers:connN,total:BROKERS.length,host:isHost?true:(Date.now()-hostSeen<25000),docs:gotDocs});

 /* ---------- şifreli mesaj ---------- */
 async function seal(o){const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},K.key,enc.encode(JSON.stringify(o))));
  const out=new Uint8Array(12+ct.length);out.set(iv);out.set(ct,12);return out}
 async function open(buf){try{const b=buf instanceof Uint8Array?buf:new Uint8Array(buf);if(b.length<13)return null;
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12)},K.key,b.slice(12));return JSON.parse(dec.decode(pt))}catch(e){return null}}
 async function pub(topic,o,opts){o.i=o.i||rid(12);dup(o.i);const p=await seal(o);
  clients.forEach(c=>{if(c.connected)c.publish(B+topic,p,Object.assign({qos:0},opts||{}))})}
 const dup=i=>{if(!i)return false;if(seen.has(i))return true;seen.add(i);seenQ.push(i);if(seenQ.length>600)seen.delete(seenQ.shift());return false};

 /* ---------- veri ---------- */
 const STK='wnet-db-'+code;
 let store=isHost?(LS.get(STK)||{}):{};
 const subs=new Set();
 const notify=()=>subs.forEach(f=>{try{f()}catch(e){console.warn(e)}});
 const snap=(path,d)=>({id:path.split('/').pop(),ref:{path},exists:d!==undefined,data:()=>clone(d),metadata:{fromCache:false,hasPendingWrites:false}});
 const visible=p=>isHost||!p.startsWith('dm/');
 let saveT=0,docsT=0;
 function hostChanged(){clearTimeout(saveT);saveT=setTimeout(()=>LS.set(STK,store),200);notify();clearTimeout(docsT);docsT=setTimeout(sendDocs,120)}
 function pubDocs(){const o={};for(const k in store)if(!k.startsWith('dm/'))o[k]=store[k];return o}
 function sendDocs(){pub('h',{t:'docs',d:pubDocs(),at:Date.now()},{retain:true,qos:1})}
 const own=p=>p==='chars/'+uid;
 const err=c=>{const e=new Error(c);e.code=c;return e};
 const PEND='wnet-own-'+code;
 const pend={};let ackN=0;
 if(!isHost){const w=LS.get(PEND);if(w)store['chars/'+uid]=w}
 async function clientOp(op,path,data){
  if(!own(path))throw err('invalid_argument');
  if(op==='update'&&store[path]===undefined)throw err('invalid_argument');
  if(op==='set')store[path]=clone(data);else if(op==='update')store[path]=Object.assign({},store[path],clone(data));else delete store[path];
  LS.set(PEND,store[path]===undefined?null:store[path]);notify();
  const r='a'+(++ackN);
  await new Promise(res=>{pend[r]=res;setTimeout(()=>{delete pend[r];res()},4000);pub('c/'+uid,{t:'op',u:uid,op,path,data:clone(data),r}).catch(()=>res())})}
 function hostOp(op,path,data){
  if(op==='update'&&store[path]===undefined)throw err('invalid_argument');
  if(op==='set')store[path]=clone(data);else if(op==='update')store[path]=Object.assign({},store[path],clone(data));else delete store[path];
  hostChanged()}
 const waitDocs=()=>isHost||gotDocs?Promise.resolve():new Promise(r=>{docWait.push(r);setTimeout(r,7000)});
 const docRef=path=>({path,id:path.split('/').pop(),
  get:async()=>{await waitDocs();return snap(path,visible(path)?store[path]:undefined)},
  set:async d=>isHost?hostOp('set',path,d):clientOp('set',path,d),
  update:async d=>isHost?hostOp('update',path,d):clientOp('update',path,d),
  delete:async()=>isHost?hostOp('delete',path):clientOp('delete',path),
  onSnapshot:(next)=>{let last=null;const f=()=>{if(!isHost&&!gotDocs&&!own(path))return;const d=visible(path)?store[path]:undefined;const j=JSON.stringify(d===undefined?'__none':d);if(j!==last){last=j;next(snap(path,d))}};
   subs.add(f);setTimeout(f,20);return()=>subs.delete(f)}});
 const colRef=path=>({path,doc:id=>docRef(path+'/'+id),
  get:async()=>{await waitDocs();return colSnap(path)},
  onSnapshot:(next)=>{let last=null;const f=()=>{if(!isHost&&!gotDocs)return;const s=colSnap(path),j=JSON.stringify(s.docs.map(d=>[d.id,d.data()]));if(j!==last){last=j;next(s)}};subs.add(f);setTimeout(f,20);return()=>subs.delete(f)}});
 function colSnap(path){const n=path.split('/').length+1;const ks=Object.keys(store).filter(k=>k.startsWith(path+'/')&&k.split('/').length===n&&visible(k)).sort();
  const docs=ks.map(k=>snap(k,store[k]));return {docs,size:docs.length,empty:!docs.length,docChanges:()=>[],metadata:{fromCache:false},forEach:f=>docs.forEach(f)}}
 this.db={doc:docRef,collection:colRef};

 /* ---------- oda: olaylar ve kimler bağlı ---------- */
 const ev={},peerSubs=new Set();let peers=new Map(),myPres={},names={};names[uid]=name;
 const TOPICS=['roll','move','ping'];
 const fire=(topic,data,by)=>(ev[topic]||[]).forEach(f=>{try{f({topic,data,by,peer:by,isMe:by===uid,sameTab:by===uid,kind:'viewer',guest:false})}catch(e){console.warn(e)}});
 function peerArr(){const now=Date.now();const arr=[];
  peers.forEach((p,k)=>{if(k!==uid&&now-p.seen>25000)return;arr.push({peer:k,by:k,isMe:k===uid,sameTab:k===uid,kind:'viewer',guest:false,presence:clone(p.pres)||{},updatedAt:p.seen})});return arr}
 let lastPeerJ='';
 function emitPeers(force){const arr=peerArr(),j=JSON.stringify(arr.map(p=>[p.by,p.presence]));if(!force&&j===lastPeerJ)return;lastPeerJ=j;peerSubs.forEach(f=>{try{f({peers:arr,joined:[],left:[],updated:[]})}catch(e){}})}
 peers.set(uid,{pres:{},seen:Date.now(),name});
 function hostPeers(){const l=[];peers.forEach((p,k)=>{if(k===uid||Date.now()-p.seen<25000)l.push({u:k,n:p.name||names[k]||'',p:p.pres||{}})});return l}
 this.room={
  emit:async(topic,data)=>{if(!isHost&&!TOPICS.includes(topic))throw err('not_permitted');fire(topic,clone(data),uid);
   if(isHost)await pub('h',{t:'ev',topic,data,by:uid});else await pub('c/'+uid,{t:'ev',u:uid,topic,data})},
  on:(t,f)=>{(ev[t]=ev[t]||[]).push(f);return()=>{ev[t]=ev[t].filter(x=>x!==f)}},
  presence:async p=>{myPres=Object.assign({},myPres,p);peers.get(uid).pres=myPres;peers.get(uid).seen=Date.now();emitPeers();
   if(isHost)pub('h',{t:'peers',l:hostPeers()});else pub('c/'+uid,{t:'pres',u:uid,n:name,p:myPres})},
  peers:()=>peerArr(),
  onPeers:f=>{peerSubs.add(f);setTimeout(()=>f({peers:peerArr(),joined:[],left:[],updated:[]}),20);return()=>peerSubs.delete(f)},
  connected:()=>connN>0,onConnection:f=>{const g=s=>f(s.brokers>0);status.add(g);return()=>status.delete(g)}};
 this.user={isOwner:async()=>isHost,canEdit:async()=>isHost,can:async()=>true,id:async()=>uid,
  me:async()=>({id:uid,name,avatarUrl:'',color:'#888',email:null,isOwner:isHost,canEdit:isHost}),
  profiles:async ids=>Object.fromEntries([].concat(ids).map(i=>[i,{id:i,name:names[i]||'',avatarUrl:'',color:'#888',email:null,isMe:i===uid,guest:false,roles:null}]))};

 /* ---------- gelen mesajlar ---------- */
 async function onMsg(topic,payload){
  const t=topic.slice(B.length);const m=await open(payload);if(!m||dup(m.i))return;
  if(isHost&&t.startsWith('m/'))return;
  if(isHost){
   if(t==='h'&&m.t==='docs'){ // önceki bir kaydı devral (başka bilgisayardan açılırsa)
    if(!adopted){adopted=true;let ch=false;for(const k in m.d)if(store[k]===undefined){store[k]=m.d[k];ch=true}if(ch)hostChanged()}return}
   if(!t.startsWith('c/'))return;const u=t.slice(2);if(m.u!==u)return;
   const p=peers.get(u)||{pres:{},seen:0};p.seen=Date.now();if(m.n){p.name=String(m.n).slice(0,40);names[u]=p.name}
   if(m.t==='hello'||m.t==='pres'){if(m.p)p.pres=m.p;peers.set(u,p);emitPeers();pub('h',{t:'peers',l:hostPeers()});if(m.t==='hello')sendDocs();return}
   peers.set(u,p);
   if(m.t==='bye'){peers.delete(u);emitPeers();pub('h',{t:'peers',l:hostPeers()});return}
   if(m.t==='op'){let ok=true,e='';
    if(m.path!=='chars/'+u||!['set','update','delete'].includes(m.op))ok=false,e='invalid_argument';
    else{try{if(m.op==='update'&&store[m.path]===undefined)store[m.path]={};hostOp(m.op,m.path,m.data)}catch(x){ok=false;e=x.code||'error'}}
    pub('r/'+u,{t:'ack',r:m.r,ok,e});return}
   if(m.t==='ev'&&TOPICS.includes(m.topic)){fire(m.topic,m.data,u);pub('h',{t:'ev',topic:m.topic,data:m.data,by:u});return}
   return}
  // oyuncu
  if(t==='h'){
   if(m.t==='docs'){const at=+m.at||0;if(at&&at<docsAt)return;if(at)docsAt=at;hostSeen=Math.max(hostSeen,m.at&&Date.now()-m.at<30000?Date.now():hostSeen);
    const mine=store['chars/'+uid];store=m.d||{};
    const want=LS.get(PEND);
    if(store['chars/'+uid]===undefined&&want){store['chars/'+uid]=want;pub('c/'+uid,{t:'op',u:uid,op:'set',path:'chars/'+uid,data:want,r:'re'})}
    else if(store['chars/'+uid]===undefined&&mine&&!gotDocs){store['chars/'+uid]=mine}
    if(store['chars/'+uid]!==undefined)LS.set(PEND,store['chars/'+uid]);
    if(!gotDocs){gotDocs=true;docWait.splice(0).forEach(r=>r())}notify();setStatus();return}
   if(m.t==='peers'){hostSeen=Date.now();const np=new Map();(m.l||[]).forEach(x=>{np.set(x.u,{pres:x.p||{},seen:Date.now(),name:x.n});if(x.n)names[x.u]=x.n});
    np.set(uid,{pres:myPres,seen:Date.now(),name});peers=np;emitPeers();setStatus();return}
   if(m.t==='ev'){hostSeen=Date.now();if(m.by!==uid)fire(m.topic,m.data,m.by);return}
   if(m.t==='down'){hostSeen=0;emitPeers(true);setStatus();return}
   return}
  if(t.startsWith('m/')&&m.t==='mc'){onChunk(m);return}
  if(t==='r/'+uid&&m.t==='ack'){const f=pend[m.r];if(f){delete pend[m.r];f()}}
 }
 let adopted=false,docsAt=0;

 /* ---------- görseller: büyük veri ayrı kanalda, parça parça ve kalıcı ---------- */
 const media={},parts={},mediaN={},mediaSubs=new Set();const CH=60000;
 this.mediaGet=id=>media[id];
 this.onMedia=f=>{mediaSubs.add(f);return()=>mediaSubs.delete(f)};
 async function pubMedia(id,only){const d=media[id];if(!d)return;const n=Math.ceil(d.length/CH);mediaN[id]=n;
  for(let i=0;i<n;i++){const p=await seal({t:'mc',id,k:i,n,d:d.slice(i*CH,(i+1)*CH),i:rid(12)});
   (only?[only]:clients).forEach(c=>{if(c.connected)c.publish(B+'m/'+id+'/'+i,p,{qos:1,retain:true})})}}
 this.mediaPut=async(id,data)=>{if(!isHost||!/^[a-z0-9]{6,24}$/.test(id)||typeof data!=='string')return;if(media[id]===data&&mediaN[id])return;media[id]=data;await pubMedia(id)};
 function onChunk(m){const id=String(m.id||'');if(!/^[a-z0-9]{6,24}$/.test(id)||media[id])return;const n=+m.n|0,k=+m.k|0;if(n<1||n>40||k<0||k>=n||typeof m.d!=='string')return;
  const P=parts[id]=parts[id]||{n,got:{},c:0};if(P.got[k]===undefined){P.got[k]=m.d;P.c++}
  if(P.c===P.n){let s='';for(let i=0;i<P.n;i++)s+=P.got[i];delete parts[id];if(/^data:image\/(jpeg|png|webp);base64,/.test(s)){media[id]=s;mediaSubs.forEach(f=>{try{f(id)}catch(e){}})}}}

 this.close=async()=>{try{if(isHost){await pub('h',{t:'down'});clients.forEach(c=>{if(!c.connected)return;c.publish(B+'h',new Uint8Array(0),{retain:true,qos:1});
   for(const id in mediaN)for(let i=0;i<mediaN[id];i++)c.publish(B+'m/'+id+'/'+i,new Uint8Array(0),{retain:true,qos:1})})}
  await new Promise(r=>setTimeout(r,350));clients.forEach(c=>{try{c.end(true)}catch(e){}})}catch(e){}};
 /* ---------- bağlan ---------- */
 this.start=async()=>{
  K=await keyFor(code);B=K.base;
  const will=await seal(isHost?{t:'down',i:rid(12)}:{t:'bye',u:uid,i:rid(12)});
  const mq=window.mqtt;if(!mq)throw new Error('mqtt kütüphanesi yüklenemedi');
  BROKERS.forEach(url=>{
   const c=mq.connect(url,{clientId:'wm_'+rid(12),clean:true,keepalive:30,reconnectPeriod:4000,connectTimeout:8000,
    will:{topic:B+(isHost?'h':'c/'+uid),payload:will,qos:0,retain:false}});
   c.on('connect',()=>{
    const tp=isHost?[B+'h',B+'c/+']:[B+'h',B+'r/'+uid,B+'m/#'];
    c.subscribe(tp,{qos:0},()=>{});
    connN=clients.filter(x=>x.connected).length;setStatus();
    if(isHost){pub('h',{t:'peers',l:hostPeers()});setTimeout(sendDocs,600);setTimeout(()=>{for(const id in media)pubMedia(id,c)},1500)}
    else pub('c/'+uid,{t:'hello',u:uid,n:name,p:myPres})});
   c.on('close',()=>{connN=clients.filter(x=>x.connected).length;setStatus()});
   c.on('error',e=>console.warn('mqtt',url,e&&e.message));
   c.on('message',(tp,pl)=>onMsg(tp,pl));
   clients.push(c)});
  // nabız
  setInterval(()=>{if(!connN)return;
   if(isHost){pub('h',{t:'peers',l:hostPeers()});emitPeers()}
   else{pub('c/'+uid,{t:'pres',u:uid,n:name,p:myPres});emitPeers()}
   setStatus()},8000);
  window.addEventListener('pagehide',()=>{clients.forEach(c=>{try{c.end(true)}catch(e){}})});
  await new Promise(r=>{let done=false;const f=()=>{if(!done&&connN>0){done=true;r()}};status.add(f);setTimeout(()=>{done=true;r()},10000)});
 };
}

/* ---------- giriş ekranı ---------- */
const SS='wnet-ses';
const ses={get(){try{return JSON.parse(sessionStorage.getItem(SS))}catch(e){return null}},set(v){try{v?sessionStorage.setItem(SS,JSON.stringify(v)):sessionStorage.removeItem(SS)}catch(e){}}};
const NET={active:false,net:null,code:'',host:false,normCode,
 link(){const u=new URL(location.href);u.hash='';u.search='';u.searchParams.set('masa',this.code);return u.toString()},
 async rotate(){if(!this.host||!this.net)return null;const old=this.code,c=newCode();
  const d=LS.get('wnet-db-'+old);if(d)LS.set('wnet-db-'+c,d);
  LS.set('wnet-host',{code:c,at:Date.now(),prev:old});
  const s=ses.get()||{};s.code=c;s.host=true;ses.set(s);
  await this.net.close();try{localStorage.removeItem('wnet-db-'+old)}catch(e){}
  this.code=c;return c},
 leave(){ses.set(null);try{sessionStorage.removeItem('wdm-mode')}catch(e){}const u=new URL(location.href);u.search='';u.hash='';location.href=u.toString()},
 async gate(){
  if(window.claude?.use)return; // claude.ai içinde: kendi altyapısı
  if(location.hash==='#oyuncu')return; // yayın penceresi aynı tarayıcıdaki DM'den beslenir
  if(!window.isSecureContext||!crypto?.subtle){document.body.classList.add('nonet');return}
  let s=ses.get();
  const qm=new URLSearchParams(location.search).get('masa');
  if(s&&qm&&normCode(qm)!==s.code)s=null; // farklı bir masanın bağlantısı açıldı
  if(!s)s=await this.ask();
  this.active=true;this.code=s.code;this.host=!!s.host;
  const st=document.getElementById('gateMsg');
  document.body.classList.add('gate-wait');
  const n=new Net(s.code,!!s.host,s.name);this.net=n;
  try{await n.start()}catch(e){ses.set(null);alert('Bağlantı kurulamadı: '+e.message);location.reload();return}
  document.body.classList.remove('gate-wait','gating');
  window.claude={use:async k=>k==='db'?n.db:k==='room'?n.room:k==='user'?n.user:null};
  if(!s.host&&!s.seen){try{sessionStorage.setItem('wdm-mode','pc')}catch(e){}s.seen=1;ses.set(s)}
 },
 ask(){return new Promise(res=>{
  const $=id=>document.getElementById(id);document.body.classList.add('gating');
  const q=new URLSearchParams(location.search);const last=LS.get('wnet-last')||{};
  const hostSaved=LS.get('wnet-host');
  $('gName').value=last.name||'';$('gCode').value=q.get('masa')?normCode(q.get('masa')):(last.code||'');
  if(q.get('masa')){$('gJoinBox').classList.add('focus');setTimeout(()=>($('gName').value?$('gJoin'):$('gName')).focus(),50)}
  if(hostSaved){$('gResume').classList.remove('hide');$('gResume').textContent=`Masamı aç (${hostSaved.code})`}
  const nm=()=>{const v=$('gName').value.trim().slice(0,40);if(!v){$('gName').focus();$('gErr').textContent='Önce adını yaz.';return null}return v};
  const go=o=>{LS.set('wnet-last',{name:o.name,code:o.host?last.code:o.code});ses.set(o);try{sessionStorage.removeItem('wdm-mode')}catch(e){}res(o)};
  $('gCode').oninput=()=>{const p=$('gCode').selectionStart;$('gCode').value=normCode($('gCode').value)};
  $('gJoin').onclick=()=>{const n=nm();if(!n)return;const c=normCode($('gCode').value);if(c.length<9){$('gErr').textContent='Masa kodu 8 karakter olmalı (ör. ABCD-1234).';$('gCode').focus();return}go({code:c,host:false,name:n})};
  $('gHost').onclick=()=>{const n=nm();if(!n)return;if(hostSaved&&!confirm(`Kayıtlı masan (${hostSaved.code}) var. Yeni bir masa kurarsan oyuncuların yeni kodu kullanması gerekir. Devam edilsin mi?`))return;
   const c=newCode();LS.set('wnet-host',{code:c,at:Date.now()});go({code:c,host:true,name:n})};
  $('gResume').onclick=()=>{const n=nm();if(!n)return;go({code:hostSaved.code,host:true,name:n})};
  [$('gName'),$('gCode')].forEach(i=>i.addEventListener('keydown',e=>{if(e.key==='Enter')$('gJoin').click()}));
 })}
};
window.NET=NET;
})();
