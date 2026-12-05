import {bind} from './i18n.js';
import {readReload,enableReload,forgetReload} from './reload.js';
import {hosts} from '/client-origins.js';
const logoutSignal=()=>document.cookie.match(/(?:^|;\s*)__Secure-projectsso-logout=([^;]*)/)?.[1]??'';
let acceptedSignal='';
const role=document.body.dataset.role, by=id=>document.getElementById(id);
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),v=>v.toString(16).padStart(2,'0')).join('');
const hash=async v=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(v))),v=>v.toString(16).padStart(2,'0')).join('');
const hint=k=>{if(by('message'))bind(by('message'),k);};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
let proof=random(), me=null, generation=0, bridge;
export const visitHeaders=()=>({'X-Project-Tab':proof});
export function dropVisit(leaving=false){if(!leaving)forgetReload();proof='';me=null;++generation;}
async function request(path,data,timeout=12000){
 const options={headers:visitHeaders(),signal:AbortSignal.timeout(timeout)};
 if(data){options.method='POST';options.headers['Content-Type']='application/json';if(me)options.headers['X-CSRF-Token']=me.csrf;options.body=JSON.stringify(data);}
 const res=await fetch(path,options);
 if(!res.ok){const err=await res.json().catch(()=>({}));throw Object.assign(Error(),{status:res.status,key:err.message_key??'requestFailed'});}
 return res.json();
}
function paint(state){
 document.body.dataset.visit=state;
 const pending=state==='checking',failed=state==='error',out=state==='signed-out';
 by('visit-notice').hidden=!(pending||failed);by('visit-retry').hidden=!failed;
 if(pending||failed)bind(by('visit-info'),pending?'openingPage':'visitUnavailable');
 by('login').hidden=!out;by('logout').hidden=state!=='signed-in';
 if(by('signed-out-gate'))by('signed-out-gate').hidden=!out;
 if(by('status')){by('status').hidden=!out&&state!=='signed-in';if(!by('status').hidden)bind(by('status'),out?'signedOut':'signedIn');}
}
function postFrame(m){bridge?.contentWindow?.postMessage(m,hosts.home);}
function windowForLogin(){
 const win=window.open('about:blank','projectsso_'+random().slice(0,16),'popup,width=540,height=720');
 if(!win)throw Object.assign(Error(),{key:'popupBlocked'});
 win.opener=null;return win;
}
export async function confirmAccount(version){
 const win=windowForLogin(),permit=random();
 try{
  const res=await request('/session/start',{mode:'reset',version,challenge:await hash(permit)});
  win.location.replace(res.authorize);
  for(let i=0;i<180&&me;i++){await sleep(1000);if((await request('/api/key/reauth-status',{permit})).ready){try{win.close();}catch{}return permit;}}
  throw Object.assign(Error(),{key:'reauthExpired'});
 }catch(e){try{win.close();}catch{}throw e;}
}
export async function startVisit(activate){
 const ch=await hash(proof),meta=document.querySelector('meta[name=project-join]');
 let entry=meta?.content, reload=readReload();
 meta?.remove();if(entry)history.replaceState(null,'','/');
 let bridgeReady=false,peerAvailable=false,discovering=false,peerSeen=false,deadline,noticeReturn=null,navigating=false;
 const current=n=>!!proof&&n===generation;
 const donors=new Set(),donor=random();let peerRetries=0;
 function finishSearch(){discovering=false;clearTimeout(deadline);donors.clear();}
 function signedOut(n){if(current(n)&&!me){finishSearch();paint('signed-out');}}
 function next(){finishSearch();noticeReturn=null;paint('checking');return ++generation;}
 function fail(n){if(current(n)&&!me){finishSearch();paint('error');}}
 async function accept(view,n){
  if(!current(n)||!view.ready)return false;
  if(!me){
   enableReload(ch,view.reload_key);acceptedSignal=logoutSignal();me=view.user;finishSearch();entry=null;reload=null;
   try{await activate(me,view,()=>{if(current(n))paint('signed-in');});}
   catch(e){if(current(n)){me=null;forgetReload();paint('error');}throw e;}
  }
  return true;
 }
 function readyPeers(n){
  if(!discovering||!current(n)||!bridgeReady)return;
  clearTimeout(deadline);
  const signedOut=()=>{if(current(n)&&discovering&&!peerSeen)paint('signed-out');};
  if(!peerAvailable){signedOut();return;}
  postFrame({op:'ask',challenge:ch});
  deadline=setTimeout(signedOut,650);
 }
 function search(n){
  if(!current(n)||me)return;
  finishSearch();discovering=true;peerSeen=false;
  if(bridgeReady)readyPeers(n);
  else deadline=setTimeout(()=>fail(n),7000);
 }
 async function join(ticket,peer,n){
  let frame,timer,wake;
  try{
   const v=await request('/session/start',{mode:'join',challenge:ch,ticket,peer});
   if(!current(n)||await accept(v,n))return;
   const until=Date.now()+15000;
   frame=document.createElement('iframe');frame.hidden=true;frame.title='Single sign-on';
   let outcome=null;
   noticeReturn=(source,data)=>{if(source===frame.contentWindow){outcome=data;wake?.();}};
   frame.src=v.authorize;document.body.append(frame);
   while(current(n)&&Date.now()<until){
    if(outcome==='signin'){entry=null;signedOut(n);return;}
    if(!outcome)await new Promise(resolve=>{wake=resolve;timer=setTimeout(resolve,850);});
    clearTimeout(timer);wake=null;
    if(!current(n))return;
    if(await accept(await request('/session/view'),n))return;
    if(outcome==='done')break;
   }
   fail(n);
  }catch(e){if(current(n)){if(e.status===401||e.status===403){entry=null;if(peerRetries++<1)search(n);else signedOut(n);}else fail(n);}}
  finally{clearTimeout(timer);frame?.remove();if(current(n))noticeReturn=null;}
 }
 async function begin(retry=false){
  const n=next();peerRetries=0;
  try{
   if(retry&&await accept(await request('/session/view'),n))return;
   if(!current(n))return;
   if(entry){await join(entry,false,n);return;}
   if(reload){
    try{if(await accept(await request('/session/start',{mode:'reload',challenge:ch,...reload}),n))return;}
    catch(e){if(e.status!==401&&e.status!==403)throw e;}
    reload=null;
   }
   search(n);
  }catch{fail(n);}
 }
 async function login(event){
  event.preventDefault();let win;const n=next();entry=null;reload=null;
  try{
   win=windowForLogin();const v=await request('/session/start',{challenge:ch,mode:'interactive'});
   if(!current(n))return;win.location.replace(v.authorize);hint('selectAccount');
   for(let i=0;i<300&&current(n);i++){await sleep(800);if(!current(n))return;if(await accept(await request('/session/view'),n))return;}
   if(current(n)){paint('signed-out');hint('loginEnded');}
  }catch(e){if(current(n)){if(e.key==='popupBlocked'){paint('signed-out');hint(e.key);}else fail(n);}}
  finally{try{win?.close();}catch{}}
 }
 document.querySelectorAll('#login,#gate-login').forEach(el=>el.addEventListener('click',login));
 by('visit-retry').onclick=()=>{if(!bridgeReady)bridge.src=hosts.home+'/session/bridge';begin(true);};
 document.addEventListener('click',async e=>{
  const a=e.target.closest?.('a[href]');if(!me||!a||e.defaultPrevented||e.button!==0||e.ctrlKey||e.shiftKey||e.metaKey||e.altKey||a.target==='_blank')return;
  const url=new URL(a.href),dest=Object.keys(hosts).find(k=>hosts[k]===url.origin);
  if(!dest||url.pathname!=='/'||url.hash)return;
  e.preventDefault();if(dest===role){scrollTo(0,0);return;}if(navigating)return;
  navigating=true;
  try{
   const {ticket}=await request('/session/ticket',{target:dest});
   const f=document.createElement('form');f.method='post';f.action=url.origin+'/session/open';f.hidden=true;
   const i=document.createElement('input');i.name='ticket';i.value=ticket;f.append(i);document.body.append(f);f.submit();
  }catch(e){navigating=false;hint(e.key??'visitUnavailable');}
 });
 bridge=document.createElement('iframe');bridge.hidden=true;bridge.title='Project session';bridge.src=hosts.home+'/session/bridge';
 bridge.addEventListener('load',()=>postFrame({op:'init'}));
 addEventListener('message',async e=>{
  if(e.origin===hosts[role]&&e.data?.op==='project-return'){noticeReturn?.(e.source,e.data.outcome);return;}
  if(e.origin!==hosts.home||e.source!==bridge.contentWindow)return;
  const m=e.data;
  if(m?.op==='ready'){bridgeReady=true;peerAvailable=m.available!==false;readyPeers(generation);}
  if(m?.op==='ask'&&me&&acceptedSignal===logoutSignal()&&Object.hasOwn(hosts,m.role)&&/^[0-9a-f]{64}$/.test(m.challenge)){
   postFrame({op:'present',challenge:m.challenge,donor});
   try{const v=await request('/session/ticket',{target:m.role,challenge:m.challenge});postFrame({op:'offer',ticket:v.ticket,challenge:m.challenge});}catch(e){
    if(e.status===401||e.status===403)postFrame({op:'withdraw',challenge:m.challenge,donor});
   }
  }
  if(m?.op==='present'&&m.challenge===ch&&discovering&&!me){
   donors.add(m.donor);if(peerSeen)return;const n=generation;peerSeen=true;paint('checking');clearTimeout(deadline);deadline=setTimeout(()=>fail(n),12000);
  }
  if(m?.op==='withdraw'&&m.challenge===ch&&discovering&&!me){
   donors.delete(m.donor);
   if(!donors.size){peerSeen=false;const n=generation;clearTimeout(deadline);deadline=setTimeout(()=>{if(current(n)&&discovering&&!peerSeen)paint('signed-out');},650);}
  }
  if(m?.op==='offer'&&m.challenge===ch&&discovering&&!me)await join(m.ticket,true,next());
 });
 document.body.append(bridge);
 await begin();
}
