import {from64,verify,decrypt} from './keys.js';
import {keyPanel} from './playerkeys.js';
import {visitHeaders,dropVisit,startVisit} from './visit.js';
import {t,bind,errorInfo,repaint} from './i18n.js';
const by=id=>document.getElementById(id);
const say=(key,args)=>bind(by('message'),key,args);
const sayError=e=>{const {key,args}=errorInfo(e);say(key,args);};
const label=(tag,key,args)=>bind(document.createElement(tag),key,args);
const element=(tag,text)=>{const node=document.createElement(tag);node.textContent=text;return node;};
function action(key,fn){
  const b=label('button',key);
  b.onclick=async()=>{b.disabled=true;try{await fn();}catch(e){sayError(e);}finally{b.disabled=false;}};
  return b;
}
let user, panel, nextCheck=0, audioEpoch=0, channel;
const home=by('site-home').href;
const logoutSignal=()=>document.cookie.match(/(?:^|;\s*)__Secure-projectsso-logout=([^;]*)/)?.[1]??'';
let lastSignal=logoutSignal(), checking=false, loggingOut=false, leaving=false;
const urls=new Set();
function objectURL(blob){const url=URL.createObjectURL(blob);urls.add(url);return url;}
function clearURLs(){for(const url of urls)URL.revokeObjectURL(url);urls.clear();}
function leavePage(url){
  if(leaving)return;
  leaving=true;
  user=null;panel?.clear();dropVisit();++audioEpoch;
  document.body.hidden=true;
  document.querySelectorAll('audio').forEach(player=>{player.pause();player.removeAttribute('src');player.load();});
  clearURLs();
  location.replace(url);
}
async function checkSession(force=false){
  if(!user||checking||loggingOut||leaving)return;
  const signal=logoutSignal();
  if(!force&&signal===lastSignal&&Date.now()<nextCheck)return;nextCheck=Date.now()+20000;
  checking=true;
  try{
    const current=(await api('/api/me?passive=true')).user;
    if(loggingOut||leaving)return;
    if(!current){leavePage(home);return;}
    if(current.csrf!==user.csrf){leavePage(location.href);return;}
    if(panel && panel.version!==current.key_version)await refreshKeys();
    lastSignal=signal;
    document.body.hidden=false;
  }catch{
    if(document.body.hidden)leavePage(home);
  }finally{checking=false;}
}
window.addEventListener('pagehide',()=>{dropVisit(true);panel?.clear();++audioEpoch;clearURLs();if(user)document.body.hidden=true;});
window.addEventListener('pageshow',event=>{if(event.persisted)location.replace('/');});
async function api(path,method='GET',data=null){
  const opts={method,headers:visitHeaders()};
  if(method!=='GET'){opts.headers['X-CSRF-Token']=user.csrf;}
  if(data instanceof Blob)opts.body=data;
  else if(data!==null){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(data);}
  const r=await fetch(path,opts);
  if(r.status===401&&user)leavePage(home);
  if(!r.ok){const problem=await r.json().catch(()=>({}));throw Object.assign(Error(problem.detail),{key:problem.message_key,args:problem.message_args});}
  if(r.status===204)return null;
  return r.headers.get('Content-Type')?.includes('application/json')?r.json():r.arrayBuffer();
}
function stopAudio(){++audioEpoch;document.querySelectorAll('audio').forEach(p=>{p.pause();p.removeAttribute('src');p.load();});clearURLs();}
async function refreshKeys(){if(!panel)return;stopAudio();await panel.init();await list();}
function link(key,url,name){const a=label('a',key);a.href=url;a.download=name;return a;}
function audioControls(tools,output,row,report,peak){
  let pending;
  async function loadPlayer(privateKey){
    const epoch=audioEpoch;
    const cipher=await api('/api/results/'+row.id+'/audio');
    const plain=await decrypt(privateKey,report,cipher);if(epoch!==audioEpoch||!user)throw Error();
    const url=objectURL(plain);
    const player=document.createElement('audio');
    player.controls=true;
    output.append(player,link('saveAudio',url,report.name+'.flac'));
    return {player,url};
  }
  async function open(clip,key){
    pending??=loadPlayer(key).catch(error=>{pending=null;throw error;});
    const {player,url}=await pending;
    if(clip){
      player.src=url+'#t='+clip.start_sample/report.rate+','+clip.end_sample/report.rate;
      await player.play();
    }else{
      player.src=url;
    }
  }
  tools.append(action('openAudio',()=>panel.use(key=>open(null,key))));
  if(peak)tools.append(action('playPeak',()=>panel.use(key=>open(peak,key))));
}
function note(key,style,args){
  const p=label('p',key,args);p.className=style;return p;
}
function seconds(samples,rate){
  const value=samples/rate;
  return String(Number(value.toFixed(value>0&&value<0.01?5:2)));
}
function addScores(card,report){
  const scores=element('dl','');scores.className='score-pair';scores.setAttribute('aria-describedby','score-guide');
  for(const [name,key] of [['spoof','syntheticScore'],['bonafide','genuineScore']]){
    const pair=element('div','');
    pair.append(label('dt',key),element('dd',(100*report.scores[name]).toFixed(1)+'%'));
    scores.append(pair);
  }
  card.append(note(report.version===3&&report.segments.length>1?'scoreMeanContext':'scoreContext','score-title'),scores,
    note('modelReading','model-reading',{label:{key:report.label==='spoof'?'spoof':'bonafide'}}));
}
const states=new Set(['uploading','queued','processing','done','failed']);
let loading=false;
async function list(){
  if(loading)return;loading=true;
  try{
    const {results,signing_key}=await api('/api/results');
    const signer=await crypto.subtle.importKey('raw',from64(signing_key),'Ed25519',false,['verify']);
    clearURLs();const box=by('results');box.replaceChildren();
    if(!results.length)box.append(label('p','empty'));
    const guide=by('score-guide');guide.hidden=true;
    for(const row of results){
      const card=element('article','');box.append(card);
      const header=element('div','');header.className='file-head';
      header.append(element('h3',row.name),note(states.has(row.state)?row.state:'failed',
        row.state==='failed'?'file-state failed':'file-state'));card.append(header);
      if(row.error)card.append(note(row.error_key??'analysisFailed','failure'));
      if(!['done','failed'].includes(row.state)){
        if(states.has(row.state))card.append(note('refreshHint','hint row-hint'));
        continue;
      }
      const tools=element('div','');tools.className='result-actions';
      const output=element('div','');output.className='audio-output';
      if(row.state==='done'){
        let r;try{r=await verify(row,signer,user.sub);}catch(e){const problem=errorInfo(e);card.append(note(problem.key,'failure',problem.args));continue;}
        addScores(card,r);guide.hidden=false;
        card.append(note(r.analyzed_samples<r.window_samples?'durationShort':'duration','detail-line',{
          duration:seconds(r.duration_samples,r.rate),end:seconds(r.analyzed_samples,r.rate)}));
        let peak;
        if(r.version===3){
          peak=r.segments.reduce((best,s)=>s.scores.spoof>best.scores.spoof?s:best);
          card.append(note(r.segments.length===1?'peakSingle':'peak','detail-line',{count:r.segments.length,start:seconds(peak.start_sample,r.rate),
            end:seconds(peak.end_sample,r.rate),score:(100*peak.scores.spoof).toFixed(1)}));
        }
        const report=new Blob([JSON.stringify({algorithm:'Ed25519',public_key:signing_key,report:row.report,signature:row.sig},null,2)],{type:'application/json'});
        const audio=element('div','');audio.className='audio-actions';
        if(!row.audio_removed){audioControls(audio,output,row,r,peak);tools.append(audio);}else card.append(note('removedAudio','reading-note'));
        tools.append(link('saveReport',objectURL(report),r.id+'.json'));
      }
      const remove=action('delete',async()=>{
        if(confirm(t('confirmDelete'))){await api('/api/results/'+row.id,'DELETE');await list();}
      });
      remove.className='delete';tools.append(remove);card.append(tools,output);
    }
  }finally{loading=false;}
}
async function activate(who,view,ready){
  user=who;const me={role:document.body.dataset.role};
  if(me.role!=='home'){
    if(typeof view.html!=='string'||!view.html)throw Error('Missing workspace');
    by('main').innerHTML=view.html;
    if(view.lang!==document.documentElement.lang)repaint();
  }
  ready();
  if(user){
    by('identity').textContent=user.email;
    window.setInterval(()=>checkSession(),1000);
    window.addEventListener('focus',()=>checkSession(true));
    document.addEventListener('visibilitychange',()=>{if(!document.hidden)checkSession(true);});
    by('logout').onclick=async()=>{
      if(loggingOut)return;
      loggingOut=true;
      try{leavePage((await api('/logout','POST')).url);}
      catch(e){loggingOut=false;sayError(e);checkSession(true);}
    };
  }
  if(me.role==='home'){bind(by('status'),user?'signedIn':'signedOut');return;}
  if(!user){leavePage(home);return;}
  if(me.role==='b'){
    panel=keyPanel({sub:user.sub,api,say,error:sayError,onChange:async notify=>{
      if(notify)channel?.postMessage('changed');stopAudio();await list();
    }});
    channel='BroadcastChannel' in window?new BroadcastChannel('projectsso-audio-key'):null;
    if(channel)channel.onmessage=()=>refreshKeys().catch(sayError);
    by('refresh').onclick=()=>list().catch(sayError);await Promise.all([list().catch(sayError),panel.init().catch(sayError)]);return;
  }
  by('file').addEventListener('change',()=>{
    const f=by('file').files[0],box=by('file-name');
    if(f){delete box.dataset.i18n;box.textContent=f.name;}else bind(box,'noFile');
  });
  by('upload').onsubmit=async e=>{
    e.preventDefault();const submit=e.target.querySelector('button');submit.disabled=true;
    try{
      const f=by('file').files[0];if(!f||f.size>100000000||!f.size)throw Object.assign(Error(),{key:'fileSize'});
      const {id,chunk}=await api('/api/uploads','POST',{name:f.name,size:f.size});
      for(let off=0,i=0;off<f.size;off+=chunk,i++){
        const part=f.slice(off,off+chunk);
        try{await api('/api/uploads/'+id+'/'+i,'PUT',part);}catch(err){if(!(err instanceof TypeError))throw err;await api('/api/uploads/'+id+'/'+i,'PUT',part);}
        say('progress',{n:Math.min(100,Math.round(100*(off+part.size)/f.size))});
      }
      await api('/api/uploads/'+id+'/finish','POST');say('accepted');
    }catch(err){sayError(err);}finally{submit.disabled=false;}
  };
}
startVisit(activate).catch(sayError);
