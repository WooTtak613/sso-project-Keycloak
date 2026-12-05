import {generate,checkPair,answerProof,importPem,legacyPem,localKey,saveKey,forgetKey} from './keys.js';
import {bind,t} from './i18n.js';
import {confirmAccount} from './visit.js';
const el=tag=>document.createElement(tag);
const label=(tag,k,args)=>bind(el(tag),k,args);
const wrong=()=>Object.assign(Error(),{key:'wrongKey'});
export function keyPanel({sub,api,say,error,onChange}){
 const box=document.getElementById('keys');let stored,key,oldKey,url,waiting,epoch=0;
 function clear(){++epoch;waiting=null;if(url){URL.revokeObjectURL(url);url=null;}box.replaceChildren();}
 function button(k,fun){const b=label('button',k);b.type='button';b.onclick=async()=>{b.disabled=true;try{await fun();}catch(e){error(e);}finally{b.disabled=false;}};return b;}
 function remember(parent){const lab=el('label'),ch=el('input');ch.type='checkbox';ch.className='remember-key';lab.append(ch,label('span','rememberKey'));parent.append(lab);return ch;}
 function section(k){const d=el('details');d.className='key-tools';d.append(label('summary',k));box.append(d);return d;}
 function form(parent,pub,buttonKey,done,{saveChoice=true,warning}={}){
  const f=el('div');f.className='key-tools';
  const l=label('label','pastePrivate'),inp=el('textarea');inp.id='recovery-input';inp.autocomplete='off';inp.spellcheck=false;inp.maxLength=8192;l.htmlFor=inp.id;
  const fl=label('label','choosePrivate'),file=el('input');file.type='file';file.id='key-file';fl.htmlFor=file.id;file.accept='.pem,.key,text/plain';
  f.append(l,inp,fl,file);const choice=saveChoice?remember(f):null;
  const submit=button(buttonKey,async()=>{
   const selected=file.files[0];if(selected?.size>8192)throw wrong();
   const data=selected?await selected.text():inp.value;
   let k;try{k=await importPem(data,pub);}catch{throw wrong();}
   if(await done(k,choice?.checked??false)!==false){inp.value='';file.value='';}
  });
  if(warning){warning.id='rotate-warning';f.append(warning);submit.setAttribute('aria-describedby',warning.id);}
  f.append(submit);parent.append(f);return inp;
 }
 async function set(k,save){key=k;if(save)await saveKey(sub,k,stored.version);else if(oldKey||await localKey(sub).catch(()=>undefined))await forgetKey(sub);}
 function showPem(pem,pub,desc,complete,confirmKey,warning){
  clear();const message=label('p',desc);box.append(message);
  const blob=new Blob([pem],{type:'application/x-pem-file'});url=URL.createObjectURL(blob);
  const dl=label('a','downloadPrivate');dl.href=url;dl.download='impress-audio-private.pem';box.append(dl);
  const d=section('showKeyText'),pre=el('pre');pre.textContent=pem;d.append(pre);
  box.append(label('p','verifySaved'));
  form(box,pub,confirmKey,complete,{warning});
  box.append(button('cancelAction',async()=>{await init();}));
 }
 function settings(){
  clear();box.append(label('p',(key||oldKey)?'keyReady':'keyNeededOnPlay'));
  if(!stored){box.replaceChildren(button('makeKey',async()=>{
    const keys=await generate();
    showPem(keys.pem,keys.pub,'privateWarning',async(k,save)=>{
     const result=await api('/api/key','POST',{pub:keys.pub});stored={pub:keys.pub,version:result.version,legacy:false,audio_count:0};
     await set(k,save);settings();say('keySetupDone');
    },'registerSaved');
  }));return;}
  if(oldKey){
   const v=oldKey;
   box.append(label('p','existingDeviceDecision'),button('keepDevice',async()=>{await set(v,true);oldKey=null;settings();}),
      button('useOnce',async()=>{if(!confirm(t('removeDeviceWarn')))return;await set(v,false);oldKey=null;settings();}));
  }
  if(stored.legacy){
   const d=section('migrateKey');d.append(label('p','legacyHelp'));
   const l=label('label','oldCode'),input=el('input');input.type='password';input.id='old-code';input.autocomplete='off';l.htmlFor=input.id;
   d.append(l,input,button('exportLegacy',async()=>{
    const {backup,challenge}=await api('/api/key/legacy','POST',{version:stored.version,action:'export'});
    let pem;try{pem=await legacyPem(sub,input.value,backup);await importPem(pem,stored.pub);}catch{throw wrong();}
    input.value='';showPem(pem,stored.pub,'privateWarning',async(k,save)=>{
     await api('/api/key/legacy','POST',{version:stored.version,action:'confirmed',proof:await answerProof(k,challenge)});stored.legacy=false;oldKey=null;
     await set(k,save);settings();say('legacyDone');
    },'confirmMigration');
   }));
  }
  const tools=section('manageKey');
  if(key)tools.append(button('forgetDevice',async()=>{if(!confirm(t('removeDeviceWarn')))return;await forgetKey(sub);oldKey=null;key=null;settings();onChange();}));
  tools.append(label('p','resetExplain'),button('resetKey',async()=>{
   const gen=stored.version,permit=await confirmAccount(gen);
   const target=await api('/api/key');if(!target||target.version!==gen)throw Object.assign(Error(),{key:'keyChanged'});
   const keys=await generate();
   showPem(keys.pem,keys.pub,'privateWarning',async(k,save)=>{
    if(!confirm(t('confirmRotate',{n:target.audio_count})))return false;
    const out=await api('/api/key/reset','POST',{pub:keys.pub,version:gen,permit,count:target.audio_count});
    stored={pub:keys.pub,version:out.version,legacy:false,audio_count:0};oldKey=null;
    await set(k,save);settings();say('resetDone');onChange(true);
   },'rotateSaved',label('p','rotateCount',{n:target.audio_count}));
  }));
 }
 async function init(){
  const next=await api('/api/key');
  if(next?.version!==stored?.version){key=null;oldKey=null;}
  stored=next;
  if(stored&&!key){
   let held;try{held=await localKey(sub);}catch{/* Storage can be disabled; a PEM still works in memory. */}
   if(held?.version===stored.version){try{key=await checkPair(held.key,stored.pub);}catch{key=null;}}
   else if(held instanceof CryptoKey){try{oldKey=await checkPair(held,stored.pub);}catch{oldKey=null;}}
  }
  settings();
 }
 function use(fn){
  if(key||oldKey)return fn(key||oldKey);
  if(!stored)return;
  if(!waiting){
   const d=el('div');box.prepend(d);d.append(label('p','needPrivate'));
   const focus=form(d,stored.pub,'unlockAudio',async(k,save)=>{const next=waiting;await set(k,save);oldKey=null;settings();if(next)await next(k);});
   d.append(button('cancelAction',async()=>{settings();}));focus.focus();
  }else document.getElementById('recovery-input')?.focus();
  waiting=fn;
 }
 return {init,use,get version(){return stored?.version??null;},clear(){clear();stored=null;key=null;oldKey=null;}};
}
