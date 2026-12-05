const root=document.documentElement;
let lang=root.lang==='ko'?'ko':'en';
const messages=await (async()=>{
  const response=await fetch('/static/messages.json',{credentials:'same-origin'});
  if(!response.ok)throw Error('Language resources unavailable');
  return response.json();
})().catch(error=>{
  const notice=document.getElementById('visit-notice'), retry=document.getElementById('visit-retry');
  if(notice&&retry){
    document.body.dataset.visit='error';notice.hidden=false;retry.hidden=false;
    document.getElementById('visit-info').textContent=lang==='ko'?'페이지를 불러올 수 없습니다. 페이지를 새로고침하거나 잠시 후 다시 시도하세요.':'Unable to load this page. Refresh the page or try again later.';
    retry.onclick=()=>location.reload();
  }
  throw error;
});
const argsByNode=new WeakMap();
const known=k=>Object.hasOwn(messages,k);
export function t(k,args={}){
  const entry=messages[known(k)?k:'requestFailed'],one=entry.one;
  const text=one && args[one.arg]===1 ? (one[lang]??entry[lang]) : entry[lang];
  return text.replace(/\{(\w+)\}/g,(_,n)=>{
    const val=args[n];
    return typeof val==='object' && val!==null && known(val.key)?t(val.key,val.args):String(val??'');
  });
}
export function bind(node,key,args={}){
  node.dataset.i18n=key;argsByNode.set(node,args);node.textContent=t(key,args);return node;
}
export function errorInfo(error){
  if(error?.key&&known(error.key))return {key:error.key,args:error.args??{}};
  return {key:error instanceof TypeError?'networkError':'requestFailed',args:{}};
}
function paint(next){
  lang=next;root.lang=lang;
  document.querySelectorAll('[data-i18n]').forEach(node=>{node.textContent=t(node.dataset.i18n,argsByNode.get(node));});
  document.querySelectorAll('[data-aria]').forEach(node=>node.setAttribute('aria-label',t(node.dataset.aria)));
  document.querySelectorAll('[data-language]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.language===lang)));
  const role=document.body.dataset.role;
  document.title=t(role==='home'?'projectTitle':role==='a'?'detect':'results')+' · IMPRESS Lab';
}
const preference=()=>document.cookie.split(/;\s*/).includes('__Secure-projectsso-lang=ko')?'ko':'en';
export function repaint(){paint(preference());}
function sync(){const choice=preference();if(choice!==lang)paint(choice);}
window.addEventListener('focus',sync);
window.addEventListener('pageshow',sync);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)sync();});
const form=document.querySelector('.languages');
let pending=false;
form.addEventListener('submit',async event=>{
  event.preventDefault();
  const choice=event.submitter?.dataset.language;
  if(pending||!['en','ko'].includes(choice)||choice===lang)return;
  pending=true;
  try{
    const response=await fetch('/language/'+choice,{method:'POST',credentials:'same-origin',headers:{Accept:'application/json'}});
    if(response.status!==204)throw Error();
    paint(choice);
  }catch{bind(document.getElementById('message'),'networkError');}
  finally{pending=false;}
});
