// A departing document can authorize only HTML that the server has already sent.
// No unload-time fetch, account data, live tab secret or MAC key enters storage.
import {hmac} from './vendor/noble-hashes-2.4.0/hmac.js';
import {sha256} from './vendor/noble-hashes-2.4.0/sha2.js';
import {bytesToHex,hexToBytes} from './vendor/noble-hashes-2.4.0/utils.js';

const storeName='projectsso.reload.v1', role=document.body.dataset.role;
const enc=new TextEncoder(), hex=/^[0-9a-f]{64}$/;
const meta=document.querySelector('meta[name="project-document"]');
const token=meta?.content??'';
meta?.remove();
const marker=token?bytesToHex(sha256(enc.encode(token))):'';
let owner='', key=null, swapped=false;
function clearStored(){try{sessionStorage.removeItem(storeName);}catch{/* storage disabled */}}
export function readReload(){
 let saved;
 try{saved=sessionStorage.getItem(storeName);}catch{return null;}finally{clearStored();}
 if(!saved||!marker||document.wasDiscarded||performance.getEntriesByType('navigation')[0]?.type!=='reload')return null;
 try{
  const {previous,receipts}=JSON.parse(saved), tag=receipts?.[marker];
  if(hex.test(previous)&&hex.test(tag))return {document:token,previous,tag};
 }catch{}
 return null;
}
export function enableReload(previous,seed){
 if(!hex.test(previous)||!hex.test(seed))throw Error('Invalid session response');
 key?.fill(0);key=hexToBytes(seed);owner=previous;
}
export function forgetReload(){key?.fill(0);key=null;owner='';clearStored();}
function transfer(){
 clearStored();
 if(!key||!owner||window!==window.top)return;
 const receipts=Object.create(null);
 try{
  for(const part of document.cookie.split(/;\s*/)){
   const match=/^__Host-projectsso-doc-(?:[0-9]|1[0-5])=([0-9a-f]{64})$/.exec(part);
   if(match&&match[1]!==marker)receipts[match[1]]=bytesToHex(hmac(sha256,key,enc.encode('projectsso/reload/v1/'+role+'/'+match[1])));
  }
  if(Object.keys(receipts).length)sessionStorage.setItem(storeName,JSON.stringify({previous:owner,receipts}));
 }catch{clearStored();}
}
// A browser toolbar reload does not necessarily fire a Navigation API "navigate" event.
addEventListener('pageswap',e=>{
 if(!e.isTrusted)return;
 swapped=true;
 if(e.activation?.navigationType==='reload')transfer();else clearStored();
},{capture:true});
addEventListener('pagehide',e=>{
 if(!e.isTrusted)return;
 // Older engines lack pageswap. A receiver still needs a fresh, matching document AND a reload.
 if(!swapped && !e.persisted)transfer();
 if(e.persisted)clearStored();
 key?.fill(0);key=null;owner='';
},{capture:true});
