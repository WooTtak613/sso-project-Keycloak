const alg={name:'RSA-OAEP',hash:'SHA-256'};
export const enc=new TextEncoder();
export const from64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
export const to64=b=>btoa(Array.from(new Uint8Array(b),v=>String.fromCharCode(v)).join('')).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
export async function hash(data){return [...new Uint8Array(await crypto.subtle.digest('SHA-256',data))].map(x=>x.toString(16).padStart(2,'0')).join('');}
function vault(sub,op='get',value){
 return new Promise((resolve,reject)=>{
  const db=indexedDB.open('projectsso-keys',1);
  db.onupgradeneeded=()=>db.result.createObjectStore('private');db.onerror=()=>reject(db.error);
  db.onsuccess=()=>{const conn=db.result,tx=conn.transaction('private',op==='get'?'readonly':'readwrite'),s=tx.objectStore('private');
   const req=op==='put'?s.put(value,sub):op==='delete'?s.delete(sub):s.get(sub);
   tx.oncomplete=()=>{conn.close();resolve(req.result);};tx.onabort=()=>{conn.close();reject(tx.error);};
  };
 });
}
export const localKey=sub=>vault(sub);
export const saveKey=(sub,key,version)=>vault(sub,'put',{key,version});
export const forgetKey=sub=>vault(sub,'delete');
const asPem=raw=>'-----BEGIN PRIVATE KEY-----\n'+btoa(Array.from(raw,c=>String.fromCharCode(c)).join('')).match(/.{1,64}/g).join('\n')+'\n-----END PRIVATE KEY-----\n';
async function recovery(raw,ops){return crypto.subtle.importKey('raw',raw,'AES-GCM',false,ops);}
export async function generate(){
 const pair=await crypto.subtle.generateKey({...alg,modulusLength:3072,publicExponent:new Uint8Array([1,0,1])},true,['encrypt','decrypt']);
 const raw=new Uint8Array(await crypto.subtle.exportKey('pkcs8',pair.privateKey));
 try{return {pem:asPem(raw),pub:await crypto.subtle.exportKey('jwk',pair.publicKey)};}finally{raw.fill(0);}
}
export async function checkPair(key,pub){
 const pk=await crypto.subtle.importKey('jwk',pub,alg,false,['encrypt']),check=crypto.getRandomValues(new Uint8Array(32));
 const cipher=await crypto.subtle.encrypt(alg,pk,check);
 if(to64(await crypto.subtle.decrypt(alg,key,cipher))!==to64(check))throw Error();
 return key;
}
export async function importPem(text,pub){
 const m=/^-----BEGIN PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END PRIVATE KEY-----$/.exec(text.trim());
 if(!m||text.length>8192)throw Error();
 const raw=from64(m[1].replace(/\s/g,''));
 try{return await checkPair(await crypto.subtle.importKey('pkcs8',raw,alg,false,['decrypt']),pub);}finally{raw.fill(0);}
}
export async function answerProof(key,value){return new TextDecoder().decode(await crypto.subtle.decrypt(alg,key,from64(value)));}
export async function legacyPem(sub,code,backup){
 const raw=from64(code.trim()),key=await recovery(raw,['decrypt']);raw.fill(0);
 const priv=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:from64(backup.iv),additionalData:enc.encode(sub)},key,from64(backup.data)));
 try{return asPem(priv);}finally{priv.fill(0);}
}
const failure=key=>Object.assign(Error(),{key});
export async function verify(row,signer,sub){
  const bytes=from64(row.report);
  if(!await crypto.subtle.verify('Ed25519',signer,from64(row.sig),bytes))throw failure('badSignature');
  const r=JSON.parse(new TextDecoder().decode(bytes));
  if(r.id!==row.id || r.name!==row.name || ![1,2,3].includes(r.version))throw failure('badMetadata');
  if(r.version>=2 && (!sub || await hash(enc.encode(sub))!==r.owner_sha256))throw failure('badOwner');
  return r;
}
export async function decrypt(local,r,cipher){
  if(await hash(cipher)!==r.cipher_sha256)throw failure('badCipher');
  const dek=await crypto.subtle.decrypt(alg,local,from64(r.wrapped_key));
  const key=await recovery(dek,['decrypt']);
  const audio=await crypto.subtle.decrypt({name:'AES-GCM',iv:from64(r.iv),additionalData:enc.encode(r.id)},key,cipher);
  if(await hash(audio)!==r.audio_sha256)throw failure('badAudio');
  return new Blob([audio],{type:'audio/flac'});
}
