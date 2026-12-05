// Only these three parent origins may exchange live-tab presence. No session key is shared.
import {hosts} from '/client-origins.js';
const roles=new Map(Object.entries(hosts).map(([role,origin])=>[origin,role]));
if(parent!==window){
 const bus='BroadcastChannel' in window?new BroadcastChannel('projectsso-live-v1'):null;let owner;
 addEventListener('message',e=>{
   if(e.source!==parent||!roles.has(e.origin))return;
   owner=e.origin;const m=e.data;
   if(m?.op==='init'){parent.postMessage({op:'ready',available:!!bus},owner);return;}
   if(!bus||!/^[0-9a-f]{64}$/.test(m?.challenge))return;
   if(m.op==='ask')bus.postMessage({op:'ask',role:roles.get(owner),challenge:m.challenge});
   if((m.op==='present'||m.op==='withdraw')&&/^[0-9a-f]{64}$/.test(m.donor))bus.postMessage({op:m.op,challenge:m.challenge,donor:m.donor});
   if(m.op==='offer'&&/^[A-Za-z0-9_-]{40,80}$/.test(m.ticket))bus.postMessage({op:'offer',challenge:m.challenge,ticket:m.ticket});
 });
 if(bus)bus.onmessage=e=>{if(owner)parent.postMessage(e.data,owner);};
}
