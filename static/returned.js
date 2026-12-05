// A wake-up only. The parent independently checks its own cookie and document grant.
if(parent!==window){
 parent.postMessage({op:'project-return',outcome:location.search==='?signin'?'signin':'done'},location.origin);
}else if(window.name.startsWith('projectsso_'))window.close();
