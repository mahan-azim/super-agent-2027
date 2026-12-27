"use strict";
const el=id=>document.getElementById(id);
let googleToken=null, accountBusy=false;
const clearIssued=()=>{el("issued_key").value="";el("issued").hidden=true;};
function clearAccount(){
 googleToken=null;clearIssued();el("account_controls").hidden=true;el("account_status").textContent="";
}
async function accountRequest(action,data={}){
 if(!googleToken)throw Error("Sign in again.");
 const r=await fetch("/portal/account/"+action,{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+googleToken},body:JSON.stringify(data),redirect:"error",cache:"no-store"});
 if(!r.ok)throw Error(r.status===401?"Sign in again.":"Account request failed ("+r.status+").");
 return r.json();
}
async function refreshAccount(){
 const result=await accountRequest("credentials");
 el("account_controls").hidden=false;
 el("new_username").value=result.username||"";
 el("new_username").disabled=!!result.username;
 el("save_username").disabled=!!result.username;
 el("issue_key").disabled=!result.username||result.api_key_active;
 el("rotate_key").disabled=!result.api_key_active;
 el("revoke_key").disabled=!result.api_key_active;
 
 el("account_status").textContent=result.api_key_active?"One personal key is active.":"No personal key yet.";
}
async function action(callback){
 if(accountBusy)return;
 accountBusy=true;
 try{await callback();}catch(e){el("account_status").textContent=e.message;}finally{accountBusy=false;}
}
async function acceptGoogle(response){
 clearAccount();
 if(!response||typeof response.credential!=="string")return;
 googleToken=response.credential;
 el("account_controls").hidden=false;
 await action(refreshAccount);
}
async function setupGoogle(){
 try{
  const c=await fetch("/portal/config",{cache:"no-store"}).then(r=>r.json());
  if(!c.google_client_id){el("google_status").textContent="Google sign-in is not configured yet. You can still enter an existing key.";return;}
  const script=document.createElement("script");script.src="https://accounts.google.com/gsi/client";script.async=true;
  script.onload=()=>{google.accounts.id.initialize({client_id:c.google_client_id,callback:acceptGoogle,auto_select:false});
   google.accounts.id.renderButton(el("google_button"),{theme:"outline",size:"large",text:"signin_with"});el("google_status").textContent="Sign in to manage your username and personal key.";};
  script.onerror=()=>el("google_status").textContent="Google sign-in could not load.";
  document.head.appendChild(script);
 }catch(e){el("google_status").textContent="Google sign-in unavailable.";}
}
el("save_username").onclick=()=>action(async()=>{await accountRequest("username",{username:el("new_username").value.trim()});await refreshAccount();});
async function issue(rotate){
 clearIssued();
 const result=await accountRequest(rotate?"rotate":"issue",rotate?{confirm:true}:{});
 el("issued_key").value=result.api_key;el("issued").hidden=false;
 await refreshAccount();
}
el("issue_key").onclick=()=>action(()=>issue(false));
el("rotate_key").onclick=()=>{if(confirm("Replace your current key? The old key stops working immediately."))action(async()=>{await issue(true);});};
el("revoke_key").onclick=()=>{if(confirm("Revoke your current key?"))action(async()=>{await accountRequest("revoke",{confirm:true});clearIssued();await refreshAccount();});};
el("copy_key").onclick=()=>action(async()=>{if(!el("issued_key").value)return;await navigator.clipboard.writeText(el("issued_key").value);clearIssued();el("account_status").textContent="Copied. Store it safely; the key is no longer displayed.";});
el("hide_key").onclick=clearIssued;
el("signout").onclick=()=>{clearAccount();if(window.google)google.accounts.id.disableAutoSelect();};
window.addEventListener("pagehide",clearAccount);
setupGoogle();
