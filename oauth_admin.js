"use strict";
const el=id=>document.getElementById(id);
const query=new URLSearchParams(location.search);
let ticket=query.get("ticket"),googleID=null,busy=false;
history.replaceState(null,"","/oauth/admin");
function clearCredentials(){ticket=null;googleID=null;el("consent_controls").hidden=true;}
window.addEventListener("pagehide",clearCredentials);
function acceptGoogle(response){
 if(!response||typeof response.credential!=="string")return;
 googleID=response.credential;
 el("consent_controls").hidden=false;
 el("consent_status").textContent="Google sign-in received. Choose Allow or Deny; the server will validate your administrator access.";
}
function validRedirect(raw){
 if(typeof raw!=="string")return false;
 try{const u=new URL(raw);return u.protocol==="https:"&&u.host==="chatgpt.com"&&!u.username&&!u.password&&u.pathname==="/connector_platform_oauth_redirect"&&!u.hash;}
 catch(e){return false;}
}
async function submit(allow){
 if(busy||!googleID||!ticket)return;
 if(allow&&!confirm("Authorize the dedicated Admin Review connector for ChatGPT?"))return;
 busy=true;el("consent_allow").disabled=true;el("consent_deny").disabled=true;
 try{
  const response=await fetch("/portal/admin/oauth-consent",{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+googleID},body:JSON.stringify({ticket,allow}),redirect:"error",cache:"no-store"});
  if(!response.ok)throw Error();
  const result=await response.json();
  if(!validRedirect(result.redirect_url))throw Error();
  clearCredentials();location.assign(result.redirect_url);
 }catch(e){clearCredentials();el("consent_status").textContent="Authorization not completed. Restart the connector authorization in ChatGPT.";}
}
el("consent_allow").onclick=()=>submit(true);el("consent_deny").onclick=()=>submit(false);
async function setup(){
 if(query.getAll("ticket").length!==1||!/^st_[A-Za-z0-9_-]{43}$/.test(ticket||"")){clearCredentials();el("consent_status").textContent="Missing or invalid consent ticket. Restart from ChatGPT.";return;}
 try{
  const r=await fetch("/portal/config",{cache:"no-store",redirect:"error"});if(!r.ok)throw Error();
  const c=await r.json();if(!c.google_client_id){el("consent_status").textContent="Google sign-in is not configured.";return;}
  const script=document.createElement("script");script.src="https://accounts.google.com/gsi/client";script.async=true;
  script.onload=()=>{google.accounts.id.initialize({client_id:c.google_client_id,callback:acceptGoogle,auto_select:false});
   google.accounts.id.renderButton(el("google_button"),{theme:"outline",size:"large",text:"signin_with"});el("consent_status").textContent="Sign in to review consent.";};
  script.onerror=()=>el("consent_status").textContent="Google sign-in unavailable.";
  document.head.appendChild(script);
 }catch(e){el("consent_status").textContent="Google sign-in unavailable.";}
}
setup();
