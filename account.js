"use strict";
const el=id=>document.getElementById(id);
let googleToken=null, accountBusy=false;
const storageMatch=/^#storage=([a-f0-9]{64})$/.exec(location.hash);
const storageChallenge=storageMatch?storageMatch[1]:null;
if(storageChallenge){el("storage_notice").hidden=false;el("storage_notice").textContent="Sign in with Google to authorize one free phone storage device.";}
async function approveStorage(){
 if(!storageChallenge)return;
 const notice=el("storage_notice");
 try{
  const result=await accountRequest("storage-activation",{challenge:storageChallenge});
  if(result.approved!==true)throw Error("Storage authorization failed.");
  notice.textContent="Phone storage approved. Return to the Android app to complete registration.";
  history.replaceState(null,"",location.pathname);
 }catch(e){notice.textContent="Storage authorization unavailable or this Google account already has its free device. "+e.message;}
}
const clearIssued=()=>{el("issued_key").value="";el("issued").hidden=true;};
function clearAccount(){
 googleToken=null;clearIssued();clearAdmin();el("account_controls").hidden=true;el("account_status").textContent="";
}
async function accountRequest(action,data={}){
 const currentToken=googleToken;
 if(!currentToken)throw Error("Sign in again.");
 const r=await fetch("/portal/account/"+action,{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+currentToken},body:JSON.stringify(data),redirect:"error",cache:"no-store"});
 if(!r.ok)throw Error(r.status===401?"Sign in again.":"Account request failed ("+r.status+").");
 const result=await r.json();if(googleToken!==currentToken)throw Error("Account changed.");return result;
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
 await action(async()=>{await refreshAccount();await approveStorage();await refreshAdmin();});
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


let adminVerified=false,adminBusy=false,snapshot=null;
function resetReview(){snapshot=null;el("review_version").value="";el("review_hash").value="";el("review_submit").disabled=true;}
function clearAdmin(){adminVerified=false;el("admin_panel").hidden=true;resetReview();el("queue_output").textContent="";el("inspect_output").textContent="";el("admin_status").textContent="";el("review_id").value="";el("review_file").value="";el("review_offset").value="0";el("review_reason").value="";}
async function refreshAdmin(){
 try {const result=await accountRequest("admin-status");adminVerified=result.admin===true;el("admin_panel").hidden=!adminVerified;}
 catch(e){clearAdmin();}
}
async function adminTask(callback){
 if(!adminVerified||adminBusy)return;
 adminBusy=true;
 try{await callback();}catch(e){el("admin_status").textContent=e.message;}finally{adminBusy=false;}
}
el("review_queue").onclick=()=>adminTask(async()=>{const r=await accountRequest("admin-queue");el("queue_output").textContent=JSON.stringify(r.submissions,null,2);});
for(const id of ["review_kind","review_id"]){el(id).addEventListener("change",resetReview);el(id).addEventListener("input",resetReview);}
el("review_inspect").onclick=()=>adminTask(async()=>{
 resetReview();const data={kind:el("review_kind").value,submission_id:el("review_id").value.trim()};
 const file=el("review_file").value;if(file){data.file_path=file;data.offset=Number(el("review_offset").value);}
 const r=await accountRequest("admin-inspect",data);el("inspect_output").textContent=JSON.stringify(r,null,2);
 if(String(r.id)===data.submission_id&&r.version!==undefined&&/^[0-9a-f]{64}$/.test(r.sha256||"")){
  snapshot={kind:data.kind,submission_id:data.submission_id,expected_version:String(r.version),expected_hash:r.sha256};
  el("review_version").value=snapshot.expected_version;el("review_hash").value=snapshot.expected_hash;el("review_submit").disabled=false;
 }
});
el("review_submit").onclick=()=>adminTask(async()=>{
 if(!snapshot||snapshot.kind!==el("review_kind").value||snapshot.submission_id!==el("review_id").value.trim())throw Error("Inspect this exact submission first.");
 const decision=el("review_decision").value,reason=el("review_reason").value.trim();if(!reason)throw Error("A reason is required.");
 if(!confirm("Record "+decision+" for "+snapshot.kind+" "+snapshot.submission_id+" version "+snapshot.expected_version+"? Verify all relevant content before proceeding."))return;
 const r=await accountRequest("admin-decision",{...snapshot,decision,reason,confirm:true});resetReview();el("admin_status").textContent=JSON.stringify(r);
});


setupGoogle();