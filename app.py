import os, re, json, time, hashlib
from collections import defaultdict, deque
from pathlib import Path
import httpx
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, JSONResponse
app = FastAPI(title="SuperAgent Account",docs_url=None,redoc_url=None,openapi_url=None)
BASE = "https://superagent-skills-api.up.railway.app"
ROOT = Path(__file__).parent
U = re.compile(r"[a-z][a-z0-9_-]{2,31}\Z")
K = re.compile(r"sa_[A-Za-z0-9_-]{43}\Z")

@app.middleware("http")
async def protection(request, call_next):
    path=request.url.path
    shared=path in ("/","/health","/portal.css")
    account_path=path in ("/account.js","/portal/config","/oauth/admin","/oauth/admin.js","/portal/admin/oauth-consent") or path.startswith("/portal/account/")
    if not shared and not account_path:
        return JSONResponse({"detail":"Not found"},status_code=404)
    origin=request.headers.get("origin")
    allowed=os.getenv("PUBLIC_ORIGIN","") or ("https://"+os.environ["RAILWAY_PUBLIC_DOMAIN"] if os.getenv("RAILWAY_PUBLIC_DOMAIN") else "")
    if origin and (not allowed or origin != allowed):
        return JSONResponse({"detail":"Origin denied"},status_code=403)
    response=await call_next(request)
    csp="default-src 'none'; script-src 'self' https://accounts.google.com/gsi/client; style-src 'self' https://accounts.google.com/gsi/style; connect-src 'self' https://accounts.google.com/gsi/; frame-src https://accounts.google.com/gsi/; form-action 'none'; frame-ancestors 'none'"
    response.headers["Cross-Origin-Opener-Policy"]="same-origin-allow-popups"
    response.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Content-Security-Policy":csp})
    return response


async def bounded(request,limit):
    chunks=[]; total=0
    async for chunk in request.stream():
        total+=len(chunk)
        if total>limit: raise HTTPException(413,"Request too large")
        chunks.append(chunk)
    return b"".join(chunks)

async def read_json(request,limit):
    if request.headers.get("content-type","").split(";")[0]!="application/json":
        raise HTTPException(415,"JSON required")
    try:
        return json.loads(await bounded(request,limit))
    except (ValueError,UnicodeError,RecursionError): raise HTTPException(400,"Invalid JSON")


@app.get("/")
def index(): return FileResponse(ROOT/"account.html")
@app.get("/account.js")
def account_javascript(): return FileResponse(ROOT/"account.js",media_type="application/javascript")
@app.get("/portal.css")
def stylesheet(): return FileResponse(ROOT/"portal.css",media_type="text/css")
@app.get("/health")
def health(): return {"ok":True,"role":"account"}

# The Google client ID is public. The server-side master key never leaves this process.
CID = re.compile(r"[A-Za-z0-9_-]+\.apps\.googleusercontent\.com\Z")
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")
_google_rate = defaultdict(deque)
_google_global = deque()
def google_client_id():
    value=os.getenv("GOOGLE_CLIENT_ID","")
    return value if CID.fullmatch(value) else None

@app.get("/portal/config")
def config():
    return {"google_client_id":google_client_id()}

def rate_limit(token):
    now=time.monotonic()
    key=hashlib.sha256(token.encode()).digest()
    for k,q in list(_google_rate.items()):
        while q and q[0]<=now-60: q.popleft()
        if not q: del _google_rate[k]
    while _google_global and _google_global[0]<=now-60: _google_global.popleft()
    if len(_google_global)>=120 or len(_google_rate.get(key,()))>=12:
        raise HTTPException(429,"Try again in one minute")
    _google_rate[key].append(now); _google_global.append(now)

async def account_upstream(method,endpoint,token,params=None):
    secret=os.getenv("SKILLS_API_KEY","")
    if len(secret)!=1024 or any(not 33<=ord(c)<=126 for c in secret):
        raise HTTPException(503,"Gateway is not configured")
    headers={"Authorization":"Bearer "+token,"X-SuperAgent-API-Key":secret}
    try:
        async with httpx.AsyncClient(follow_redirects=False,trust_env=False,timeout=20) as client:
            response=await client.request(method,f"{BASE}/v1/me/{endpoint}",params=params,headers=headers)
        if response.status_code not in (200,201):
            raise HTTPException(response.status_code if response.status_code in (400,401,403,404,409,422,429,503) else 502,"Account request not accepted")
        result=response.json()
        if not isinstance(result,dict): raise ValueError()
        return result
    except HTTPException: raise
    except Exception: raise HTTPException(502,"Account service unavailable")

async def storage_approve(token,challenge):
    # The storage server independently validates the Google ID token, never a claimed user ID.
    try:
        async with httpx.AsyncClient(follow_redirects=False,trust_env=False,timeout=15) as client:
            response=await client.post("https://superagent-storage.up.railway.app/api/v1/account/activation",json={"challenge":challenge},headers={"Authorization":"Bearer "+token})
        if response.status_code!=201:
            raise HTTPException(response.status_code if response.status_code in (400,401,403,409,429,503) else 502,"Storage activation not accepted")
        result=response.json()
        if not isinstance(result,dict) or result.get("approved") is not True: raise ValueError()
        return {"approved":True}
    except HTTPException: raise
    except Exception: raise HTTPException(502,"Storage service unavailable")

@app.post("/portal/account/{action}")
async def account(action:str,request:Request):
    if not google_client_id(): raise HTTPException(503,"Google sign-in is not configured")
    origin=request.headers.get("origin","")
    allowed=os.getenv("PUBLIC_ORIGIN","") or ("https://"+os.environ["RAILWAY_PUBLIC_DOMAIN"] if os.getenv("RAILWAY_PUBLIC_DOMAIN") else "")
    if not origin or origin != allowed: raise HTTPException(403,"Origin denied")
    auth=request.headers.get("authorization","")
    token=auth[7:] if auth.startswith("Bearer ") else ""
    if not token or len(token)>8192 or not JWT.fullmatch(token): raise HTTPException(401,"Sign in with Google")
    rate_limit(token)
    data=await read_json(request,4096)
    if not isinstance(data,dict): raise HTTPException(400,"Invalid request")
    if action=="storage-activation" and set(data)=={"challenge"} and isinstance(data["challenge"],str) and re.fullmatch(r"[a-f0-9]{64}",data["challenge"]):
        await account_upstream("GET","credentials",token)
        return await storage_approve(token,data["challenge"])
    if action.startswith("admin-"): return await admin_action(action,token,data)
    if action=="credentials" and not data:
        result=await account_upstream("GET","credentials",token)
        username=result.get("username")
        if username is not None and (not isinstance(username,str) or not U.fullmatch(username)): raise HTTPException(502,"Invalid account response")
        return {"username":username,"api_key_active":result.get("api_key_active") is True}
    if action=="username" and set(data)=={"username"} and isinstance(data["username"],str) and U.fullmatch(data["username"]):
        result=await account_upstream("PUT","username",token,{"username":data["username"]})
        if result.get("username")!=data["username"]: raise HTTPException(502,"Unexpected username")
        return {"username":data["username"]}
    if action in ("issue","rotate") and (not data if action=="issue" else set(data)=={"confirm"} and data["confirm"] is True):
        result=await account_upstream("POST","api-key",token,{"rotate":"true","confirm":"true"} if action=="rotate" else None)
        username=result.get("username"); key=result.get("api_key")
        if not isinstance(username,str) or not U.fullmatch(username) or not isinstance(key,str) or not K.fullmatch(key): raise HTTPException(502,"Unexpected account response")
        return {"username":username,"api_key":key}
    if action=="revoke" and set(data)=={"confirm"} and data["confirm"] is True:
        await account_upstream("DELETE","api-key",token,{"confirm":"true"})
        return {"api_key_active":False}
    raise HTTPException(400,"Invalid account request")

# Dedicated management proxy. Authoritative admin authorization is checked by main.
ADMIN_ID=re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
ADMIN_VERSION=re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
ADMIN_HASH=re.compile(r"[0-9a-f]{64}\Z")

async def admin_upstream(method,endpoint,token,params=None,body=None):
    secret=os.getenv("SKILLS_API_KEY","")
    if len(secret)!=1024 or any(not 33<=ord(c)<=126 for c in secret):
        raise HTTPException(503,"Gateway is not configured")
    headers={"Authorization":"Bearer "+token,"X-SuperAgent-API-Key":secret}
    try:
        async with httpx.AsyncClient(follow_redirects=False,trust_env=False,timeout=30) as client:
            response=await client.request(method,f"{BASE}/v1/admin/{endpoint}",params=params,json=body,headers=headers)
        if response.status_code not in (200,201):
            raise HTTPException(response.status_code if response.status_code in (400,401,403,404,409,422,429,503) else 502,"Management request not accepted")
        if len(response.content)>512*1024: raise HTTPException(502,"Review data too large")
        result=response.json()
        if not isinstance(result,dict): raise ValueError()
        return result
    except HTTPException: raise
    except Exception: raise HTTPException(502,"Management service unavailable")

def admin_item(data):
    kind=data.get("kind");sid=data.get("submission_id")
    if kind not in ("skill","plugin") or not isinstance(sid,str) or not ADMIN_ID.fullmatch(sid): raise HTTPException(400,"Invalid item")
    return kind,sid

async def admin_action(action,token,data):
    if action=="admin-status" and not data:
        try: return {"admin":(await admin_upstream("GET","status",token)).get("admin") is True}
        except HTTPException as e:
            if e.status_code==403:return {"admin":False}
            raise
    if action=="admin-queue" and not data:
        result=await admin_upstream("GET","queue",token)
        if not isinstance(result.get("submissions"),list): raise HTTPException(502,"Unexpected review response")
        return {"submissions":result["submissions"],"untrusted_content":True}
    if action=="admin-inspect" and not set(data)-{"kind","submission_id","file_path","offset"}:
        kind,sid=admin_item(data)
        offset=data.get("offset",0); file_path=data.get("file_path")
        if type(offset) is not int or not 0<=offset<=134217728:raise HTTPException(400,"Invalid offset")
        params={"offset":offset} if offset else {}
        if file_path is not None:
            if kind!="skill" or not isinstance(file_path,str) or not 1<=len(file_path)<=512 or any(ord(c)<32 for c in file_path) or "\\" in file_path or ":" in file_path or any(v in ("",".","..") for v in file_path.split("/")):
                raise HTTPException(400,"Invalid path")
            params["file_path"]=file_path
        elif offset:raise HTTPException(400,"A file path is required for offset")
        result=await admin_upstream("GET",f"inspect/{kind}/{sid}",token,params=params)
        return {**result,"untrusted_content":True}
    if action=="admin-decision" and set(data)=={"kind","submission_id","decision","expected_version","expected_hash","reason","confirm"}:
        kind,sid=admin_item(data);decision=data["decision"];version=data["expected_version"];digest=data["expected_hash"];reason=data["reason"]
        if data["confirm"] is not True or decision not in ("approve","reject","block") or not isinstance(version,str) or not ADMIN_VERSION.fullmatch(version) or not isinstance(digest,str) or not ADMIN_HASH.fullmatch(digest) or not isinstance(reason,str) or not reason.strip() or len(reason)>500 or any(ord(c)<32 for c in reason):
            raise HTTPException(400,"Invalid review decision")
        body={"decision":decision,"expected_version":version,"expected_hash":digest,"reason":reason.strip(),"confirm":True}
        result=await admin_upstream("POST",f"decision/{kind}/{sid}",token,body=body)
        return {k:result[k] for k in ("visibility","id","cloud_access_blocked","offline_copies_not_revoked") if k in result}
    raise HTTPException(400,"Invalid management request")

# OAuth consent bridge: Google token is accepted only in the Authorization header.
from urllib.parse import urlsplit, parse_qsl
TICKET=re.compile(r"st_[A-Za-z0-9_-]{43}\Z")

@app.get("/oauth/admin")
def oauth_admin_page(request:Request):
    pairs=list(request.query_params.multi_items())
    if len(pairs)!=1 or pairs[0][0]!="ticket" or not TICKET.fullmatch(pairs[0][1]):
        raise HTTPException(400,"Invalid or missing consent ticket")
    return FileResponse(ROOT/"oauth_admin.html")

@app.get("/oauth/admin.js")
def oauth_admin_js(): return FileResponse(ROOT/"oauth_admin.js",media_type="application/javascript")

def validated_oauth_redirect(value):
    if not isinstance(value,str) or len(value)>8192 or any(ord(c)<32 or ord(c)>126 for c in value):
        raise HTTPException(502,"Unexpected consent redirect")
    try:
        u=urlsplit(value)
        if u.scheme!="https" or u.netloc!="chatgpt.com" or u.path!="/connector_platform_oauth_redirect" or u.fragment:
            raise ValueError()
        pairs=parse_qsl(u.query,keep_blank_values=True,strict_parsing=True,max_num_fields=6)
        keys=[key for key,_ in pairs]
        values=dict(pairs)
        if len(set(keys))!=len(keys) or set(keys)-{"code","state","error","error_description","iss"} or not values.get("state"):
            raise ValueError()
        if bool(values.get("code"))==bool(values.get("error")):
            raise ValueError()
    except (ValueError,TypeError):
        raise HTTPException(502,"Unexpected consent redirect")
    return value

@app.post("/portal/admin/oauth-consent")
async def oauth_admin_consent(request:Request):
    if not google_client_id(): raise HTTPException(503,"Google sign-in is not configured")
    allowed=os.getenv("PUBLIC_ORIGIN","") or ("https://"+os.environ["RAILWAY_PUBLIC_DOMAIN"] if os.getenv("RAILWAY_PUBLIC_DOMAIN") else "")
    if not allowed or request.headers.get("origin","")!=allowed:raise HTTPException(403,"Origin denied")
    auth=request.headers.get("authorization","")
    token=auth[7:] if auth.startswith("Bearer ") else ""
    if not token or len(token)>8192 or not JWT.fullmatch(token):raise HTTPException(401,"Sign in with Google")
    rate_limit(token)
    data=await read_json(request,4096)
    if not isinstance(data,dict) or set(data)!={"ticket","allow"} or not isinstance(data["ticket"],str) or not TICKET.fullmatch(data["ticket"]) or type(data["allow"]) is not bool:
        raise HTTPException(400,"Invalid consent request")
    result=await admin_upstream("POST","oauth/consent",token,body={"ticket":data["ticket"],"allow":data["allow"]})
    return {"redirect_url":validated_oauth_redirect(result.get("redirect_url"))}
