import asyncio, hmac, logging, os, re, shutil, tempfile
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import Response
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
MAX=16*1024**2
RESERVE=1000_000_000
ROOT=Path("/data/skills-objects")
KEY=re.compile(r"skills/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.zip\Z")
lock=asyncio.Lock()
log=logging.getLogger("uvicorn.error")
TOKEN_PATTERN=re.compile(r"[a-f0-9]{64}\Z")
def auth(request):
    token=os.getenv("ACCOUNT_STORAGE_NODE_TOKEN","")
    supplied=request.headers.get("authorization","")
    if not TOKEN_PATTERN.fullmatch(token):
        log.warning("ACCOUNT_STORAGE_NOT_READY token_format_valid=false")
        raise HTTPException(503,"Storage disabled")
    if not re.fullmatch(r"Bearer [a-f0-9]{64}",supplied) or not hmac.compare_digest(supplied,"Bearer "+token): raise HTTPException(401,"Unauthorized")
def mounted():
    try:
        return os.path.ismount("/data") or any(line.split()[4]=="/data" for line in Path("/proc/self/mountinfo").read_text().splitlines())
    except (OSError,IndexError): return False
@app.on_event("startup")
def status_probe():
    # Only booleans are logged. Never log the storage token, contents or names.
    log.info("ACCOUNT_STORAGE_DIAGNOSTIC token_format_valid=%s mount_present=%s root_safe=%s",str(bool(TOKEN_PATTERN.fullmatch(os.getenv("ACCOUNT_STORAGE_NODE_TOKEN","")))).lower(),str(mounted()).lower(),str(not ROOT.is_symlink()).lower())

def directory():
    if not mounted():
        log.warning("ACCOUNT_STORAGE_NOT_READY mount_present=false")
        raise HTTPException(503,"Storage unavailable")
    if ROOT.is_symlink():
        log.warning("ACCOUNT_STORAGE_NOT_READY root_safe=false")
        raise HTTPException(503,"Storage unavailable")
    ROOT.mkdir(mode=0o700,parents=False,exist_ok=True)
    return ROOT
def path_for(key):
    if not KEY.fullmatch(key): raise HTTPException(400,"Invalid key")
    target=directory()/key.split("/")[1]
    if target.is_symlink(): raise HTTPException(404,"Not found")
    return target
@app.get("/health")
def health(request:Request):
    auth(request)
    root=directory()
    return {"ok":True,"free_bytes":shutil.disk_usage(root).free,"reserve_bytes":RESERVE}
@app.put("/objects/{key:path}")
async def put(key:str,request:Request):
    auth(request); dest=path_for(key)
    async with lock:
        if dest.exists(): raise HTTPException(409,"Object already exists")
        if shutil.disk_usage(dest.parent).free<RESERVE+MAX: raise HTTPException(507,"Insufficient storage")
        tmp=None
        try:
            with tempfile.NamedTemporaryFile(dir=dest.parent,delete=False) as handle:
                tmp=Path(handle.name);total=0
                async for chunk in request.stream():
                    total+=len(chunk)
                    if total>MAX: raise HTTPException(413,"Object too large")
                    handle.write(chunk)
                if not total: raise HTTPException(400,"Empty object")
                handle.flush();os.fsync(handle.fileno())
            if shutil.disk_usage(dest.parent).free<RESERVE: raise HTTPException(507,"Insufficient storage")
            try: os.link(tmp,dest)
            except FileExistsError: raise HTTPException(409,"Object already exists")
            return Response(status_code=201)
        finally:
            if tmp is not None: tmp.unlink(missing_ok=True)
@app.get("/objects/{key:path}")
def get(key:str,request:Request):
    auth(request); p=path_for(key)
    try:
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,"rb") as f: data=f.read(MAX+1)
    except OSError: raise HTTPException(404,"Not found")
    if len(data)>MAX: raise HTTPException(503,"Object too large")
    return Response(data,media_type="application/zip",headers={"Cache-Control":"no-store"})
