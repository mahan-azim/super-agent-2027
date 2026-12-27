import os, signal, subprocess, sys, time
children=[]
def stop(*args):
    for p in children:
        if p.poll() is None: p.terminate()
    for p in children:
        try: p.wait(timeout=8)
        except subprocess.TimeoutExpired: p.kill()
signal.signal(signal.SIGTERM,lambda *_:(stop(),sys.exit(0)))
signal.signal(signal.SIGINT,lambda *_:(stop(),sys.exit(0)))
public_port=os.getenv("PORT","8080")
if public_port=="8081": raise SystemExit("Public port must differ from private storage port")
services=[("app:app","0.0.0.0",public_port),("storage_node:app","::","8081")]
try:
    for target,host,port in services:
        children.append(subprocess.Popen([sys.executable,"-m","uvicorn",target,"--host",host,"--port",port,"--no-access-log"]))
    while all(p.poll() is None for p in children): time.sleep(1)
finally: stop()
raise SystemExit(1)
