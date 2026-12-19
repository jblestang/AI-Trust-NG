#!/usr/bin/env python3
"""Rétention 24h, réception tardive, rejeu, crash, débit local."""
import os,sys,struct,tempfile,subprocess,pathlib,time,socket
exe=str(pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "./flux").resolve())
def run(*a,ok=True,at=None,flags=None):
    env=dict(os.environ)
    env.pop("RFL_TEST_NOW",None)
    if at is not None:env["RFL_TEST_NOW"]=str(at)
    if flags:env.update(flags)
    p=subprocess.run([exe,*map(str,a)],capture_output=True,env=env)
    if (p.returncode==0)!=ok:raise AssertionError((a,p.returncode,p.stdout,p.stderr))
    return p
def pdu(i=0):
    # Exactly 64 bytes canonical: count 1; type+date+id+value lengths 4+8+4+43; four length bytes.
    ts=[struct.pack("!I",7),struct.pack("!Q",i),struct.pack("!I",100),b"V"*43]
    data=bytes([len(ts)])+b"".join(bytes([len(t)])+t for t in ts)
    assert len(data)==64
    return struct.pack("!I",len(data))+data
def input_file(p,n,offset=0):
    p.write_bytes(b"".join(pdu(i+offset) for i in range(n)))
def packets(path):
    b=path.read_bytes();out=[];i=24
    while i<len(b):
        n=struct.unpack_from("<I",b,i+8)[0];out.append(b[i:i+16+n]);i+=16+n
    return b[:24],out
def pcap(p,h,pkts):p.write_bytes(h+b"".join(pkts))
def wait_until(predicate,timeout=8):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        if predicate():return
        time.sleep(.025)
    raise AssertionError("timeout")
def head_n(j):
    try:return struct.unpack_from("!Q",(j/"head").read_bytes(),28)[0]
    except (OSError,struct.error):return -1
def status(j,k,at,expected):
    out=run("window-status",j,k,at=at).stdout.decode()
    assert expected in out,out
    print(out.strip())
def snapshot(j,k,d,stem,at):
    c=d/(stem+".pcap");a=d/(stem+".start");b=d/(stem+".end")
    run("window-export",j,k,c,a,b,at=at)
    run("window-verify-range",k,a,b,c)
    return c,a,b
with tempfile.TemporaryDirectory(dir=".") as name:
    d=pathlib.Path(name).resolve(); k=d/"key";j=d/"store";inp=d/"input"
    run("keygen",k);t=1_000_000;run("window-init",j,k,at=t)
    input_file(inp,1000);run("window-ingest",j,k,inp,at=t)
    input_file(inp,1000,1000);run("window-ingest",j,k,inp,at=t+10)
    status(j,k,t+86399,"ancre=0 head=2000 retenues=2000 segments=2")
    # Endpoints authenticated, snapshot spanning two segments.
    c,a,b=snapshot(j,k,d,"full",t+86399)
    h,r=packets(c);assert len(r)==2003
    assert b"FRA" in run("window-verify",k,c).stdout # only observed authenticity
    bad=d/"missing.pcap";pcap(bad,h,r[:20]+r[21:]);run("window-verify-range",k,a,b,bad,ok=False)
    print("REJET : suppression PDU au milieu d'un intervalle")
    bad2=d/"suffix.pcap";pcap(bad2,h,r[:1002]);run("window-verify-range",k,a,b,bad2,ok=False)
    run("window-verify",k,bad2) # authentic earlier interval, freshness unknown.
    print("REJET : troncature à un checkpoint authentique avec référence finale indépendante")
    # Strictly 24 h from commit, not original date.
    run("window-purge",j,k,at=t+86400)
    status(j,k,t+86400,"ancre=1000 head=2000 retenues=1000 segments=1")
    c2,a2,b2=snapshot(j,k,d,"retained",t+86400)
    assert struct.unpack_from("!Q",a2.read_bytes(),20)[0]==1000
    print("OK : validation depuis une séquence non nulle")
    run("window-purge",j,k,at=t+86410)
    status(j,k,t+86410,"ancre=2000 head=2000 retenues=0 segments=0")
    input_file(inp,1,2000);run("window-ingest",j,k,inp,at=t+86411)
    status(j,k,t+86411,"ancre=2000 head=2001 retenues=1 segments=1")
    snapshot(j,k,d,"continued",t+86411)
    print("OK : purge totale et poursuite monotone")
    # Crash before head => orphan segment discarded.
    run("window-ingest",j,k,inp,at=t+86412,flags={"RFL_TEST_CRASH_AFTER_SEGMENT":"1"},ok=False)
    status(j,k,t+86412,"ancre=2000 head=2001 retenues=1 segments=1")
    assert len(list(j.glob("seg-*.rfs")))==1
    # Crash after head => new segment survives.
    run("window-ingest",j,k,inp,at=t+86413,flags={"RFL_TEST_CRASH_AFTER_HEAD":"1"},ok=False)
    status(j,k,t+86413,"ancre=2000 head=2002 retenues=2 segments=2")
    snapshot(j,k,d,"after-head",t+86413)
    # Crash after durable new anchor before deletion.
    run("window-purge",j,k,at=t+172811,flags={"RFL_TEST_CRASH_AFTER_ANCHOR":"1"},ok=False)
    assert len(list(j.glob("seg-*.rfs")))==2
    status(j,k,t+172811,"ancre=2001 head=2002 retenues=1 segments=1")
    assert len(list(j.glob("seg-*.rfs")))==1
    snapshot(j,k,d,"after-anchor",t+172811)
    print("OK : crash entre publication ancre et suppression")
    run("window-purge",j,k,at=t,ok=False)
    print("REJET : recul horloge A")
    # Journal corrompu: fail closed.
    seg=next(j.glob("seg-*.rfs"));raw=seg.read_bytes();seg.write_bytes(raw[:-1]);run("window-status",j,k,at=t+172811,ok=False);assert seg.exists()
    print("REJET : segment engagé corrompu non purgé")

    # Real late UDP joining: no reverse messages/handshake.
    j2=d/"live";run("window-init",j2,k)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as so:so.bind(("127.0.0.1",0));port=so.getsockname()[1]
    addr=f"127.0.0.1:{port}"; cap=d/"live.pcap"; bstate=d/"bstate"
    tx=subprocess.Popen([exe,"window-ingest",str(j2),str(k),"-","udp",addr],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    tx.stdin.write(b"".join(pdu(i) for i in range(10)));tx.stdin.flush()
    wait_until(lambda:head_n(j2)==10)
    rx=subprocess.Popen([exe,"window-receive",str(k),str(bstate),addr,str(cap),"5"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    wait_until(lambda:cap.exists())
    # No new messages during next periodic checkpoint; late B synchronizes.
    time.sleep(1.25)
    tx.stdin.write(b"".join(pdu(i) for i in range(10,30)));tx.stdin.flush()
    tx.stdin.close();tx.stdin=None
    tout,terr=tx.communicate(timeout=10);assert tx.returncode==0,(tout,terr)
    rout,rerr=rx.communicate(timeout=10);assert rx.returncode==0,(rout,rerr)
    print(rout.decode().strip())
    assert b"20 PDU" in rout and b"ancre 10 -> 30" in rout and b"INCONNUE" in rout
    assert struct.unpack_from("!Q",bstate.read_bytes(),20)[0]==30
    run("window-verify",k,cap)
    print("OK : B rejoint après diffusion de 10 PDU, vérifie les 20 suivantes")

    # Replay old, authentic captured checkpoint against persistent state B.
    h,rr=packets(cap);old=next(x[16:] for x in rr if x[20:24]==b"RFC2")
    assert struct.unpack_from("!Q",old,24)[0]==10
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as so:so.bind(("127.0.0.1",0));port=so.getsockname()[1]
    addr=f"127.0.0.1:{port}"; replay=d/"replay.pcap"
    rx=subprocess.Popen([exe,"window-receive",str(k),str(bstate),addr,str(replay),"2"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    wait_until(lambda:replay.exists())
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as so:so.sendto(old,("127.0.0.1",port))
    rout,rerr=rx.communicate(timeout=5);assert rx.returncode!=0 and b"REJEU" in rerr,(rout,rerr)
    assert struct.unpack_from("!Q",bstate.read_bytes(),20)[0]==30
    print("REJET : ancien checkpoint avec état B préexistant")
    # No independent clock and no prior state: replay transcript is indistinguishable.
    assert b"INCONNUE" in run("window-verify",k,cap).stdout
    print("LIMITE : première observation n'établit pas la fraîcheur absolue")

    # Cadence cible sur la boucle locale UDP: 1000 PDU toutes les secondes.
    jrate=d/"rate";run("window-init",jrate,k)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as so:so.bind(("127.0.0.1",0));port=so.getsockname()[1]
    addr=f"127.0.0.1:{port}";caprate=d/"rate.pcap";staterate=d/"rate-state"
    rx=subprocess.Popen([exe,"window-receive",str(k),str(staterate),addr,str(caprate),"6"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    wait_until(lambda:caprate.exists())
    tx=subprocess.Popen([exe,"window-ingest",str(jrate),str(k),"-","udp",addr],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    begin=time.monotonic()
    for block in range(3):
        wait=begin+block-time.monotonic()
        if wait>0:time.sleep(wait)
        tx.stdin.write(b"".join(pdu(block*1000+i) for i in range(1000)));tx.stdin.flush()
    tx.stdin.close();tx.stdin=None
    tout,terr=tx.communicate(timeout=10);assert tx.returncode==0,(tout,terr)
    rout,rerr=rx.communicate(timeout=10);assert rx.returncode==0,(rout,rerr)
    assert b"3000 PDU" in rout,(rout,rerr)
    assert struct.unpack_from("!Q",staterate.read_bytes(),20)[0]==3000
    run("window-verify",k,caprate)
    print("OK : 3 lots de 1000 PDU à cadence de 1 lot/s transmis en UDP sur boucle locale")
    # Benchmark acquisition + canonical proof code + HMAC + group commit
    # after installation, no network. Not a 24h performance certification.
    j3=d/"bench";run("window-init",j3,k)
    n=100_000;input_file(inp,n)
    start=time.monotonic();run("window-ingest",j3,k,inp);elapsed=time.monotonic()-start
    print(f"MESURE LOCALE : {n:,} PDU en {elapsed:.3f} s = {n/elapsed:,.0f} PDU/s (hors réseau, 100 lots, fsync)")
    assert head_n(j3)==n
    print("TOUS LES TESTS WINDOW RÉUSSIS")
