#!/usr/bin/env python3
"""Tests adversariaux de l'exécutable compilé après vérification Verus."""
import os, sys, struct, tempfile, subprocess, pathlib, time, socket, hmac, hashlib
exe=str(pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "./flux").resolve())
def run(*a, ok=True, env=None):
    p=subprocess.run([exe,*map(str,a)],capture_output=True,env=env)
    if (p.returncode==0)!=ok:
        raise AssertionError((a,p.returncode,p.stdout,p.stderr))
    return p
def packets(pcap):
    b=pcap.read_bytes()
    out=[]; i=24
    while i<len(b):
        n=struct.unpack_from("<I",b,i+8)[0]
        out.append(b[i:i+16+n]); i+=16+n
    return b[:24],out
def write(p,h,pkts):
    p.write_bytes(h+b"".join(pkts))
def packet(data):
    return struct.pack("<IIII",0,0,len(data),len(data))+data
def ethernet(data,proto):
    ip=bytearray(20); ip[0]=0x45; ip[2:4]=struct.pack("!H",20+len(data))
    ip[8]=64;ip[9]=proto;ip[12:16]=bytes([127,0,0,1]);ip[16:20]=bytes([127,0,0,1])
    return packet(b"\x00"*12+b"\x08\x00"+ip+data)
def udp(data,port=49000):
    return ethernet(struct.pack("!HHHH",12345,port,len(data)+8,0)+data,17)
def tcp(seq,flags,data=b"",port=49000):
    head=struct.pack("!HHIIHHHH",12345,port,seq%2**32,0,(5<<12)|flags,65535,0,0)
    return ethernet(head+data,6)
def netpcap_tcp(w):
    # Sequence wrap-around, split prefixes, coalesced PDU, out-of-order data,
    # exact retransmissions and partial identical overlap.
    base=2**32-12
    return [
        tcp(base-1,2), tcp(base+17,0x18,w[17:75]), tcp(base,0x18,w[:7]),
        tcp(base+7,0x18,w[7:17]), tcp(base+50,0x18,w[50:]),
        tcp(base+17,0x18,w[17:75]), tcp(base+len(w),0x11)
    ]
def free_port(kind):
    with socket.socket(socket.AF_INET,kind) as s:
        s.bind(("127.0.0.1",0)); return s.getsockname()[1]
def wait_ready(p,proc):
    for _ in range(200):
        if p.exists():return
        if proc.poll() is not None:raise AssertionError(proc.communicate())
        time.sleep(.01)
    raise AssertionError("receiver not ready")

with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    k=d/"key"; j=d/"journal"; data=d/"data"; date=d/"date"; other=d/"other"
    cap=d/"good.pcap"; cp=d/"expected"; oldcp=d/"old"
    def append(value,stamp=b"2026-12-19T13:42:00.123Z",env=None,ok=True):
        data.write_bytes(value);date.write_bytes(stamp);other.write_bytes(b"\x00\xff\x20")
        return run("append",j,k,7,date,100,data,101,other,env=env,ok=ok)
    run("keygen",k); run("init",j,k)
    empty=d/"empty.pcap"; emptycp=d/"empty.cp"
    run("export",j,k,empty);run("checkpoint",j,k,emptycp);run("verify",k,emptycp,empty)
    # Date identique puis recul volontaire; la séquence seule est monotone.
    for i,stamp in enumerate([b"2026-12-19",b"2026-12-19",b"2020-01-01"]):
        append(f"message {i}".encode(),stamp)
        if i==0:run("checkpoint",j,k,oldcp)
    run("checkpoint",j,k,cp);run("export",j,k,cap); run("verify",k,cp,cap)
    print("OK: date originale exacte, identique et décroissante")
    h,r=packets(cap);eh=h[:20]+struct.pack("<I",1)
    # Vérification indépendante du format et des MAC.
    secret=k.read_bytes(); prev=bytes(32)
    for i,rec in enumerate(r):
        wire=rec[16:]
        assert struct.unpack_from("!I",wire)[0]==len(wire)-4
        assert wire[4:8]==b"RFL2"
        message=b"RFL2:record\0"+wire[8:32]+prev+wire[32:-32]
        assert hmac.compare_digest(wire[-32:],hmac.new(secret,message,hashlib.sha256).digest())
        body=wire[32:-32]; tokens=[]; pos=1
        for _ in range(body[0]):
            n=body[pos]; tokens.append(body[pos+1:pos+1+n]);pos+=1+n
        assert pos==len(body)
        assert tokens==[struct.pack("!I",7),[b"2026-12-19",b"2026-12-19",b"2020-01-01"][i],
                        struct.pack("!I",100),f"message {i}".encode(),struct.pack("!I",101),b"\x00\xff\x20"]
        prev=wire[-32:]
    raw=cp.read_bytes()
    assert hmac.compare_digest(raw[-32:],hmac.new(secret,b"RFL2:checkpoint\0"+raw[4:60],hashlib.sha256).digest())
    print("OK: calcul HMAC indépendant et format canonique de TOUS les champs")
    cases={}
    def change(record,at):
        m=bytearray(record);m[16+at]^=1;return bytes(m)
    cases["date originale modifiée"]=[r[0],change(r[1],39),r[2]]
    cases["type PDU modifié"]=[r[0],change(r[1],34),r[2]]
    cases["valeur champ modifiée"]=[r[0],r[1][:-33]+bytes([r[1][-33]^1])+r[1][-32:],r[2]]
    def altered_tokens(rec, transform):
        w=rec[16:]
        b=w[32:-32]; ts=[]; at=1
        for _ in range(b[0]):
            n=b[at];ts.append(b[at+1:at+1+n]);at+=1+n
        ts=transform(ts); body=bytes([len(ts)])+b"".join(bytes([len(t)])+t for t in ts)
        new=w[4:32]+body+w[-32:]
        return packet(struct.pack("!I",len(new))+new)
    cases["champ supprimé (encodage valide)"]=[r[0],altered_tokens(r[1],lambda ts:ts[:-2]),r[2]]
    cases["champ ajouté (encodage valide)"]=[r[0],altered_tokens(r[1],lambda ts:ts+[b"\x00\x00\x00\x64",b"injecte"]),r[2]]
    cases["champs réordonnés (encodage valide)"]=[r[0],altered_tokens(r[1],lambda ts:ts[:2]+ts[4:6]+ts[2:4]),r[2]]
    cases["identifiant champ modifié"]=[r[0],change(r[1],50),r[2]]
    cases["nombre de tokens modifié"]=[r[0],change(r[1],32),r[2]]
    cases["identifiant flux modifié"]=[change(r[0],8),*r[1:]]
    cases["séquence modifiée"]=[r[0],change(r[1],31),r[2]]
    cases["longueur modifiée"]=[r[0],change(r[1],3),r[2]]
    cases["HMAC modifié"]=[r[0],r[1][:-1]+bytes([r[1][-1]^1]),r[2]]
    cases["suppression initiale"]=r[1:]
    cases["suppression intermédiaire"]=[r[0],r[2]]
    cases["suppression finale"]=r[:2]
    cases["duplication PDU"]=[r[0],r[1],r[1],r[2]]
    cases["ajout final"]=r+[r[-1]]
    cases["réorganisation"]=[r[1],r[0],r[2]]
    cases["rejeu ancien"]=r[:1]
    cases["capture vide"]=[]
    cases["enregistrement tronqué"]=r[:2]+[r[2][:-1]]
    for i,(name,pkts) in enumerate(cases.items()):
        p=d/f"bad-{i}.pcap";write(p,h,pkts);run("verify",k,cp,p,ok=False);print("REJET:",name)
    # Un ancien checkpoint authentique avec son préfixe reste valide.
    prefix=d/"prefix.pcap";write(prefix,h,r[:1]);run("verify",k,oldcp,prefix)
    print("LIMITE: ancien checkpoint valide si sélectionné à tort (fraîcheur externe obligatoire)")
    forged=d/"forged"; b=bytearray(cp.read_bytes());b[-1]^=1;forged.write_bytes(b)
    run("verify",k,forged,cap,ok=False);print("REJET: checkpoint modifié")

    # PCAP UDP: plusieurs PDU dans un seul datagramme.
    wire=b"".join(x[16:] for x in r)
    eth=d/"ethernet-udp.pcap";write(eth,eh,[udp(wire)])
    run("verify",k,cp,eth,"udp",49000); print("OK: PCAP UDP multi-PDU")
    p=d/"udp-suppression.pcap";write(p,eh,[udp(r[0][16:]+r[2][16:])]);run("verify",k,cp,p,"udp",49000,ok=False)
    print("REJET: PDU retirée à l'intérieur d'un datagramme UDP")

    # PCAP TCP: vérification des octets réassemblés, pas des segments individuels.
    eth=d/"ethernet-tcp.pcap"; segs=netpcap_tcp(wire);write(eth,eh,segs)
    run("verify",k,cp,eth,"tcp",49000);print("OK: PCAP TCP (segmentation, réordre, retransmission, chevauchement identique, wrap seq)")
    base=2**32-12
    for name,pkts in [
        ("trou",segs[:2]+segs[3:]), # retire bytes 0..6
        ("chevauchement contradictoire",segs[:-1]+[tcp(base+3,0x18,bytes([wire[3]^1]))]+segs[-1:]),
        ("FIN absent",segs[:-1]),
        ("SYN absent",segs[1:]),
        ("octets après FIN",segs+[tcp(base+len(wire),0x18,b"x")]),
        ("PDU supprimée",[tcp(base-1,2),tcp(base,0x18,r[0][16:]+r[2][16:]),tcp(base+len(r[0])+len(r[2])-32,0x11)]),
    ]:
        p=d/f"tcp-{name}.pcap";write(p,eh,pkts);run("verify",k,cp,p,"tcp",49000,ok=False);print("REJET TCP:",name)

    # Date vide, valeur trop longue, type hors domaine ne peuvent être engagés.
    append(b"x",b"",ok=False)
    append(b"x"*256,ok=False)
    print("REJET: données PDU hors domaine")
    # Crash injection après fsync du WAL et avant publication.
    append(b"non engage",env=dict(os.environ,RFL_TEST_CRASH_AFTER_WAL="1"),ok=False)
    recovered=d/"recovered.pcap";run("export",j,k,recovered);run("verify",k,cp,recovered)
    assert recovered.read_bytes()==cap.read_bytes(); print("OK: reprise après abort, suffixe non engagé supprimé")
    with (j/"journal.pcap").open("ab") as f: f.write(b"\x00"*9);f.flush();os.fsync(f.fileno())
    recovered2=d/"recovered2.pcap";run("export",j,k,recovered2)
    assert recovered2.read_bytes()==cap.read_bytes(); print("OK: suffixe déchiré supprimé")
    append(b"apres reprise")
    cp2=d/"cp2"; cap2=d/"cap2";run("checkpoint",j,k,cp2);run("export",j,k,cap2);run("verify",k,cp2,cap2)
    run("verify",k,cp2,cap,ok=False); print("OK: continuité et rejet de l'ancien préfixe")

    for transport,kind in [("udp",socket.SOCK_DGRAM),("tcp",socket.SOCK_STREAM)]:
        port=free_port(kind);bcap=d/f"B-{transport}.pcap"
        recv=subprocess.Popen([exe,"receive",str(k),str(cp2),transport,f"127.0.0.1:{port}",str(bcap),"3"],
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        wait_ready(bcap,recv);run("send",j,k,transport,f"127.0.0.1:{port}")
        stdout,stderr=recv.communicate(timeout=10)
        assert recv.returncode==0,(stdout,stderr)
        run("verify",k,cp2,bcap)
        n=len(packets(bcap)[1])
        if transport=="udp":assert n==1, n  # several PDU per datagram
        print(f"OK: transmission réelle {transport.upper()} A -> B et vérification locale")

    # TCP reçu tronqué, puis redémarrage/réémission intégrale déjà testée ci-dessus.
    port=free_port(socket.SOCK_STREAM);bc=d/"partial.pcap"
    recv=subprocess.Popen([exe,"receive",str(k),str(cp2),"tcp",f"127.0.0.1:{port}",str(bc),"3"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    wait_ready(bc,recv)
    with socket.create_connection(("127.0.0.1",port)) as s:s.sendall(wire[:-1])
    recv.communicate(timeout=10);assert recv.returncode!=0
    run("verify",k,cp2,bc,ok=False);print("REJET: réception TCP interrompue (capture partielle)")
    # Coupure après engagement durable mais avant retour à l'appelant.
    append(b"engage avant abort",env=dict(os.environ,RFL_TEST_CRASH_AFTER_CHECKPOINT="1"),ok=False)
    cp3=d/"cp3"; cap3=d/"cap3";run("checkpoint",j,k,cp3);run("export",j,k,cap3)
    run("verify",k,cp3,cap3)
    assert len(packets(cap3)[1])==len(packets(cap2)[1])+1
    print("OK: enregistrement engagé survit même sans retour à l'appelant")
    jp=j/"journal.pcap"; jp.write_bytes(jp.read_bytes()[:-1]); before=jp.read_bytes()
    run("export",j,k,d/"must-not-exist",ok=False);assert jp.read_bytes()==before
    print("REJET: journal engagé tronqué, échec fermé")
print("TOUS LES TESTS RÉUSSIS")
