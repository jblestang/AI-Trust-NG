#!/usr/bin/env python3
"""Actual EVD2 integration and fault injection. No simulated TPM claims."""
import os,subprocess as sp,tempfile,pathlib,struct,random,time,socket,threading,shutil,hashlib
BIN=str(pathlib.Path(__file__).with_name("evd2-test").resolve())
PROD=str(pathlib.Path(__file__).with_name("evd2").resolve())
def call(*args,ok=True,now=100000,env=None,bin=BIN,timeout=90):
    e=dict(os.environ,EVD2_TEST_NOW=str(now));e.update(env or {})
    p=sp.run([bin,*map(str,args)],env=e,stdout=sp.PIPE,stderr=sp.PIPE,timeout=timeout)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout[-2000:],p.stderr[-2000:])
    return (p.stdout+p.stderr).decode()
def record(dest,i,extra=b"original",date=None):
    ts=[b"EVD1",date if date is not None else struct.pack(">Q",i)]
    for j,value in enumerate([struct.pack(">d",1.25),struct.pack(">d",2.5),struct.pack(">d",3.75),b"label",extra],1):
        ts.extend([struct.pack(">I",j),value])
    payload=bytes([len(ts)])+b"".join(bytes([len(t)])+t for t in ts)
    return bytes([dest-1])+struct.pack(">I",len(payload))+payload
def write(p,rs):p.write_bytes(b"".join(rs));return p
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td);sk=d/'sk';pk=d/'pk';dst=d/'dest';dst.write_text(''.join(f"B{i}\n" for i in range(1,9)))
    call('keygen-dev',sk,pk);signer=f'dev-ed:{sk}'
    a=d/'A';call('init-a',a,signer,pk,dst)
    rs=[record(i,10) for i in range(1,9)]+[record(2,10),record(2,11),record(2,11)]
    f=write(d/'in',rs);call('ingest',a,signer,pk,dst,f)
    out=call('status',a,pk,dst);assert 'TÊTE=3' in out and 'lignes=2' in out and 'cumul=[1, 4, 1, 1, 1, 1, 1, 1]' in out,out
    print('OK: 11 observations, compteur cumulatif signé, couverture physique UNKNOWN')
    random.Random(42).shuffle(rs);w=write(d/'witness',rs)
    def verify(w,mode='full',which='all',success=True,store=a,start=1,end=3,now=100000):
        return call('verify',store,pk,dst,start,end,w,d,mode,which,ok=success,now=now)
    assert 'exact=9' in verify(w)
    w2=write(d/'w2',[x for x in rs if x[0]==1]);assert 'exact=2' in verify(w2,which=2)
    assert 'Excess' in verify(write(d/'replay',rs+[record(2,10)]),success=False)
    assert 'Missing' in verify(write(d/'delete',rs[1:]),success=False)
    assert 'Absent' in verify(write(d/'insert',rs+[record(1,99)]),success=False)
    assert 'variant' in verify(write(d/'changed',[record(2,11,b"changed")]),mode='partial',success=False)
    assert 'Absent' in verify(write(d/'date',[record(2,11,date=b"altered date")]),mode='partial',success=False)
    assert 'sous-ensemble=1' in verify(write(d/'partial',[record(2,10)]),mode='partial')
    print('OK: comparaison par fusion, permutation, compteurs, ajout/suppression/rejeu/altération')
    # Separate mock PCAP, multiple PDU per UDP payload.
    pcap=d/'witness.pcap'
    with pcap.open('wb') as fp:
        fp.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i in range(0,len(rs),3):
            payload=b''.join(rs[i:i+3]);eth=b'\0'*12+b'\x08\x00'
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,28+len(payload),0,0,64,17,0,b'\x7f\0\0\1',b'\x7f\0\0\1')
            udp=struct.pack('!HHHH',1234,5678,8+len(payload),0);packet=eth+ip+udp+payload
            fp.write(struct.pack('<IIII',1,0,len(packet),len(packet))+packet)
    demo=pathlib.Path(__file__).with_name('demo_extractor.py').resolve()
    assert 'exact=9' in call('verify-pcap',a,pk,dst,1,3,pcap,demo,d,'full','all')
    badpcap=d/'badpcap';badpcap.write_bytes(pcap.read_bytes()[:-1])
    out=call('verify-pcap',a,pk,dst,1,3,badpcap,demo,d,'full','all',ok=False)
    assert 'extracteur PCAP en échec' in out and 'BILAN' not in out
    print('OK: PCAP témoin séparé; échec extracteur avant verdict')
    proof=d/'p.evr';single=write(d/'single',[record(2,10)])
    call('prove',a,pk,dst,2,single,proof);assert 'occurrences=2' in call('verify-proof',pk,dst,proof,single)
    tam=d/'tam.evr';x=bytearray(proof.read_bytes());x[-1]^=1;tam.write_bytes(x)
    call('verify-proof',pk,dst,tam,single,ok=False)
    call('verify-proof',pk,dst,proof,write(d/'wrong',[record(3,10,b"changed")]),ok=False)
    print(f'OK: preuve Merkle individuelle, {proof.stat().st_size} octets; chemin modifié rejeté')
    arch=d/'all.evx';call('export',a,pk,dst,1,3,arch);b=d/'B';call('init-b',b);call('import',b,pk,dst,arch)
    assert 'exact=9' in verify(w,store=b)
    assert 'rejeu' in call('import',b,pk,dst,arch,ok=False)
    corrupted=d/'badA';shutil.copytree(a,corrupted);p=corrupted/'block-00000000000000000002.evd';z=bytearray(p.read_bytes());z[-1]^=1;p.write_bytes(z)
    call('status',corrupted,pk,dst,ok=False)
    print('OK: archive publique, rejeu journal, corruption bloc')
    # Kill at WAL, segment, head and clear. Restart with empty new input:
    # the 11 observations in durable WAL must survive exactly once.
    empty=write(d/'empty',[])
    for point in ['wal','segment','head','clear']:
        c=d/f'crash-{point}';call('init-a',c,signer,pk,dst)
        call('ingest',c,signer,pk,dst,f,ok=False,env={'EVD2_TEST_CRASH':point,'EVD2_TEST_CRASH_SEQ':'2'})
        assert (c/'pending').exists(),point
        call('ingest',c,signer,pk,dst,empty)
        status=call('status',c,pk,dst)
        assert not (c/'pending').exists() and 'TÊTE=4' in status and 'cumul=[1, 4, 1, 1, 1, 1, 1, 1]' in status,(point,status)
        assert 'exact=9' in verify(w,store=c,start=1,end=4)
    print('OK: quatre coupures simulées WAL/segment/tête/effacement; pas de double comptage local')
    c=d/'crash-tamper';call('init-a',c,signer,pk,dst)
    call('ingest',c,signer,pk,dst,f,ok=False,env={'EVD2_TEST_CRASH':'wal','EVD2_TEST_CRASH_SEQ':'2'})
    p=c/'pending';z=bytearray(p.read_bytes());z[70]^=1;p.write_bytes(z)
    assert 'checksum' in call('ingest',c,signer,pk,dst,empty,ok=False)
    print('OK: corruption du WAL détectée avant signature')
    call('purge',a,pk,dst,now=186399);assert 'BLOCS=3' in call('status',a,pk,dst,now=186399)
    call('purge',a,pk,dst,ok=False,now=186400,env={'EVD2_TEST_CRASH':'anchor','EVD2_TEST_CRASH_SEQ':'1'})
    assert 'ANCRE=3 TÊTE=3 BLOCS=0' in call('status',a,pk,dst,now=186400)
    assert 'indéterminé' in verify(w,store=a,now=186400,success=False)
    print('OK: purge glissante 24 h et interruption après ancre')
    # ECDSA production-compatible verification; software key is not a TPM.
    eck=d/'ec.key';ecp=d/'ec.pub'
    sp.run(['openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:prime256v1','-out',eck],check=True)
    sp.run(['openssl','pkey','-in',eck,'-pubout','-out',ecp],check=True)
    ec=d/'ec';ecs=f'dev-pem:{eck}';call('init-a',ec,ecs,ecp,dst)
    call('ingest',ec,ecs,ecp,dst,f)
    assert 'exact=9' in call('verify',ec,ecp,dst,1,3,w,d,'full','all')
    call('prove',ec,ecp,dst,2,single,d/'ec.evr');assert 'occurrences=2' in call('verify-proof',ecp,dst,d/'ec.evr',single)
    # ECDSA permits replacing s with n-s without knowing the private key.
    # Such an equivalent signature must not change the chain identity.
    ep=d/'ec.evx';call('export',ec,ecp,dst,1,3,ep)
    z=bytearray(ep.read_bytes())
    order_p256=int('FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',16)
    off=8+347+32
    z[off:off+32]=(order_p256-int.from_bytes(z[off:off+32],'big')).to_bytes(32,'big')
    alt=d/'alt.evx';alt.write_bytes(z);eb=d/'ecB';call('init-b',eb)
    call('import',eb,ecp,dst,alt)
    assert 'exact=9' in call('verify',eb,ecp,dst,1,3,w,d,'full','all')
    print('OK: signature ECDSA équivalente, chaînage du message inchangé')
    call('init-a',d/'nopkcs11','pkcs11:object=missing-key;type=private',ecp,dst,ok=False)
    print('OK: ECDSA P-256 logiciel, format DER/raw et échec PKCS#11 sans repli (TPM NON TESTÉ)')
    # Multi-level run merge: enough records for >16 witness and journal runs.
    big=d/'big';call('init-a',big,signer,pk,dst)
    n=160000;bigrows=[record(1,i) for i in range(n)]
    wf=write(d/'biginput',bigrows);t=time.monotonic();call('ingest',big,signer,pk,dst,wf);dt=time.monotonic()-t
    status=call('status',big,pk,dst);end=int(status.split('TÊTE=')[1].split()[0])
    random.Random(42).shuffle(bigrows);wf2=write(d/'bigwitness',bigrows);t=time.monotonic()
    assert f'exact={n}' in verify(wf2,store=big,start=1,end=end)
    print(f'OK: fusion multi-niveaux {n} clés; acquisition {n/dt:.0f}/s; vérification {time.monotonic()-t:.3f}s')
    # UDP: discard all fragments of first copy, pass only duplicate copy.
    neta=d/'netA';netb=d/'netB';call('init-a',neta,signer,pk,dst);call('init-b',netb)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    proxy=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);proxy.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4*1024*1024);proxy.bind(('127.0.0.1',0));proxyport=proxy.getsockname()[1];proxy.settimeout(.1)
    stop=threading.Event();seen=set()
    def relay():
        while not stop.is_set():
            try:packet,_=proxy.recvfrom(1500)
            except socket.timeout:continue
            if len(packet)<44:continue
            key=(packet[4:36],packet[40:42])
            if key not in seen:seen.add(key);continue
            proxy.sendto(packet,('127.0.0.1',port))
    thread=threading.Thread(target=relay);thread.start()
    env=dict(os.environ,EVD2_TEST_NOW='100000')
    rp=sp.Popen([BIN,'receive',str(netb),str(pk),str(dst),f'127.0.0.1:{port}','6'],stdout=sp.PIPE,stderr=sp.PIPE,env=env)
    time.sleep(.2)
    proc=sp.Popen([BIN,'ingest',str(neta),signer,str(pk),str(dst),'-',f'127.0.0.1:{proxyport}'],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE,env=env)
    allrows=[];begin=time.monotonic()
    for j in range(3):
       group=[record(i,k+1000*j) for k in range(1000) for i in range(1,9)]
       allrows+=group;proc.stdin.write(b"".join(group));proc.stdin.flush()
       delay=begin+j+1-time.monotonic()
       if delay>0:time.sleep(delay)
    proc.stdin.close();proc.wait(timeout=10);assert proc.returncode==0,(proc.stdout.read(),proc.stderr.read())
    ro,re=rp.communicate(timeout=10);stop.set();thread.join();proxy.close()
    assert rp.returncode==0,(ro,re)
    na=call('status',neta,pk,dst);nb=call('status',netb,pk,dst)
    last=int(na.split('TÊTE=')[1].split()[0]);assert f'TÊTE={last} ' in nb,(na,nb,ro,re)
    assert 'exact=24000' in verify(write(d/'netw',allrows),store=netb,start=1,end=last)
    print('OK: 24 000 occurrences à 8 × 1000/s sur UDP loopback, première copie de chaque fragment perdue')
    # B enters after START: missing older interval cannot match exhaustively.
    late=d/'late';call('init-b',late);suffix=d/'suffix.evx';call('export',netb,pk,dst,2,last,suffix);call('import',late,pk,dst,suffix)
    assert 'exact=24000' in verify(d/'netw',store=late,start=2,end=last)
    out=verify(d/'netw',store=late,start=1,end=last,success=False);assert 'CONTINUITÉ DU JOURNAL: NON' in out
    # Deliberately omit a complete block (no recovery or fabricated counts).
    gap=d/'gap';call('init-b',gap);one=d/'one.evx';rest=d/'rest.evx'
    call('export',netb,pk,dst,1,1,one);call('export',netb,pk,dst,3,last,rest)
    call('import',gap,pk,dst,one);out=call('import',gap,pk,dst,rest);assert 'LACUNE' in out
    assert 'CONTINUITÉ DU JOURNAL: NON' in verify(d/'netw',store=gap,start=1,end=last,success=False)
    print('OK: arrivée tardive et bloc totalement perdu => intervalle incomplet')
    # Deliberate block reordering: deliver block 2 before block 1.
    order=d/'order';call('init-b',order)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1',0));port2=sock.getsockname()[1]
    rp=sp.Popen([BIN,'receive',str(order),str(pk),str(dst),f'127.0.0.1:{port2}','4'],stdout=sp.PIPE,stderr=sp.PIPE,env=env)
    time.sleep(.15)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        for i in [2,1]+list(range(3,last+1)):
            data=(neta/f'block-{i:020}.evd').read_bytes();dig=hashlib.sha256(data).digest();frags=[data[j:j+1150] for j in range(0,len(data),1150)]
            for j,frag in enumerate(frags):
                sock.sendto(b'EVF2'+dig+struct.pack('>IHH',len(data),j,len(frags))+frag,('127.0.0.1',port2))
                time.sleep(.0001)
    ro,re=rp.communicate(timeout=10);assert rp.returncode==0,(ro,re)
    assert 'exact=24000' in verify(d/'netw',store=order,start=1,end=last)
    print('OK: bloc 2 reçu avant bloc 1, réordonnancement borné sans double comptage')
    # Signed heartbeat with unchanged counts during an open, idle source.
    idle=d/'idle';call('init-a',idle,signer,pk,dst)
    p=sp.Popen([BIN,'ingest',str(idle),signer,str(pk),str(dst),'-'],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE,env=env)
    time.sleep(2.2);p.stdin.close();p.wait(timeout=10)
    assert p.returncode==0 and 'marque=4' in call('status',idle,pk,dst)
    print('OK: heartbeat signé pendant silence; aucun faux compteur')
    # Production does not expose clock/fault injection.
    prod=d/'prod';e={'EVD2_TEST_CRASH':'head','EVD2_TEST_NOW':'1'}
    call('init-a',prod,signer,pk,dst,bin=PROD,env=e);call('ingest',prod,signer,pk,dst,f,bin=PROD,env=e)
    assert 'exact=9' in call('verify',prod,pk,dst,1,3,w,d,'full','all',bin=PROD,env=e)
    assert all(int(x.split()[1])>1 for x in call('status',prod,pk,dst,bin=PROD,env=e).splitlines()[1:])
    print('OK: production sans hooks, horloge réelle')
    print('TOUS LES TESTS EVD2 PASSENT')
