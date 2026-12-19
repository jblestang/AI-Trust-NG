#!/usr/bin/env python3
"""Integration tests; exercise actual compiled Verus Rust and signed evidence."""
import os, subprocess as sp, tempfile, pathlib, struct, random, time, socket, shutil
BIN=str(pathlib.Path(__file__).with_name('evidence-test').resolve())
def call(*args,ok=True,now=100000,env=None):
    e=dict(os.environ,EVD_TEST_NOW=str(now));e.update(env or {})
    p=sp.run([BIN,*map(str,args)],env=e,stdout=sp.PIPE,stderr=sp.PIPE)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    return (p.stdout+p.stderr).decode()
def record(dest,i,extra=b"original",date=None):
    tokens=[b"EVD1",date if date is not None else struct.pack(">Q",i)]
    for j,value in enumerate([struct.pack(">d",1.25),struct.pack(">d",2.5),struct.pack(">d",3.75),b"label",extra],1):
        tokens.extend([struct.pack(">I",j),value])
    payload=bytes([len(tokens)])+b"".join(bytes([len(t)])+t for t in tokens)
    return bytes([dest-1])+struct.pack(">I",len(payload))+payload
def write(p,rs):p.write_bytes(b"".join(rs));return p
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td);sk=d/'sk';pk=d/'pk';dst=d/'dest';dst.write_text(''.join(f"B{i}\n" for i in range(1,9)))
    call('keygen',sk,pk);a=d/'A';call('init-a',a,sk,dst)
    rs=[record(i,10) for i in range(1,9)]+[record(2,10),record(2,11),record(2,11)]
    f=write(d/'in',rs);call('ingest',a,sk,dst,f)
    out=call('status',a,pk,dst);assert 'TÊTE=3' in out and 'lignes=2' in out,out
    print('OK: 11 observations, 2 lignes mutualisées, 8 destinataires')
    random.Random(42).shuffle(rs);w=write(d/'witness',rs)
    def verify(w,mode='full',source='source-complete',which='all',success=True,store=a,start=1,end=3,now=100000):
        return call('verify',store,pk,dst,start,end,w,mode,source,which,ok=success,now=now)
    assert 'exact=9' in verify(w)
    w2=write(d/'w2',[x for x in rs if x[0]==1]);assert 'exact=2' in verify(w2,which=2)
    # Real PCAP container with fixture original data, multiple PDUs per UDP packet.
    # No signed evidence in the PCAP. The extractor is explicitly a mock schema.
    pcap=d/'witness.pcap'
    with pcap.open('wb') as fp:
        fp.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i in range(0,len(rs),3):
            payload=b''.join(rs[i:i+3]);eth=b'\0'*12+b'\x08\x00'
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,28+len(payload),0,0,64,17,0,b'\x7f\0\0\1',b'\x7f\0\0\1')
            udp=struct.pack('!HHHH',1234,5678,8+len(payload),0)
            packet=eth+ip+udp+payload
            fp.write(struct.pack('<IIII',1,0,len(packet),len(packet))+packet)
    demo=pathlib.Path(__file__).with_name('demo_extractor.py').resolve()
    assert 'exact=9' in call('verify-pcap',a,pk,dst,1,3,pcap,demo,'full','source-complete','all')
    badpcap=d/'badpcap';badpcap.write_bytes(pcap.read_bytes()[:-1])
    assert 'extracteur PCAP en échec' in call('verify-pcap',a,pk,dst,1,3,badpcap,demo,'full','source-complete','all',ok=False)
    print('OK: PCAP témoin séparé, plusieurs PDU/UDP du protocole fictif; échec extracteur rejeté')
    print('OK: permutation et PCAP exhaustif par destinataire')
    out=verify(write(d/'replay',rs+[record(2,10)]),success=False);assert 'Excess' in out and 'destinataire=2' in out
    out=verify(write(d/'delete',rs[1:]),success=False);assert 'Missing' in out
    out=verify(write(d/'insert',rs+[record(1,99)]),success=False);assert 'Absent' in out
    out=verify(write(d/'changed',[record(2,11,b"changed")]),mode='partial',success=False);assert 'contenu différent pour ID connu' in out
    out=verify(write(d/'date',[record(2,11,date=b"altered date")]),mode='partial',success=False);assert 'Absent' in out
    assert 'attesté_partiel=1' in verify(write(d/'partial',[record(2,10)]),mode='partial')
    assert 'indéterminé=1' in verify(write(d/'unknown',[record(2,99)]),mode='partial',source='source-unknown',success=False)
    assert 'attesté_partiel=1' in verify(write(d/'positive',[record(2,10)]),mode='partial',source='source-unknown')
    print('OK: rejeu, suppression, ajout, contenu/date modifiés, couverture inconnue')
    # Third-party export/import with public key only.
    archive=d/'signed';call('export',a,pk,dst,1,3,archive);b=d/'B';call('init-b',b);call('import',b,pk,dst,archive)
    assert 'exact=9' in verify(w,store=b)
    assert 'rejeu' in call('import',b,pk,dst,archive,ok=False)
    # Header/body tampering and wrong mapping.
    tam=d/'tam';raw=bytearray(archive.read_bytes());raw[-1]^=1;tam.write_bytes(raw)
    c=d/'C';call('init-b',c);call('import',c,pk,dst,tam,ok=False)
    dest2=d/'wrongdest';dest2.write_text(''.join(f"X{i}\n" for i in range(1,9)))
    call('status',a,pk,dest2,ok=False)
    corrupted=d/'badA';shutil.copytree(a,corrupted);p=corrupted/'block-00000000000000000002.evd';v=bytearray(p.read_bytes());v[-1]^=1;p.write_bytes(v)
    call('status',corrupted,pk,dst,ok=False)
    print('OK: signature publique, rejeu du journal, altération archive et stockage, table destinataires')
    # Power-loss simulation between segment and head; session gap visible.
    crash=d/'crash';call('init-a',crash,sk,dst)
    call('ingest',crash,sk,dst,f,ok=False,env={'EVD_TEST_CRASH':'segment','EVD_TEST_CRASH_SEQ':'2'})
    assert 'TÊTE=1' in call('status',crash,pk,dst)
    call('ingest',crash,sk,dst,f)
    assert 'TÊTE=4' in call('status',crash,pk,dst)
    assert 'incomplète ou sessions multiples' in verify(w,store=crash,start=1,end=4,success=False)
    assert 'exact=9' in verify(w,store=crash,start=2,end=4)
    crash2=d/'crash2';call('init-a',crash2,sk,dst)
    call('ingest',crash2,sk,dst,f,ok=False,env={'EVD_TEST_CRASH':'head','EVD_TEST_CRASH_SEQ':'2'})
    assert 'TÊTE=2' in call('status',crash2,pk,dst)
    assert 'exact=9' in verify(w,store=crash2,start=1,end=2)
    print('OK: arrêt brutal simulé avant/après engagement et nouvelle session')
    # Sliding retention: preserve age <86400, purge upon threshold.
    assert 'TÊTE=3 BLOCS=3' in call('status',a,pk,dst,now=186399)
    call('purge',a,pk,dst,ok=False,now=186400,env={'EVD_TEST_CRASH':'anchor','EVD_TEST_CRASH_SEQ':'1'})
    assert 'ANCRE=3 TÊTE=3 BLOCS=0' in call('status',a,pk,dst,now=186400)
    assert 'indéterminé' in verify(w,store=a,now=186400,success=False)
    print('OK: purge glissante 24 h, interruption après ancre et récupération')
    # B late join by importing only a suffix, then UDP live and replay rejection.
    late=d/'late';call('init-b',late);suffix=d/'suffix';call('export',b,pk,dst,2,3,suffix);assert 'fraîcheur non établie' in call('import',late,pk,dst,suffix)
    assert 'exact=9' in verify(w,store=late,start=2,end=3)
    # actual loopback sends 3 groups, 8*1000 each with 1s cadence
    neta=d/'netA';netb=d/'netB';call('init-a',neta,sk,dst);call('init-b',netb)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    env=dict(os.environ,EVD_TEST_NOW='100000')
    rp=sp.Popen([BIN,'receive',str(netb),str(pk),str(dst),f'127.0.0.1:{port}','6'],stdout=sp.PIPE,stderr=sp.PIPE,env=env)
    time.sleep(.2)
    proc=sp.Popen([BIN,'ingest',str(neta),str(sk),str(dst),'-',f'127.0.0.1:{port}'],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE,env=env)
    allrows=[];begin=time.monotonic()
    for j in range(3):
       group=[record(i,k+1000*j) for k in range(1000) for i in range(1,9)]
       allrows+=group;proc.stdin.write(b"".join(group));proc.stdin.flush()
       if j==0:
           # A is still ingesting from an open pipe: wait for durable block.
           for _ in range(50):
               live=call('status-live',neta,pk,dst)
               if 'marque=0' in live:break
               time.sleep(.025)
           assert 'marque=0' in live
           livew=write(d/'livew',[record(1,0)])
           assert 'exact=1' in verify(livew,mode='partial',which=1,store=neta,start=1,end=2)
           print('OK: consultation locale pendant acquisition (verrou partagé)')
       delay=begin+j+1-time.monotonic()
       if delay>0:time.sleep(delay)
    proc.stdin.close();proc.wait(timeout=10);assert proc.returncode==0,(proc.stdout.read(),proc.stderr.read())
    ro,re=rp.communicate(timeout=10);assert rp.returncode==0,(ro,re)
    na=call('status',neta,pk,dst);nb=call('status',netb,pk,dst)
    print('UDP A:',na.splitlines()[0], 'B:',nb.splitlines()[0])
    last=int(na.split('TÊTE=')[1].split()[0])
    assert f'TÊTE={last} ' in nb and 'ANCRE=0' in nb, (na,nb,ro,re)
    assert 'exact=24000' in verify(write(d/'netw',allrows),store=netb,start=1,end=last)
    print('OK: diode simulée UDP loopback 8 × 1000 PDU/s, 24 000 occurrences')
    # Burst benchmark, includes parser, SHA-256, aggregation, signatures, fsync.
    bench=d/'bench';call('init-a',bench,sk,dst)
    inp=write(d/'benchin',(record(i,k) for k in range(20000) for i in range(1,9)))
    t=time.monotonic();call('ingest',bench,sk,dst,inp);elapsed=time.monotonic()-t
    print(f'BENCH local: 160000 occurrences / {elapsed:.3f}s = {160000/elapsed:.0f} occurrences/s')
    assert 160000/elapsed>8000
    print('TOUS LES TESTS EVD1 PASSENT')
