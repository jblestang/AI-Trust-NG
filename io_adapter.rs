// Adaptateur non vérifié par Verus : E/S, encodage, PCAP, réseau, stockage.
use crate::*;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write, Seek, SeekFrom};
use std::net::{UdpSocket,TcpStream,TcpListener,Shutdown};
use std::os::unix::fs::{OpenOptionsExt, DirBuilderExt};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type R<T> = Result<T, Box<dyn std::error::Error>>;
const MAX_DATA: usize = 1100;
const MAX_FRAME: usize = 4+4+16+8+MAX_DATA+32;
const MAX_STREAM: usize = MAX_RECORDS*MAX_FRAME;
const MAX_SEGMENTS: usize = 500_000;
const MAX_RECORDS: usize = 100_000; // Limite volontaire de ce prototype.
const LINK_USER0: u32 = 147;
const LINK_ETHERNET: u32 = 1;
const MAGIC: &[u8;4] = b"RFL2";
fn bad<T>(s: &str)->R<T> { Err(io::Error::new(io::ErrorKind::InvalidData,s).into()) }
fn key(p:&str)->R<Vec<u8>> {
    let mut f=File::open(p)?; let mut k=Vec::new();
    (&mut f).take(33).read_to_end(&mut k)?;
    if k.len()!=32 { return bad("clé attendue: 32 octets"); }
    Ok(k)
}
fn random<const N:usize>()->R<[u8;N]> {
    let mut a=[0;N]; File::open("/dev/urandom")?.read_exact(&mut a)?; Ok(a)
}
fn sync_dir(p:&Path)->R<()> { File::open(p)?.sync_all()?; Ok(()) }
fn parent(p:&Path)->&Path { p.parent().filter(|x|!x.as_os_str().is_empty()).unwrap_or(Path::new(".")) }
fn new_secret(p:&Path)->R<()> {
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)?;
    f.write_all(&random::<32>()?)?; f.sync_all()?; sync_dir(parent(p))
}
// Fichier temporaire dans le même répertoire. Rename atomique puis fsync du répertoire.
fn atomic(p:&Path, b:&[u8])->R<()> {
    let tmp=p.with_extension("tmp-rfl");
    if tmp==p {return bad("nom temporaire réservé");}
    match fs::remove_file(&tmp) { Ok(())=>{}, Err(e) if e.kind()==io::ErrorKind::NotFound=>{}, Err(e)=>return Err(e.into()) }
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(b)?; f.sync_all()?; drop(f);
    fs::rename(&tmp,p)?; sync_dir(parent(p))
}
fn encode_record(r:&Record)->Vec<u8> {
    let len=60+r.data.len();
    let mut b=(len as u32).to_be_bytes().to_vec();
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&r.stream.to_be_bytes());
    b.extend_from_slice(&r.seq.to_be_bytes());
    b.extend_from_slice(&r.data);
    b.extend_from_slice(&crypto::bytes(r.tag)); b
}
fn decode_record(b:&Vec<u8>)->R<Record> {
    if b.len()<64 || b.len()>MAX_FRAME || &b[4..8]!=MAGIC ||
        wire_codec::length(b,0)!=Some(b.len()-4) {return bad("enregistrement non conforme");}
    let end=b.len()-32;
    let data=b[32..end].to_vec();
    if pdu_codec::deserialize(&data).is_none() {return bad("PDU canonique invalide");}
    Ok(Record {stream:u128::from_be_bytes(b[8..24].try_into()?),
        seq:u64::from_be_bytes(b[24..32].try_into()?),
        data,tag:crypto::from_bytes(&b[end..])})
}
// A datagram may carry multiple complete length-framed PDU records.
// TCP gives the same byte stream after reassembly.
fn append_wire(wire:&Vec<u8>,records:&mut Vec<Record>)->R<()> {
    let frames=wire_codec::split(wire).ok_or("trame incomplète ou longueur invalide")?;
    if frames.len()>MAX_RECORDS-records.len() {return bad("limite d'enregistrements dépassée");}
    for frame in frames {records.push(decode_record(&frame.bytes)?);}
    Ok(())
}
fn encode_cp(cp:&Checkpoint)->Vec<u8> {
    let mut b=b"RFC2".to_vec();
    b.extend_from_slice(&cp.state.stream.to_be_bytes());
    b.extend_from_slice(&cp.state.n.to_be_bytes());
    b.extend_from_slice(&crypto::bytes(cp.state.head));
    b.extend_from_slice(&crypto::bytes(cp.tag)); b
}
fn load_cp(p:&Path,k:&Vec<u8>)->R<Checkpoint> {
    let mut b=Vec::new(); File::open(p)?.take(93).read_to_end(&mut b)?;
    decode_cp(&b,k)
}
fn decode_cp(b:&[u8],k:&Vec<u8>)->R<Checkpoint> {
    if b.len()!=92 || &b[..4]!=b"RFC2" {return bad("checkpoint invalide");}
    let cp=Checkpoint {state:State {
        stream:u128::from_be_bytes(b[4..20].try_into()?),
        n:u64::from_be_bytes(b[20..28].try_into()?),
        head:crypto::from_bytes(&b[28..60])
    },tag:crypto::from_bytes(&b[60..92])};
    if !authentic_checkpoint(k,&cp) {return bad("checkpoint non authentique");}
    Ok(cp)
}
fn pcap_header(f:&mut File)->R<()> {
    let mut h=vec![0xd4,0xc3,0xb2,0xa1,2,0,4,0];
    h.extend_from_slice(&[0;8]);
    h.extend_from_slice(&65535u32.to_le_bytes());
    h.extend_from_slice(&LINK_USER0.to_le_bytes());
    f.write_all(&h)?; Ok(())
}
fn pcap_packet(f:&mut File,data:&[u8])->R<()> {
    let ts=SystemTime::now().duration_since(UNIX_EPOCH)?;
    let secs=u32::try_from(ts.as_secs())?;
    let len=u32::try_from(data.len())?;
    for w in [secs,ts.subsec_micros(),len,len] { f.write_all(&w.to_le_bytes())?; }
    f.write_all(data)?; Ok(())
}
fn num32(b:&[u8],little:bool)->u32 {
    let a:[u8;4]=b.try_into().unwrap(); if little {u32::from_le_bytes(a)} else {u32::from_be_bytes(a)}
}
fn num16(b:&[u8],little:bool)->u16 {
    let a:[u8;2]=b.try_into().unwrap(); if little {u16::from_le_bytes(a)} else {u16::from_be_bytes(a)}
}
struct PcapReader { f:File, little:bool, link:u32, snap:u32, nanos:bool }
impl PcapReader {
    fn open(mut f:File)->R<Self> {
        let mut h=[0;24]; f.read_exact(&mut h)?;
        let (little,nanos)=match h[..4] {
            [0xd4,0xc3,0xb2,0xa1]=>(true,false),
            [0xa1,0xb2,0xc3,0xd4]=>(false,false),
            [0x4d,0x3c,0xb2,0xa1]=>(true,true),
            [0xa1,0xb2,0x3c,0x4d]=>(false,true),
            _=>return bad("PCAP classique attendu (pas PCAPNG)"),
        };
        let link=num32(&h[20..24],little); let snap=num32(&h[16..20],little);
        if num16(&h[4..6],little)!=2 || num16(&h[6..8],little)!=4 ||
            ![LINK_USER0,LINK_ETHERNET].contains(&link) || snap==0 || snap>65535 {
            return bad("en-tête PCAP non pris en charge");
        }
        Ok(Self{f,little,link,snap,nanos})
    }
    fn next_packet(&mut self)->R<Option<Vec<u8>>> {
        let mut h=[0;16];
        if self.f.read(&mut h[..1])?==0 {return Ok(None);}
        self.f.read_exact(&mut h[1..])?;
        let frac=num32(&h[4..8],self.little);
        let len=num32(&h[8..12],self.little); let orig=num32(&h[12..16],self.little);
        if frac>=if self.nanos {1_000_000_000} else {1_000_000} {return bad("timestamp PCAP invalide");}
        if len!=orig || len>self.snap || len==0 || len>65535 {return bad("capture tronquée ou longueur incorrecte");}
        let mut b=vec![0;len as usize]; self.f.read_exact(&mut b)?;
        Ok(Some(b))
    }
    fn next_journal(&mut self)->R<Option<Record>> {
        if self.link!=LINK_USER0 {return bad("journal interne non USER0");}
        match self.next_packet()? {None=>Ok(None),Some(b)=>Ok(Some(decode_record(&b)?))}
    }
}
// Ethernet II / IPv4 non fragmenté. Capture préfiltrée sur le flux.
fn ipv4_payload(b:&[u8],proto:u8)->R<(&[u8],&[u8])> {
    if b.len()<34 || b[12..14]!=[0x08,0] {return bad("Ethernet IPv4 attendu");}
    let ip=&b[14..]; let ihl=((ip[0]&15) as usize)*4;
    if ip[0]>>4!=4 || ihl<20 || ip.len()<ihl || ip[9]!=proto {return bad("protocole IPv4 inattendu");}
    let total=u16::from_be_bytes(ip[2..4].try_into()?) as usize;
    let frag=u16::from_be_bytes(ip[6..8].try_into()?);
    if frag&0xbfff!=0 || total<ihl || total>ip.len() {return bad("fragment ou longueur IP incorrecte");}
    Ok((&ip[12..20],&ip[ihl..total]))
}
fn udp_payload(b:&[u8],port:u16)->R<&[u8]> {
    let (_,udp)=ipv4_payload(b,17)?;
    if udp.len()<8 {return bad("UDP tronqué");}
    let n=u16::from_be_bytes(udp[4..6].try_into()?) as usize;
    if n!=udp.len() || u16::from_be_bytes(udp[2..4].try_into()?)!=port || n==8 {return bad("UDP hors flux/vide");}
    Ok(&udp[8..])
}
enum Capture {Local,Udp(u16),Tcp(u16)}
fn tcp_records(mut p:PcapReader,port:u16)->R<Vec<Record>> {
    // Une connexion A->B, capture incluant SYN/FIN. Retransmissions identiques
    // et segments hors ordre acceptés ; trous et chevauchements divergents rejetés.
    let mut tuple:Option<[u8;12]>=None;
    let mut base:Option<u32>=None;
    let mut fin:Option<usize>=None;
    let mut segments:Vec<tcp_reassembly::Segment>=Vec::new();
    let mut total_bytes=0usize;
    let mut packets=0usize;
    while let Some(b)=p.next_packet()? {
        packets+=1;
        if packets>MAX_SEGMENTS {return bad("trop de segments TCP");}
        let (addrs,tcp)=ipv4_payload(&b,6)?;
        if tcp.len()<20 {return bad("TCP tronqué");}
        let mut t=[0;12]; t[..8].copy_from_slice(addrs);t[8..].copy_from_slice(&tcp[..4]);
        if u16::from_be_bytes(tcp[2..4].try_into()?)!=port {return bad("TCP hors flux");}
        if tuple.is_some_and(|x|x!=t) {return bad("connexions TCP mélangées");}
        tuple=Some(t);
        let h=((tcp[12]>>4) as usize)*4;
        if h<20 || h>tcp.len() {return bad("en-tête TCP invalide");}
        let flags=tcp[13]; let seq=u32::from_be_bytes(tcp[4..8].try_into()?);
        let payload=&tcp[h..];
        if flags&0x24!=0 {return bad("TCP RST/URG non supporté");}
        if flags&2!=0 {
            if flags&0x11!=0 || !payload.is_empty() {return bad("SYN invalide/TCP Fast Open non supporté");}
            let start=seq.wrapping_add(1);
            if base.is_some_and(|x|x!=start) {return bad("plusieurs SYN distincts");}
            base=Some(start);continue;
        }
        let start=base.ok_or("SYN absent: capture TCP incomplète")?;
        let off=seq.wrapping_sub(start) as usize;
        if off>MAX_STREAM || payload.len()>MAX_STREAM-off {return bad("offset TCP hors limite");}
        let end=off+payload.len();
        if flags&1!=0 {
            if fin.is_some_and(|x|x!=end) {return bad("FIN contradictoires");}
            fin=Some(end);
        }
        if !payload.is_empty() {
            total_bytes=total_bytes.checked_add(payload.len()).ok_or("taille TCP")?;
            if total_bytes>MAX_STREAM*2 {return bad("trop de retransmissions/données TCP");}
            segments.push(tcp_reassembly::Segment {offset:off,bytes:payload.to_vec()});
        }
    }
    if base.is_none() {return bad("SYN absent");}
    let n=fin.ok_or("FIN absent: capture TCP incomplète")?;
    let wire=tcp_reassembly::assemble(&segments,n).ok_or("TCP trou ou recouvrement contradictoire")?;
    let mut records=Vec::new();append_wire(&wire,&mut records)?;Ok(records)
}
fn all_records(mut p:PcapReader,mode:Capture)->R<Vec<Record>> {
    match mode {
        Capture::Tcp(port)=>{
            if p.link!=LINK_ETHERNET {return bad("TCP nécessite Ethernet");}
            return tcp_records(p,port);
        }
        Capture::Local if p.link!=LINK_USER0=>return bad("mode local nécessite USER0"),
        Capture::Udp(_) if p.link!=LINK_ETHERNET=>return bad("UDP nécessite Ethernet"),
        _=>{}
    }
    let mut records=Vec::new();
    while let Some(b)=p.next_packet()? {
        match mode {
            Capture::Local=>append_wire(&b,&mut records)?,
            Capture::Udp(port)=>append_wire(&udp_payload(&b,port)?.to_vec(),&mut records)?,
            _=>unreachable!(),
        }
    }
    Ok(records)
}
fn verify(k:&Vec<u8>,cp:&Checkpoint,path:&Path,mode:Capture)->R<()> {
    let records=all_records(PcapReader::open(File::open(path)?)?,mode)?;
    if !verify_all(k,&records,cp) {return bad("FLUX NON CONFORME (séquence, HMAC, longueur ou checkpoint)");}
    println!("VALIDE: {} PDU, flux {:032x}",cp.state.n,cp.state.stream);
    Ok(())
}
// Primitives appelées par commit() (code Rust vérifié).
// Contractuellement, le verrou exclusif de Journal est détenu par l'appelant.
pub(crate) fn persist_wal(dir:&[u8],r:&Record)->R<()> {
    let dir=Path::new(std::ffi::OsStr::from_bytes(dir));
    let mut f=OpenOptions::new().append(true).open(dir.join("journal.pcap"))?;
    pcap_packet(&mut f,&encode_record(r))?;
    f.sync_all()?;
    if std::env::var_os("RFL_TEST_CRASH_AFTER_WAL").is_some() {std::process::abort();}
    Ok(())
}
pub(crate) fn publish_checkpoint(dir:&[u8],cp:&Checkpoint)->R<()> {
    let dir=Path::new(std::ffi::OsStr::from_bytes(dir));
    atomic(&dir.join("checkpoint"),&encode_cp(cp))?;
    if std::env::var_os("RFL_TEST_CRASH_AFTER_CHECKPOINT").is_some() {std::process::abort();}
    Ok(())
}
struct Journal { dir:PathBuf, _lock:File, cp:Checkpoint, records:Vec<Record>, file:File }
impl Journal {
    fn init(path:&Path,k:&Vec<u8>)->R<()> {
        fs::DirBuilder::new().mode(0o700).create(path)?; sync_dir(parent(path))?;
        let mut lock=OpenOptions::new().write(true).create_new(true).mode(0o600).open(path.join("lock"))?;
        lock.lock()?; lock.sync_all()?;
        let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(path.join("journal.pcap"))?;
        pcap_header(&mut f)?; f.sync_all()?; sync_dir(path)?;
        let cp=make_checkpoint(k,genesis(u128::from_be_bytes(random::<16>()?)));
        atomic(&path.join("checkpoint"),&encode_cp(&cp))?;
        Ok(())
    }
    fn recover(dir:&Path,k:&Vec<u8>)->R<Self> {
        let lock=OpenOptions::new().read(true).write(true).open(dir.join("lock"))?;
        lock.lock()?;
        let cp=load_cp(&dir.join("checkpoint"),k)?;
        if cp.state.n>MAX_RECORDS as u64 {return bad("checkpoint trop grand");}
        let f=OpenOptions::new().read(true).write(true).open(dir.join("journal.pcap"))?;
        let mut p=PcapReader::open(f)?;
        if p.link!=LINK_USER0 {return bad("journal interne non USER0");}
        let mut records=Vec::new();
        for _ in 0..cp.state.n {
            records.push(p.next_journal()?.ok_or("journal engagé tronqué")?);
        }
        // Ne jamais tronquer avant preuve opérationnelle de validité du préfixe engagé.
        if !verify_all(k,&records,&cp) {return bad("journal engagé corrompu");}
        let end=p.f.stream_position()?;
        p.f.set_len(end)?; p.f.sync_all()?; sync_dir(dir)?;
        Ok(Self {dir:dir.to_owned(),_lock:lock,cp,records,file:p.f})
    }
    fn append(&mut self,k:&Vec<u8>,tokens:&Vec<Vec<u8>>)->R<()> {
        if self.records.len()>=MAX_RECORDS {return bad("limite de taille atteinte");}
        let dir=self.dir.as_os_str().as_bytes().to_vec();
        let result=commit_pdu(k,self.cp.state,tokens,&dir).ok_or("commit interrompu ou échec E/S; rouvrir le journal")?;
        self.cp=result.cp; self.records.push(result.record);
        println!("ENGAGÉ: {}",self.cp.state.n);
        Ok(())
    }
    fn export(&mut self,p:&Path)->R<()> {
        let mut out=OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)?;
        self.file.seek(SeekFrom::Start(0))?;
        io::copy(&mut self.file,&mut out)?;
        out.sync_all()?; sync_dir(parent(p))
    }
    fn send_udp(&self,dst:&str)->R<()> {
        let u=UdpSocket::bind("0.0.0.0:0")?;
        let mut batch=Vec::new();
        for r in &self.records {
            let b=encode_record(r);
            if batch.len()+b.len()>1200 && !batch.is_empty() {
                if u.send_to(&batch,dst)?!=batch.len() {return bad("datagramme incomplet");}
                batch.clear();
            }
            batch.extend_from_slice(&b);
        }
        if !batch.is_empty() && u.send_to(&batch,dst)?!=batch.len() {return bad("datagramme incomplet");}
        Ok(())
    }
    fn send_tcp(&self,dst:&str)->R<()> {
        let mut t=TcpStream::connect(dst)?;
        t.set_write_timeout(Some(Duration::from_secs(30)))?;
        for r in &self.records {t.write_all(&encode_record(r))?;}
        t.shutdown(Shutdown::Write)?;Ok(())
    }
}
// B : réception d'une nouvelle capture complète, non acceptée avant vérification.
// Les fichiers incomplets après arrêt restent vérifiables et doivent être rejetés.
fn receive_udp(k:&Vec<u8>,cp:&Checkpoint,bind:&str,out:&Path,secs:u64)->R<()> {
    if secs==0 || secs>3600 {return bad("durée 1..3600 secondes");}
    let u=UdpSocket::bind(bind)?;
    let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(out)?;
    pcap_header(&mut f)?; f.sync_all()?; sync_dir(parent(out))?;
    let until=Instant::now()+Duration::from_secs(secs);
    let mut b=[0u8;65536]; let mut count=0usize;
    loop {
        let left=until.saturating_duration_since(Instant::now());
        if left.is_zero(){break;}
        u.set_read_timeout(Some(left))?;
        match u.recv_from(&mut b) {
            Ok((n,_))=>{
                if count>=MAX_RECORDS {return bad("limite de capture");}
                pcap_packet(&mut f,&b[..n])?; f.sync_all()?; count+=1;
            },
            Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut)=>break,
            Err(e)=>return Err(e.into())
        }
    }
    drop(f); verify(k,cp,out,Capture::Local)
}
fn read_deadline(t:&mut TcpStream,b:&mut [u8],until:Instant,allow_eof:bool)->R<bool> {
    let mut pos=0;
    while pos<b.len() {
        let left=until.saturating_duration_since(Instant::now());
        if left.is_zero(){return bad("délai TCP expiré");}
        t.set_read_timeout(Some(left))?;
        let n=t.read(&mut b[pos..])?;
        if n==0 {
            if allow_eof && pos==0 {return Ok(false);}
            return bad("TCP tronqué");
        }
        pos+=n;
    }
    Ok(true)
}
fn receive_tcp(k:&Vec<u8>,cp:&Checkpoint,bind:&str,out:&Path,secs:u64)->R<()> {
    if secs==0 || secs>3600 {return bad("durée 1..3600 secondes");}
    let listener=TcpListener::bind(bind)?;listener.set_nonblocking(true)?;
    let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(out)?;
    pcap_header(&mut f)?;f.sync_all()?;sync_dir(parent(out))?;
    let until=Instant::now()+Duration::from_secs(secs);
    let mut t=loop {
        if Instant::now()>=until{return bad("connexion TCP absente");}
        match listener.accept() {Ok((t,_))=>break t,
            Err(e) if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
            Err(e)=>return Err(e.into()),}
    };
    t.set_nonblocking(false)?;
    let mut count=0usize;
    loop {
        let mut prefix=vec![0u8;4];
        if !read_deadline(&mut t,&mut prefix,until,true)? {break;}
        let len=wire_codec::length(&prefix,0).ok_or("longueur TCP incorrecte")?;
        let mut body=vec![0u8;len];read_deadline(&mut t,&mut body,until,false)?;
        prefix.extend_from_slice(&body);
        if count>=MAX_RECORDS {return bad("limite TCP");}
        // Conserver exactement les enregistrements reçus ; verdict à EOF.
        pcap_packet(&mut f,&prefix)?;f.sync_all()?;count+=1;
    }
    drop(f);verify(k,cp,out,Capture::Local)
}
fn field_file(p:&str)->R<Vec<u8>> {
    let mut b=Vec::new();
    File::open(p)?.take(256).read_to_end(&mut b)?;
    if b.len()>255 {return bad("champ limité à 255 octets");}
    Ok(b)
}
fn id(s:&str)->R<Vec<u8>> {Ok(s.parse::<u32>()?.to_be_bytes().to_vec())}
fn usage()->R<()> {
    bad("commandes: keygen KEY | init DIR KEY | append DIR KEY TYPE DATEFILE [FIELD_ID FIELD_FILE]... | checkpoint DIR KEY OUT | export DIR KEY OUT | send DIR KEY udp|tcp IP:PORT | verify KEY CHECKPOINT PCAP [udp|tcp PORT] | receive KEY CHECKPOINT udp|tcp IP:PORT OUT SECONDS")
}
pub fn run()->R<()> {
    let a:Vec<String>=std::env::args().skip(1).collect();
    let s:Vec<&str>=a.iter().map(String::as_str).collect();
    if s.first().is_some_and(|x|x.starts_with("window-")) {return window::run(&s);}
    match s.as_slice() {
        ["keygen",p]=>new_secret(Path::new(p)),
        ["init",d,k]=>Journal::init(Path::new(d),&key(k)?),
        ["append",d,k,kind,date,fields @ ..]=>{
            if fields.len()%2!=0 || fields.len()>252 {return bad("paires FIELD_ID FIELD_FILE attendues");}
            let k=key(k)?;
            let mut tokens=vec![id(kind)?,field_file(date)?];
            for pair in fields.chunks_exact(2) {tokens.push(id(pair[0])?);tokens.push(field_file(pair[1])?);}
            Journal::recover(Path::new(d),&k)?.append(&k,&tokens)
        },
        ["checkpoint",d,k,out]=>{
            let k=key(k)?; let j=Journal::recover(Path::new(d),&k)?;
            let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(out)?;
            f.write_all(&encode_cp(&j.cp))?; f.sync_all()?; sync_dir(parent(Path::new(out)))
        },
        ["export",d,k,out]=>Journal::recover(Path::new(d),&key(k)?)?.export(Path::new(out)),
        ["send",d,k,"udp",dst]=>Journal::recover(Path::new(d),&key(k)?)?.send_udp(dst),
        ["send",d,k,"tcp",dst]=>Journal::recover(Path::new(d),&key(k)?)?.send_tcp(dst),
        ["verify",k,c,p]=>{let k=key(k)?; verify(&k,&load_cp(Path::new(c),&k)?,Path::new(p),Capture::Local)},
        ["verify",k,c,p,"udp",port]=>{let k=key(k)?; verify(&k,&load_cp(Path::new(c),&k)?,Path::new(p),Capture::Udp(port.parse()?))},
        ["verify",k,c,p,"tcp",port]=>{let k=key(k)?; verify(&k,&load_cp(Path::new(c),&k)?,Path::new(p),Capture::Tcp(port.parse()?))},
        ["receive",k,c,"udp",b,out,secs]=>{let k=key(k)?; receive_udp(&k,&load_cp(Path::new(c),&k)?,b,Path::new(out),secs.parse()?)},
        ["receive",k,c,"tcp",b,out,secs]=>{let k=key(k)?; receive_tcp(&k,&load_cp(Path::new(c),&k)?,b,Path::new(out),secs.parse()?)},
        _=>usage()
    }
}

#[path = "window.rs"]
pub(crate) mod window;
