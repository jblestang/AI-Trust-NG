// Trusted adapter: framing, file/network I/O, clock, metadata and key provisioning.
// Cryptographic checking, aggregation, verdict and durability ordering invoke
// executable verified functions from evidence_core.
use crate::{evidence_core as core,evidence_crypto as crypto,pdu_codec};
use core::{Digest,Key,Row,Verdict};
use std::collections::{BTreeMap,VecDeque,HashSet};
use std::fs::{self,File,OpenOptions};
use std::io::{self,Read,Write,BufReader};
use std::net::UdpSocket;
use std::os::unix::{ffi::OsStrExt,fs::{OpenOptionsExt,DirBuilderExt}};
use std::path::{Path,PathBuf};
use std::time::{SystemTime,UNIX_EPOCH,Instant,Duration};
use std::sync::mpsc::{self,RecvTimeoutError};
use std::thread;
type R<T>=Result<T,Box<dyn std::error::Error>>;
const MAX:usize=8000;
const HEADER:usize=153;
const SIGNED:usize=HEADER+64;
const ROW:usize=96;
const LIMIT:usize=SIGNED+MAX*ROW;
const FRAG:usize=1150;
const START:u8=1;
const END:u8=2;
const GEN:u8=3;
const ZERO:[u8;32]=[0;32];
fn bad<T>(s:&str)->R<T>{Err(s.into())}
fn parent(p:&Path)->&Path{p.parent().filter(|x|!x.as_os_str().is_empty()).unwrap_or(Path::new("."))}
fn sync(p:&Path)->R<()>{File::open(p)?.sync_all()?;Ok(())}
fn rand<const N:usize>()->R<[u8;N]>{let mut a=[0;N];File::open("/dev/urandom")?.read_exact(&mut a)?;Ok(a)}
fn bounded(p:&Path,n:usize)->R<Vec<u8>>{let mut b=Vec::new();File::open(p)?.take(n as u64+1).read_to_end(&mut b)?;if b.len()>n{return bad("fichier trop grand")}Ok(b)}
fn new(p:&Path,b:&[u8])->R<()>{let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(p)?;f.write_all(b)?;f.sync_all()?;sync(parent(p))}
fn atomic(p:&Path,b:&[u8])->R<()>{let t=p.with_file_name(format!("{}.evtmp",p.file_name().unwrap().to_string_lossy()));let mut f=OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&t)?;f.write_all(b)?;f.sync_all()?;fs::rename(t,p)?;sync(parent(p))}
fn path(b:&[u8])->&Path{Path::new(std::ffi::OsStr::from_bytes(b))}
#[cfg(evd_test)]
fn failpoint(v:&str,seq:u64){if std::env::var("EVD_TEST_CRASH").as_deref()==Ok(v)&&std::env::var("EVD_TEST_CRASH_SEQ").ok().is_none_or(|x|x.parse::<u64>()==Ok(seq)){std::process::abort()}}
#[cfg(not(evd_test))]
fn failpoint(_v:&str,_seq:u64){}
pub fn persist(d:&[u8],f:&[u8],b:&[u8])->R<()>{let p=path(d).join(path(f));if p.exists(){return bad("segment existant")}atomic(&p,b)?;failpoint("segment",u64at(b,53));Ok(())}
pub fn publish(d:&[u8],f:&[u8],b:&[u8])->R<()>{atomic(&path(d).join(path(f)),b)?;if f==b"head"{failpoint("head",u64at(b,53))}else if f==b"anchor"{failpoint("anchor",u64at(b,53))}Ok(())}
pub fn erase(d:&[u8],f:&[u8])->R<()>{fs::remove_file(path(d).join(path(f)))?;sync(path(d))}
fn now()->R<u64>{#[cfg(evd_test)] if let Ok(t)=std::env::var("EVD_TEST_NOW"){return Ok(t.parse()?)}Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn u64at(b:&[u8],i:usize)->u64{u64::from_be_bytes(b[i..i+8].try_into().unwrap())}
fn u32at(b:&[u8],i:usize)->u32{u32::from_be_bytes(b[i..i+4].try_into().unwrap())}
fn db(d:Digest)->[u8;32]{crypto::bytes(d)}
fn name(n:u64)->String{format!("block-{n:020}.evd")}
fn keyfile(p:&str)->R<Vec<u8>>{let b=bounded(Path::new(p),32)?;if b.len()!=32{return bad("clé brute de 32 octets requise")}Ok(b)}
fn recipients(p:&str)->R<Digest>{let b=bounded(Path::new(p),8192)?;let s=std::str::from_utf8(&b)?;let ls:Vec<_>=s.lines().collect();let uniq:HashSet<_>=ls.iter().copied().collect();if ls.len()!=8||uniq.len()!=8||ls.iter().any(|s|s.is_empty()||s.trim()!=*s){return bad("8 identifiants destinataires stables, distincts, un par ligne")}let mut v=b"EVD1:destinations\0".to_vec();v.extend(b);Ok(core::hash(&v))}
#[derive(Clone,Debug)]
struct Header{flags:u8,stream:[u8;16],map:Digest,seq:u64,time:u64,session:[u8;16],prev:Digest,body:Digest,n:usize,raw:Vec<u8>}
impl Header{
 fn digest(&self)->Digest{core::hash(&self.raw)}
 fn parse(b:&[u8],pk:&Vec<u8>,map:Digest)->R<Self>{
    if b.len()!=SIGNED||&b[..4]!=b"EVD1"||b[4]>GEN{return bad("en-tête EVD1 invalide")}
    let m=b[..HEADER].to_vec();let sig=b[HEADER..].to_vec();
    if !core::verify_sig(pk,&m,&sig){return bad("signature Ed25519 invalide")}
    let h=Self{flags:b[4],stream:b[5..21].try_into()?,map:crypto::from_bytes(&b[21..53]),seq:u64at(b,53),time:u64at(b,61),session:b[69..85].try_into()?,prev:crypto::from_bytes(&b[85..117]),body:crypto::from_bytes(&b[117..149]),n:u32at(b,149) as usize,raw:b.to_vec()};
    if h.map!=map||h.n>MAX|| (h.flags!=0&&h.n!=0)|| (h.flags==GEN)!=(h.seq==0) || (h.flags==GEN&&(h.session!=[0;16]||db(h.prev)!=ZERO))|| (h.flags==0&&h.n==0){return bad("métadonnées signées non conformes")}
    Ok(h)
 }
 fn make(sk:&[u8],map:Digest,stream:[u8;16],seq:u64,time:u64,session:[u8;16],prev:Digest,flags:u8,body:&Vec<u8>)->R<Self>{
    let mut b=b"EVD1".to_vec();b.push(flags);b.extend(stream);b.extend(db(map));b.extend(seq.to_be_bytes());b.extend(time.to_be_bytes());b.extend(session);b.extend(db(prev));b.extend(db(core::hash(body)));b.extend(((body.len()/ROW)as u32).to_be_bytes());assert_eq!(b.len(),HEADER);
    let sig=crypto::sign(sk,&b).ok_or("signature impossible")?;b.extend(sig);
    Self::parse(&b,&crypto::public(sk).ok_or("clé privée invalide")?.to_vec(),map)
 }
}
fn encode(rows:&[Row])->R<Vec<u8>>{
 let mut b=Vec::with_capacity(rows.len()*ROW);let mut old=None;
 for r in rows{
   if r.counts.len()!=8||r.counts.iter().all(|n|*n==0)||old.is_some_and(|k|k>=r.key){return bad("lignes non canoniques")}
   old=Some(r.key);b.extend(db(r.key.id));b.extend(db(r.key.data));
   for n in &r.counts{b.extend(u32::try_from(*n)?.to_be_bytes())}
 }Ok(b)
}
fn decode(b:&[u8],pk:&Vec<u8>,map:Digest)->R<(Header,Vec<Row>)>{
 if b.len()<SIGNED||b.len()>LIMIT{return bad("taille bloc")}
 let h=Header::parse(&b[..SIGNED],pk,map)?;
 if b.len()!=SIGNED+h.n*ROW{return bad("taille corps différente du nombre signé")}
 let body=b[SIGNED..].to_vec();
 if !core::authenticate(pk,&b[..HEADER].to_vec(),&b[HEADER..SIGNED].to_vec(),&body,h.body){return bad("corps non authentique")}
 let mut rows=Vec::with_capacity(h.n);let mut old=None;
 for x in body.chunks_exact(ROW){
   let key=Key{id:crypto::from_bytes(&x[..32]),data:crypto::from_bytes(&x[32..64])};
   if old.is_some_and(|k|k>=key){return bad("clés dupliquées ou non triées")}old=Some(key);
   let counts:Vec<u64>=(0..8).map(|d|u32at(x,64+4*d)as u64).collect();
   if counts.iter().all(|n|*n==0){return bad("ligne vide")}rows.push(Row{key,counts});
 }Ok((h,rows))
}
fn contiguous(p:&Header,h:&Header)->bool{p.stream==h.stream&&p.map==h.map&&p.time<=h.time&&core::next(p.seq,p.digest(),h.seq,h.prev)}
fn head(d:&Path,f:&str,pk:&Vec<u8>,m:Digest)->R<Option<Header>>{let b=bounded(&d.join(f),SIGNED)?;if b.is_empty(){Ok(None)}else{Ok(Some(Header::parse(&b,pk,m)?))}}
struct Store{dir:PathBuf,_lock:File,head:Option<Header>,anchor:Option<Header>,queue:VecDeque<Header>,receiver:bool,pk:Vec<u8>,map:Digest}
impl Store{
 fn init(d:&Path,sk:Option<&[u8]>,map:Digest)->R<()>{
   fs::DirBuilder::new().mode(0o700).create(d)?;sync(parent(d))?;new(&d.join("lock"),b"")?;new(&d.join("catalog"),b"")?;
   new(&d.join("role"),if sk.is_some(){b"A"}else{b"B"})?;
   let h=if let Some(sk)=sk{Header::make(sk,map,rand()?,0,now()?,[0;16],crypto::from_bytes(&ZERO),GEN,&vec![])?.raw}else{vec![]};
   new(&d.join("head"),&h)?;new(&d.join("anchor"),&h)?;sync(d)
 }
 fn open(d:&Path,pk:Vec<u8>,map:Digest)->R<Self>{
   let lock=OpenOptions::new().read(true).write(true).open(d.join("lock"))?;lock.lock()?;let _catalog=Self::catalog(d,false)?;
   let receiver=match bounded(&d.join("role"),1)?.as_slice(){b"A"=>false,b"B"=>true,_=>return bad("rôle invalide")};
   let head=head(d,"head",&pk,map)?;let anchor=head_file(d,"anchor",&pk,map)?;
   if !receiver&&(head.is_none()||anchor.is_none()){return bad("état A manquant")}
   if let Some(a)=&anchor{if head.as_ref().is_none_or(|h|h.stream!=a.stream||h.seq<a.seq||h.time<a.time){return bad("ancre incohérente")}}
   let mut files=Vec::new();let mut obsolete=Vec::new();
   for de in fs::read_dir(d)?{
      let de=de?;let p=de.path();let f=de.file_name();let f=f.to_str().ok_or("nom invalide")?;
      if ["role","lock","catalog","anchor","head"].contains(&f){continue}
      if f.ends_with(".evtmp"){obsolete.push(p);continue}
      let n:u64=f.strip_prefix("block-").and_then(|f|f.strip_suffix(".evd")).ok_or("fichier inconnu")?.parse()?;
      if f!=name(n)||n==0{return bad("nom bloc invalide")}
      if anchor.as_ref().is_some_and(|a|n<=a.seq)||head.as_ref().is_none_or(|h|n>h.seq){obsolete.push(p);continue}
      files.push((n,p));
   }
   files.sort_by_key(|x|x.0);let mut prev=anchor.clone();let mut queue=VecDeque::new();
   for (n,p) in files{
     let b=bounded(&p,LIMIT)?;let(h,_)=decode(&b,&pk,map)?;
     if h.seq!=n||head.as_ref().is_none_or(|end|end.stream!=h.stream||end.time<h.time){return bad("segment divergent")}
     if let Some(a)=&prev{if h.seq<=a.seq||h.time<a.time||h.stream!=a.stream||(!contiguous(a,&h)&&(!receiver||h.seq==a.seq+1)){return bad("chaîne engagée incohérente")}}
     prev=Some(h.clone());queue.push_back(h);
   }
   if prev.as_ref().map(|p|&p.raw)!=head.as_ref().map(|h|&h.raw){return bad("tête engagée incomplète")}
   for p in obsolete{fs::remove_file(p)?;}sync(d)?;
   Ok(Self{dir:d.to_owned(),_lock:lock,head,anchor,queue,receiver,pk,map})
 }
 fn catalog(d:&Path,shared:bool)->R<File>{
    let f=OpenOptions::new().read(true).write(true).open(d.join("catalog"))?;
    if shared{f.lock_shared()?;}else{f.lock()?;}Ok(f)
 }
 // Read-only, consistent live view. A shared lock excludes an in-progress
 // commit or purge. The caller must bound the requested range: writers wait
 // while this snapshot is being compared. No extra long-lived copy of data.
 fn view(d:&Path,pk:Vec<u8>,map:Digest,first:u64,last:u64)->R<Self>{
    if first==0||first>last{return bad("intervalle invalide")}
    let lock=Self::catalog(d,true)?;
    let receiver=match bounded(&d.join("role"),1)?.as_slice(){b"A"=>false,b"B"=>true,_=>return bad("rôle invalide")};
    let head=head(d,"head",&pk,map)?;let anchor=head_file(d,"anchor",&pk,map)?;
    if !receiver&&(head.is_none()||anchor.is_none()){return bad("état A manquant")}
    if let Some(a)=&anchor{if head.as_ref().is_none_or(|h|h.stream!=a.stream||h.seq<a.seq||h.time<a.time){return bad("ancre incohérente")}}
    let t=if receiver{head.as_ref().map_or(0,|h|h.time)}else{now()?};
    if head.as_ref().is_some_and(|h|h.time>t){return bad("horloge reculée")}
    let mut files=Vec::new();
    for de in fs::read_dir(d)?{
      let de=de?;let f=de.file_name();let f=f.to_str().ok_or("nom invalide")?;
      if let Some(base)=f.strip_prefix("block-").and_then(|f|f.strip_suffix(".evd")){
        let n:u64=base.parse()?;if f!=name(n)||n==0{return bad("nom non canonique")}
        if n>=first&&n<=last&&anchor.as_ref().is_none_or(|h|n>h.seq)&&head.as_ref().is_some_and(|h|n<=h.seq){files.push((n,de.path()));}
      }
    }
    files.sort_by_key(|x|x.0);let mut queue=VecDeque::new();
    for(n,p)in files{
       let mut b=vec![0;SIGNED];File::open(p)?.read_exact(&mut b)?;
       let h=Header::parse(&b,&pk,map)?;
       if h.seq!=n||head.as_ref().is_none_or(|x|x.stream!=h.stream||x.time<h.time){return bad("en-tête différent du journal")}
       if n==head.as_ref().unwrap().seq&&h.raw!=head.as_ref().unwrap().raw{return bad("tête divergente")}
       if !core::eligible(t,h.time){queue.push_back(h);}
    }
    Ok(Self{dir:d.to_owned(),_lock:lock,head,anchor,queue,receiver,pk,map})
 }
 fn append(&mut self,b:Vec<u8>)->R<Header>{
    let _catalog=Self::catalog(&self.dir,false)?;
    let(h,_)=decode(&b,&self.pk,self.map)?;
    if h.seq==0{return bad("genèse non ingérable")}
    if let Some(p)=&self.head{
      if h.stream!=p.stream||h.seq<=p.seq||h.time<p.time{return bad("rejeu, régression ou autre journal")}
      if !contiguous(p,&h){
        if !self.receiver||h.seq==p.seq+1{return bad("chaîne divergente")}
        eprintln!("LACUNE: blocs {}..{} absents",p.seq+1,h.seq-1);
      }
    }else if !self.receiver{return bad("genèse absente")}else{eprintln!("PREMIÈRE OBSERVATION: fraîcheur non établie; début au bloc {}",h.seq)}
    if !core::commit(&self.dir.as_os_str().as_bytes().to_vec(),&name(h.seq).into_bytes(),&b,&h.raw){return bad("engagement interrompu; rouvrir")}
    self.head=Some(h.clone());self.queue.push_back(h.clone());Ok(h)
 }
 fn expire(&mut self,t:u64)->R<usize>{
    let _catalog=Self::catalog(&self.dir,false)?;
    if self.head.as_ref().is_some_and(|h|t<h.time){return bad("horloge reculée : purge suspendue")}
    let mut n=0;
    while let Some(h)=self.queue.front(){
      if !core::eligible(t,h.time){break}
      if !core::purge(&self.dir.as_os_str().as_bytes().to_vec(),&name(h.seq).into_bytes(),&h.raw,t,h.time){return bad("purge interrompue")}
      self.anchor=Some(h.clone());self.queue.pop_front();n+=1;
    }Ok(n)
 }
 fn load(&self,h:&Header)->R<Vec<Row>>{let b=bounded(&self.dir.join(name(h.seq)),LIMIT)?;let(p,r)=decode(&b,&self.pk,self.map)?;if p.raw!=h.raw{return bad("référence changée")}Ok(r)}
 fn make(&mut self,sk:&[u8],session:[u8;16],flags:u8,rows:&[Row])->R<Vec<u8>>{
    if self.receiver{return bad("un récepteur ne signe pas")}
    let p=self.head.as_ref().ok_or("tête absente")?;
    let t=now()?;if t<p.time{return bad("horloge reculée")}
    let body=encode(rows)?;
    let h=Header::make(sk,self.map,p.stream,p.seq.checked_add(1).ok_or("séquence épuisée")?,t,session,p.digest(),flags,&body)?;
    let mut b=h.raw.clone();b.extend(body);self.append(b.clone())?;self.expire(t)?;Ok(b)
 }
}
fn head_file(d:&Path,f:&str,pk:&Vec<u8>,m:Digest)->R<Option<Header>>{head(d,f,pk,m)}
// Original PDU canonical tokens: fixed type, original date, IDs 1..4 for
// X,Y,Z,label, extra field IDs >4 in ascending order. Bytes never normalized.
fn token_id(n:u32)->Vec<u8>{n.to_be_bytes().to_vec()}
fn canonical(d:&Vec<u8>)->R<Key>{
 let ts=pdu_codec::deserialize(d).ok_or("champs PDU invalides")?;
 if ts.len()<10||ts[0]!=b"EVD1"{return bad("schéma PDU invalide")}
 let mut last=0;
 for i in (2..ts.len()).step_by(2){let id=u32at(&ts[i],0);if id<=last|| (i<10&&id!=(i/2)as u32)|| (i<10&&ts[i+1].is_empty()){return bad("identifiant/champs PDU non canoniques")}last=id;}
 let ident=core::identity(&ts).ok_or("identifiant invalide")?;
 core::fingerprints(&ident,d).ok_or("empreinte invalide".into())
}
fn get(r:&mut dyn Read)->R<Option<(usize,Key)>>{
 let mut b=[0;5];if r.read(&mut b[..1])?==0{return Ok(None)}r.read_exact(&mut b[1..])?;
 let dst=b[0]as usize;let n=u32at(&b,1)as usize;if dst>=8||n==0||n>4096{return bad("trame observation invalide")}
 let mut d=vec![0;n];r.read_exact(&mut d)?;Ok(Some((dst,canonical(&d)?)))
}
fn emit(s:&[&str])->R<()>{
 if s.len()<6||(s.len()-6)%2!=0{return bad("encode DEST DATE X Y Z LABEL [ID FILE]...")}
 let dst:usize=s[0].parse()?;if !(1..=8).contains(&dst){return bad("destinataire 1..8")}
 let mut ts=vec![b"EVD1".to_vec(),bounded(Path::new(s[1]),255)?];
 for i in 0..4{ts.push(token_id(i+1));ts.push(bounded(Path::new(s[i as usize+2]),255)?)}
 for p in s[6..].chunks_exact(2){ts.push(token_id(p[0].parse()?));ts.push(bounded(Path::new(p[1]),255)?)}
 let d=pdu_codec::serialize(&ts).ok_or("sérialisation invalide")?;canonical(&d)?;
 let mut o=io::stdout().lock();o.write_all(&[(dst-1)as u8])?;o.write_all(&(d.len()as u32).to_be_bytes())?;o.write_all(&d)?;o.flush()?;Ok(())
}
fn input(p:&str)->R<Box<dyn Read>>{if p=="-"{Ok(Box::new(BufReader::new(io::stdin())))}else{Ok(Box::new(BufReader::new(File::open(p)?)))}}
struct Sender{sock:UdpSocket,dst:String}
impl Sender{
 fn new(dst:&str)->R<Self>{let sock=UdpSocket::bind("0.0.0.0:0")?;sock.set_broadcast(true)?;Ok(Self{sock,dst:dst.into()})}
 fn send(&self,b:&[u8])->R<()>{
   let id=db(core::hash(&b.to_vec()));let n=b.len().div_ceil(FRAG);
   for (i,c) in b.chunks(FRAG).enumerate(){
      let mut p=b"EVF1".to_vec();p.extend(id);p.extend((b.len()as u32).to_be_bytes());p.extend((i as u16).to_be_bytes());p.extend((n as u16).to_be_bytes());p.extend(c);
      if self.sock.send_to(&p,&self.dst)?!=p.len(){return bad("UDP tronqué")}
      // pacing limits local bursts, no ACK/retransmission on diode.
      if i%16==15{thread::sleep(Duration::from_micros(100));}
   }Ok(())
 }
}
fn publish_block(s:&mut Store,sk:&[u8],sid:[u8;16],flags:u8,rows:&[Row],sender:&Option<Sender>)->R<()>{
 let b=s.make(sk,sid,flags,rows)?;if let Some(net)=sender{net.send(&b)?;}Ok(())
}
fn ingest(d:&Path,sk:Vec<u8>,map:Digest,p:&str,dst:Option<&str>)->R<()>{
 let pk=crypto::public(&sk).ok_or("clé privée invalide")?.to_vec();let mut s=Store::open(d,pk,map)?;if s.receiver{return bad("rôle B")}
 s.expire(now()?)?;let sender=dst.map(Sender::new).transpose()?;let sid=rand()?;
 publish_block(&mut s,&sk,sid,START,&[],&sender)?;
 enum Msg{Data(usize,Key),End,Err(String)}
 let (tx,rx)=mpsc::sync_channel(16000);let p=p.to_owned();
 thread::spawn(move||{let res=(||->R<()>{let mut r=input(&p)?;while let Some((d,k))=get(r.as_mut())?{if tx.send(Msg::Data(d,k)).is_err(){return Ok(())}}let _=tx.send(Msg::End);Ok(())})();if let Err(e)=res{let _=tx.send(Msg::Err(e.to_string()));}});
 let mut rows=Vec::with_capacity(MAX);let mut deadline=Instant::now()+Duration::from_secs(1);let mut total=0u64;let mut done=false;
 while !done{
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())){
     Ok(Msg::Data(d,k))=>{rows.push(core::occurrence(k,d));total=total.checked_add(1).ok_or("compteur épuisé")?},
     Ok(Msg::End)=>done=true,Ok(Msg::Err(e))=>return Err(e.into()),Err(RecvTimeoutError::Disconnected)=>return bad("source interrompue"),Err(RecvTimeoutError::Timeout)=>{}
    }
    if done||rows.len()==MAX||Instant::now()>=deadline{
       if !rows.is_empty(){let r=core::aggregate(std::mem::take(&mut rows)).ok_or("agrégation invalide")?;publish_block(&mut s,&sk,sid,0,&r,&sender)?}
       else{s.expire(now()?)?;}
       deadline=Instant::now()+Duration::from_secs(1);
    }
 }
 publish_block(&mut s,&sk,sid,END,&[],&sender)?;
 println!("ENGAGÉ: {total} occurrences, session {}, tête {}",hex(&sid),s.head.unwrap().seq);Ok(())
}
struct Parts{size:usize,n:usize,data:Vec<Option<Vec<u8>>>,at:Instant}
fn receive(d:&Path,pk:Vec<u8>,map:Digest,addr:&str,seconds:u64)->R<()>{
 let mut s=Store::open(d,pk,map)?;if !s.receiver{return bad("rôle A")}
 let sock=UdpSocket::bind(addr)?;sock.set_read_timeout(Some(Duration::from_millis(100)))?;
 let start=Instant::now();let mut parts:BTreeMap<[u8;32],Parts>=BTreeMap::new();let mut buf=[0;1200];
 while seconds==0||start.elapsed()<Duration::from_secs(seconds){
    let n=match sock.recv(&mut buf){Ok(n)=>n,Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut)=>continue,Err(e)=>return Err(e.into())};
    if n<44||&buf[..4]!=b"EVF1"{continue}
    let id:[u8;32]=buf[4..36].try_into()?;let size=u32at(&buf,36)as usize;let i=u16::from_be_bytes(buf[40..42].try_into()?)as usize;let cnt=u16::from_be_bytes(buf[42..44].try_into()?)as usize;
    if !(SIGNED..=LIMIT).contains(&size)||cnt!=size.div_ceil(FRAG)||i>=cnt||n-44!=(size-i*FRAG).min(FRAG){continue}
    parts.retain(|_,p|p.at.elapsed()<Duration::from_secs(3));
    if parts.len()>=16&&!parts.contains_key(&id){continue}
    let p=parts.entry(id).or_insert_with(||Parts{size,n:cnt,data:vec![None;cnt],at:Instant::now()});
    if p.size!=size||p.n!=cnt{continue}
    if p.data[i].as_ref().is_some_and(|c|c!=&buf[44..n]){parts.remove(&id);continue}
    p.data[i]=Some(buf[44..n].to_vec());
    if p.data.iter().all(|x|x.is_some()){
      let p=parts.remove(&id).unwrap();let b:Vec<u8>=p.data.into_iter().flatten().flatten().collect();
      if db(core::hash(&b))!=id{continue}
      let Ok((h,_))=decode(&b,&s.pk,s.map)else{eprintln!("bloc non authentique ignoré");continue};
      if s.head.as_ref().is_some_and(|p|p.seq>=h.seq){eprintln!("bloc ancien ignoré: {}",h.seq);continue}
      let h=s.append(b)?;s.expire(h.time)?;println!("REÇU: bloc {}",h.seq);
    }
 }Ok(())
}
fn add(m:&mut BTreeMap<Key,Row>,r:Row)->R<()>{
 if let Some(old)=m.remove(&r.key){let v=core::merge(&old,&r).ok_or("overflow compteur")?;m.insert(v.key,v);}
 else{m.insert(r.key,r);}Ok(())
}
// Bound the untrusted input and the comparison dictionary; use smaller
// explicit signed scopes for larger captures. Parsing occurs BEFORE the
// catalog lock is held, so a slow extractor cannot block acquisition.
const QUERY_KEYS:usize=1_000_000;
fn witness_map(rd:&mut dyn Read,exhaustive:bool,dest:Option<usize>)->R<BTreeMap<Key,Row>>{
 let mut witness=BTreeMap::new();
 while let Some((d,k))=get(rd)?{
    if dest.is_some_and(|x|x!=d){return bad("PCAP contient un destinataire hors périmètre")}
    add(&mut witness,core::occurrence(k,d))?;
    if witness.len()>QUERY_KEYS{return bad("témoin trop grand: choisir une plage plus petite")}
 }
 if witness.is_empty()&&!exhaustive{return bad("témoin partiel vide")}
 Ok(witness)
}
fn check(s:&Store,first:u64,last:u64,witness:BTreeMap<Key,Row>,complete_source:bool,exhaustive:bool,dest:Option<usize>)->R<bool>{
 if first==0||first>last{return bad("intervalle de blocs invalide")}
 let mut expected=BTreeMap::new();let ids:std::collections::BTreeSet<_>=witness.keys().map(|k|k.id).collect();
 let mut prev:Option<&Header>=None;let mut seq=first;let mut chain_ok=true;let mut sid=None;let mut saw_end=false;
 for h in s.queue.iter().filter(|h|h.seq>=first&&h.seq<=last){
     if h.seq!=seq||prev.is_some_and(|p|!contiguous(p,h)){chain_ok=false}
     if sid.is_some_and(|id|id!=h.session)||saw_end||(h.flags==START&&prev.is_some()){chain_ok=false}
     sid=Some(h.session);saw_end=h.flags==END;
     let rows=s.load(h)?;
     for r in rows{if exhaustive||ids.contains(&r.key.id){add(&mut expected,r)?;if expected.len()>QUERY_KEYS{return bad("comparaison trop grande: choisir une plage plus petite")}}}
     seq=h.seq.saturating_add(1);prev=Some(h);
 }
 if prev.is_none_or(|h|h.seq!=last){chain_ok=false}
 let covered=chain_ok&&complete_source;
 println!("PÉRIMÈTRE blocs {first}..{last}: chaîne={} source_complète_déclarée={complete_source} PCAP_exhaustif_déclaré={exhaustive}",if chain_ok{"continue"}else{"incomplète ou sessions multiples"});
 let mut keys:std::collections::BTreeSet<Key>=witness.keys().copied().collect();
 if exhaustive{keys.extend(expected.keys().copied());}
 let mut n=[0u64;6];let mut per=[[0u64;3];8];let mut ok=covered||!exhaustive;let mut expected_ids=std::collections::BTreeSet::new();for k in expected.keys(){expected_ids.insert(k.id);}
 for k in keys{
   for d in 0..8{
     if dest.is_some_and(|x|x!=d){continue}
     let a=expected.get(&k).map_or(0,|r|r.counts[d]);let b=witness.get(&k).map_or(0,|r|r.counts[d]);
     if b==0&&(!exhaustive||a==0){continue}
     per[d][0]=per[d][0].checked_add(a).ok_or("total émis overflow")?;per[d][1]=per[d][1].checked_add(b).ok_or("total témoin overflow")?;
     let v=core::verdict(a,b,covered,exhaustive);
     let idx=match v{Verdict::Exact=>0,Verdict::Subset=>1,Verdict::Excess=>2,Verdict::Missing=>3,Verdict::Absent=>4,Verdict::Unknown=>5};n[idx]+=1;
     if matches!(v,Verdict::Excess|Verdict::Missing|Verdict::Absent|Verdict::Unknown){
       ok=false;per[d][2]+=1;let changed=if a==0&&b>0&&expected_ids.contains(&k.id)&&!expected.contains_key(&k){" contenu différent pour ID connu"}else{""};
       println!("{v:?}: destinataire={} id={} contenu={} émis_attesté={a} témoin={b}{changed}",d+1,hex(&db(k.id)),hex(&db(k.data)));
     }
   }
 }
 // Empty witness is meaningful for full verification only if source coverage
 // and scope were established; never report complete on an unavailable range.
 if !chain_ok{ok=false} 
 for d in 0..8{if dest.is_none_or(|x|x==d){println!("DEST {}: émis_attesté_pour_clés_comparées={} témoin={} anomalies={}",d+1,per[d][0],per[d][1],per[d][2]);}}
 println!("BILAN exact={} attesté_partiel={} excédent={} manquant={} absent={} indéterminé={}",n[0],n[1],n[2],n[3],n[4],n[5]);
 Ok(ok)
}
fn export(s:&Store,first:u64,last:u64,out:&Path)->R<()>{
 if first==0||first>last{return bad("intervalle de blocs invalide")}
 let mut prev=None;let mut seq=first;
 for h in s.queue.iter().filter(|h|h.seq>=first&&h.seq<=last){
     if h.seq!=seq||prev.is_some_and(|p|!contiguous(p,h)){return bad("périmètre incomplet")}
     prev=Some(h);seq=h.seq.saturating_add(1);
 }
 if prev.is_none_or(|h|h.seq!=last){return bad("périmètre absent")}
 let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(out)?;
 f.write_all(b"EVX1")?;
 for h in s.queue.iter().filter(|h|h.seq>=first&&h.seq<=last){
   let b=bounded(&s.dir.join(name(h.seq)),LIMIT)?;let (v,_)=decode(&b,&s.pk,s.map)?;
   if v.raw!=h.raw{return bad("bloc changé")}
   f.write_all(&(b.len()as u32).to_be_bytes())?;f.write_all(&b)?;
 }
 f.sync_all()?;sync(parent(out))
}
fn import(s:&mut Store,p:&Path)->R<()>{
 if !s.receiver{return bad("import réservé à B")}
 let mut f=BufReader::new(File::open(p)?);let mut magic=[0;4];f.read_exact(&mut magic)?;if &magic!=b"EVX1"{return bad("archive invalide")}
 loop{
    let mut n=[0;4];if f.read(&mut n[..1])?==0{break}f.read_exact(&mut n[1..])?;
    let len=u32::from_be_bytes(n)as usize;if !(SIGNED..=LIMIT).contains(&len){return bad("bloc archive invalide")}
    let mut b=vec![0;len];f.read_exact(&mut b)?;let h=s.append(b)?;s.expire(h.time)?;
 }Ok(())
}
fn options(mode:&str,source:&str,dest:&str)->R<(bool,bool,Option<usize>)>{
 let exhaustive=match mode{"partial"=>false,"full"=>true,_=>return bad("mode partial|full")};
 let covered=match source{"source-complete"=>true,"source-unknown"=>false,_=>return bad("source-complete|source-unknown")};
 let dest=if dest=="all"{None}else{let d:usize=dest.parse()?;if !(1..=8).contains(&d){return bad("destinataire 1..8 ou all")}Some(d-1)};
 Ok((exhaustive,covered,dest))
}
pub fn run()->R<()>{
 let args:Vec<String>=std::env::args().skip(1).collect();let a:Vec<&str>=args.iter().map(String::as_str).collect();
 match a.as_slice(){
   ["keygen",sk,pk]=>{let k=rand::<32>()?;let p=crypto::public(&k).ok_or("Ed25519 indisponible")?;new(Path::new(sk),&k)?;new(Path::new(pk),&p)},
   ["encode",rest @ ..]=>emit(rest),
   ["init-a",dir,sk,map]=>Store::init(Path::new(dir),Some(&keyfile(sk)?),recipients(map)?),
   ["init-b",dir]=>Store::init(Path::new(dir),None,crypto::from_bytes(&ZERO)),
   ["ingest",dir,sk,map,p]=>ingest(Path::new(dir),keyfile(sk)?,recipients(map)?,p,None),
   ["ingest",dir,sk,map,p,dst]=>ingest(Path::new(dir),keyfile(sk)?,recipients(map)?,p,Some(dst)),
   ["receive",dir,pk,map,addr,seconds]=>receive(Path::new(dir),keyfile(pk)?,recipients(map)?,addr,seconds.parse()?),
   ["purge",dir,pk,map]=>{let mut s=Store::open(Path::new(dir),keyfile(pk)?,recipients(map)?)?;let t=if s.receiver{s.head.as_ref().map_or(0,|h|h.time)}else{now()?};println!("PURGÉS: {}",s.expire(t)?);Ok(())},
   ["status",dir,pk,map]=>{let mut s=Store::open(Path::new(dir),keyfile(pk)?,recipients(map)?)?;if !s.receiver{s.expire(now()?)?;}println!("ANCRE={} TÊTE={} BLOCS={}",s.anchor.as_ref().map_or(0,|h|h.seq),s.head.as_ref().map_or(0,|h|h.seq),s.queue.len());for h in &s.queue{println!("{} {} session={} marque={} lignes={}",h.seq,h.time,hex(&h.session),h.flags,h.n);}Ok(())},
   ["status-live",dir,pk,map]=>{let s=Store::view(Path::new(dir),keyfile(pk)?,recipients(map)?,1,u64::MAX)?;println!("ANCRE={} TÊTE={} BLOCS={} (en-têtes)",s.anchor.as_ref().map_or(0,|h|h.seq),s.head.as_ref().map_or(0,|h|h.seq),s.queue.len());for h in &s.queue{println!("{} {} session={} marque={} lignes={}",h.seq,h.time,hex(&h.session),h.flags,h.n);}Ok(())},
   ["export",dir,pk,map,first,last,out]=>{let first=first.parse()?;let last=last.parse()?;let s=Store::view(Path::new(dir),keyfile(pk)?,recipients(map)?,first,last)?;export(&s,first,last,Path::new(out))},
   ["import",dir,pk,map,p]=>{let mut s=Store::open(Path::new(dir),keyfile(pk)?,recipients(map)?)?;import(&mut s,Path::new(p))},
   ["verify",dir,pk,map,first,last,p,mode,source,dest]=>{
      let (exhaustive,covered,dest)=options(mode,source,dest)?;
      let first=first.parse()?;let last=last.parse()?;
      let mut rd=input(p)?;let w=witness_map(rd.as_mut(),exhaustive,dest)?;
      let s=Store::view(Path::new(dir),keyfile(pk)?,recipients(map)?,first,last)?;
      if check(&s,first,last,w,covered,exhaustive,dest)?{Ok(())}else{bad("écart ou couverture insuffisante")}
   },
   ["verify-pcap",dir,pk,map,first,last,pcap,extractor,mode,source,dest]=>{
      let (exhaustive,covered,dest)=options(mode,source,dest)?;
      let first=first.parse()?;let last=last.parse()?;
      // Only a trusted, deployment-configured executable may be used here.
      // No shell and no interpretation of the PCAP path as an option.
      let exe=fs::canonicalize(extractor)?;let pc=fs::canonicalize(pcap)?;
      let mut child=std::process::Command::new(exe).arg(pc).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).spawn()?;
      let result={let mut rd=BufReader::new(child.stdout.take().ok_or("stdout extracteur absent")?);witness_map(&mut rd,exhaustive,dest)};
      if result.is_err(){let _=child.kill();}
      let status=child.wait()?;
      if !status.success(){return bad("extracteur PCAP en échec; résultat non valide")}
      let w=result?;let s=Store::view(Path::new(dir),keyfile(pk)?,recipients(map)?,first,last)?;
      if check(&s,first,last,w,covered,exhaustive,dest)?{Ok(())}else{bad("écart ou couverture insuffisante")}
   },
   _=>bad("Commandes: keygen SK PK | encode DEST DATE X Y Z LABEL [ID FILE]... | init-a DIR SK DESTS | init-b DIR | ingest DIR SK DESTS INPUT [UDP_DEST] | receive DIR PK DESTS BIND SECONDS | purge DIR PK DESTS | status DIR PK DESTS | status-live DIR PK DESTS | export DIR PK DESTS FIRST LAST OUT | import DIR PK DESTS IN | verify DIR PK DESTS FIRST LAST INPUT partial|full source-complete|source-unknown all|DEST | verify-pcap DIR PK DESTS FIRST LAST PCAP EXTRACTOR partial|full source-complete|source-unknown all|DEST")
 }
}
