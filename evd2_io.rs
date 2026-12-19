// Trusted adapter: framing, file/network I/O, clock, metadata and key provisioning.
// Cryptographic checking, aggregation, verdict and durability ordering invoke
// executable verified functions from evidence_core.
use crate::{evidence_core as core,evidence_crypto as crypto,pdu_codec,evd2_core as v2,evd2_sign::{self,Signer}};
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
pub(crate) type R<T>=Result<T,Box<dyn std::error::Error>>;
pub(crate) const MAX:usize=8000;
const HEADER:usize=v2::HEADER;
pub(crate) const SIGNED:usize=v2::SIGNED;
pub(crate) const ROW:usize=96;
pub(crate) const LIMIT:usize=SIGNED+MAX*ROW;
const FRAG:usize=1150;
const START:u8=1;
const END:u8=2;
const GEN:u8=3;
const HEARTBEAT:u8=4;
const ABORT:u8=5;
const ZERO:[u8;32]=[0;32];
pub(crate) fn bad<T>(s:&str)->R<T>{Err(s.into())}
pub(crate) fn parent(p:&Path)->&Path{p.parent().filter(|x|!x.as_os_str().is_empty()).unwrap_or(Path::new("."))}
pub(crate) fn sync(p:&Path)->R<()>{File::open(p)?.sync_all()?;Ok(())}
pub(crate) fn rand<const N:usize>()->R<[u8;N]>{let mut a=[0;N];File::open("/dev/urandom")?.read_exact(&mut a)?;Ok(a)}
pub(crate) fn bounded(p:&Path,n:usize)->R<Vec<u8>>{let mut b=Vec::new();File::open(p)?.take(n as u64+1).read_to_end(&mut b)?;if b.len()>n{return bad("fichier trop grand")}Ok(b)}
pub(crate) fn new(p:&Path,b:&[u8])->R<()>{let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(p)?;f.write_all(b)?;f.sync_all()?;sync(parent(p))}
fn atomic(p:&Path,b:&[u8])->R<()>{let t=p.with_file_name(format!("{}.evtmp",p.file_name().unwrap().to_string_lossy()));let mut f=OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&t)?;f.write_all(b)?;f.sync_all()?;fs::rename(t,p)?;sync(parent(p))}
fn path(b:&[u8])->&Path{Path::new(std::ffi::OsStr::from_bytes(b))}
#[cfg(evd_test)]
fn failpoint(v:&str,seq:u64){if std::env::var("EVD2_TEST_CRASH").as_deref()==Ok(v)&&std::env::var("EVD2_TEST_CRASH_SEQ").ok().is_none_or(|x|x.parse::<u64>()==Ok(seq)){std::process::abort()}}
#[cfg(not(evd_test))]
fn failpoint(_v:&str,_seq:u64){}
pub fn persist_segment(d:&[u8],f:&[u8],b:&[u8])->R<()>{let p=path(d).join(path(f));if p.exists(){return bad("segment existant")}atomic(&p,b)?;failpoint("segment",u64at(b,53));Ok(())}
fn publish(d:&[u8],f:&[u8],b:&[u8])->R<()>{atomic(&path(d).join(path(f)),b)?;if f==b"head"{failpoint("head",u64at(b,53))}else if f==b"anchor"{failpoint("anchor",u64at(b,53))}Ok(())}
pub fn publish_head(d:&[u8],b:&[u8])->R<()>{publish(d,b"head",b)}
pub fn publish_anchor(d:&[u8],b:&[u8])->R<()>{publish(d,b"anchor",b)}
pub fn erase(d:&[u8],f:&[u8])->R<()>{fs::remove_file(path(d).join(path(f)))?;sync(path(d))}
pub(crate) fn now()->R<u64>{#[cfg(evd_test)] if let Ok(t)=std::env::var("EVD2_TEST_NOW"){return Ok(t.parse()?)}Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())}
pub(crate) fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
pub(crate) fn u64at(b:&[u8],i:usize)->u64{u64::from_be_bytes(b[i..i+8].try_into().unwrap())}
pub(crate) fn u32at(b:&[u8],i:usize)->u32{u32::from_be_bytes(b[i..i+4].try_into().unwrap())}
pub(crate) fn db(d:Digest)->[u8;32]{crypto::bytes(d)}
pub(crate) fn name(n:u64)->String{format!("block-{n:020}.evd")}
fn keyfile(p:&str)->R<Vec<u8>>{let b=bounded(Path::new(p),8192)?;evd2_sign::algorithm(&b)?;Ok(b)}
fn recipients(p:&str)->R<Digest>{let b=bounded(Path::new(p),8192)?;let s=std::str::from_utf8(&b)?;let ls:Vec<_>=s.lines().collect();let uniq:HashSet<_>=ls.iter().copied().collect();if ls.len()!=8||uniq.len()!=8||ls.iter().any(|s|s.is_empty()||s.trim()!=*s){return bad("8 identifiants destinataires stables, distincts, un par ligne")}let mut v=b"EVD2:destinations\0".to_vec();v.extend(b);Ok(core::hash(&v))}
#[derive(Clone,Debug)]
pub(crate) struct Header{
 pub flags:u8,pub stream:[u8;16],pub map:Digest,pub seq:u64,pub time:u64,
 pub session:[u8;16],pub prev:Digest,pub body:Digest,pub n:usize,
 pub root:Digest,pub wal:Digest,pub before:Vec<u64>,pub after:Vec<u64>,
 pub alg:u8,pub health:u8,pub raw:Vec<u8>
}
pub fn leaf_hash(row:&[u8])->Digest{let mut b=vec![0];b.extend(row);core::hash(&b)}
pub fn node_hash(l:Digest,r:Digest)->Digest{let mut b=vec![1];b.extend(db(l));b.extend(db(r));core::hash(&b)}
fn empty_root()->Digest{core::hash(&vec![2])}
pub(crate) fn tree(body:&[u8])->Vec<Vec<Digest>>{
 if body.is_empty(){return vec![vec![empty_root()]]}
 let mut levels=vec![body.chunks_exact(ROW).map(|r|v2::leaf(&r.to_vec())).collect::<Vec<_>>()];
 while levels.last().unwrap().len()>1{let next=v2::level(levels.last().unwrap());levels.push(next)}
 levels
}
fn root(body:&Vec<u8>)->R<Digest>{v2::body_root(body).ok_or("racine Merkle non conforme".into())}
impl Header{
 // Chain the authenticated message, not ECDSA signature bytes: (r,s) and
 // (r,n-s) authenticate the same header and must have the same identity.
 pub(crate) fn digest(&self)->Digest{core::hash(&self.raw[..HEADER].to_vec())}
 pub(crate) fn parse(b:&[u8],pk:&Vec<u8>,map:Digest)->R<Self>{
    if b.len()!=SIGNED||&b[..4]!=b"EVD2"||b[4]>ABORT{return bad("en-tête EVD2 invalide")}
    let m=b[..HEADER].to_vec();let sig=b[HEADER..].to_vec();
    if !v2::signature(pk,b[345],&m,&sig){return bad("signature EVD2 invalide")}
    let h=Self{flags:b[4],stream:b[5..21].try_into()?,map:v2::read_digest(&m,21),
       seq:v2::read64(&m,53),time:v2::read64(&m,61),session:b[69..85].try_into()?,
       prev:v2::read_digest(&m,85),body:v2::read_digest(&m,117),n:v2::read32(&m,149)as usize,
       root:v2::read_digest(&m,153),wal:v2::read_digest(&m,185),before:v2::read_counts(&m,217),after:v2::read_counts(&m,281),
       alg:b[345],health:b[346],raw:b.to_vec()};
    if h.map!=map||h.n>MAX|| (h.flags!=0&&h.n!=0)|| (h.flags==GEN)!=(h.seq==0) ||
       (h.flags==GEN&&(h.session!=[0;16]||db(h.prev)!=ZERO||db(h.wal)!=ZERO||h.before!=vec![0;8]||h.after!=vec![0;8]))||
       (h.flags==0&&h.n==0)||h.health!=0||(h.flags!=GEN&&db(h.wal)==ZERO)||
       h.before.iter().zip(&h.after).any(|(a,b)|a>b) {return bad("métadonnées signées non conformes")}
    Ok(h)
 }
 fn make(signer:&Signer,map:Digest,stream:[u8;16],seq:u64,time:u64,session:[u8;16],prev:Digest,flags:u8,body:&Vec<u8>,wal:Digest,before:&Vec<u64>,after:&Vec<u64>)->R<Self>{
    let mut b=b"EVD2".to_vec();b.push(flags);b.extend(stream);b.extend(db(map));b.extend(seq.to_be_bytes());b.extend(time.to_be_bytes());b.extend(session);b.extend(db(prev));b.extend(db(core::hash(body)));b.extend(((body.len()/ROW)as u32).to_be_bytes());
    b.extend(db(root(body)?));b.extend(db(wal));for &n in before{b.extend(n.to_be_bytes())}for &n in after{b.extend(n.to_be_bytes())}
    b.push(signer.alg);b.push(0);assert_eq!(b.len(),HEADER);
    let sig=signer.sign(&b)?;b.extend(sig);
    Self::parse(&b,&signer.public,map)
 }
}
pub(crate) fn encode(rows:&[Row])->R<Vec<u8>>{
 let mut b=Vec::with_capacity(rows.len()*ROW);let mut old=None;
 for r in rows{
   if r.counts.len()!=8||r.counts.iter().all(|n|*n==0)||old.is_some_and(|k|k>=r.key){return bad("lignes non canoniques")}
   old=Some(r.key);b.extend(db(r.key.id));b.extend(db(r.key.data));
   for n in &r.counts{b.extend(u32::try_from(*n)?.to_be_bytes())}
 }Ok(b)
}
pub(crate) fn decode_rows(body:&Vec<u8>)->R<Vec<Row>>{
 v2::decode_body(body).ok_or("corps non conforme".into())
}
pub(crate) fn decode(b:&[u8],pk:&Vec<u8>,map:Digest)->R<(Header,Vec<Row>)>{
 if b.len()<SIGNED||b.len()>LIMIT{return bad("taille bloc")}
 let h=Header::parse(&b[..SIGNED],pk,map)?;
 let body=b[SIGNED..].to_vec();
 let rows=v2::accept_body(pk,&b[..HEADER].to_vec(),&b[HEADER..SIGNED].to_vec(),&body).ok_or("corps, signature ou compteurs non conformes")?;

 let totals=v2::totals(&rows).ok_or("compteurs du lot")?;
 if totals.iter().try_fold(0u64,|a,b|a.checked_add(*b)).is_none_or(|n|n>MAX as u64){return bad("nombre observations hors limite")}
 Ok((h,rows))
}
pub(crate) fn contiguous(p:&Header,h:&Header)->bool{p.stream==h.stream&&p.map==h.map&&p.alg==h.alg&&p.time<=h.time&&v2::counts_equal(&p.after,&h.before)&&core::next(p.seq,p.digest(),h.seq,h.prev)}
fn head(d:&Path,f:&str,pk:&Vec<u8>,m:Digest)->R<Option<Header>>{let b=bounded(&d.join(f),SIGNED)?;if b.is_empty(){Ok(None)}else{Ok(Some(Header::parse(&b,pk,m)?))}}
pub(crate) struct Store{pub dir:PathBuf,_lock:File,pub head:Option<Header>,pub anchor:Option<Header>,pub queue:VecDeque<Header>,pub receiver:bool,pub pk:Vec<u8>,pub map:Digest}
impl Store{
 fn init(d:&Path,sk:Option<&Signer>,map:Digest)->R<()>{
   fs::DirBuilder::new().mode(0o700).create(d)?;sync(parent(d))?;new(&d.join("lock"),b"")?;new(&d.join("catalog"),b"")?;
   new(&d.join("role"),if sk.is_some(){b"A"}else{b"B"})?;
   let h=if let Some(sk)=sk{Header::make(sk,map,rand()?,0,now()?,[0;16],crypto::from_bytes(&ZERO),GEN,&vec![],crypto::from_bytes(&ZERO),&vec![0;8],&vec![0;8])?.raw}else{vec![]};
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
      if ["role","lock","catalog","anchor","head","pending"].contains(&f){continue}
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
     if let Some(a)=&prev{if h.seq<=a.seq||h.time<a.time||h.stream!=a.stream||h.alg!=a.alg||h.before.iter().zip(&a.after).any(|(x,y)|x<y)||(!contiguous(a,&h)&&(!receiver||h.seq==a.seq+1)){return bad("chaîne engagée incohérente")}}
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
    lock.unlock()?;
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
      if h.stream!=p.stream||h.seq<=p.seq||h.time<p.time||h.alg!=p.alg||h.before.iter().zip(&p.after).any(|(x,y)|x<y){return bad("rejeu, régression ou autre journal")}
      if !contiguous(p,&h){
        if !self.receiver||h.seq==p.seq+1{return bad("chaîne divergente")}
        eprintln!("LACUNE: blocs {}..{} absents",p.seq+1,h.seq-1);
      }
    }else if !self.receiver{return bad("genèse absente")}else{eprintln!("PREMIÈRE OBSERVATION: fraîcheur non établie; début au bloc {}",h.seq)}
    if !v2::commit(&self.dir.as_os_str().as_bytes().to_vec(),&name(h.seq).into_bytes(),&b,&h.raw){return bad("engagement interrompu; rouvrir")}
    self.head=Some(h.clone());self.queue.push_back(h.clone());Ok(h)
 }
 fn expire(&mut self,t:u64)->R<usize>{
    let _catalog=Self::catalog(&self.dir,false)?;
    if self.head.as_ref().is_some_and(|h|t<h.time){return bad("horloge reculée : purge suspendue")}
    let mut n=0;
    while let Some(h)=self.queue.front(){
      if !core::eligible(t,h.time){break}
      if !v2::purge(&self.dir.as_os_str().as_bytes().to_vec(),&name(h.seq).into_bytes(),&h.raw,t,h.time){return bad("purge interrompue")}
      self.anchor=Some(h.clone());self.queue.pop_front();n+=1;
    }Ok(n)
 }
 pub(crate) fn load(&self,h:&Header)->R<Vec<Row>>{let b=bounded(&self.dir.join(name(h.seq)),LIMIT)?;let(p,r)=decode(&b,&self.pk,self.map)?;if p.raw!=h.raw{return bad("référence changée")}Ok(r)}
 fn make(&mut self,signer:&Signer,session:[u8;16],flags:u8,rows:&[Row])->R<Vec<u8>>{
    if self.receiver{return bad("un récepteur ne signe pas")}
    let p=self.head.as_ref().ok_or("tête absente")?;
    let t=now()?;if t<p.time{return bad("horloge reculée")}
    let next=p.seq.checked_add(1).ok_or("séquence épuisée")?;
    let body=encode(rows)?;
    // pending is the acquisition WAL. It includes immutable aggregates,
    // the predecessor and the original session/time, before any signature.
    let mut wal=b"EVW2".to_vec();wal.extend(db(p.digest()));wal.extend(session);wal.push(flags);wal.extend(t.to_be_bytes());wal.extend(body);
    if self.dir.join("pending").exists(){return bad("WAL non récupéré")}
    let checksum=db(core::hash(&wal));wal.extend(checksum);
    atomic(&self.dir.join("pending"),&wal)?;failpoint("wal",next);
    self.finish_pending(signer)
 }
 fn finish_pending(&mut self,signer:&Signer)->R<Vec<u8>>{
    let p=self.head.as_ref().ok_or("tête absente")?;
    let mut wal=bounded(&self.dir.join("pending"),MAX*ROW+93)?;
    if wal.len()<93||&wal[..4]!=b"EVW2"{return bad("WAL corrompu")}
    let checksum=wal.split_off(wal.len()-32);let digest=core::hash(&wal);
    if db(digest).as_slice()!=checksum{return bad("WAL corrompu : checksum")}
    let decision=v2::recovery(p.seq,p.digest(),crypto::from_bytes(&db(p.wal)),crypto::from_bytes(&wal[4..36]),digest);
    if matches!(decision,v2::Recovery::AlreadyCommitted){
        let b=bounded(&self.dir.join(name(p.seq)),LIMIT)?;let(h,_)=decode(&b,&self.pk,self.map)?;
        if h.raw!=p.raw{return bad("WAL engagé différent de la tête")}
        fs::remove_file(self.dir.join("pending"))?;sync(&self.dir)?;
        return Ok(b)
    }
    if !matches!(decision,v2::Recovery::Apply){return bad("WAL ne correspond pas à la tête")}
    let session=wal[36..52].try_into()?;let flags=wal[52];let t=u64at(&wal,53);
    if t<p.time||flags==GEN||flags>ABORT{return bad("WAL métadonnées invalides")}
    let body=wal[61..].to_vec();let rows=decode_rows(&body)?;
    let delta=v2::totals(&rows).ok_or("compteurs du lot débordés")?;
    let after=v2::add_counts(&p.after,&delta).ok_or("compteurs cumulés débordés")?;
    let h=Header::make(signer,self.map,p.stream,p.seq.checked_add(1).ok_or("séquence épuisée")?,t,session,p.digest(),flags,&body,digest,&p.after,&after)?;
    if !v2::wal_binding(&wal,&h.raw[..HEADER].to_vec(),&body){return bad("lien WAL/en-tête invalide")}
    let mut b=h.raw.clone();b.extend(body);self.append(b.clone())?;
    failpoint("clear",h.seq);
    fs::remove_file(self.dir.join("pending"))?;sync(&self.dir)?;
    self.expire(now()?)?;Ok(b)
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
pub(crate) fn get(r:&mut dyn Read)->R<Option<(usize,Key)>>{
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
pub(crate) fn input(p:&str)->R<Box<dyn Read>>{if p=="-"{Ok(Box::new(BufReader::new(io::stdin())))}else{Ok(Box::new(BufReader::new(File::open(p)?)))}}
struct Sender{sock:UdpSocket,dst:String}
impl Sender{
 fn new(dst:&str)->R<Self>{let sock=UdpSocket::bind("0.0.0.0:0")?;sock.set_broadcast(true)?;Ok(Self{sock,dst:dst.into()})}
 fn send(&self,b:&[u8])->R<()>{for _ in 0..2{self.send_copy(b)?;}Ok(())}
 fn send_copy(&self,b:&[u8])->R<()>{
   let id=db(core::hash(&b.to_vec()));let n=b.len().div_ceil(FRAG);
   for (i,c) in b.chunks(FRAG).enumerate(){
      let mut p=b"EVF2".to_vec();p.extend(id);p.extend((b.len()as u32).to_be_bytes());p.extend((i as u16).to_be_bytes());p.extend((n as u16).to_be_bytes());p.extend(c);
      if self.sock.send_to(&p,&self.dst)?!=p.len(){return bad("UDP tronqué")}
      // pacing limits local bursts, no ACK/retransmission on diode.
      // Pace the redundant copies to avoid bursts overflowing receiver buffers.
      thread::sleep(Duration::from_micros(100));
   }Ok(())
 }
}
fn publish_block(s:&mut Store,sk:&Signer,sid:[u8;16],flags:u8,rows:&[Row],sender:&Option<Sender>)->R<()>{
 let b=s.make(sk,sid,flags,rows)?;if let Some(net)=sender{if let Err(e)=net.send(&b){eprintln!("DIFFUSION INCOMPLÈTE: {e}; journal local engagé")}}Ok(())
}
fn ingest(d:&Path,sk:Signer,map:Digest,p:&str,dst:Option<&str>)->R<()>{
 let mut s=Store::open(d,sk.public.clone(),map)?;if s.receiver{return bad("rôle B")}
 let sender=dst.map(Sender::new).transpose()?;
 if s.dir.join("pending").exists(){let b=s.finish_pending(&sk)?;if let Some(net)=&sender{if let Err(e)=net.send(&b){eprintln!("DIFFUSION WAL INCOMPLÈTE: {e}")}}eprintln!("WAL repris avant nouvelle session");}
 s.expire(now()?)?;let sid=rand()?;
 publish_block(&mut s,&sk,sid,START,&[],&sender)?;
 enum Msg{Data(usize,Key),End,Err(String)}
 let (tx,rx)=mpsc::sync_channel(256);let p=p.to_owned();
 thread::spawn(move||{let res=(||->R<()>{let mut r=input(&p)?;while let Some((d,k))=get(r.as_mut())?{if tx.send(Msg::Data(d,k)).is_err(){return Ok(())}}let _=tx.send(Msg::End);Ok(())})();if let Err(e)=res{let _=tx.send(Msg::Err(e.to_string()));}});
 let mut rows=Vec::with_capacity(MAX);let mut deadline=Instant::now()+Duration::from_secs(1);let mut total=0u64;let mut done=false;
 while !done{
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())){
     Ok(Msg::Data(d,k))=>{rows.push(core::occurrence(k,d));total=total.checked_add(1).ok_or("compteur épuisé")?},
     Ok(Msg::End)=>done=true,Ok(Msg::Err(e))=>{if !rows.is_empty(){let r=v2::aggregate_checked(std::mem::take(&mut rows)).ok_or("agrégation invalide")?;publish_block(&mut s,&sk,sid,0,&r,&sender)?;}publish_block(&mut s,&sk,sid,ABORT,&[],&sender)?;return Err(e.into())},Err(RecvTimeoutError::Disconnected)=>{if !rows.is_empty(){let r=v2::aggregate_checked(std::mem::take(&mut rows)).ok_or("agrégation invalide")?;publish_block(&mut s,&sk,sid,0,&r,&sender)?;}publish_block(&mut s,&sk,sid,ABORT,&[],&sender)?;return bad("source interrompue")},Err(RecvTimeoutError::Timeout)=>{}
    }
    if done||rows.len()==MAX||Instant::now()>=deadline{
       if !rows.is_empty(){let r=v2::aggregate_checked(std::mem::take(&mut rows)).ok_or("agrégation invalide")?;publish_block(&mut s,&sk,sid,0,&r,&sender)?}
       else if !done{publish_block(&mut s,&sk,sid,HEARTBEAT,&[],&sender)?;}
       deadline=Instant::now()+Duration::from_secs(1);
    }
 }
 publish_block(&mut s,&sk,sid,END,&[],&sender)?;
 println!("ENGAGÉ: {total} occurrences, session {}, tête {}",hex(&sid),s.head.unwrap().seq);Ok(())
}
struct Parts{size:usize,n:usize,data:Vec<Option<Vec<u8>>>,at:Instant}
fn drain_ready(s:&mut Store,ready:&mut BTreeMap<u64,(Instant,Vec<u8>)>,force:bool)->R<()>{
 loop{
   if let Some(h)=&s.head{ready.retain(|n,_|*n>h.seq)}
   let Some((&n,(at,_)))=ready.first_key_value()else{break};
   let contiguous=s.head.as_ref().is_some_and(|h|h.seq.checked_add(1)==Some(n));
   if !force&&!contiguous&&ready.len()<16&&at.elapsed()<Duration::from_millis(750){break}
   let (_,b)=ready.remove(&n).unwrap();let h=s.append(b)?;s.expire(h.time)?;println!("REÇU: bloc {}",h.seq);
 }Ok(())
}
fn receive(d:&Path,pk:Vec<u8>,map:Digest,addr:&str,seconds:u64)->R<()>{
 let mut s=Store::open(d,pk,map)?;if !s.receiver{return bad("rôle A")}
 let sock=UdpSocket::bind(addr)?;sock.set_read_timeout(Some(Duration::from_millis(50)))?;
 let start=Instant::now();let mut parts:BTreeMap<[u8;32],Parts>=BTreeMap::new();let mut ready=BTreeMap::new();let mut buf=[0;1200];
 while seconds==0||start.elapsed()<Duration::from_secs(seconds){
    drain_ready(&mut s,&mut ready,false)?;
    let n=match sock.recv(&mut buf){Ok(n)=>n,Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut)=>continue,Err(e)=>return Err(e.into())};
    if n<44||&buf[..4]!=b"EVF2"{continue}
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
      if h.seq==0||s.head.as_ref().is_some_and(|p|p.seq>=h.seq||p.stream!=h.stream){continue}
      if let Some((_,old))=ready.get(&h.seq){if old[..HEADER]!=b[..HEADER]||old[SIGNED..]!=b[SIGNED..]{return bad("deux blocs signés divergents au même numéro")}continue}
      if ready.len()>=16{drain_ready(&mut s,&mut ready,false)?;}
      ready.insert(h.seq,(Instant::now(),b));
    }
 }
 drain_ready(&mut s,&mut ready,true)
}
fn export(s:&Store,first:u64,last:u64,out:&Path)->R<()>{
 let mut prev=None;let mut seq=first;
 for h in &s.queue{if h.seq!=seq||prev.is_some_and(|p|!contiguous(p,h)){return bad("périmètre incomplet")}prev=Some(h);seq=h.seq.saturating_add(1);}
 if prev.is_none_or(|h|h.seq!=last){return bad("périmètre absent")}
 let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(out)?;
 f.write_all(b"EVX2")?;
 for h in &s.queue{
    let b=bounded(&s.dir.join(name(h.seq)),LIMIT)?;let(v,_)=decode(&b,&s.pk,s.map)?;if v.raw!=h.raw{return bad("bloc changé")}
    f.write_all(&(b.len()as u32).to_be_bytes())?;f.write_all(&b)?;
 }
 f.sync_all()?;sync(parent(out))
}
fn import(s:&mut Store,p:&Path)->R<()>{
 if !s.receiver{return bad("import réservé à B")}
 let mut f=BufReader::new(File::open(p)?);let mut magic=[0;4];f.read_exact(&mut magic)?;if &magic!=b"EVX2"{return bad("archive invalide")}
 let mut count=0u64;
 loop{
    let mut n=[0;4];if f.read(&mut n[..1])?==0{break}f.read_exact(&mut n[1..])?;
    let len=u32::from_be_bytes(n)as usize;if !(SIGNED..=LIMIT).contains(&len){return bad("bloc archive invalide")}
    let mut b=vec![0;len];f.read_exact(&mut b)?;let h=s.append(b)?;s.expire(h.time)?;count+=1;
 }if count==0{return bad("archive vide")}Ok(())
}
fn options(mode:&str,dest:&str)->R<(bool,Option<usize>)>{
 let full=match mode{"partial"=>false,"full"=>true,_=>return bad("mode partial|full")};
 let dest=if dest=="all"{None}else{let d:usize=dest.parse()?;if !(1..=8).contains(&d){return bad("destinataire 1..8 ou all")}Some(d-1)};
 Ok((full,dest))
}
fn show(s:&Store){
 println!("ANCRE={} TÊTE={} BLOCS={}",s.anchor.as_ref().map_or(0,|h|h.seq),s.head.as_ref().map_or(0,|h|h.seq),s.queue.len());
 for h in &s.queue{println!("{} {} session={} marque={} lignes={} cumul={:?} source=UNKNOWN",h.seq,h.time,hex(&h.session),h.flags,h.n,h.after);}
}
pub fn run()->R<()>{
 use crate::evd2_query as query;
 let args:Vec<String>=std::env::args().skip(1).collect();let a:Vec<&str>=args.iter().map(String::as_str).collect();
 match a.as_slice(){
   ["keygen-dev",sk,pk]=>{let k=rand::<32>()?;let p=crypto::public(&k).ok_or("Ed25519 indisponible")?;new(Path::new(sk),&k)?;new(Path::new(pk),&p)},
   ["encode",rest @ ..]=>emit(rest),
   ["init-a",dir,signer,pk,map]=>Store::init(Path::new(dir),Some(&Signer::open(signer,keyfile(pk)?)?),recipients(map)?),
   ["init-b",dir]=>Store::init(Path::new(dir),None,crypto::from_bytes(&ZERO)),
   ["ingest",dir,signer,pk,map,p]=>ingest(Path::new(dir),Signer::open(signer,keyfile(pk)?)?,recipients(map)?,p,None),
   ["ingest",dir,signer,pk,map,p,dst]=>ingest(Path::new(dir),Signer::open(signer,keyfile(pk)?)?,recipients(map)?,p,Some(dst)),
   ["receive",dir,pk,map,addr,seconds]=>receive(Path::new(dir),keyfile(pk)?,recipients(map)?,addr,seconds.parse()?),
   ["purge",dir,pk,map]=>{let mut s=Store::open(Path::new(dir),keyfile(pk)?,recipients(map)?)?;if s.dir.join("pending").exists(){return bad("reprendre WAL avec ingest avant purge")}let t=if s.receiver{s.head.as_ref().map_or(0,|h|h.time)}else{now()?};println!("PURGÉS: {}",s.expire(t)?);Ok(())},
   ["status",dir,pk,map]=>{let mut s=Store::open(Path::new(dir),keyfile(pk)?,recipients(map)?)?;if !s.receiver&&!s.dir.join("pending").exists(){s.expire(now()?)?;}show(&s);Ok(())},
   ["status-live",dir,pk,map]=>{let s=Store::view(Path::new(dir),keyfile(pk)?,recipients(map)?,1,u64::MAX)?;show(&s);Ok(())},
   ["export",dir,pk,map,first,last,out]=>{let first=first.parse()?;let last=last.parse()?;let s=Store::view(Path::new(dir),keyfile(pk)?,recipients(map)?,first,last)?;export(&s,first,last,Path::new(out))},
   ["import",dir,pk,map,p]=>{let mut s=Store::open(Path::new(dir),keyfile(pk)?,recipients(map)?)?;import(&mut s,Path::new(p))},
   ["verify",dir,pk,map,first,last,p,temp,mode,dest]=>{
      let (full,dest)=options(mode,dest)?;let first=first.parse()?;let last=last.parse()?;
      let s=Store::view(Path::new(dir),keyfile(pk)?,recipients(map)?,first,last)?;
      let mut rd=input(p)?;
      if query::verify(&s,first,last,rd.as_mut(),Path::new(temp),full,dest)?{Ok(())}else{bad("écart au journal ou périmètre incomplet")}
   },
   ["verify-pcap",dir,pk,map,first,last,pcap,extractor,temp,mode,dest]=>{
      let (full,dest)=options(mode,dest)?;let first=first.parse()?;let last=last.parse()?;
      let s=Store::view(Path::new(dir),keyfile(pk)?,recipients(map)?,first,last)?;
      let exe=fs::canonicalize(extractor)?;let pc=fs::canonicalize(pcap)?;
      let mut child=std::process::Command::new(exe).arg(pc).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).spawn()?;
      if query::verify_extractor(&s,first,last,&mut child,Path::new(temp),full,dest)?{Ok(())}else{bad("écart au journal ou périmètre incomplet")}
   },
   ["prove",dir,pk,map,block,p,out]=>{let block=block.parse()?;let s=Store::view(Path::new(dir),keyfile(pk)?,recipients(map)?,block,block)?;let mut rd=input(p)?;query::prove(&s,block,rd.as_mut(),Path::new(out))},
   ["verify-proof",pk,map,proof,p]=>{let mut rd=input(p)?;query::verify_proof(&keyfile(pk)?,recipients(map)?,Path::new(proof),rd.as_mut())},
   _=>bad("EVD2: keygen-dev SK PK | encode DEST DATE X Y Z LABEL [ID FILE]... | init-a DIR SIGNER PK DESTS | init-b DIR | ingest DIR SIGNER PK DESTS INPUT [UDP_DEST] | receive DIR PK DESTS BIND SECONDS | purge DIR PK DESTS | status/status-live DIR PK DESTS | export DIR PK DESTS FIRST LAST OUT | import DIR PK DESTS ARCHIVE | verify DIR PK DESTS FIRST LAST TÉMOIN TEMP partial|full all|DEST | verify-pcap DIR PK DESTS FIRST LAST PCAP EXTRACTOR TEMP partial|full all|DEST | prove DIR PK DESTS BLOC TÉMOIN OUT | verify-proof PK DESTS PREUVE TÉMOIN")
 }
}
