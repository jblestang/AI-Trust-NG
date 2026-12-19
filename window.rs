// Adaptateur RFL2-WINDOW : stockage segmenté et diffusion sur diode UDP.
// Le code d'orchestration et les contrats sont dans window_core.rs.
use super::*;
use crate::window_core::{self,Group,SegmentMeta};
use std::collections::VecDeque;
use std::io::BufReader;
use std::sync::mpsc::{self,RecvTimeoutError};
use std::thread;

const RETENTION:u64=86400;
const GROUP_MAX:usize=1000;
const GROUP_LIMIT:usize=GROUP_MAX*MAX_FRAME+192;
fn now()->R<u64>{
    // Test de l'expiration sans attendre 24h; environnement de confiance.
    if let Some(t)=std::env::var_os("RFL_TEST_NOW") {
        return Ok(t.to_str().ok_or("horloge de test invalide")?.parse()?);
    }
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn cp_frame(cp:&Checkpoint)->Vec<u8>{
    let mut b=92u32.to_be_bytes().to_vec();b.extend_from_slice(&encode_cp(cp));b
}
fn fg(b:&Vec<u8>,k:&Vec<u8>)->R<Checkpoint>{
    if b.len()!=96 || wire_codec::length(b,0)!=Some(92){return bad("checkpoint encadré non conforme");}
    decode_cp(&b[4..],k)
}
fn dirpath(dir:&[u8])->&Path{Path::new(std::ffi::OsStr::from_bytes(dir))}
fn name(end:u64,t:u64)->String{format!("seg-{end:020}-{t:020}.rfs")}
fn segpath(dir:&Path,m:SegmentMeta)->PathBuf{dir.join(name(m.end.n,m.committed_at))}
fn read_bounded(p:&Path,n:usize)->R<Vec<u8>>{
    let mut b=Vec::new();File::open(p)?.take((n+1) as u64).read_to_end(&mut b)?;
    if b.len()>n{return bad("fichier trop long");}Ok(b)
}
pub(crate) fn persist_group(dir:&[u8],start:&Checkpoint,g:&Group,time:u64)->R<()>{
    let dir=dirpath(dir);
    let p=dir.join(name(g.end.state.n,time));
    if p.exists(){return bad("segment déjà présent");}
    let mut chunk=cp_frame(start);
    for r in &g.records{chunk.extend_from_slice(&encode_record(r));}
    chunk.extend_from_slice(&cp_frame(&g.end));
    atomic(&p,&chunk)?;
    if std::env::var_os("RFL_TEST_CRASH_AFTER_SEGMENT").is_some(){std::process::abort();}
    Ok(())
}
pub(crate) fn publish_head(dir:&[u8],cp:&Checkpoint,time:u64)->R<()>{
    let mut b=time.to_be_bytes().to_vec();b.extend_from_slice(&encode_cp(cp));
    atomic(&dirpath(dir).join("head"),&b)?;
    if std::env::var_os("RFL_TEST_CRASH_AFTER_HEAD").is_some(){std::process::abort();}
    Ok(())
}
pub(crate) fn persist_anchor(dir:&[u8],cp:&Checkpoint)->R<()>{
    atomic(&dirpath(dir).join("anchor"),&encode_cp(cp))?;
    if std::env::var_os("RFL_TEST_CRASH_AFTER_ANCHOR").is_some(){std::process::abort();}
    Ok(())
}
pub(crate) fn erase_group(dir:&[u8],m:SegmentMeta)->R<()>{
    let dir=dirpath(dir);fs::remove_file(segpath(dir,m))?;sync_dir(dir)
}
fn read_head(dir:&Path,k:&Vec<u8>)->R<(Checkpoint,u64)>{
    let b=read_bounded(&dir.join("head"),100)?;
    if b.len()!=100{return bad("head non conforme");}
    Ok((decode_cp(&b[8..],k)?,u64::from_be_bytes(b[..8].try_into()?)))
}
fn read_group(path:&Path,k:&Vec<u8>)->R<(Checkpoint,Vec<Record>,Checkpoint)>{
    let b=read_bounded(path,GROUP_LIMIT)?;
    let mut frames=wire_codec::split(&b).ok_or("segment mal cadré")?;
    if frames.len()<3 || frames.len()>GROUP_MAX+2{return bad("taille segment incorrecte");}
    let end=fg(&frames.pop().unwrap().bytes,k)?;
    let start=fg(&frames.remove(0).bytes,k)?;
    let mut rs=Vec::with_capacity(frames.len());
    for x in frames {rs.push(decode_record(&x.bytes)?);}
    if !window_core::verify_window(k,&start,&rs,&end){return bad("segment engagé corrompu");}
    Ok((start,rs,end))
}
fn durable_new(p:&Path,b:&[u8])->R<()>{
    let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(p)?;
    f.write_all(b)?;f.sync_all()?;sync_dir(parent(p))
}
struct Store {
    dir:PathBuf,_lock:File,head:Checkpoint,anchor:Checkpoint,head_time:u64,
    queue:VecDeque<SegmentMeta>,
}
impl Store {
    fn init(dir:&Path,k:&Vec<u8>)->R<()>{
        fs::DirBuilder::new().mode(0o700).create(dir)?;sync_dir(parent(dir))?;
        let f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(dir.join("lock"))?;
        f.lock()?;f.sync_all()?;sync_dir(dir)?;
        let cp=make_checkpoint(k,genesis(u128::from_be_bytes(random::<16>()?)));
        let db=dir.as_os_str().as_bytes();
        publish_head(db,&cp,now()?)?;persist_anchor(db,&cp)?;Ok(())
    }
    fn recover(dir:&Path,k:&Vec<u8>)->R<Self>{
        let lock=OpenOptions::new().read(true).write(true).open(dir.join("lock"))?;lock.lock()?;
        let (head,head_time)=read_head(dir,k)?;
        let anchor=load_cp(&dir.join("anchor"),k)?;
        if head.state.stream!=anchor.state.stream || anchor.state.n>head.state.n{return bad("ancres incohérentes");}
        let mut files=Vec::new();let mut obsolete=Vec::new();
        for entry in fs::read_dir(dir)?{
            let entry=entry?;let p=entry.path();let fname=entry.file_name();
            let fname=fname.to_str().ok_or("nom de fichier invalide")?;
            if ["lock","head","anchor"].contains(&fname){continue;}
            if fname.ends_with(".tmp-rfl"){obsolete.push(p);continue;}
            let base=fname.strip_prefix("seg-").and_then(|x|x.strip_suffix(".rfs")).ok_or("fichier inconnu du journal")?;
            let (n,t)=base.split_once('-').ok_or("nom de segment invalide")?;
            let n:u64=n.parse()?;let t:u64=t.parse()?;
            if fname!=name(n,t){return bad("nom non canonique de segment");}
            if n<=anchor.state.n || n>head.state.n {obsolete.push(p);continue;}
            files.push((n,t,p));
        }
        files.sort_by_key(|x|x.0);
        let mut previous=anchor.state;let mut prev_time=None;
        let mut queue=VecDeque::new();
        // Contrôler intégralement les segments encore engagés avant nettoyage.
        for (n,t,p) in files {
            let (start,_,end)=read_group(&p,k)?;
            if !finish(previous,start.state) || end.state.n!=n || end.state.n>head.state.n
                || t>head_time || prev_time.is_some_and(|q|q>t){return bad("segment manquant, divergent ou ordre temporel incorrect");}
            queue.push_back(SegmentMeta{start:start.state,end:end.state,committed_at:t});
            previous=end.state;prev_time=Some(t);
        }
        if !finish(previous,head.state) || prev_time.is_some_and(|q|q!=head_time){return bad("préfixe engagé incomplet");}
        for p in obsolete{fs::remove_file(p)?;}sync_dir(dir)?;
        Ok(Self{dir:dir.to_owned(),_lock:lock,head,anchor,head_time,queue})
    }
    fn expire(&mut self,k:&Vec<u8>,t:u64)->R<()>{
        if t<self.head_time{return bad("horloge A reculée : purge suspendue");}
        let dir=self.dir.as_os_str().as_bytes().to_vec();
        while let Some(m)=self.queue.front().copied(){
            if t<m.committed_at || t-m.committed_at<RETENTION{break;}
            if !window_core::purge(k,self.anchor.state,self.head.state,m,t,&dir) {
                return bad("purge interrompue ; rouvrir le journal");
            }
            self.anchor=make_checkpoint(k,m.end);self.queue.pop_front();
        }
        Ok(())
    }
    fn append(&mut self,k:&Vec<u8>,inputs:&Vec<Vec<u8>>,t:u64)->R<Group>{
        if t<self.head_time{return bad("horloge A reculée : engagement suspendu");}
        let dir=self.dir.as_os_str().as_bytes().to_vec();
        let g=window_core::commit_group(k,&self.head,inputs,&dir,t).ok_or("échec engagement de groupe ; rouvrir journal")?;
        self.queue.push_back(SegmentMeta{start:self.head.state,end:g.end.state,committed_at:t});
        self.head=make_checkpoint(k,g.end.state);self.head_time=t;
        Ok(g)
    }
}
fn encode_input(s:&[&str])->R<()>{
    if s.len()<2 || (s.len()-2)%2!=0 || s.len()>254{return bad("TYPE DATEFILE [ID FILE]...");}
    let mut tokens=vec![id(s[0])?,field_file(s[1])?];
    for pair in s[2..].chunks_exact(2){tokens.push(id(pair[0])?);tokens.push(field_file(pair[1])?);}
    let b=pdu_codec::serialize(&tokens).ok_or("PDU non conforme")?;
    if b.len()>1100{return bad("PDU trop grande");}
    let mut out=io::stdout().lock();out.write_all(&(b.len() as u32).to_be_bytes())?;out.write_all(&b)?;out.flush()?;Ok(())
}
fn input_read(r:&mut dyn Read)->R<Option<Vec<u8>>>{
    let mut prefix=[0;4];if r.read(&mut prefix[..1])?==0{return Ok(None);}
    r.read_exact(&mut prefix[1..])?;
    let n=u32::from_be_bytes(prefix) as usize;
    if n==0 || n>1100{return bad("taille PDU canonique invalide");}
    let mut b=vec![0;n];r.read_exact(&mut b)?;Ok(Some(b))
}
struct Sender{sock:UdpSocket,dst:String}
impl Sender {
    fn open(dst:&str)->R<Self>{
        let sock=UdpSocket::bind("0.0.0.0:0")?;sock.set_broadcast(true)?;
        Ok(Self{sock,dst:dst.to_owned()})
    }
    fn send(&self,b:&[u8])->R<()>{
        if self.sock.send_to(b,&self.dst)?!=b.len(){return bad("datagramme incomplet");}
        Ok(())
    }
    fn cp(&self,c:&Checkpoint)->R<()>{self.send(&cp_frame(c))}
    fn group(&self,g:&Group)->R<()>{
        let mut batch=Vec::new();
        for r in &g.records {
            let b=encode_record(r);
            if batch.len()+b.len()>1200 && !batch.is_empty(){self.send(&batch)?;batch.clear();thread::sleep(Duration::from_micros(150));}
            batch.extend_from_slice(&b);
        }
        if !batch.is_empty(){self.send(&batch)?;}
        self.cp(&g.end)
    }
}
fn ingest(dir:&Path,k:&Vec<u8>,input:&str,dst:Option<&str>)->R<()>{
    let mut store=Store::recover(dir,k)?;
    store.expire(k,now()?)?;
    let sender=dst.map(Sender::open).transpose()?;
    if let Some(s)=&sender{s.cp(&store.head)?;}
    enum Input {Data(Vec<u8>),End,Failure(String)}
    let (tx,rx)=mpsc::sync_channel::<Input>(4000);let path=input.to_owned();
    thread::spawn(move||{
        let res=(||->R<()>{
            let mut reader:Box<dyn Read>=if path=="-" {Box::new(BufReader::new(io::stdin()))}
                else {Box::new(BufReader::new(File::open(&path)?))};
            while let Some(b)=input_read(reader.as_mut())?{
                if tx.send(Input::Data(b)).is_err(){return Ok(());}
            }
            let _=tx.send(Input::End);Ok(())
        })();
        if let Err(e)=res{let _=tx.send(Input::Failure(e.to_string()));}
    });
    let mut batch=Vec::with_capacity(GROUP_MAX);
    let mut deadline=Instant::now()+Duration::from_secs(1);
    let mut committed=0u64;let mut done=false;
    while !done {
        let delay=deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(delay) {
            Ok(Input::Data(b))=>batch.push(b),
            Ok(Input::End)=>done=true,
            Ok(Input::Failure(e))=>return Err(e.into()),
            Err(RecvTimeoutError::Disconnected)=>return bad("acquisition interrompue"),
            Err(RecvTimeoutError::Timeout)=>{},
        }
        if done || batch.len()==GROUP_MAX || Instant::now()>=deadline {
            let t=now()?;store.expire(k,t)?;
            if !batch.is_empty(){
                let g=store.append(k,&batch,t)?;committed+=g.records.len() as u64;
                // Publication réseau strictement après engagement durable.
                if let Some(s)=&sender{s.group(&g)?;}
                batch.clear();
            }else if let Some(s)=&sender{s.cp(&store.head)?;}
            deadline=Instant::now()+Duration::from_secs(1);
        }
    }
    println!("ENGAGÉ: {committed} PDU ; état final {}",store.head.state.n);
    Ok(())
}
fn snapshot(dir:&Path,k:&Vec<u8>,out:&Path,first:&Path,last:&Path)->R<()>{
    let mut s=Store::recover(dir,k)?;s.expire(k,now()?)?;
    // Références de confiance indépendantes, atomiquement sélectionnées sous lock.
    durable_new(first,&encode_cp(&s.anchor))?;durable_new(last,&encode_cp(&s.head))?;
    let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(out)?;
    pcap_header(&mut f)?;pcap_packet(&mut f,&cp_frame(&s.anchor))?;
    for m in &s.queue {
        let (_,rs,end)=read_group(&segpath(dir,*m),k)?;
        for r in &rs{pcap_packet(&mut f,&encode_record(r))?;}
        pcap_packet(&mut f,&cp_frame(&end))?;
    }
    f.sync_all()?;sync_dir(parent(out))
}
struct Observer<'a> {
    k:&'a Vec<u8>,
    start:Option<State>, anchor:Option<Checkpoint>, pending:Vec<Record>, current:Option<State>,
    expected_start:Option<State>, prior:Option<State>,
    skipped:u64, verified:u64, groups:u64,
}
impl<'a> Observer<'a>{
    fn new(k:&'a Vec<u8>,expected_start:Option<State>,prior:Option<State>)->Self{
        Self{k,start:None,anchor:None,pending:Vec::new(),current:None,expected_start,prior,skipped:0,verified:0,groups:0}
    }
    // Returns a checkpoint to persist only after capture sync.
    fn consume(&mut self,b:&Vec<u8>)->R<Option<Checkpoint>>{
        let frames=wire_codec::split(b).ok_or("datagramme/framing incorrect")?;
        if frames.is_empty(){return bad("datagramme vide");}
        let mut latest=None;
        for f in frames {
            let bytes=f.bytes;
            if &bytes[4..8]==b"RFC2"{
                let cp=fg(&bytes,self.k)?;
                if let Some(anchor)=&self.anchor {
                    if !window_core::verify_window(self.k,anchor,&self.pending,&cp){return bad("DISCONTINUITÉ : PDU perdue, modifiée, ajoutée, réordonnée ou checkpoint contradictoire");}
                    if !self.pending.is_empty(){self.groups+=1;self.verified+=self.pending.len() as u64;}
                    self.pending.clear();self.current=Some(cp.state);
                    latest=Some(make_checkpoint(self.k,cp.state));self.anchor=Some(cp);
                }else{
                    if self.expected_start.is_some_and(|s|!finish(s,cp.state)) {return bad("checkpoint de début différent de la référence");}
                    // A first observer can authenticate the anchor but cannot prove freshness.
                    match window_core::classify_start(self.k,self.prior,&cp){
                        window_core::JoinDecision::FirstObservation|window_core::JoinDecision::Continuity=>{},
                        window_core::JoinDecision::Replay=>return bad("REJEU : checkpoint antérieur au dernier état durable B"),
                        window_core::JoinDecision::Gap=>return bad("DISCONTINUITÉ : arrivée après dernier checkpoint B; resynchronisation explicite requise"),
                        window_core::JoinDecision::Invalid=>return bad("checkpoint invalide"),
                    }
                    self.start=Some(cp.state);self.current=Some(cp.state);self.anchor=Some(cp);
                    // Ne pas avancer B sur un simple point de départ nouveau.
                }
            }else {
                let r=decode_record(&bytes)?;
                if self.anchor.is_none(){
                    if self.expected_start.is_some(){return bad("PDU avant l'ancre attendue");}
                    self.skipped+=1;continue;
                }
                if self.pending.len()>=GROUP_MAX{return bad("checkpoint périodique manquant");}
                self.current=Some(advance(self.k,self.current.ok_or("état absent")?,&r).ok_or("DISCONTINUITÉ / HMAC incorrect")?);
                self.pending.push(r);
            }
        }
        Ok(latest)
    }
    fn conclude(&self,expected_end:Option<State>)->R<()>{
        let start=self.start.ok_or("aucun checkpoint : non vérifiable")?;
        let end=self.anchor.as_ref().unwrap().state;
        if !self.pending.is_empty(){return bad("INCOMPLET : dernier groupe sans checkpoint final");}
        if expected_end.is_some_and(|s|!finish(s,end)){return bad("INCOMPLET : checkpoint final attendu absent");}
        if expected_end.is_some() && self.expected_start.is_some(){
            println!("COMPLET SUR INTERVALLE DE RÉFÉRENCE : {} PDU, séquences {}..{}",self.verified,start.n,end.n);
        }else{
            println!("AUTHENTIFIÉ SUR INTERVALLE OBSERVÉ SEULEMENT : {} PDU, ancre {} -> {}, {} PDU avant ancre non vérifiées ; FRAÎCHEUR INCONNUE ; extrémités non certifiées",self.verified,start.n,end.n,self.skipped);
        }
        Ok(())
    }
}
fn receive(k:&Vec<u8>,state:&Path,bind:&str,out:&Path,secs:u64,group:Option<&str>)->R<()>{
    if secs==0 || secs>86400{return bad("fenêtre de réception 1..86400 secondes");}
    let lockpath=state.with_extension("b-lock");
    if lockpath==state{return bad("chemin réservé");}
    let lock=OpenOptions::new().create(true).read(true).write(true).mode(0o600).open(lockpath)?;lock.lock()?;
    let prior=if state.exists(){Some(load_cp(state,k)?.state)}else{None};
    let sock=UdpSocket::bind(bind)?;
    if let Some(g)=group {
        sock.join_multicast_v4(&g.parse()?,&std::net::Ipv4Addr::UNSPECIFIED)?;
    }
    let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(out)?;
    pcap_header(&mut f)?;f.sync_all()?;sync_dir(parent(out))?;
    let mut obs=Observer::new(k,None,prior);
    let until=Instant::now()+Duration::from_secs(secs);let mut b=[0u8;65536];
    loop{
        let left=until.saturating_duration_since(Instant::now());if left.is_zero(){break;}
        sock.set_read_timeout(Some(left))?;
        match sock.recv_from(&mut b){
            Ok((n,_))=>{
                pcap_packet(&mut f,&b[..n])?;
                if let Some(cp)=obs.consume(&b[..n].to_vec())?{
                    f.sync_all()?;atomic(state,&encode_cp(&cp))?;
                }
            },
            Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut)=>break,
            Err(e)=>return Err(e.into()),
        }
    }
    f.sync_all()?;obs.conclude(None)
}
fn verify_capture(k:&Vec<u8>,p:&Path,port:Option<u16>,bounds:Option<(&Path,&Path)>)->R<()>{
    let (start,end)=if let Some((a,b))=bounds{(Some(load_cp(a,k)?.state),Some(load_cp(b,k)?.state))}else{(None,None)};
    let mut obs=Observer::new(k,start,None);
    let mut p=PcapReader::open(File::open(p)?)?;
    if (p.link==LINK_USER0)!=port.is_none(){return bad("mode PCAP/port incohérent");}
    while let Some(b)=p.next_packet()? {
        if let Some(port)=port{obs.consume(&udp_payload(&b,port)?.to_vec())?;}
        else{obs.consume(&b)?;}
    }
    obs.conclude(end)
}
pub(super) fn run(s:&[&str])->R<()>{
    match s {
        ["window-init",d,k]=>Store::init(Path::new(d),&key(k)?),
        ["window-encode",rest @ ..]=>encode_input(rest),
        ["window-ingest",d,k,input]=>ingest(Path::new(d),&key(k)?,input,None),
        ["window-ingest",d,k,input,"udp",dest]=>ingest(Path::new(d),&key(k)?,input,Some(dest)),
        ["window-purge",d,k]=>{let k=key(k)?;Store::recover(Path::new(d),&k)?.expire(&k,now()?)},
        ["window-status",d,k]=>{let k=key(k)?;let mut st=Store::recover(Path::new(d),&k)?;st.expire(&k,now()?)?;
            println!("ancre={} head={} retenues={} segments={} head_time={}",st.anchor.state.n,st.head.state.n,st.head.state.n-st.anchor.state.n,st.queue.len(),st.head_time);Ok(())},
        ["window-export",d,k,out,a,b]=>snapshot(Path::new(d),&key(k)?,Path::new(out),Path::new(a),Path::new(b)),
        ["window-receive",k,state,bind,out,secs]=>receive(&key(k)?,Path::new(state),bind,Path::new(out),secs.parse()?,None),
        ["window-receive",k,state,bind,out,secs,group]=>receive(&key(k)?,Path::new(state),bind,Path::new(out),secs.parse()?,Some(group)),
        ["window-verify",k,p]=>verify_capture(&key(k)?,Path::new(p),None,None),
        ["window-verify",k,p,"udp",port]=>verify_capture(&key(k)?,Path::new(p),Some(port.parse()?),None),
        ["window-verify-range",k,a,b,p]=>verify_capture(&key(k)?,Path::new(p),None,Some((Path::new(a),Path::new(b)))),
        ["window-verify-range",k,a,b,p,"udp",port]=>verify_capture(&key(k)?,Path::new(p),Some(port.parse()?),Some((Path::new(a),Path::new(b)))),
        _=>bad("window-init DIR KEY | window-encode TYPE DATEFILE [FIELD_ID FIELD_FILE]... | window-ingest DIR KEY INPUT|- [udp IP:PORT] | window-purge DIR KEY | window-status DIR KEY | window-export DIR KEY PCAP START END | window-receive KEY BSTATE BIND PCAP SECS [GROUP] | window-verify KEY PCAP [udp PORT] | window-verify-range KEY START END PCAP [udp PORT]")
    }
}
