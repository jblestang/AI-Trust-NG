//! External-memory comparison: sorted private runs, bounded fan-in and
//! verified count addition. No dictionary of all day's PDU in RAM.
//! Run I/O and heap ordering are trusted adapter code; EVD2 verifies every
//! signed source block before it enters the merge.
use crate::{evd2_io::{self as io2,R,Header,Store},evd2_core as v2,evidence_core as core,evidence_crypto as crypto};
use core::{Row,Key,Digest,Verdict};
use std::collections::BinaryHeap;
use std::cmp::Reverse;
use std::fs::{File,OpenOptions,self};
use std::io::{BufReader,BufWriter,Read,Write};
use std::path::{Path,PathBuf};
use std::os::unix::fs::{DirBuilderExt,OpenOptionsExt};
const CHUNK:usize=8000;
const FAN:usize=16;
const RUN_ROW:usize=128;
struct Scratch{dir:PathBuf,next:u64}
impl Scratch{
 fn create(base:&Path)->R<Self>{
    let d=base.join(format!("evd2-query-{}",io2::hex(&io2::rand::<16>()?)));
    fs::DirBuilder::new().mode(0o700).create(&d)?;Ok(Self{dir:d,next:0})
 }
 fn path(&mut self)->PathBuf{let n=self.next;self.next+=1;self.dir.join(format!("run-{n:020}"))}
}
impl Drop for Scratch{fn drop(&mut self){let _=fs::remove_dir_all(&self.dir);}}
fn write_row(w:&mut dyn Write,r:&Row)->R<()>{
 if r.counts.len()!=8{return io2::bad("compteurs de run")}
 w.write_all(&io2::db(r.key.id))?;w.write_all(&io2::db(r.key.data))?;
 for n in &r.counts{w.write_all(&n.to_be_bytes())?}Ok(())
}
struct Reader{f:BufReader<File>,last:Option<Key>}
impl Reader{
 fn open(p:&Path)->R<Self>{Ok(Self{f:BufReader::new(File::open(p)?),last:None})}
 fn next(&mut self)->R<Option<Row>>{
    let mut b=[0;RUN_ROW];if self.f.read(&mut b[..1])?==0{return Ok(None)}self.f.read_exact(&mut b[1..])?;
    let key=Key{id:crypto::from_bytes(&b[..32]),data:crypto::from_bytes(&b[32..64])};
    if self.last.is_some_and(|k|k>=key){return io2::bad("run non strictement ordonné")}
    self.last=Some(key);
    let counts=(0..8).map(|i|io2::u64at(&b,64+i*8)).collect::<Vec<_>>();
    if counts.iter().all(|n|*n==0){return io2::bad("run vide")}
    Ok(Some(Row{key,counts}))
 }
}
fn writer(p:&Path)->R<BufWriter<File>>{Ok(BufWriter::new(OpenOptions::new().create_new(true).write(true).mode(0o600).open(p)?))}
fn generate(s:&mut Scratch,rows:Vec<Row>)->R<PathBuf>{
 let p=s.path();let mut w=writer(&p)?;
 for r in rows{write_row(&mut w,&r)?}w.flush()?;Ok(p)
}
// At most FAN readers. The heap tracks each reader's one current row.
// Repeated keys are combined using the executable Verus merge function.
fn merge(s:&mut Scratch,paths:Vec<PathBuf>)->R<PathBuf>{
 let p=s.path();let mut w=writer(&p)?;
 let mut rs=paths.iter().map(|p|Reader::open(p)).collect::<R<Vec<_>>>()?;
 let mut current:Vec<Option<Row>>=Vec::new();let mut heap=BinaryHeap::new();
 for (i,r) in rs.iter_mut().enumerate(){let row=r.next()?;if let Some(x)=&row{heap.push(Reverse((x.key,i)))}current.push(row)}
 let mut out:Option<Row>=None;
 while let Some(Reverse((key,i)))=heap.pop(){
    let candidates=current.iter().flatten().map(|r|r.key).collect::<Vec<_>>();
    if !v2::minimum(key,&candidates){return io2::bad("minimum de fusion incohérent")}
    let r=current[i].take().ok_or("heap run incohérent")?;if r.key!=key{return io2::bad("clé heap incohérente")}
    match out.take(){Some(a)if a.key==key=>out=Some(core::merge(&a,&r).ok_or("compteurs overflow")?),Some(a)=>{write_row(&mut w,&a)?;out=Some(r)},None=>out=Some(r)}
    let n=rs[i].next()?;if let Some(x)=&n{heap.push(Reverse((x.key,i)))}current[i]=n;
 }
 if let Some(a)=out{write_row(&mut w,&a)?}w.flush()?;drop(w);drop(rs);
 for p in paths{fs::remove_file(p)?;}Ok(p)
}
struct Runs{levels:Vec<Vec<PathBuf>>}
impl Runs{
 fn new()->Self{Self{levels:Vec::new()}}
 fn push(&mut self,s:&mut Scratch,rows:Vec<Row>)->R<()>{
    if rows.is_empty(){return Ok(())}
    let mut p=generate(s,rows)?;let mut level=0;
    loop{if level>=self.levels.len(){self.levels.push(Vec::new())}
      self.levels[level].push(p);
      if self.levels[level].len()<FAN{return Ok(())}
      p=merge(s,std::mem::take(&mut self.levels[level]))?;level+=1;
    }
 }
 fn finish(self,s:&mut Scratch)->R<PathBuf>{
    let mut paths:Vec<_>=self.levels.into_iter().flatten().collect();
    if paths.is_empty(){return generate(s,vec![])}
    while paths.len()>1{
       let mut next=Vec::new();
       for group in paths.chunks(FAN){if group.len()==1{next.push(group[0].clone())}else{next.push(merge(s,group.to_vec())?)}}
       paths=next;
    }
    Ok(paths.pop().unwrap())
 }
}
// One witness file can have arbitrary many distinct PDU, limited by disk
// space rather than an in-memory cap. No need to trust the PCAP order.
fn witness(rd:&mut dyn Read,s:&mut Scratch,dst:Option<usize>,full:bool)->R<PathBuf>{
 let mut runs=Runs::new();let mut rows=Vec::with_capacity(CHUNK);let mut n=0u64;
 while let Some((d,k))=io2::get(rd)?{
    if dst.is_some_and(|x|x!=d){return io2::bad("destinataire hors périmètre")}
    rows.push(core::occurrence(k,d));n=n.checked_add(1).ok_or("témoin overflow")?;
    if rows.len()==CHUNK{runs.push(s,v2::aggregate_checked(std::mem::take(&mut rows)).ok_or("agrégation témoin")?)?}
 }
 if n==0&&!full{return io2::bad("témoin partiel vide")}
 if !rows.is_empty(){runs.push(s,v2::aggregate_checked(rows).ok_or("agrégation témoin")?)?}runs.finish(s)
}
fn expected(st:&Store,s:&mut Scratch,first:u64,last:u64)->R<(PathBuf,bool)>{
 let mut runs=Runs::new();let mut next=first;let mut previous:Option<&Header>=None;let mut complete=true;
 for h in &st.queue{
    if h.seq!=next||previous.is_some_and(|p|!io2::contiguous(p,h)){complete=false}
    // Acquisition outages are explicitly exposed, but a normal restart
    // doesn't invalidate the journal's arithmetic. Physical coverage
    // remains UNKNOWN even between START and END.
    if previous.is_some_and(|p|p.session!=h.session){eprintln!("CHANGEMENT SESSION: bloc {}",h.seq)}
    let rows=st.load(h)?;runs.push(s,rows)?;
    next=h.seq.saturating_add(1);previous=Some(h);
 }
 if previous.is_none_or(|h|h.seq!=last){complete=false}
 Ok((runs.finish(s)?,complete))
}
fn compare(w:&Path,a:&Path,covered:bool,full:bool,dst:Option<usize>)->R<bool>{
 let mut wr=Reader::open(w)?;let mut ar=Reader::open(a)?;
 let mut w=wr.next()?;let mut a=ar.next()?;let mut n=[0u64;6];let mut per=[[0u64;3];8];let mut ok=covered;
 let mut previous_expected_id=None;
 while w.is_some()||a.is_some(){
    let k=v2::choose(w.as_ref().map(|r|r.key),a.as_ref().map(|r|r.key)).ok_or("aucune clé")?;
    let expected=a.as_ref().filter(|x|x.key==k);
    let witness=w.as_ref().filter(|x|x.key==k);
    if expected.is_some(){previous_expected_id=Some(k.id)}
    let same_id=previous_expected_id==Some(k.id)||a.as_ref().is_some_and(|x|x.key.id==k.id);
    for d in 0..8{
      if dst.is_some_and(|x|x!=d){continue}
      let x=expected.map_or(0,|r|r.counts[d]);let y=witness.map_or(0,|r|r.counts[d]);
      if y==0&&(!full||x==0){continue}
      per[d][0]=per[d][0].checked_add(x).ok_or("total journal overflow")?;
      per[d][1]=per[d][1].checked_add(y).ok_or("total PCAP overflow")?;
      let v=core::verdict(x,y,covered,full);
      let i=match v{Verdict::Exact=>0,Verdict::Subset=>1,Verdict::Excess=>2,Verdict::Missing=>3,Verdict::Absent=>4,Verdict::Unknown=>5};
      n[i]=n[i].checked_add(1).ok_or("rapport overflow")?;
      if matches!(v,Verdict::Excess|Verdict::Missing|Verdict::Absent|Verdict::Unknown){ok=false;per[d][2]+=1;println!("{v:?} RELATIF AU JOURNAL: dest={} id={} data={} journal={x} témoin={y}{}",d+1,io2::hex(&io2::db(k.id)),io2::hex(&io2::db(k.data)),if x==0&&y>0&&same_id&&expected.is_none(){" (ID attesté, variante non attestée)"}else{""});}
    }
    if expected.is_some(){a=ar.next()?}
    if witness.is_some(){w=wr.next()?}
 }
 for d in 0..8{if dst.is_none_or(|x|x==d){println!("DEST {}: journal={} témoin={} écarts={}",d+1,per[d][0],per[d][1],per[d][2]);}}
 println!("BILAN exact={} sous-ensemble={} excédent={} manquant={} absent={} indéterminé={}",n[0],n[1],n[2],n[3],n[4],n[5]);
 println!("COUVERTURE PHYSIQUE: INCONNUE (source sans télémétrie). CONTINUITÉ DU JOURNAL: {}",if covered{"OUI"}else{"NON"});
 Ok(ok)
}
pub(crate) fn verify(st:&Store,first:u64,last:u64,rd:&mut dyn Read,temp:&Path,full:bool,dst:Option<usize>)->R<bool>{
 let mut s=Scratch::create(temp)?;let w=witness(rd,&mut s,dst,full)?;let(a,c)=expected(st,&mut s,first,last)?;compare(&w,&a,c,full,dst)
}
pub(crate) fn verify_extractor(st:&Store,first:u64,last:u64,child:&mut std::process::Child,temp:&Path,full:bool,dst:Option<usize>)->R<bool>{
 let mut s=Scratch::create(temp)?;
 let result={let mut rd=BufReader::new(child.stdout.take().ok_or("stdout extracteur absent")?);witness(&mut rd,&mut s,dst,full)};
 if result.is_err(){let _=child.kill();}
 let status=child.wait()?;if !status.success(){return io2::bad("extracteur PCAP en échec; résultat non valide")}
 let w=result?;let(a,c)=expected(st,&mut s,first,last)?;compare(&w,&a,c,full,dst)
}
// Compact positive proof for a single row in one signed block. It proves
// a count in that block, not non-membership or the sum over other blocks.
pub(crate) fn prove(st:&Store,block:u64,rd:&mut dyn Read,out:&Path)->R<()>{
 let(d,k)=io2::get(rd)?.ok_or("témoin vide")?;if io2::get(rd)?.is_some(){return io2::bad("prove attend exactement une observation")}
 let h=st.queue.iter().find(|h|h.seq==block).ok_or("bloc absent ou expurgé")?;
 let b=io2::bounded(&st.dir.join(io2::name(block)),io2::LIMIT)?;let(h2,rows)=io2::decode(&b,&st.pk,st.map)?;if h2.raw!=h.raw{return io2::bad("bloc changé")}
 let i=rows.binary_search_by_key(&k,|r|r.key).map_err(|_|"PDU non attestée")?;
 if rows[i].counts[d]==0{return io2::bad("destinataire non attesté")}
 let body=&b[io2::SIGNED..];let tree=io2::tree(body);let mut idx=i;let mut path=Vec::new();
 for l in &tree[..tree.len()-1]{let sibling=if idx%2==1{idx-1}else{(idx+1).min(l.len()-1)};path.push(l[sibling]);idx/=2}
 let row=body[i*io2::ROW..(i+1)*io2::ROW].to_vec();if !v2::verify_path(&row,i,&path,h.root){return io2::bad("chemin Merkle interne invalide")}
 let mut proof=b"EVR2".to_vec();proof.extend(&h.raw);proof.extend((i as u32).to_be_bytes());proof.extend(row);proof.push(path.len()as u8);for x in path{proof.extend(io2::db(x))}
 io2::new(out,&proof)?;println!("PREUVE: bloc {block}, dest {}, {} occurrences, {} octets",d+1,rows[i].counts[d],proof.len());Ok(())
}
pub(crate) fn verify_proof(pk:&Vec<u8>,map:Digest,proof:&Path,rd:&mut dyn Read)->R<()>{
 let b=io2::bounded(proof,4096)?;let p=4+io2::SIGNED;
 if b.len()<p+4+io2::ROW+1||&b[..4]!=b"EVR2"{return io2::bad("preuve EVR2 invalide")}
 let h=Header::parse(&b[4..p],pk,map)?;let i=io2::u32at(&b,p)as usize;if i>=h.n{return io2::bad("position hors bloc")}
 let row=b[p+4..p+4+io2::ROW].to_vec();
 let n=b[p+4+io2::ROW]as usize;let off=p+5+io2::ROW;
 let mut expected=0;let mut width=h.n;while width>1{width=width.div_ceil(2);expected+=1}
 if n!=expected||b.len()!=off+n*32{return io2::bad("longueur chemin Merkle")}
 let path=b[off..].chunks_exact(32).map(crypto::from_bytes).collect::<Vec<_>>();
 if !v2::verify_path(&row,i,&path,h.root){return io2::bad("preuve Merkle invalide")}
 let r=v2::decode_row(&row,0);let(d,k)=io2::get(rd)?.ok_or("témoin vide")?;
 if io2::get(rd)?.is_some()||k!=r.key||r.counts[d]==0{return io2::bad("preuve ne correspond pas au témoin/destinataire")}
 println!("ATTESTÉ: bloc {} destinataire {} occurrences={} (dans ce bloc uniquement; fraîcheur et couverture physique inconnues)",h.seq,d+1,r.counts[d]);Ok(())
}
