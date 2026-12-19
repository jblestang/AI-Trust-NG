//! Signing backends. TPM private keys are referenced, never read/exported.
//! Production PKCS#11 uses the OpenSSL 3 provider and a provisioned P-256
//! public key; the CLI software modes are explicit test/development modes.
use std::{ffi::c_void,io::Write,process::{Command,Stdio},path::Path,fs};
use crate::evidence_crypto as ed;
type R<T>=Result<T,Box<dyn std::error::Error>>;
const ED:u8=1;
const EC:u8=2;
#[link(name="crypto")]
unsafe extern "C" {
 fn BIO_new_mem_buf(buf:*const c_void,len:i32)->*mut c_void;
 fn BIO_free(b:*mut c_void)->i32;
 fn PEM_read_bio_PUBKEY(b:*mut c_void,x:*mut *mut c_void,cb:*mut c_void,u:*mut c_void)->*mut c_void;
 fn EVP_PKEY_free(p:*mut c_void);
 fn EVP_PKEY_is_a(p:*const c_void,name:*const i8)->i32;
 fn EVP_PKEY_get_group_name(p:*const c_void,name:*mut i8,size:usize,len:*mut usize)->i32;
 fn EVP_MD_CTX_new()->*mut c_void;
 fn EVP_MD_CTX_free(p:*mut c_void);
 fn EVP_sha256()->*const c_void;
 fn EVP_DigestVerifyInit(ctx:*mut c_void,pctx:*mut *mut c_void,md:*const c_void,engine:*mut c_void,p:*mut c_void)->i32;
 fn EVP_DigestVerify(ctx:*mut c_void,sig:*const u8,len:usize,msg:*const u8,n:usize)->i32;
}
struct P(*mut c_void);impl Drop for P{fn drop(&mut self){unsafe{EVP_PKEY_free(self.0)}}}
struct C(*mut c_void);impl Drop for C{fn drop(&mut self){unsafe{EVP_MD_CTX_free(self.0)}}}
fn public_ec(pk:&[u8])->Option<P>{
 if pk.len()>8192||pk.is_empty(){return None}
 let b=unsafe{BIO_new_mem_buf(pk.as_ptr().cast(),pk.len() as i32)};if b.is_null(){return None}
 let p=unsafe{let p=PEM_read_bio_PUBKEY(b,std::ptr::null_mut(),std::ptr::null_mut(),std::ptr::null_mut());BIO_free(b);p};
 if p.is_null(){return None}let p=P(p);
 let mut group=[0i8;80];let mut len=0;
 if unsafe{EVP_PKEY_is_a(p.0,c"EC".as_ptr())}!=1||unsafe{EVP_PKEY_get_group_name(p.0,group.as_mut_ptr(),group.len(),&mut len)}!=1||len>=group.len(){return None}
 let name:Vec<u8>=group[..len].iter().map(|x|*x as u8).collect();
 if name!=b"prime256v1"&&name!=b"P-256"&&name!=b"secp256r1"{return None}
 Some(p)
}
// PKCS#11/OpenSSL returns ECDSA as canonical DER SEQUENCE(INTEGER r,s).
// Use exactly 64 wire bytes after strict conversion; reject overlong,
// negative, zero, nonminimal, truncated, or trailing values.
pub fn der_to_raw(der:&[u8])->Option<[u8;64]>{
 if der.len()<8||der.len()>72||der[0]!=0x30||der[1]as usize!=der.len()-2{return None}
 let mut pos=2;let mut raw=[0;64];
 for v in raw.chunks_mut(32){
   if pos+2>der.len()||der[pos]!=2{return None}let n=der[pos+1]as usize;pos+=2;
   if n==0||n>33||pos+n>der.len(){return None}
   let mut x=&der[pos..pos+n];pos+=n;
   if x[0]&0x80!=0{return None}
   if x[0]==0{if x.len()==1||x[1]&0x80==0{return None}x=&x[1..];}
   if x.len()>32||x.iter().all(|b|*b==0){return None}v[32-x.len()..].copy_from_slice(x);
 }
 if pos!=der.len(){None}else{Some(raw)}
}
fn raw_to_der(raw:&[u8])->Option<Vec<u8>>{
 if raw.len()!=64{return None}
 let mut b=vec![0x30,0];
 for v in raw.chunks_exact(32){
   let i=v.iter().position(|x|*x!=0)?;let x=&v[i..];b.push(2);let pad=x[0]&0x80!=0;b.push((x.len()+pad as usize)as u8);if pad{b.push(0)}b.extend(x)
 }
 b[1]=(b.len()-2)as u8;Some(b)
}
pub fn algorithm(pk:&[u8])->R<u8>{if pk.len()==32{Ok(ED)}else if public_ec(pk).is_some(){Ok(EC)}else{Err("clé publique: Ed25519 brute (développement) ou PEM ECDSA P-256".into())}}
pub fn verify(pk:&[u8],alg:u8,msg:&[u8],sig:&[u8])->bool{
 if alg==ED{return pk.len()==32&&ed::verify(pk,msg,sig)}
 if alg!=EC{return false}
 let Some(p)=public_ec(pk)else{return false};let Some(der)=raw_to_der(sig)else{return false};let c=unsafe{EVP_MD_CTX_new()};if c.is_null(){return false}let c=C(c);
 unsafe{EVP_DigestVerifyInit(c.0,std::ptr::null_mut(),EVP_sha256(),std::ptr::null_mut(),p.0)==1&&EVP_DigestVerify(c.0,der.as_ptr(),der.len(),msg.as_ptr(),msg.len())==1}
}
pub struct Signer{pub public:Vec<u8>,pub alg:u8,backend:Backend}
enum Backend{Ed(Vec<u8>),Pkcs11(String),Pem(String)}
impl Signer{
 pub fn open(reference:&str,pk:Vec<u8>)->R<Self>{
    let alg=algorithm(&pk)?;
    let backend=if let Some(path)=reference.strip_prefix("dev-ed:"){
       if alg!=ED{return Err("clé publique non Ed25519".into())}
       let sk=fs::read(path)?;if ed::public(&sk).as_ref().map(|x|x.as_slice())!=Some(pk.as_slice()){return Err("clé privée/publique différente".into())}Backend::Ed(sk)
    }else if reference.starts_with("pkcs11:"){
       if alg!=EC||reference.to_ascii_lowercase().contains("pin-value")||reference.to_ascii_lowercase().contains("pin%2dvalue"){return Err("PKCS#11 : clé publique P-256 et aucun PIN intégré dans l’URI".into())}
       Backend::Pkcs11(reference.to_owned())
    }else if let Some(path)=reference.strip_prefix("dev-pem:"){
       if alg!=EC{return Err("clé publique non P-256".into())}
       Backend::Pem(fs::canonicalize(Path::new(path))?.to_str().ok_or("chemin non UTF8")?.to_owned())
    }else{return Err("signer: pkcs11:URI | dev-ed:FILE | dev-pem:FILE".into())};
    Ok(Self{public:pk,alg,backend})
 }
 pub fn sign(&self,msg:&[u8])->R<[u8;64]>{
    let sig=match &self.backend{
      Backend::Ed(sk)=>ed::sign(sk,msg).ok_or("signature Ed25519 impossible")?,
      Backend::Pkcs11(uri)|Backend::Pem(uri)=>{
        let mut cmd=Command::new("openssl");cmd.args(["dgst","-sha256"]);
        if matches!(self.backend,Backend::Pkcs11(_)){cmd.args(["-provider","default","-provider","pkcs11"]);}
        let mut child=cmd.arg("-sign").arg(uri).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn()?;
        // Only the signed header, never a secret, is passed on stdin.
        child.stdin.take().ok_or("stdin signature")?.write_all(msg)?;
        let out=child.wait_with_output()?;if !out.status.success(){return Err("échec du fournisseur de signature; aucune clé de repli".into())}
        der_to_raw(&out.stdout).ok_or("signature ECDSA non canonique")?
      }
    };
    if !verify(&self.public,self.alg,msg,&sig){return Err("signature incohérente avec la clé publique provisionnée".into())}
    Ok(sig)
 }
}
