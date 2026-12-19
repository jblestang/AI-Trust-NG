use crate::evidence_core::Digest;
use std::ffi::c_void;
#[link(name="crypto")]
unsafe extern "C" {
 fn SHA256(data:*const u8,len:usize,out:*mut u8)->*mut u8;
 fn EVP_PKEY_new_raw_private_key(typ:i32,engine:*mut c_void,key:*const u8,len:usize)->*mut c_void;
 fn EVP_PKEY_new_raw_public_key(typ:i32,engine:*mut c_void,key:*const u8,len:usize)->*mut c_void;
 fn EVP_PKEY_get_raw_public_key(p:*mut c_void,out:*mut u8,len:*mut usize)->i32;
 fn EVP_PKEY_free(p:*mut c_void);
 fn EVP_MD_CTX_new()->*mut c_void;
 fn EVP_MD_CTX_free(p:*mut c_void);
 fn EVP_DigestSignInit(ctx:*mut c_void,pctx:*mut *mut c_void,md:*const c_void,engine:*mut c_void,p:*mut c_void)->i32;
 fn EVP_DigestSign(ctx:*mut c_void,sig:*mut u8,len:*mut usize,msg:*const u8,n:usize)->i32;
 fn EVP_DigestVerifyInit(ctx:*mut c_void,pctx:*mut *mut c_void,md:*const c_void,engine:*mut c_void,p:*mut c_void)->i32;
 fn EVP_DigestVerify(ctx:*mut c_void,sig:*const u8,len:usize,msg:*const u8,n:usize)->i32;
}
const ED25519:i32=1087;
pub fn from_bytes(b:&[u8])->Digest{assert_eq!(b.len(),32);let w=|i:usize|u64::from_be_bytes(b[i..i+8].try_into().unwrap());Digest{a:w(0),b:w(8),c:w(16),d:w(24)}}
pub fn bytes(d:Digest)->[u8;32]{let mut b=[0;32];for(i,w)in[d.a,d.b,d.c,d.d].iter().enumerate(){b[i*8..i*8+8].copy_from_slice(&w.to_be_bytes())}b}
pub fn hash(b:&[u8])->Digest{let mut o=[0;32];assert!(!unsafe{SHA256(b.as_ptr(),b.len(),o.as_mut_ptr())}.is_null());from_bytes(&o)}
struct P(*mut c_void);impl Drop for P{fn drop(&mut self){unsafe{EVP_PKEY_free(self.0)}}}
struct C(*mut c_void);impl Drop for C{fn drop(&mut self){unsafe{EVP_MD_CTX_free(self.0)}}}
fn key(b:&[u8],private:bool)->Option<P>{if b.len()!=32{return None}let p=unsafe{if private{EVP_PKEY_new_raw_private_key(ED25519,std::ptr::null_mut(),b.as_ptr(),32)}else{EVP_PKEY_new_raw_public_key(ED25519,std::ptr::null_mut(),b.as_ptr(),32)}};if p.is_null(){None}else{Some(P(p))}}
fn ctx()->Option<C>{let p=unsafe{EVP_MD_CTX_new()};if p.is_null(){None}else{Some(C(p))}}
pub fn public(sk:&[u8])->Option<[u8;32]>{let p=key(sk,true)?;let mut b=[0;32];let mut n=32; if unsafe{EVP_PKEY_get_raw_public_key(p.0,b.as_mut_ptr(),&mut n)}==1&&n==32{Some(b)}else{None}}
pub fn sign(sk:&[u8],m:&[u8])->Option<[u8;64]>{let p=key(sk,true)?;let c=ctx()?;let mut b=[0;64];let mut n=64;unsafe{if EVP_DigestSignInit(c.0,std::ptr::null_mut(),std::ptr::null(),std::ptr::null_mut(),p.0)!=1{return None}if EVP_DigestSign(c.0,b.as_mut_ptr(),&mut n,m.as_ptr(),m.len())!=1||n!=64{return None}}Some(b)}
pub fn verify(pk:&[u8],m:&[u8],sig:&[u8])->bool{if sig.len()!=64{return false}let Some(p)=key(pk,false)else{return false};let Some(c)=ctx()else{return false};unsafe{EVP_DigestVerifyInit(c.0,std::ptr::null_mut(),std::ptr::null(),std::ptr::null_mut(),p.0)==1&&EVP_DigestVerify(c.0,sig.as_ptr(),sig.len(),m.as_ptr(),m.len())==1}}
