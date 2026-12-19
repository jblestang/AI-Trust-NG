#![allow(dead_code)]
// EVD1 modules provide the existing verified PDU codec, multiset arithmetic,
// and SHA-256 implementation. EVD2 has its own journal and wire format.
mod pdu_codec;
mod evidence_core;
mod evidence_crypto;
mod evidence_io;
mod evd2_core;
mod evd2_sign;
mod evd2_io;
mod evd2_query;
fn main(){if let Err(e)=evd2_io::run(){eprintln!("ERREUR: {e}");std::process::exit(1)}}
