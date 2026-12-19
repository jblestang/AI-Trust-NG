mod pdu_codec;
mod evidence_core;
mod evidence_crypto;
mod evidence_io;
fn main(){if let Err(e)=evidence_io::run(){eprintln!("ERREUR: {e}");std::process::exit(1)}}
