use vstd::prelude::*;
mod pdu_codec;
mod tcp_reassembly;
mod wire_codec;
mod window_core;

verus! {
    #[derive(Copy, Clone)]
    pub struct Tag {
        pub a: u64, pub b: u64, pub c: u64, pub d: u64,
    }
    #[derive(Copy, Clone)]
    pub struct State {
        pub stream: u128,
        pub n: u64,
        pub head: Tag,
    }
    pub struct Record {
        pub stream: u128,
        pub seq: u64,
        pub data: Vec<u8>,
        pub tag: Tag,
    }
    pub struct Checkpoint {
        pub state: State,
        pub tag: Tag,
    }
    pub open spec fn zero_spec() -> Tag {
        Tag { a: 0, b: 0, c: 0, d: 0 }
    }
    pub fn zero() -> (t: Tag)
        ensures t == zero_spec()
    {
        Tag { a: 0, b: 0, c: 0, d: 0 }
    }
    pub fn genesis(stream: u128) -> (s: State)
        ensures s == (State { stream: stream, n: 0, head: zero_spec() })
    {
        State { stream, n: 0, head: zero() }
    }

    // HMAC is abstracted, NOT axiomatized as collision-free.
    // These are the only cryptographic contracts assumed in the proof.
    pub uninterp spec fn record_mac_spec(
        key: Seq<u8>, prev: Tag, stream: u128, seq: u64, data: Seq<u8>
    ) -> Tag;
    pub uninterp spec fn checkpoint_mac_spec(
        key: Seq<u8>, stream: u128, n: u64, head: Tag
    ) -> Tag;

    #[verifier::external_body]
    pub fn record_mac(key: &Vec<u8>, prev: Tag, stream: u128, seq: u64, data: &Vec<u8>) -> (t: Tag)
        requires key@.len() == 32
        ensures t == record_mac_spec(key@, prev, stream, seq, data@)
    {
        crate::crypto::record(key, prev, stream, seq, data)
    }

    #[verifier::external_body]
    pub fn checkpoint_mac(key: &Vec<u8>, state: State) -> (t: Tag)
        requires key@.len() == 32
        ensures t == checkpoint_mac_spec(key@, state.stream, state.n, state.head)
    {
        crate::crypto::checkpoint(key, state)
    }

    // Constant-time comparison delegated to libcrypto, with explicit equality contract.
    #[verifier::external_body]
    pub fn tag_eq(a: Tag, b: Tag) -> (ok: bool)
        ensures ok == (a == b)
    {
        crate::crypto::tag_eq(a, b)
    }

    pub open spec fn valid_step(key: Seq<u8>, s: State, r: Record) -> bool {
        s.n < u64::MAX
        && r.stream == s.stream
        && r.seq as int == s.n as int + 1
        && r.tag == record_mac_spec(key, s.head, r.stream, r.seq, r.data@)
    }

    pub fn advance(key: &Vec<u8>, s: State, r: &Record) -> (out: Option<State>)
        requires key@.len() == 32
        ensures
            out.is_some() == valid_step(key@, s, *r),
            out.is_some() ==> out.unwrap() == (State {
                stream: s.stream, n: r.seq, head: r.tag
            })
    {
        if s.n == u64::MAX || r.stream != s.stream || r.seq != s.n + 1 {
            return None;
        }
        let expected = record_mac(key, s.head, r.stream, r.seq, &r.data);
        if !tag_eq(expected, r.tag) {
            return None;
        }
        Some(State { stream: s.stream, n: r.seq, head: r.tag })
    }

    pub fn create_record(key: &Vec<u8>, s: State, data: Vec<u8>) -> (out: Option<Record>)
        requires key@.len() == 32
        ensures
            out.is_some() == (s.n < u64::MAX),
            out.is_some() ==> valid_step(key@, s, out.unwrap()),
            out.is_some() ==> out.unwrap().data@ == data@,
    {
        if s.n == u64::MAX {
            return None;
        }
        let seq = s.n + 1;
        let tag = record_mac(key, s.head, s.stream, seq, &data);
        Some(Record { stream: s.stream, seq, data, tag })
    }

    pub fn make_checkpoint(key: &Vec<u8>, state: State) -> (cp: Checkpoint)
        requires key@.len() == 32
        ensures cp.state == state,
            cp.tag == checkpoint_mac_spec(key@, state.stream, state.n, state.head)
    {
        Checkpoint { state, tag: checkpoint_mac(key, state) }
    }

    pub fn authentic_checkpoint(key: &Vec<u8>, cp: &Checkpoint) -> (ok: bool)
        requires key@.len() == 32
        ensures ok == (cp.tag == checkpoint_mac_spec(key@, cp.state.stream, cp.state.n, cp.state.head))
    {
        tag_eq(checkpoint_mac(key, cp.state), cp.tag)
    }

    pub fn finish(actual: State, expected: State) -> (ok: bool)
        ensures ok == (actual == expected)
    {
        let equal_head = tag_eq(actual.head, expected.head);
        actual.stream == expected.stream && actual.n == expected.n && equal_head
    }

    // Capability returned by successful WAL fsync. Its interpretation as actual
    // durability is a trusted storage contract, not a proof of the filesystem.
    pub struct WalSynced {
        state: State,
    }
    pub struct CommitResult {
        pub record: Record,
        pub cp: Checkpoint,
    }

    #[verifier::external_body]
    fn persist_wal(dir: &Vec<u8>, r: &Record, next: State) -> (out: Option<WalSynced>)
        requires r.stream == next.stream, r.seq == next.n, r.tag == next.head
        ensures out.is_some() ==> out.unwrap().state == next
    {
        if crate::io_adapter::persist_wal(dir, r).is_ok() {
            Some(WalSynced { state: next })
        } else {
            None
        }
    }

    #[verifier::external_body]
    fn publish_checkpoint(dir: &Vec<u8>, cp: &Checkpoint, token: WalSynced) -> (ok: bool)
        requires token.state == cp.state
    {
        // Only reached after a successful durable WAL sync; token is consumed.
        let _ = token;
        crate::io_adapter::publish_checkpoint(dir, cp).is_ok()
    }

    // Actual executable commit orchestration. The storage and crypto calls
    // above are trusted primitives; this ordering and state agreement are checked.
    pub fn commit(key: &Vec<u8>, current: State, data: Vec<u8>, dir: &Vec<u8>) -> (out: Option<CommitResult>)
        requires key@.len() == 32
        ensures out.is_some() ==> valid_step(key@, current, out.unwrap().record),
            out.is_some() ==> out.unwrap().record.data@ == data@,
            out.is_some() ==> out.unwrap().cp.state == (State {
                stream: current.stream, n: out.unwrap().record.seq, head: out.unwrap().record.tag }),
            out.is_some() ==> out.unwrap().cp.tag == checkpoint_mac_spec(
                key@, out.unwrap().cp.state.stream, out.unwrap().cp.state.n, out.unwrap().cp.state.head)
    {
        let r = match create_record(key, current, data) {
            Some(r) => r,
            None => return None,
        };
        let next = match advance(key, current, &r) {
            Some(s) => s,
            None => return None,
        };
        let token = match persist_wal(dir, &r, next) {
            Some(t) => t,
            None => return None,
        };
        let cp = make_checkpoint(key, next);
        if !publish_checkpoint(dir, &cp, token) {
            return None;
        }
        Some(CommitResult { record: r, cp })
    }

    pub fn commit_pdu(key:&Vec<u8>, current:State, tokens:&Vec<Vec<u8>>, dir:&Vec<u8>) -> (out:Option<CommitResult>)
        requires key@.len()==32
        ensures out.is_some() ==> crate::pdu_codec::well_formed(crate::pdu_codec::views(tokens@)),
            out.is_some() ==> out.unwrap().record.data@==crate::pdu_codec::canonical(crate::pdu_codec::views(tokens@)),
            out.is_some() ==> valid_step(key@,current,out.unwrap().record),
            out.is_some() ==> out.unwrap().record.data@.len()<=1100
    {
        let data=match crate::pdu_codec::serialize(tokens) {None=>return None,Some(x)=>x};
        if data.len()>1100 {return None;}
        commit(key,current,data,dir)
    }

    pub open spec fn previous(records: Seq<Record>, i: int) -> Tag
        recommends 0 <= i <= records.len()
    {
        if i == 0 { zero_spec() } else { records[i-1].tag }
    }
    pub open spec fn valid_at(key: Seq<u8>, stream: u128, records: Seq<Record>, i: int) -> bool
        recommends 0 <= i < records.len()
    {
        let r = records[i];
        r.stream == stream
        && r.seq as int == i + 1
        && r.tag == record_mac_spec(key, previous(records, i), stream, r.seq, r.data@)
    }
    pub open spec fn complete(key: Seq<u8>, records: Seq<Record>, cp: Checkpoint) -> bool {
        cp.tag == checkpoint_mac_spec(key, cp.state.stream, cp.state.n, cp.state.head)
        && records.len() == cp.state.n as int
        && cp.state.head == previous(records, records.len() as int)
        && (forall|i:int| 0 <= i < records.len() ==> #[trigger] valid_at(key, cp.state.stream, records, i))
    }
    // Executable verifier with a biconditional; cannot satisfy the contract by always rejecting.
    pub fn verify_all(key: &Vec<u8>, records: &Vec<Record>, cp: &Checkpoint) -> (ok: bool)
        requires key@.len() == 32
        ensures ok == complete(key@, records@, *cp)
    {
        if !authentic_checkpoint(key, cp) {
            return false;
        }
        if records.len() as u128 != cp.state.n as u128 {
            return false;
        }
        let mut s = genesis(cp.state.stream);
        let mut i: usize = 0;
        while i < records.len()
            invariant
                key@.len() == 32,
                records@.len() == cp.state.n as int,
                i <= records.len(),
                s.stream == cp.state.stream,
                s.n as int == i as int,
                s.head == previous(records@, i as int),
                cp.tag == checkpoint_mac_spec(key@, cp.state.stream, cp.state.n, cp.state.head),
                forall|j:int| 0 <= j < i as int ==> #[trigger] valid_at(key@, cp.state.stream, records@, j),
            decreases records.len() - i
        {
            let r = &records[i];
            match advance(key, s, r) {
                None => {
                    assert(s.n < u64::MAX);
                    assert(!valid_at(key@, cp.state.stream, records@, i as int));
                    return false;
                },
                Some(next) => {
                    assert(valid_at(key@, cp.state.stream, records@, i as int));
                    s = next;
                    i += 1;
                },
            }
        }
        finish(s, cp.state)
    }
}

mod crypto {
    use super::{State, Tag};
    use std::ffi::{c_int,c_uint,c_void};
    #[link(name="crypto")]
    unsafe extern "C" {
        fn EVP_sha256() -> *const c_void;
        fn HMAC(md:*const c_void, key:*const c_void, key_len:c_int,
            data:*const u8, data_len:usize, out:*mut u8, out_len:*mut c_uint) -> *mut u8;
        fn CRYPTO_memcmp(a:*const c_void,b:*const c_void,n:usize)->c_int;
    }
    pub fn bytes(t: Tag) -> [u8;32] {
        let mut b=[0;32];
        for (i,w) in [t.a,t.b,t.c,t.d].iter().enumerate() {
            b[i*8..i*8+8].copy_from_slice(&w.to_be_bytes());
        }
        b
    }
    pub fn from_bytes(b: &[u8]) -> Tag {
        assert_eq!(b.len(),32);
        Tag {
            a:u64::from_be_bytes(b[0..8].try_into().unwrap()),
            b:u64::from_be_bytes(b[8..16].try_into().unwrap()),
            c:u64::from_be_bytes(b[16..24].try_into().unwrap()),
            d:u64::from_be_bytes(b[24..32].try_into().unwrap()),
        }
    }
    fn mac(key: &[u8], data: &[u8]) -> Tag {
        assert_eq!(key.len(),32);
        let mut out=[0u8;32]; let mut n=0u32;
        // SAFETY: libcrypto HMAC SHA256 writes 32 bytes; all pointers remain live.
        let p=unsafe { HMAC(EVP_sha256(),key.as_ptr().cast(),32,
            data.as_ptr(),data.len(),out.as_mut_ptr(),&mut n) };
        assert!(!p.is_null() && n==32,"HMAC failure; fail closed");
        from_bytes(&out)
    }
    pub fn record(key:&[u8], prev:Tag, stream:u128, seq:u64, data:&[u8])->Tag {
        let mut m=b"RFL2:record\0".to_vec();
        m.extend_from_slice(&stream.to_be_bytes());
        m.extend_from_slice(&seq.to_be_bytes());
        m.extend_from_slice(&bytes(prev));
        m.extend_from_slice(data);
        mac(key,&m)
    }
    pub fn checkpoint(key:&[u8], s:State)->Tag {
        let mut m=b"RFL2:checkpoint\0".to_vec();
        m.extend_from_slice(&s.stream.to_be_bytes());
        m.extend_from_slice(&s.n.to_be_bytes());
        m.extend_from_slice(&bytes(s.head));
        mac(key,&m)
    }
    pub fn tag_eq(a:Tag,b:Tag)->bool {
        let a=bytes(a);let b=bytes(b);
        unsafe{CRYPTO_memcmp(a.as_ptr().cast(),b.as_ptr().cast(),32)==0}
    }
}
mod io_adapter;
fn main() {
    if let Err(e) = io_adapter::run() { eprintln!("ERREUR: {e}"); std::process::exit(1); }
}
