// Executable Verus core for recipient-specific multiset evidence.
// External contracts: SHA256, Ed25519, sorting, durable I/O.
use vstd::prelude::*;
verus! {
    #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub struct Digest { pub a:u64,pub b:u64,pub c:u64,pub d:u64 }
    #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub struct Key { pub id:Digest,pub data:Digest }
    pub struct Row { pub key:Key,pub counts:Vec<u64> }
    pub open spec fn valid(r:Row)->bool {r.counts@.len()==8}
    pub open spec fn valid_rows(rs:Seq<Row>)->bool {
        forall|i:int| 0<=i<rs.len() ==> #[trigger] valid(rs[i])
    }
    pub fn same(a:Key,b:Key)->(r:bool)
        ensures r==(a==b)
    {
        a.id.a==b.id.a && a.id.b==b.id.b && a.id.c==b.id.c && a.id.d==b.id.d
        && a.data.a==b.data.a && a.data.b==b.data.b && a.data.c==b.data.c && a.data.d==b.data.d
    }
    pub fn occurrence(key:Key,dst:usize)->(r:Row)
        requires dst<8
        ensures r.key==key, valid(r),
          forall|i:int| 0<=i<8 ==> #[trigger] r.counts@[i]==if i==dst {1u64} else {0u64}
    {
        let mut counts=Vec::new(); let mut i=0;
        while i<8
            invariant i<=8,counts@.len()==i,
              forall|j:int| 0<=j<i ==> #[trigger] counts@[j]==if j==dst {1u64} else {0u64}
            decreases 8-i
        {counts.push(if i==dst {1} else {0});i+=1;}
        Row{key,counts}
    }
    pub fn merge(a:&Row,b:&Row)->(r:Option<Row>)
        requires valid(*a),valid(*b)
        ensures r.is_some() ==> valid(r.unwrap()) && r.unwrap().key==a.key && a.key==b.key,
          r.is_some() ==> (forall|i:int| 0<=i<8 ==> #[trigger] r.unwrap().counts@[i] as int==a.counts@[i] as int+b.counts@[i] as int),
          r.is_some() == (a.key==b.key && (forall|i:int| 0<=i<8 ==> #[trigger] a.counts@[i] as int+b.counts@[i] as int<=u64::MAX))
    {
        if !same(a.key,b.key){return None;}
        let mut counts=Vec::new();let mut i=0;
        while i<8
            invariant valid(*a),valid(*b),i<=8,counts@.len()==i,
              forall|j:int| 0<=j<i ==> #[trigger] counts@[j] as int==a.counts@[j] as int+b.counts@[j] as int
            decreases 8-i
        {
            let x=a.counts[i];let y=b.counts[i];
            if y>u64::MAX-x {return None;}
            counts.push(x+y);i+=1;
        }
        assert forall|j:int| 0<=j<8 implies #[trigger] a.counts@[j] as int+b.counts@[j] as int<=u64::MAX by {assert(counts@[j] as int==a.counts@[j] as int+b.counts@[j] as int);}
        Some(Row{key:a.key,counts})
    }

    pub open spec fn weight(r:Row,k:Key,d:int)->int {
        if r.key==k {r.counts@[d] as int} else {0}
    }
    pub open spec fn total(rs:Seq<Row>,k:Key,d:int)->int
        decreases rs.len()
    {
        if rs.len()==0 {0}
        else {total(rs.drop_last(),k,d)+weight(rs.last(),k,d)}
    }
    proof fn total_push(rs:Seq<Row>,r:Row,k:Key,d:int)
        ensures total(rs.push(r),k,d)==total(rs,k,d)+weight(r,k,d)
    {
        assert(rs.push(r).drop_last()=~=rs);
    }
    // Standard Rust sort is a trusted permutation and ordering primitive.
    // The verified executable folding below conserves all weighted counts
    // irrespective of input order; sorting only enables dictionary compression.
    #[verifier::external_body]
    fn sort_rows(rs:Vec<Row>)->(out:Vec<Row>)
        requires valid_rows(rs@)
        ensures valid_rows(out@),out@.len()==rs@.len(),
            forall|k:Key,d:int| 0<=d<8 ==> #[trigger] total(out@,k,d)==total(rs@,k,d)
    {
        let mut rs=rs;rs.sort_unstable_by_key(|r|r.key);rs
    }
    pub fn aggregate(input:Vec<Row>)->(out:Option<Vec<Row>>)
        requires valid_rows(input@)
        ensures out.is_some() ==> valid_rows(out.unwrap()@),
          out.is_some() ==> (forall|k:Key,d:int| 0<=d<8 ==> #[trigger] total(out.unwrap()@,k,d)==total(input@,k,d))
    {
        let ghost orig=input@;
        let rs=sort_rows(input);
        let mut out:Vec<Row>=Vec::new();
        let mut i=0usize;
        while i<rs.len()
            invariant i<=rs@.len(),valid_rows(rs@),valid_rows(out@),
              forall|k:Key,d:int| 0<=d<8 ==> #[trigger] total(out@,k,d)==total(rs@.take(i as int),k,d),
              forall|k:Key,d:int| 0<=d<8 ==> #[trigger] total(rs@,k,d)==total(orig,k,d)
            decreases rs.len()-i
        {
            let ghost old=out@;
            let a=&rs[i];
            assert(valid(*a));
            let mut merged=false;
            if out.len()>0 {
                let idx=out.len()-1;
                if same(out[idx].key,a.key){
                    let last=out.pop().unwrap();
                    assert(valid(last));
                    assert(out@==old.drop_last());
                    let v=match merge(&last,a){Some(v)=>v,None=>return None};
                    assert forall|k:Key,d:int| 0<=d<8 implies
                      #[trigger] weight(v,k,d)==weight(last,k,d)+weight(*a,k,d) by {
                        if k==v.key {assert(v.counts@[d] as int==last.counts@[d] as int+a.counts@[d] as int);}
                    }
                    let ghost prefix=out@;
                    out.push(v);
                    assert forall|k:Key,d:int| 0<=d<8 implies
                      #[trigger] total(out@,k,d)==total(old,k,d)+weight(*a,k,d) by {
                        total_push(prefix,v,k,d);
                        total_push(prefix,last,k,d);
                        assert(prefix.push(last)=~=old);
                    }
                    merged=true;
                }
            }
            if !merged {
                let mut counts=Vec::new();let mut j=0usize;
                while j<8
                    invariant j<=8,counts@==a.counts@.take(j as int),valid(*a)
                    decreases 8-j
                {counts.push(a.counts[j]);j+=1;}
                assert(counts@=~=a.counts@);
                let r=Row{key:a.key,counts};
                assert(r.key==a.key && r.counts@==a.counts@);
                out.push(r);
                assert forall|k:Key,d:int| 0<=d<8 implies
                  #[trigger] total(out@,k,d)==total(old,k,d)+weight(*a,k,d) by {
                    total_push(old,r,k,d);
                    assert(weight(r,k,d)==weight(*a,k,d));
                }
            }
            assert(rs@.take(i as int).push(*a)=~=rs@.take(i as int+1));
            assert forall|k:Key,d:int| 0<=d<8 implies
              #[trigger] total(out@,k,d)==total(rs@.take(i as int+1),k,d) by {
                total_push(rs@.take(i as int),*a,k,d);
            }
            i+=1;
        }
        assert(rs@.take(i as int)=~=rs@);
        Some(out)
    }

    #[derive(Copy,Clone,Debug,PartialEq,Eq)]
    pub enum Verdict {Exact,Subset,Excess,Missing,Absent,Unknown}
    // Unknown coverage cannot establish absence, excess, or completeness.
    // A positive observed count <= known emitted count still has a witness.
    pub fn verdict(emitted:u64,witness:u64,covered:bool,exhaustive:bool)->(v:Verdict)
        ensures
          matches!(v,Verdict::Exact)==(covered && emitted==witness),
          matches!(v,Verdict::Subset)==((witness<emitted && (!covered || !exhaustive)) || (!covered && witness==emitted && witness>0)),
          matches!(v,Verdict::Missing)==(covered && exhaustive && witness<emitted),
          matches!(v,Verdict::Absent)==(covered && emitted==0 && witness>0),
          matches!(v,Verdict::Excess)==(covered && emitted>0 && witness>emitted),
          matches!(v,Verdict::Unknown)==(!covered && (witness>emitted || (witness==0 && emitted==0)))
    {
        if witness<emitted {if covered && exhaustive {Verdict::Missing}else{Verdict::Subset}}
        else if !covered {if witness==emitted && witness>0 {Verdict::Subset}else{Verdict::Unknown}}
        else if witness==emitted {Verdict::Exact}
        else if emitted==0 {Verdict::Absent}
        else {Verdict::Excess}
    }

    // Hashes are uninterpreted, NOT asserted injective. The security argument
    // assumes computational second-preimage/collision resistance separately.
    pub uninterp spec fn hash_spec(bytes:Seq<u8>)->Digest;
    #[verifier::external_body]
    pub fn hash(bytes:&Vec<u8>)->(d:Digest)
        ensures d==hash_spec(bytes@)
    { crate::evidence_crypto::hash(bytes) }
    // Copy bytes with a verified contract, including original PDU date.
    fn extend(mut out:Vec<u8>,b:&Vec<u8>)->(r:Vec<u8>)
        requires out@.len()+b@.len()<=usize::MAX
        ensures r@==out@+b@
    {
        let ghost prior=out@;let mut i=0usize;
        while i<b.len()
            invariant i<=b@.len(),prior.len()+b@.len()<=usize::MAX,
                out@==prior+b@.take(i as int)
            decreases b.len()-i
        {
            out.push(b[i]);
            assert(b@.take(i as int).push(b@[i as int])=~=b@.take(i as int+1));
            i+=1;
        }
        assert(b@.take(i as int)=~=b@);
        out
    }
    pub fn identity(tokens:&Vec<Vec<u8>>)->(out:Option<Vec<u8>>)
        ensures out.is_some() ==> tokens@.len()>=10 && 
            out.unwrap()@==crate::pdu_codec::canonical(crate::pdu_codec::views(tokens@).take(10))
    {
        if tokens.len()<10{return None}
        let mut prefix:Vec<Vec<u8>>=Vec::new();let mut i=0usize;
        while i<10
            invariant tokens@.len()>=10,i<=10,prefix@.len()==i,
              crate::pdu_codec::views(prefix@)==crate::pdu_codec::views(tokens@).take(i as int)
            decreases 10-i
        {
            if tokens[i].len()>255{return None}
            let b=extend(Vec::new(),&tokens[i]);
            let ghost p=crate::pdu_codec::views(prefix@);
            prefix.push(b);
            assert(crate::pdu_codec::views(prefix@)=~=p.push(tokens@[i as int]@));
            assert(crate::pdu_codec::views(tokens@).take(i as int).push(tokens@[i as int]@)=~=crate::pdu_codec::views(tokens@).take(i as int+1));
            i+=1;
        }
        crate::pdu_codec::serialize(&prefix)
    }
    pub fn fingerprints(id:&Vec<u8>,data:&Vec<u8>)->(k:Option<Key>)
        ensures k.is_some() ==> k.unwrap().id==hash_spec(seq![69u8,86u8,68u8,49u8,58u8,105u8,100u8,0u8]+id@)
          && k.unwrap().data==hash_spec(seq![69u8,86u8,68u8,49u8,58u8,100u8,97u8,116u8,97u8,0u8]+data@)
    {
        if id.len()>4096||data.len()>4096{return None}
        let mut a=Vec::new();
        a.push(69);a.push(86);a.push(68);a.push(49);a.push(58);a.push(105);a.push(100);a.push(0);
        let mut b=Vec::new();
        b.push(69);b.push(86);b.push(68);b.push(49);b.push(58);b.push(100);b.push(97);b.push(116);b.push(97);b.push(0);
        assert(a@=~=seq![69u8,86u8,68u8,49u8,58u8,105u8,100u8,0u8]);
        assert(b@=~=seq![69u8,86u8,68u8,49u8,58u8,100u8,97u8,116u8,97u8,0u8]);
        let a=extend(a,id);let b=extend(b,data);
        Some(Key{id:hash(&a),data:hash(&b)})
    }
    pub uninterp spec fn signature_valid(pk:Seq<u8>,msg:Seq<u8>,sig:Seq<u8>)->bool;
    #[verifier::external_body]
    pub fn verify_sig(pk:&Vec<u8>,msg:&Vec<u8>,sig:&Vec<u8>)->(ok:bool)
        ensures ok==signature_valid(pk@,msg@,sig@)
    {crate::evidence_crypto::verify(pk,msg,sig)}
    pub fn authenticate(pk:&Vec<u8>,header:&Vec<u8>,sig:&Vec<u8>,body:&Vec<u8>,expected:Digest)->(ok:bool)
        ensures ok==(signature_valid(pk@,header@,sig@) && hash_spec(body@)==expected)
    {
        let h=hash(body);
        verify_sig(pk,header,sig) && h.a==expected.a && h.b==expected.b && h.c==expected.c && h.d==expected.d
    }
    pub fn eligible(now:u64,committed:u64)->(ok:bool)
        ensures ok==(now as int>=committed as int+86400)
    {now>=committed && now-committed>=86400}
    pub fn next(parent_seq:u64,parent:Digest,seq:u64,prev:Digest)->(ok:bool)
        ensures ok==(seq as int==parent_seq as int+1 && parent==prev)
    {parent_seq<u64::MAX && seq==parent_seq+1 && parent.a==prev.a && parent.b==prev.b && parent.c==prev.c && parent.d==prev.d}

    // Private capability tokens enforce successful durable segment before
    // publishing head, and successful durable anchor before erasing a segment.
    struct Synced { digest:Digest }
    #[verifier::external_body]
    fn segment(dir:&Vec<u8>,file:&Vec<u8>,bytes:&Vec<u8>,digest:Digest)->(t:Option<Synced>)
        requires hash_spec(bytes@)==digest
        ensures t.is_some() ==> t.unwrap().digest==digest
    {if crate::evidence_io::persist(dir,file,bytes).is_ok(){Some(Synced{digest})}else{None}}
    #[verifier::external_body]
    fn head(dir:&Vec<u8>,bytes:&Vec<u8>,token:Synced,digest:Digest)->bool
        requires token.digest==digest
    {let _=token;crate::evidence_io::publish(dir,b"head",bytes).is_ok()}
    pub fn commit(dir:&Vec<u8>,file:&Vec<u8>,bytes:&Vec<u8>,header:&Vec<u8>)->bool {
        let d=hash(bytes);
        let t=match segment(dir,file,bytes,d){Some(t)=>t,None=>return false};
        head(dir,header,t,d)
    }
    struct AnchorSynced { file:Ghost<Seq<u8>> }
    #[verifier::external_body]
    fn anchor(dir:&Vec<u8>,file:&Vec<u8>,header:&Vec<u8>)->(t:Option<AnchorSynced>)
        ensures t.is_some() ==> t.unwrap().file@==file@
    {if crate::evidence_io::publish(dir,b"anchor",header).is_ok(){Some(AnchorSynced{file:Ghost(file@)})}else{None}}
    #[verifier::external_body]
    fn erase(dir:&Vec<u8>,file:&Vec<u8>,token:AnchorSynced)->bool
        requires token.file@==file@
    {let _=token;crate::evidence_io::erase(dir,file).is_ok()}
    pub fn purge(dir:&Vec<u8>,file:&Vec<u8>,header:&Vec<u8>,now:u64,time:u64)->(ok:bool)
        ensures ok ==> now as int>=time as int+86400
    {
        if !eligible(now,time){return false;}
        let t=match anchor(dir,file,header){Some(t)=>t,None=>return false};
        erase(dir,file,t)
    }
}
