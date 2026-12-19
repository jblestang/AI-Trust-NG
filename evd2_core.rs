//! EVD2 — executable contracts, organised around four invariants.
//! 1. Totals = before + observations. 2. Signed header binds body.
//! 3. Merkle paths reconstruct exactly one root. 4. Durable publication.
//! See EVD2-PREUVE.md for a plain-language reading of the contracts.
use vstd::prelude::*;
use crate::evidence_core::{self as old,Digest,Row,Key};
verus! {
    pub const HEADER:usize=347;
    pub const SIGNED:usize=411;
    pub const ROW:usize=96;
    pub const MAX:usize=8000;

    // 1 — Counts: mathematical sums, not machine arithmetic.
    pub open spec fn column(rows:Seq<Row>,d:int)->int
        decreases rows.len()
    {
        if rows.len()==0 {0}
        else {column(rows.drop_last(),d)+rows.last().counts@[d] as int}
    }
    pub fn zero_counts()->(r:Vec<u64>)
        ensures r@.len()==8, forall|i:int| 0<=i<8 ==> #[trigger] r@[i]==0
    {
        let mut r=Vec::new();let mut i=0;
        while i<8
            invariant i<=8,r@.len()==i,forall|j:int| 0<=j<i ==> #[trigger] r@[j]==0
            decreases 8-i
        {r.push(0);i+=1;}
        r
    }
    pub fn add_counts(a:&Vec<u64>,b:&Vec<u64>)->(r:Option<Vec<u64>>)
        requires a@.len()==8,b@.len()==8
        ensures r.is_some() ==> r.unwrap()@.len()==8,
          r.is_some() ==> forall|i:int| 0<=i<8 ==> #[trigger] r.unwrap()@[i] as int==a@[i] as int+b@[i] as int,
          r.is_some()==(forall|i:int| 0<=i<8 ==> #[trigger] a@[i] as int+b@[i] as int<=u64::MAX)
    {
        let mut r=Vec::new();let mut i=0usize;
        while i<8
            invariant a@.len()==8,b@.len()==8,i<=8,r@.len()==i,
              forall|j:int| 0<=j<i ==> #[trigger] r@[j] as int==a@[j] as int+b@[j] as int
            decreases 8-i
        {
            if b[i]>u64::MAX-a[i]{return None}
            r.push(a[i]+b[i]); i+=1;
        }
        assert forall|j:int| 0<=j<8 implies #[trigger] a@[j] as int+b@[j] as int<=u64::MAX by {
            assert(r@[j] as int==a@[j] as int+b@[j] as int);
        }
        Some(r)
    }
    pub fn counts_equal(a:&Vec<u64>,b:&Vec<u64>)->(ok:bool)
        ensures ok==(a@==b@)
    {
        if a.len()!=b.len(){return false}
        let mut i=0usize;
        while i<a.len()
            invariant a@.len()==b@.len(),i<=a@.len(),
            forall|j:int| 0<=j<i ==> #[trigger] a@[j]==b@[j]
            decreases a.len()-i
        {if a[i]!=b[i]{return false}i+=1;}
        assert(a@=~=b@);true
    }
    pub fn totals(rows:&Vec<Row>)->(out:Option<Vec<u64>>)
        requires old::valid_rows(rows@)
        ensures out.is_some() ==> out.unwrap()@.len()==8,
          out.is_some() ==> forall|d:int| 0<=d<8 ==> #[trigger] out.unwrap()@[d] as int==column(rows@,d)
    {
        let mut r=zero_counts();let mut i=0usize;
        while i<rows.len()
            invariant old::valid_rows(rows@),i<=rows@.len(),r@.len()==8,
              forall|d:int| 0<=d<8 ==> #[trigger] r@[d] as int==column(rows@.take(i as int),d)
            decreases rows.len()-i
        {
            let ghost prev=r@;
            let x=&rows[i];assert(old::valid(*x));
            r=match add_counts(&r,&x.counts){Some(v)=>v,None=>return None};
            assert(rows@.take(i as int).push(*x)=~=rows@.take(i as int+1));
            assert forall|d:int| 0<=d<8 implies #[trigger] r@[d] as int==column(rows@.take(i as int+1),d) by {
                assert(rows@.take(i as int+1).drop_last()=~=rows@.take(i as int));
                assert(rows@.take(i as int+1).last()==*x);
                assert(r@[d] as int==prev[d] as int+x.counts@[d] as int);
            }
            i+=1;
        }
        assert(rows@.take(i as int)=~=rows@);Some(r)
    }
    pub fn transition(before:&Vec<u64>,rows:&Vec<Row>,after:&Vec<u64>)->(ok:bool)
        requires before@.len()==8,after@.len()==8,old::valid_rows(rows@)
        ensures ok ==> forall|d:int| 0<=d<8 ==> #[trigger] after@[d] as int==before@[d] as int+column(rows@,d)
    {
        let t=match totals(rows){Some(t)=>t,None=>return false};
        let expected=match add_counts(before,&t){Some(t)=>t,None=>return false};
        counts_equal(&expected,after)
    }

    // Actual acquisition/witness path calls this wrapper. Both the
    // per-key multiset and the total per destination must be preserved.
    pub fn aggregate_checked(input:Vec<Row>)->(out:Option<Vec<Row>>)
        requires old::valid_rows(input@)
        ensures out.is_some() ==> old::valid_rows(out.unwrap()@),
          out.is_some() ==> forall|d:int| 0<=d<8 ==> #[trigger] column(out.unwrap()@,d)==column(input@,d),
          out.is_some() ==> forall|k:Key,d:int| 0<=d<8 ==> #[trigger] old::total(out.unwrap()@,k,d)==old::total(input@,k,d)
    {
        let ghost original=input@;
        let before=match totals(&input){Some(t)=>t,None=>return None};
        let after=match old::aggregate(input){Some(t)=>t,None=>return None};
        let counts=match totals(&after){Some(t)=>t,None=>return None};
        if !counts_equal(&before,&counts){return None}
        assert forall|d:int| 0<=d<8 implies #[trigger] column(after@,d)==column(original,d) by {
            assert(before@[d] as int==column(original,d));
            assert(counts@[d] as int==column(after@,d));
        }
        Some(after)
    }

    // Ordered merge logic is shared by the external-memory comparator.
    pub open spec fn digest_less(a:Digest,b:Digest)->bool {
        a.a<b.a || (a.a==b.a && (a.b<b.b || (a.b==b.b &&
         (a.c<b.c || (a.c==b.c && a.d<b.d)))))
    }
    pub open spec fn key_less(a:Key,b:Key)->bool {
        digest_less(a.id,b.id) || (a.id==b.id && digest_less(a.data,b.data))
    }
    fn digest_lt(a:Digest,b:Digest)->(ok:bool)
        ensures ok==digest_less(a,b)
    {a.a<b.a || (a.a==b.a && (a.b<b.b || (a.b==b.b && (a.c<b.c || (a.c==b.c && a.d<b.d)))))}
    pub fn key_lt(a:Key,b:Key)->(ok:bool)
        ensures ok==key_less(a,b)
    {digest_lt(a.id,b.id)||(equal_digest(a.id,b.id)&&digest_lt(a.data,b.data))}
    pub fn choose(a:Option<Key>,b:Option<Key>)->(k:Option<Key>)
        ensures k.is_none()==(a.is_none()&&b.is_none()),
          k.is_some() ==> ((a.is_some()&&k.unwrap()==a.unwrap())||(b.is_some()&&k.unwrap()==b.unwrap())),
          k.is_some() && a.is_some() ==> !key_less(a.unwrap(),k.unwrap()),
          k.is_some() && b.is_some() ==> !key_less(b.unwrap(),k.unwrap())
    {
        match (a,b){
          (Some(x),Some(y))=>{if key_lt(y,x){Some(y)}else{Some(x)}},
          (Some(x),None)=>Some(x),(None,Some(y))=>Some(y),(None,None)=>None,
        }
    }
    pub fn minimum(k:Key,candidates:&Vec<Key>)->(ok:bool)
        ensures ok==(forall|i:int| 0<=i<candidates@.len() ==> !#[trigger] key_less(candidates@[i],k))
    {
        let mut i=0usize;
        while i<candidates.len()
            invariant i<=candidates@.len(),forall|j:int| 0<=j<i ==> !#[trigger] key_less(candidates@[j],k)
            decreases candidates.len()-i
        {if key_lt(candidates[i],k){return false}i+=1;}
        true
    }

    // 2 — Parse the digest, count and counters directly from signed bytes.
    // The Rust caller cannot supply a different "expected digest".
    pub open spec fn word64(s:Seq<u8>,p:int)->u64 {
        ((s[p] as u64)<<56)|((s[p+1] as u64)<<48)|((s[p+2] as u64)<<40)|((s[p+3] as u64)<<32)|
        ((s[p+4] as u64)<<24)|((s[p+5] as u64)<<16)|((s[p+6] as u64)<<8)|(s[p+7] as u64)
    }
    pub fn read64(b:&Vec<u8>,p:usize)->(w:u64)
        requires p as int+8<=b@.len(),b@.len()<=usize::MAX
        ensures w==word64(b@,p as int)
    {
        ((b[p] as u64)<<56)|((b[p+1] as u64)<<48)|((b[p+2] as u64)<<40)|((b[p+3] as u64)<<32)|
        ((b[p+4] as u64)<<24)|((b[p+5] as u64)<<16)|((b[p+6] as u64)<<8)|(b[p+7] as u64)
    }
    pub open spec fn word32(s:Seq<u8>,p:int)->u32 {
        ((s[p] as u32)<<24)|((s[p+1] as u32)<<16)|((s[p+2] as u32)<<8)|(s[p+3] as u32)
    }
    pub fn read32(b:&Vec<u8>,p:usize)->(w:u32)
        requires p as int+4<=b@.len(),b@.len()<=usize::MAX
        ensures w==word32(b@,p as int)
    {((b[p] as u32)<<24)|((b[p+1] as u32)<<16)|((b[p+2] as u32)<<8)|(b[p+3] as u32)}
    pub open spec fn digest_at(s:Seq<u8>,p:int)->Digest {
        Digest{a:word64(s,p),b:word64(s,p+8),c:word64(s,p+16),d:word64(s,p+24)}
    }
    pub fn read_digest(b:&Vec<u8>,p:usize)->(d:Digest)
        requires p as int+32<=b@.len(),b@.len()<=usize::MAX
        ensures d==digest_at(b@,p as int)
    {Digest{a:read64(b,p),b:read64(b,p+8),c:read64(b,p+16),d:read64(b,p+24)}}
    pub fn read_counts(b:&Vec<u8>,p:usize)->(r:Vec<u64>)
        requires p as int+64<=b@.len(),b@.len()<=usize::MAX
        ensures r@.len()==8,forall|i:int| 0<=i<8 ==> #[trigger] r@[i]==word64(b@,p as int+8*i)
    {
        let mut r=Vec::new();let mut i=0usize;
        while i<8
            invariant i<=8,r@.len()==i,p as int+64<=b@.len(),b@.len()<=usize::MAX,
             forall|j:int| 0<=j<i ==> #[trigger] r@[j]==word64(b@,p as int+8*j)
            decreases 8-i
        {r.push(read64(b,p+8*i));i+=1;}r
    }
    pub fn decode_row(b:&Vec<u8>,p:usize)->(r:Row)
        requires p as int+96<=b@.len(),b@.len()<=usize::MAX
        ensures old::valid(r),r.key==(Key{id:digest_at(b@,p as int),data:digest_at(b@,p as int+32)}),
            forall|i:int| 0<=i<8 ==> #[trigger] r.counts@[i]==word32(b@,p as int+64+4*i) as u64
    {
        let key=Key{id:read_digest(b,p),data:read_digest(b,p+32)};
        let mut counts=Vec::new();let mut i=0usize;
        while i<8
            invariant i<=8,counts@.len()==i,p as int+96<=b@.len(),b@.len()<=usize::MAX,
              forall|j:int| 0<=j<i ==> #[trigger] counts@[j]==word32(b@,p as int+64+4*j) as u64
            decreases 8-i
        {counts.push(read32(b,p+64+4*i) as u64);i+=1;}
        Row{key,counts}
    }
    pub open spec fn row_at(b:Seq<u8>,p:int,r:Row)->bool {
        old::valid(r) && r.key==(Key{id:digest_at(b,p),data:digest_at(b,p+32)})
          && (forall|d:int| 0<=d<8 ==> #[trigger] r.counts@[d]==word32(b,p+64+4*d) as u64)
    }
    pub fn nonempty(r:&Row)->(ok:bool)
        requires old::valid(*r)
        ensures ok==(exists|d:int| 0<=d<8 && #[trigger] r.counts@[d]>0)
    {
        let mut i=0usize;
        while i<8
            invariant old::valid(*r),i<=8,forall|j:int| 0<=j<i ==> #[trigger] r.counts@[j]==0
            decreases 8-i
        {if r.counts[i]>0{return true}i+=1;}
        false
    }
    // The entire authenticated body is parsed by this real Rust function,
    // with an exact one-to-one association of rows and wire bytes.
    pub fn decode_body(body:&Vec<u8>)->(out:Option<Vec<Row>>)
        ensures out.is_some() ==> body@.len()<=MAX*ROW && body@.len()==out.unwrap()@.len()*ROW,
          out.is_some() ==> old::valid_rows(out.unwrap()@),
          out.is_some() ==> forall|i:int| 0<=i<out.unwrap()@.len() ==> #[trigger] row_at(body@,i*ROW,out.unwrap()@[i]),
          out.is_some() ==> forall|i:int| 0<i<out.unwrap()@.len() ==> #[trigger] key_less(out.unwrap()@[i-1].key,out.unwrap()@[i].key)
    {
        if body.len()>MAX*ROW||body.len()%ROW!=0{return None}
        let n=body.len()/ROW;let mut rows:Vec<Row>=Vec::new();let mut i=0usize;
        while i<n
            invariant body@.len()<=MAX*ROW,body@.len()==n as int*ROW,n<=MAX,i<=n,rows@.len()==i,
              old::valid_rows(rows@),
              forall|j:int| 0<=j<i ==> #[trigger] row_at(body@,j*ROW,rows@[j]),
              forall|j:int| 0<j<i ==> #[trigger] key_less(rows@[j-1].key,rows@[j].key)
            decreases n-i
        {
            let r=decode_row(body,i*ROW);assert(row_at(body@,i as int*ROW,r));
            if !nonempty(&r){return None}
            if i>0&&!key_lt(rows[i-1].key,r.key){return None}
            rows.push(r);i+=1;
        }
        Some(rows)
    }

    pub uninterp spec fn valid_signature(pk:Seq<u8>,alg:u8,header:Seq<u8>,sig:Seq<u8>)->bool;
    #[verifier::external_body]
    pub fn signature(pk:&Vec<u8>,alg:u8,header:&Vec<u8>,sig:&Vec<u8>)->(ok:bool)
        ensures ok==valid_signature(pk@,alg,header@,sig@)
    {crate::evd2_sign::verify(pk,alg,header,sig)}
    pub fn equal_digest(a:Digest,b:Digest)->(ok:bool)
        ensures ok==(a==b)
    {a.a==b.a&&a.b==b.b&&a.c==b.c&&a.d==b.d}
    pub fn authenticate(pk:&Vec<u8>,header:&Vec<u8>,sig:&Vec<u8>,body:&Vec<u8>)->(ok:bool)
        ensures ok ==> header@.len()==HEADER && sig@.len()==64 &&
            valid_signature(pk@,header@[345],header@,sig@) &&
            old::hash_spec(body@)==digest_at(header@,117) &&
            body@.len()==word32(header@,149) as int*ROW
    {
        if header.len()!=HEADER||sig.len()!=64{return false}
        let n=read32(header,149) as usize;
        if n>MAX||body.len()!=n*ROW{return false}
        if !signature(pk,header[345],header,sig){return false}
        equal_digest(old::hash(body),read_digest(header,117))
    }

    // Central acceptance theorem, used on the actual receiver/read path.
    // Success establishes signature, exact body decoding, and signed counts.
    pub fn accept_body(pk:&Vec<u8>,header:&Vec<u8>,sig:&Vec<u8>,body:&Vec<u8>)->(out:Option<Vec<Row>>)
        ensures out.is_some() ==> header@.len()==HEADER && sig@.len()==64 &&
          valid_signature(pk@,header@[345],header@,sig@) &&
          old::hash_spec(body@)==digest_at(header@,117) &&
          merkle_of_body(body@)==digest_at(header@,153) &&
          body@.len()==word32(header@,149) as int*ROW &&
          body@.len()==out.unwrap()@.len()*ROW,
          out.is_some() ==> forall|i:int| 0<=i<out.unwrap()@.len() ==> #[trigger] row_at(body@,i*ROW,out.unwrap()@[i]),
          out.is_some() ==> forall|d:int| 0<=d<8 ==> #[trigger] word64(header@,281+8*d) as int==
              word64(header@,217+8*d) as int+column(out.unwrap()@,d)
    {
        if !authenticate(pk,header,sig,body){return None}
        let rows=match decode_body(body){Some(v)=>v,None=>return None};
        let root=match body_root(body){Some(v)=>v,None=>return None};
        if !equal_digest(root,read_digest(header,153)){return None}
        let before=read_counts(header,217);let after=read_counts(header,281);
        if !transition(&before,&rows,&after){return None}
        assert forall|d:int| 0<=d<8 implies #[trigger] word64(header@,281+8*d) as int==
              word64(header@,217+8*d) as int+column(rows@,d) by {
            assert(before@[d]==word64(header@,217+8*d));
            assert(after@[d]==word64(header@,281+8*d));
        }
        Some(rows)
    }

    // 3 — Merkle proof uses an exact, domain-separated parent function.
    // No collision-free axiom. Cryptographic resistance is an assumption.
    pub uninterp spec fn leaf_spec(row:Seq<u8>)->Digest;
    pub uninterp spec fn parent_spec(l:Digest,r:Digest)->Digest;
    #[verifier::external_body]
    pub fn leaf(row:&Vec<u8>)->(h:Digest)
        ensures h==leaf_spec(row@)
    {crate::evd2_io::leaf_hash(row)}
    #[verifier::external_body]
    pub fn node(l:Digest,r:Digest)->(h:Digest)
        ensures h==parent_spec(l,r)
    {crate::evd2_io::node_hash(l,r)}
    pub open spec fn parent_at(s:Seq<Digest>,i:int)->Digest {
        parent_spec(s[2*i],if 2*i+1<s.len(){s[2*i+1]}else{s[2*i]})
    }
    pub fn level(s:&Vec<Digest>)->(r:Vec<Digest>)
        ensures r@.len()==(s@.len()+1)/2,
          forall|i:int| 0<=i<r@.len() ==> #[trigger] r@[i]==parent_at(s@,i)
    {
        let mut r=Vec::new();let mut i=0usize;
        while i<s.len()
            invariant i<=s@.len()+1,i as int==2*r@.len() || (i==s@.len() && i as int+1==2*r@.len()),
             forall|j:int| 0<=j<r@.len() ==> #[trigger] r@[j]==parent_at(s@,j)
            decreases s.len()-i
        {
            let j=if i+1<s.len(){i+1}else{i};
            let h=node(s[i],s[j]);r.push(h);
            if j==i {i+=1;}else{i+=2;}
        }
        r
    }
    pub open spec fn next_level(s:Seq<Digest>)->Seq<Digest>{
        Seq::new(((s.len()+1)/2) as nat,|i:int|parent_at(s,i))
    }
    pub open spec fn tree_root(s:Seq<Digest>,empty:Digest)->Digest
        decreases s.len()
    {
        if s.len()==0{empty}
        else if s.len()==1{s[0]}
        else{tree_root(next_level(s),empty)}
    }
    pub fn merkle_root(leaves:Vec<Digest>,empty:Digest)->(root:Digest)
        ensures root==tree_root(leaves@,empty)
    {
        let ghost original=leaves@;
        let mut current=leaves;
        while current.len()>1
            invariant tree_root(current@,empty)==tree_root(original,empty)
            decreases current.len()
        {
            let ghost previous=current@;
            let next=level(&current);
            assert(next@=~=next_level(previous));
            current=next;
        }
        if current.len()==0{empty}else{current[0]}
    }
    fn row_bytes(body:&Vec<u8>,p:usize)->(r:Vec<u8>)
        requires p as int+ROW<=body@.len(),body@.len()<=usize::MAX
        ensures r@==body@.subrange(p as int,p as int+ROW)
    {
        let mut r=Vec::new();let mut i=0usize;
        while i<ROW
            invariant i<=ROW,p as int+ROW<=body@.len(),body@.len()<=usize::MAX,
              r@==body@.subrange(p as int,p as int+i as int)
            decreases ROW-i
        {
            r.push(body[p+i]);
            assert(body@.subrange(p as int,p as int+i as int).push(body@[p as int+i as int])=~=body@.subrange(p as int,p as int+i as int+1));
            i+=1;
        }
        r
    }
    pub open spec fn leaves_of_body(body:Seq<u8>)->Seq<Digest>{
        Seq::new((body.len()/(ROW as nat)) as nat,|i:int| leaf_spec(body.subrange(i*ROW,(i+1)*ROW)))
    }
    pub open spec fn merkle_of_body(body:Seq<u8>)->Digest{
        tree_root(leaves_of_body(body),old::hash_spec(seq![2u8]))
    }
    pub fn body_root(body:&Vec<u8>)->(root:Option<Digest>)
        ensures root.is_some() ==> root.unwrap()==merkle_of_body(body@)
    {
        if body.len()>MAX*ROW||body.len()%ROW!=0{return None}
        let n=body.len()/ROW;let mut leaves=Vec::new();let mut i=0usize;
        while i<n
            invariant body@.len()<=MAX*ROW,body@.len()==n as int*ROW,n<=MAX,i<=n,leaves@.len()==i,
              forall|j:int| 0<=j<i ==> #[trigger] leaves@[j]==leaf_spec(body@.subrange(j*ROW,(j+1)*ROW))
            decreases n-i
        {
            let row=row_bytes(body,i*ROW);leaves.push(leaf(&row));i+=1;
        }
        assert(leaves@=~=leaves_of_body(body@));
        let mut tag=Vec::new();tag.push(2u8);assert(tag@=~=seq![2u8]);
        Some(merkle_root(leaves,old::hash(&tag)))
    }

    pub open spec fn path_fold(h:Digest,index:nat,path:Seq<Digest>)->Digest
        decreases path.len()
    {
        if path.len()==0 {h}
        else {path_fold(if index%2==0{parent_spec(h,path[0])}else{parent_spec(path[0],h)},index/2,path.drop_first())}
    }
    pub fn verify_path(row:&Vec<u8>,index:usize,path:&Vec<Digest>,root:Digest)->(ok:bool)
        ensures ok==(path_fold(leaf_spec(row@),index as nat,path@)==root)
    {
        let mut h=leaf(row);let mut idx=index;let mut i=0usize;
        assert(path@.skip(0)=~=path@);
        while i<path.len()
            invariant i<=path@.len(),path_fold(h,idx as nat,path@.skip(i as int))==path_fold(leaf_spec(row@),index as nat,path@)
            decreases path.len()-i
        {
            let ghost tail=path@.skip(i as int);
            assert(tail[0]==path@[i as int]);
            assert(tail.drop_first()=~=path@.skip(i as int+1));
            h=if idx%2==0{node(h,path[i])}else{node(path[i],h)};
            idx/=2;i+=1;
        }
        assert(path@.skip(i as int).len()==0);
        equal_digest(h,root)
    }

    // 4 — A durable pending batch must be linked to the exact next header.
    // The concrete filesystem and its durable write are trusted primitives.
    pub fn header_matches(block:&Vec<u8>,header:&Vec<u8>)->(ok:bool)
        ensures ok==(header@.len()==SIGNED && block@.len()>=SIGNED && block@.take(SIGNED as int)==header@)
    {
        if header.len()!=SIGNED||block.len()<SIGNED{return false}
        let mut i=0;
        while i<SIGNED
            invariant i<=SIGNED,header@.len()==SIGNED,block@.len()>=SIGNED,
              forall|j:int| 0<=j<i ==> #[trigger] block@[j]==header@[j]
            decreases SIGNED-i
        {if block[i]!=header[i]{return false}i+=1;}
        assert(block@.take(SIGNED as int)=~=header@);true
    }
    struct SegmentToken { header:Ghost<Seq<u8>> }
    #[verifier::external_body]
    fn persist(dir:&Vec<u8>,file:&Vec<u8>,block:&Vec<u8>,header:&Vec<u8>)->(t:Option<SegmentToken>)
        requires header@.len()==SIGNED,block@.len()>=SIGNED,block@.take(SIGNED as int)==header@
        ensures t.is_some() ==> t.unwrap().header@==header@
    {if crate::evd2_io::persist_segment(dir,file,block).is_ok(){Some(SegmentToken{header:Ghost(header@)})}else{None}}
    #[verifier::external_body]
    fn publish(dir:&Vec<u8>,header:&Vec<u8>,token:SegmentToken)->bool
        requires token.header@==header@
    {let _=token;crate::evd2_io::publish_head(dir,header).is_ok()}
    pub fn commit(dir:&Vec<u8>,file:&Vec<u8>,block:&Vec<u8>,header:&Vec<u8>)->(ok:bool)
        ensures ok ==> header@.len()==SIGNED && block@.len()>=SIGNED && block@.take(SIGNED as int)==header@
    {
        if !header_matches(block,header){return false}
        let t=match persist(dir,file,block,header){Some(t)=>t,None=>return false};
        publish(dir,header,t)
    }
    // A recovered pending record is bound to the exact predecessor and
    // transaction hash in the signed header, not to an arbitrary block.
    pub fn wal_binding(wal:&Vec<u8>,header:&Vec<u8>,body:&Vec<u8>)->(ok:bool)
        ensures ok ==> wal@.len()>=61 && header@.len()==HEADER &&
             old::hash_spec(wal@)==digest_at(header@,185) &&
             digest_at(wal@,4)==digest_at(header@,85) &&
             word64(wal@,53)==word64(header@,61) && wal@[52]==header@[4] &&
             wal@.subrange(36,52)==header@.subrange(69,85) &&
             wal@.skip(61)==body@
    {
        if wal.len()<61||header.len()!=HEADER||wal.len()-61!=body.len(){return false}
        let mut i=0usize;
        while i<16
            invariant i<=16,wal@.len()>=61,header@.len()==HEADER,
              forall|j:int| 0<=j<i ==> #[trigger] wal@[36+j]==header@[69+j]
            decreases 16-i
        {if wal[36+i]!=header[69+i]{return false}i+=1;}
        assert forall|k:int| 0<=k<16 implies #[trigger] wal@.subrange(36,52)[k]==header@.subrange(69,85)[k] by {assert(wal@[36+k]==header@[69+k]);}
        assert(wal@.subrange(36,52)=~=header@.subrange(69,85));
        let mut j=0usize;
        while j<body.len()
            invariant wal@.len()>=61,body@.len()==wal@.len()-61,wal@.len()<=usize::MAX,j<=body@.len(),
            forall|k:int| 0<=k<j ==> #[trigger] wal@[61+k]==body@[k]
            decreases body.len()-j
        {if wal[61+j]!=body[j]{return false}j+=1;}
        assert forall|k:int| 0<=k<body@.len() implies #[trigger] wal@.skip(61)[k]==body@[k] by {assert(wal@[61+k]==body@[k]);}
        assert(wal@.skip(61)=~=body@);
        equal_digest(old::hash(wal),read_digest(header,185)) &&
        equal_digest(read_digest(wal,4),read_digest(header,85)) &&
        read64(wal,53)==read64(header,61) && wal[52]==header[4]
    }
    #[derive(Copy,Clone,Debug,PartialEq,Eq)]
    pub enum Recovery { AlreadyCommitted, Apply, Conflict }
    // A replay of the same durable transaction must not add its counts twice.
    // The signed head stores the exact transaction digest.
    pub fn recovery(head_seq:u64,head_hash:Digest,head_wal:Digest,wal_prev:Digest,wal_hash:Digest)->(r:Recovery)
        ensures matches!(r,Recovery::AlreadyCommitted)==(head_seq>0&&head_wal==wal_hash),
          matches!(r,Recovery::Apply)==(!(head_seq>0&&head_wal==wal_hash)&&head_hash==wal_prev),
          matches!(r,Recovery::Conflict)==(!(head_seq>0&&head_wal==wal_hash)&&head_hash!=wal_prev)
    {
        if head_seq>0&&equal_digest(head_wal,wal_hash){Recovery::AlreadyCommitted}
        else if equal_digest(head_hash,wal_prev){Recovery::Apply}
        else{Recovery::Conflict}
    }
    struct AnchorToken{ file:Ghost<Seq<u8>>,header:Ghost<Seq<u8>> }
    #[verifier::external_body]
    fn anchor(dir:&Vec<u8>,file:&Vec<u8>,header:&Vec<u8>)->(t:Option<AnchorToken>)
        ensures t.is_some() ==> t.unwrap().file@==file@ && t.unwrap().header@==header@
    {if crate::evd2_io::publish_anchor(dir,header).is_ok(){Some(AnchorToken{file:Ghost(file@),header:Ghost(header@)})}else{None}}
    #[verifier::external_body]
    fn delete(dir:&Vec<u8>,file:&Vec<u8>,header:&Vec<u8>,token:AnchorToken)->bool
        requires token.file@==file@,token.header@==header@
    {let _=token;crate::evd2_io::erase(dir,file).is_ok()}
    pub fn purge(dir:&Vec<u8>,file:&Vec<u8>,header:&Vec<u8>,now:u64,time:u64)->(ok:bool)
        ensures ok ==> now as int>=time as int+86400
    {
        if !old::eligible(now,time){return false}
        let t=match anchor(dir,file,header){Some(t)=>t,None=>return false};
        delete(dir,file,header,t)
    }

}
