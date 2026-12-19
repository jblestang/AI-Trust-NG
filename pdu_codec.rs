// Canonical PDU representation: tokens [type-id, original-date, field-id,
// field-value, ...]. IDs are exactly four bytes (network order).
// One byte token count, then one byte length + raw bytes per token.
// No semantic decoding of original date or field values.
use vstd::prelude::*;

verus! {
    pub open spec fn views(xs: Seq<Vec<u8>>) -> Seq<Seq<u8>> {
        Seq::new(xs.len(), |i:int| xs[i]@)
    }
    pub open spec fn bounded(xs: Seq<Seq<u8>>) -> bool {
        forall|i:int| 0 <= i < xs.len() ==> #[trigger] xs[i].len() <= 255
    }
    pub open spec fn well_formed(xs: Seq<Seq<u8>>) -> bool {
        2 <= xs.len() <= 254
        && xs.len() % 2 == 0
        && bounded(xs)
        && xs[0].len() == 4 && xs[1].len() > 0
        && (forall|i:int| 2 <= i < xs.len() && i % 2 == 0 ==> #[trigger] xs[i].len() == 4)
    }
    pub open spec fn body(xs: Seq<Seq<u8>>) -> Seq<u8>
        decreases xs.len()
    {
        if xs.len() == 0 { Seq::empty() }
        else { seq![xs[0].len() as u8] + xs[0] + body(xs.drop_first()) }
    }
    pub open spec fn canonical(xs: Seq<Seq<u8>>) -> Seq<u8> {
        seq![xs.len() as u8] + body(xs)
    }
    proof fn bounded_tail(xs: Seq<Seq<u8>>)
        requires bounded(xs), xs.len() > 0
        ensures bounded(xs.drop_first())
    {
        assert forall|i:int| 0 <= i < xs.drop_first().len() implies
            #[trigger] xs.drop_first()[i].len() <= 255 by {
            assert(xs.drop_first()[i] == xs[i+1]);
        }
    }

    // Every length-prefixed token can be recovered uniquely. No cryptographic
    // assumption here: this lemma is a mathematical proof of injectivity.
    pub proof fn body_injective(xs: Seq<Seq<u8>>, ys: Seq<Seq<u8>>)
        requires bounded(xs), bounded(ys), body(xs) == body(ys)
        ensures xs == ys
        decreases xs.len()
    {
        if xs.len() == 0 {
            if ys.len() > 0 {
                assert(body(ys).len() >= 1);
                assert(false);
            }
            assert(xs =~= ys);
        } else {
            assert(body(xs).len() >= 1);
            if ys.len() == 0 { assert(false); }
            assert(body(xs)[0] == xs[0].len() as u8);
            assert(body(ys)[0] == ys[0].len() as u8);
            assert(xs[0].len() <= 255 && ys[0].len() <= 255);
            assert(xs[0].len() == ys[0].len());
            assert forall|i:int| 0 <= i < xs[0].len() implies
                xs[0][i] == ys[0][i] by {
                assert(xs[0][i] == body(xs)[i+1]);
                assert(ys[0][i] == body(ys)[i+1]);
            }
            assert(xs[0] =~= ys[0]);
            let x = xs.drop_first();
            let y = ys.drop_first();
            assert(body(x).len() == body(y).len());
            assert forall|i:int| 0 <= i < body(x).len() implies
                body(x)[i] == body(y)[i] by {
                assert(body(x)[i] == body(xs)[i+1+xs[0].len()]);
                assert(body(y)[i] == body(ys)[i+1+ys[0].len()]);
            }
            assert(body(x) =~= body(y));
            bounded_tail(xs);
            bounded_tail(ys);
            body_injective(x,y);
            assert(xs.len()==ys.len());
            assert forall|i:int| 0<=i<xs.len() implies xs[i]==ys[i] by {
                if i==0 { assert(xs[0]==ys[0]); }
                else { assert(xs[i]==x[i-1]); assert(ys[i]==y[i-1]); }
            }
            assert(xs =~= ys);
        }
    }
    pub proof fn canonical_injective(xs: Seq<Seq<u8>>, ys: Seq<Seq<u8>>)
        requires well_formed(xs), well_formed(ys), canonical(xs) == canonical(ys)
        ensures xs == ys
    {
        assert(canonical(xs).len()==1+body(xs).len());
        assert(canonical(ys).len()==1+body(ys).len());
        assert(body(xs).len()==body(ys).len());
        assert forall|i:int| 0<=i<body(xs).len() implies body(xs)[i]==body(ys)[i] by {
            assert(body(xs)[i]==canonical(xs)[i+1]);
            assert(body(ys)[i]==canonical(ys)[i+1]);
        }
        assert(body(xs) =~= body(ys));
        body_injective(xs,ys);
    }

    pub fn shape(tokens: &Vec<Vec<u8>>) -> (ok: bool)
        ensures ok == well_formed(views(tokens@))
    {
        let n=tokens.len();
        if n<2 || n>254 || n%2!=0 {return false;}
        if tokens[0].len()!=4 || tokens[1].len()==0 {return false;}
        let mut i=0usize;
        while i<n
            invariant n==tokens@.len(), 2<=n<=254, n%2==0,
                tokens@[0]@.len()==4, tokens@[1]@.len()>0,
                i<=n,
                forall|j:int| 0<=j<i ==> #[trigger] tokens@[j]@.len()<=255,
                forall|j:int| 2<=j<i && j%2==0 ==> #[trigger] tokens@[j]@.len()==4
            decreases n-i
        {
            if tokens[i].len()>255 || (i>=2 && i%2==0 && tokens[i].len()!=4) {
                assert(views(tokens@)[i as int] == tokens@[i as int]@);
                return false;
            }
            i+=1;
        }
        assert forall|j:int| 0<=j<views(tokens@).len() implies
            #[trigger] views(tokens@)[j].len()<=255 by {
            assert(views(tokens@)[j] == tokens@[j]@);
        }
        assert forall|j:int| 2<=j<views(tokens@).len() && j%2==0 implies
            #[trigger] views(tokens@)[j].len()==4 by {
            assert(views(tokens@)[j] == tokens@[j]@);
        }
        true
    }

    fn append_token(mut out: Vec<u8>, token: &Vec<u8>) -> (res: Vec<u8>)
        requires token@.len() <= 255
        ensures res@ == out@ + seq![token@.len() as u8] + token@
    {
        let ghost initial=out@;
        out.push(token.len() as u8);
        let mut j=0usize;
        while j<token.len()
            invariant j<=token@.len(),
                out@ == initial + seq![token@.len() as u8] + token@.take(j as int)
            decreases token.len()-j
        {
            out.push(token[j]);
            assert(token@.take(j as int).push(token@[j as int]) =~= token@.take(j as int+1));
            j+=1;
        }
        out
    }

    // Actual executable serializer used by A.
    pub fn serialize(tokens: &Vec<Vec<u8>>) -> (res: Option<Vec<u8>>)
        ensures res.is_some() == well_formed(views(tokens@)),
            res.is_some() ==> res.unwrap()@ == canonical(views(tokens@))
    {
        if !shape(tokens) {return None;}
        let ghost xs=views(tokens@);
        let mut out=Vec::new();
        out.push(tokens.len() as u8);
        let mut i=0usize;
        assert(xs.skip(0) =~= xs);
        assert(out@ =~= seq![xs.len() as u8]);
        while i<tokens.len()
            invariant i<=tokens@.len(), xs==views(tokens@), well_formed(xs),
                out@ + body(xs.skip(i as int)) == canonical(xs)
            decreases tokens.len()-i
        {
            let ghost tail = xs.skip(i as int);
            assert(tail[0]==tokens@[i as int]@);
            assert(tail.drop_first() =~= xs.skip(i as int+1));
            assert(body(tail) == seq![tail[0].len() as u8]+tail[0]+body(tail.drop_first()));
            let ghost previous=out@;
            out=append_token(out,&tokens[i]);
            assert(out@ + body(xs.skip(i as int+1)) =~= previous + body(tail));
            i+=1;
        }
        assert(xs.skip(i as int).len()==0);
        Some(out)
    }
    proof fn body_push(xs:Seq<Seq<u8>>, token:Seq<u8>)
        requires token.len()<=255
        ensures body(xs.push(token)) == body(xs) + seq![token.len() as u8] + token
        decreases xs.len()
    {
        if xs.len()==0 {
            assert(xs.push(token).len()==1);
            assert(xs.push(token).drop_first().len()==0);
            assert(body(xs.push(token).drop_first()) =~= Seq::<u8>::empty());
            assert(body(xs) =~= Seq::<u8>::empty());
            assert(xs.push(token)[0]==token);
            assert(body(xs.push(token)) =~= body(xs)+seq![token.len() as u8]+token);
        } else {
            assert(xs.push(token).drop_first() =~= xs.drop_first().push(token));
            body_push(xs.drop_first(),token);
            assert(body(xs.push(token)) =~= body(xs)+seq![token.len() as u8]+token);
        }
    }

    fn take_token(wire:&Vec<u8>, pos:usize) -> (ret:Option<(Vec<u8>,usize)>)
        requires pos<=wire@.len()
        ensures ret.is_some() ==> pos<wire@.len(),
            ret.is_some() ==> ret.unwrap().1<=wire@.len(),
            ret.is_some() ==> ret.unwrap().0@.len()==wire@[pos as int] as int,
            ret.is_some() ==> ret.unwrap().1 as int==pos as int+1+ret.unwrap().0@.len(),
            ret.is_some() ==> ret.unwrap().0@ == wire@.subrange(pos as int+1,ret.unwrap().1 as int)
    {
        if pos==wire.len() {return None;}
        let n=wire[pos] as usize;
        if n>wire.len()-pos-1 {return None;}
        let mut token=Vec::new();
        let mut j=0usize;
        while j<n
            invariant j<=n,n<=wire@.len()-pos-1,pos<wire@.len(),wire@.len()<=usize::MAX,
                token@ == wire@.subrange(pos as int+1,pos as int+1+j as int)
            decreases n-j
        {
            token.push(wire[pos+1+j]);
            assert(token@ =~= wire@.subrange(pos as int+1,pos as int+2+j as int));
            j+=1;
        }
        Some((token,pos+1+n))
    }
    // Actual receiver-side PDU parser. Success entails exact canonical
    // reconstruction, including every field and the original date.
    pub fn deserialize(wire:&Vec<u8>) -> (ret:Option<Vec<Vec<u8>>>)
        ensures ret.is_some() ==> well_formed(views(ret.unwrap()@)),
            ret.is_some() ==> wire@ == canonical(views(ret.unwrap()@))
    {
        if wire.len()==0 {return None;}
        let n=wire[0] as usize;
        let mut pos=1usize;
        let mut tokens:Vec<Vec<u8>>=Vec::new();
        assert(views(tokens@).len()==0);
        assert(wire@.take(1) =~= seq![wire@[0]]);
        let mut i=0usize;
        while i<n
            invariant i<=n, tokens@.len()==i, 1<=pos<=wire@.len(),
                wire@.len()>0, n==wire@[0] as int,
                wire@.take(pos as int) == seq![wire@[0]]+body(views(tokens@))
            decreases n-i
        {
            let (token,end)=match take_token(wire,pos) {None=>return None,Some(x)=>x};
            let ghost old=views(tokens@);
            let ghost t=token@;
            let ghost piece=seq![wire@[pos as int]]+t;
            assert(wire@.take(end as int) =~= wire@.take(pos as int)+piece);
            tokens.push(token);
            assert(views(tokens@) =~= old.push(t));
            proof { body_push(old,t); }
            assert(body(views(tokens@)) =~= body(old)+piece);
            assert(wire@.take(end as int) =~= seq![wire@[0]]+body(views(tokens@)));
            pos=end;
            i+=1;
        }
        if pos!=wire.len() || !shape(&tokens) {return None;}
        assert(wire@.take(pos as int) =~= wire@);
        Some(tokens)
    }

}
