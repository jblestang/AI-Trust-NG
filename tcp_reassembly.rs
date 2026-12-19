// Reassembly of normalized TCP data segments (offsets relative to SYN+1).
// IP/TCP header parsing and offset normalization are outside Verus.
use vstd::prelude::*;

verus! {
    pub struct Segment {
        pub offset: usize,
        pub bytes: Vec<u8>,
    }
    pub open spec fn covers(seg: Segment, pos:int) -> bool {
        seg.offset as int <= pos < seg.offset as int + seg.bytes@.len()
    }
    pub open spec fn covered(segments: Seq<Segment>, pos:int) -> bool {
        exists|i:int| 0<=i<segments.len() && #[trigger] covers(segments[i],pos)
    }
    pub open spec fn matches(seg: Segment, slots: Seq<Option<u8>>) -> bool {
        seg.offset as int + seg.bytes@.len() <= slots.len()
        && (forall|j:int| 0<=j<seg.bytes@.len() ==>
            #[trigger] slots[seg.offset as int+j] == Some(seg.bytes@[j]))
    }

    fn place(mut slots: Vec<Option<u8>>, seg: &Segment) -> (ret: Option<Vec<Option<u8>>>)
        ensures ret.is_some() ==> ret.unwrap()@.len() == slots@.len(),
            ret.is_some() ==> matches(*seg,ret.unwrap()@),
            ret.is_some() ==> (forall|p:int| 0<=p<slots@.len() && slots@[p].is_some()
                ==> #[trigger] ret.unwrap()@[p] == slots@[p]),
            ret.is_some() ==> (forall|p:int| 0<=p<slots@.len() && !covers(*seg,p)
                ==> #[trigger] ret.unwrap()@[p] == slots@[p])
    {
        if seg.offset>slots.len() || seg.bytes.len()>slots.len()-seg.offset {return None;}
        let ghost before=slots@;
        let mut j=0usize;
        while j<seg.bytes.len()
            invariant j<=seg.bytes@.len(), slots@.len()==before.len(),
                seg.offset as int+seg.bytes@.len()<=slots@.len(), slots@.len()<=usize::MAX,
                forall|p:int| 0<=p<before.len() && before[p].is_some() ==> #[trigger] slots@[p]==before[p],
                forall|p:int| 0<=p<before.len() && !(seg.offset as int<=p<seg.offset as int+j)
                    ==> #[trigger] slots@[p]==before[p],
                forall|k:int| 0<=k<j ==> #[trigger] slots@[seg.offset as int+k]==Some(seg.bytes@[k])
            decreases seg.bytes.len()-j
        {
            let at=seg.offset+j;
            let b=seg.bytes[j];
            match slots[at] {
                Some(x) => {if x!=b {return None;}},
                None => {slots.set(at,Some(b));},
            }
            j+=1;
        }
        Some(slots)
    }

    // Success proves every input byte agrees with the result, and every output
    // byte is covered by at least one captured segment. Missing or conflicting
    // bytes are rejected; identical TCP retransmissions are admissible.
    pub fn assemble(segments: &Vec<Segment>, n:usize) -> (ret: Option<Vec<u8>>)
        ensures ret.is_some() ==> ret.unwrap()@.len()==n,
            ret.is_some() ==> (forall|i:int| 0<=i<segments@.len() ==>
                segments@[i].offset as int + segments@[i].bytes@.len() <= n),
            ret.is_some() ==> (forall|i:int,j:int| 0<=i<segments@.len() && 0<=j<segments@[i].bytes@.len()
                ==> #[trigger] ret.unwrap()@[segments@[i].offset as int+j] == segments@[i].bytes@[j]),
            ret.is_some() ==> (forall|p:int| 0<=p<n ==> #[trigger] covered(segments@,p))
    {
        let mut slots:Vec<Option<u8>>=Vec::new();
        let mut j=0usize;
        while j<n
            invariant j<=n, slots@.len()==j,
                forall|p:int| 0<=p<j ==> #[trigger] slots@[p]==None
            decreases n-j
        {
            slots.push(None);
            j+=1;
        }
        assert forall|p:int| 0<=p<n && slots@[p].is_some() implies
            exists|k:int| 0<=k<0 && #[trigger] covers(segments@[k],p) by {
            assert(slots@[p]==None);
        }
        let mut i=0usize;
        while i<segments.len()
            invariant i<=segments@.len(), slots@.len()==n,
                forall|k:int| 0<=k<i ==> #[trigger] matches(segments@[k],slots@),
                forall|p:int| #![trigger slots@[p]] 0<=p<n && slots@[p].is_some()
                    ==> exists|k:int| 0<=k<i && #[trigger] covers(segments@[k],p)
            decreases segments.len()-i
        {
            let ghost old_slots=slots@;
            let ghost seg=segments@[i as int];
            match place(slots,&segments[i]) {
                None=>return None,
                Some(new_slots)=>{
                    assert forall|k:int| 0<=k<i+1 implies #[trigger] matches(segments@[k],new_slots@) by {
                        if k==i {assert(matches(seg,new_slots@));}
                        else {
                            assert(matches(segments@[k],old_slots));
                            assert forall|q:int| 0<=q<segments@[k].bytes@.len() implies
                                #[trigger] new_slots@[segments@[k].offset as int+q] == Some(segments@[k].bytes@[q]) by {
                                let at=segments@[k].offset as int+q;
                                assert(old_slots[at]==Some(segments@[k].bytes@[q]));
                            }
                        }
                    }
                    assert forall|p:int| #![trigger new_slots@[p]] 0<=p<n && new_slots@[p].is_some()
                        implies exists|k:int| 0<=k<i+1 && #[trigger] covers(segments@[k],p) by {
                        if covers(seg,p) {
                            assert(covers(segments@[i as int],p));
                        } else {
                            assert(new_slots@[p]==old_slots[p]);
                            assert(exists|k:int| 0<=k<i && #[trigger] covers(segments@[k],p));
                        }
                    }
                    slots=new_slots;
                    i+=1;
                }
            }
        }
        let mut out:Vec<u8>=Vec::new();
        j=0;
        while j<n
            invariant j<=n, i==segments@.len(), slots@.len()==n, out@.len()==j,
                forall|k:int| 0<=k<i ==> #[trigger] matches(segments@[k],slots@),
                forall|p:int| #![trigger slots@[p]] 0<=p<n && slots@[p].is_some()
                    ==> exists|k:int| 0<=k<i && #[trigger] covers(segments@[k],p),
                forall|p:int| 0<=p<j ==> #[trigger] slots@[p]==Some(out@[p])
            decreases n-j
        {
            match slots[j] {None=>return None,Some(b)=>out.push(b),}
            j+=1;
        }
        assert forall|k:int| 0<=k<segments@.len() implies
            segments@[k].offset as int+segments@[k].bytes@.len()<=n by {
            assert(matches(segments@[k],slots@));
        }
        assert forall|k:int,q:int| 0<=k<segments@.len() && 0<=q<segments@[k].bytes@.len() implies
            #[trigger] out@[segments@[k].offset as int+q]==segments@[k].bytes@[q] by {
            assert(matches(segments@[k],slots@));
            let at=segments@[k].offset as int+q;
            assert(slots@[at]==Some(segments@[k].bytes@[q]));
        }
        assert forall|p:int| 0<=p<n implies #[trigger] covered(segments@,p) by {
            assert(slots@[p]==Some(out@[p]));
            assert(slots@[p].is_some());
            assert(exists|k:int| 0<=k<segments@.len() && #[trigger] covers(segments@[k],p));
        }
        Some(out)
    }
}
