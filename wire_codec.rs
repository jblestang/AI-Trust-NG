// Common TCP/UDP framing. Length is a four-byte network-order BODY length.
use vstd::prelude::*;

verus! {
    pub open spec fn body_len(w:Seq<u8>, pos:int) -> int
        recommends 0<=pos, pos+4<=w.len()
    {
        w[pos] as int*16777216 + w[pos+1] as int*65536 + w[pos+2] as int*256 + w[pos+3] as int
    }
    pub fn length(w:&Vec<u8>,pos:usize)->(ret:Option<usize>)
        ensures ret.is_some() == (pos as int+4<=w@.len() && 60<=body_len(w@,pos as int)<=1160),
            ret.is_some() ==> ret.unwrap() as int==body_len(w@,pos as int)
    {
        if pos>w.len() || w.len()-pos<4 {return None;}
        let l=(w[pos] as u64)*16777216+(w[pos+1] as u64)*65536+(w[pos+2] as u64)*256+(w[pos+3] as u64);
        if l<60 || l>1160 {return None;}
        Some(l as usize)
    }

    pub fn frame_at(w:&Vec<u8>,pos:usize)->(ret:Option<(Vec<u8>,usize)>)
        ensures ret.is_some() == (pos as int+4<=w@.len() && 60<=body_len(w@,pos as int)<=1160
                && pos as int+4+body_len(w@,pos as int)<=w@.len()),
            ret.is_some() ==> ret.unwrap().1 as int==pos as int+4+body_len(w@,pos as int),
            ret.is_some() ==> ret.unwrap().0@==w@.subrange(pos as int,ret.unwrap().1 as int)
    {
        let n=match length(w,pos) {None=>return None,Some(n)=>n};
        assert(pos as int+4<=w@.len());
        if n>w.len()-pos-4 {return None;}
        let end=pos+4+n;
        let mut frame=Vec::new();
        let mut i=pos;
        while i<end
            invariant pos<=i<=end, end<=w@.len(), w@.len()<=usize::MAX,
                frame@==w@.subrange(pos as int,i as int)
            decreases end-i
        {
            frame.push(w[i]);
            assert(frame@ =~= w@.subrange(pos as int,i as int+1));
            i+=1;
        }
        Some((frame,end))
    }
    pub struct Frame {
        pub start:usize,
        pub end:usize,
        pub bytes:Vec<u8>,
    }
    pub open spec fn exact_frame(w:Seq<u8>, f:Frame)->bool {
        f.start as int+4<=f.end as int<=w.len()
        && 60<=body_len(w,f.start as int)<=1160
        && f.end as int==f.start as int+4+body_len(w,f.start as int)
        && f.bytes@==w.subrange(f.start as int,f.end as int)
    }
    pub fn split(w:&Vec<u8>)->(ret:Option<Vec<Frame>>)
        ensures ret.is_some() ==> ret.unwrap()@.len()<=100000,
            ret.is_some() ==> (ret.unwrap()@.len()==0 ==> w@.len()==0),
            ret.is_some() ==> (ret.unwrap()@.len()>0 ==> ret.unwrap()@[ret.unwrap()@.len()-1].end==w@.len()),
            ret.is_some() ==> (forall|i:int| 0<=i<ret.unwrap()@.len() ==>
                #[trigger] exact_frame(w@,ret.unwrap()@[i])),
            ret.is_some() ==> (forall|i:int| 0<=i<ret.unwrap()@.len() ==>
                #[trigger] ret.unwrap()@[i].start == (if i==0 {0} else {ret.unwrap()@[i-1].end}))
    {
        let mut frames:Vec<Frame>=Vec::new();
        let mut pos=0usize;
        while pos<w.len()
            invariant pos<=w@.len(), frames@.len()<=100000,
                frames@.len()==0 ==> pos==0,
                frames@.len()>0 ==> frames@[frames@.len()-1].end==pos,
                forall|i:int| 0<=i<frames@.len() ==> #[trigger] exact_frame(w@,frames@[i]),
                forall|i:int| 0<=i<frames@.len() ==> #[trigger] frames@[i].start==(if i==0 {0} else {frames@[i-1].end}),
            decreases w.len()-pos
        {
            if frames.len()==100000 {return None;}
            let (bytes,end)=match frame_at(w,pos) {None=>return None,Some(x)=>x};
            let f=Frame {start:pos,end,bytes};
            assert(exact_frame(w@,f));
            frames.push(f);
            pos=end;
        }
        Some(frames)
    }

}
