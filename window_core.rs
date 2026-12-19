// Verified executable late-join, batch commit and retention ordering.
use vstd::prelude::*;
use crate::*;
verus! {
    pub open spec fn window_prev(start: State, rs:Seq<Record>, i:int)->Tag
        recommends 0<=i<=rs.len()
    {if i==0 {start.head} else {rs[i-1].tag}}

    pub open spec fn window_at(k:Seq<u8>, start:State, rs:Seq<Record>, i:int)->bool
        recommends 0<=i<rs.len()
    {
        let r=rs[i];
        r.stream==start.stream
        && r.seq as int==start.n as int+i+1
        && r.tag==record_mac_spec(k,window_prev(start,rs,i),r.stream,r.seq,r.data@)
    }
    pub open spec fn window_complete(k:Seq<u8>, start:Checkpoint, rs:Seq<Record>, end:Checkpoint)->bool {
        start.tag==checkpoint_mac_spec(k,start.state.stream,start.state.n,start.state.head)
        && end.tag==checkpoint_mac_spec(k,end.state.stream,end.state.n,end.state.head)
        && start.state.stream==end.state.stream
        && start.state.n as int+rs.len()==end.state.n as int
        && end.state.head==window_prev(start.state,rs,rs.len() as int)
        && (forall|i:int| 0<=i<rs.len() ==> #[trigger] window_at(k,start.state,rs,i))
    }
    // Both endpoints are authenticated. Freshness is intentionally NOT
    // asserted: a new passive receiver cannot infer it cryptographically.
    pub fn verify_window(key:&Vec<u8>,start:&Checkpoint,rs:&Vec<Record>,end:&Checkpoint)->(ok:bool)
        requires key@.len()==32
        ensures ok==window_complete(key@,*start,rs@,*end)
    {
        if !authentic_checkpoint(key,start) || !authentic_checkpoint(key,end) {return false;}
        if start.state.stream!=end.state.stream || start.state.n>end.state.n {return false;}
        if rs.len() as u128 != (end.state.n-start.state.n) as u128 {return false;}
        let mut s=start.state;
        let mut i=0usize;
        while i<rs.len()
            invariant key@.len()==32, i<=rs@.len(),
                start.tag==checkpoint_mac_spec(key@,start.state.stream,start.state.n,start.state.head),
                end.tag==checkpoint_mac_spec(key@,end.state.stream,end.state.n,end.state.head),
                start.state.stream==end.state.stream,
                start.state.n as int+rs@.len()==end.state.n as int,
                s.stream==start.state.stream,
                s.n as int==start.state.n as int+i as int,
                s.head==window_prev(start.state,rs@,i as int),
                forall|j:int| 0<=j<i ==> #[trigger] window_at(key@,start.state,rs@,j),
            decreases rs.len()-i
        {
            match advance(key,s,&rs[i]) {
                None=>{
                    assert(s.n<u64::MAX);
                    assert(!window_at(key@,start.state,rs@,i as int));
                    return false;
                },
                Some(next)=>{
                    assert(window_at(key@,start.state,rs@,i as int));
                    s=next;
                    i+=1;
                },
            }
        }
        finish(s,end.state)
    }

    pub enum JoinDecision { Invalid, FirstObservation, Continuity, Replay, Gap }
    pub fn classify_start(k:&Vec<u8>, prior:Option<State>, cp:&Checkpoint)->(out:JoinDecision)
        requires k@.len()==32
        ensures
            matches!(out,JoinDecision::Invalid) == (cp.tag!=checkpoint_mac_spec(k@,cp.state.stream,cp.state.n,cp.state.head)),
            matches!(out,JoinDecision::FirstObservation) == (
                cp.tag==checkpoint_mac_spec(k@,cp.state.stream,cp.state.n,cp.state.head) && prior.is_none()),
            matches!(out,JoinDecision::Continuity) == (
                cp.tag==checkpoint_mac_spec(k@,cp.state.stream,cp.state.n,cp.state.head) && prior.is_some() && prior.unwrap()==cp.state),
            matches!(out,JoinDecision::Replay) == (
                cp.tag==checkpoint_mac_spec(k@,cp.state.stream,cp.state.n,cp.state.head) && prior.is_some()
                && prior.unwrap().stream==cp.state.stream && cp.state.n<prior.unwrap().n),
    {
        if !authentic_checkpoint(k,cp){return JoinDecision::Invalid;}
        match prior {
            None=>JoinDecision::FirstObservation,
            Some(p)=>{
                if finish(p,cp.state){JoinDecision::Continuity}
                else if p.stream==cp.state.stream && cp.state.n<p.n {JoinDecision::Replay}
                else{JoinDecision::Gap}
            },
        }
    }

    pub struct Group {
        pub records:Vec<Record>,
        pub end:Checkpoint,
    }
    // The input PDU bytes come from the canonical serializer or a compatible
    // producer. Reparse and serialize (verified) before MAC creation.
    pub fn build_group(k:&Vec<u8>, start:&Checkpoint, inputs:&Vec<Vec<u8>>)->(out:Option<Group>)
        requires k@.len()==32
        ensures out.is_some() ==> window_complete(k@,*start,out.unwrap().records@,out.unwrap().end),
            out.is_some() ==> out.unwrap().records@.len()==inputs@.len(),
            out.is_some() ==> (forall|i:int| 0<=i<inputs@.len() ==> #[trigger] out.unwrap().records@[i].data@==inputs@[i]@)
    {
        if inputs.len()==0 || inputs.len()>1000 || !authentic_checkpoint(k,start) {return None;}
        let mut s=start.state;
        let mut i=0usize;
        let mut rs=Vec::new();
        while i<inputs.len()
            invariant k@.len()==32, i<=inputs@.len(), rs@.len()==i,
                forall|j:int| 0<=j<i ==> #[trigger] rs@[j].data@==inputs@[j]@
            decreases inputs.len()-i
        {
            if inputs[i].len()>1100 {return None;}
            let tokens=match crate::pdu_codec::deserialize(&inputs[i]) {None=>return None,Some(x)=>x};
            let data=match crate::pdu_codec::serialize(&tokens) {None=>return None,Some(x)=>x};
            assert(data@==inputs@[i as int]@);
            let r=match create_record(k,s,data) {None=>return None,Some(x)=>x};
            let next=match advance(k,s,&r) {None=>return None,Some(x)=>x};
            s=next;rs.push(r);i+=1;
        }
        let end=make_checkpoint(k,s);
        if !verify_window(k,start,&rs,&end) {return None;}
        Some(Group{records:rs,end})
    }

    struct DurableGroup { state:State, time:u64 }
    #[verifier::external_body]
    fn persist_group(dir:&Vec<u8>,start:&Checkpoint,g:&Group,time:u64)->(out:Option<DurableGroup>)
        ensures out.is_some() ==> out.unwrap().state==g.end.state && out.unwrap().time==time
    {
        if crate::io_adapter::window::persist_group(dir,start,g,time).is_ok() {
            Some(DurableGroup{state:g.end.state,time})
        } else {None}
    }
    #[verifier::external_body]
    fn publish_head(dir:&Vec<u8>,cp:&Checkpoint,time:u64,token:DurableGroup)->bool
        requires token.state==cp.state, token.time==time
    {
        let _=token;
        crate::io_adapter::window::publish_head(dir,cp,time).is_ok()
    }
    pub fn commit_group(k:&Vec<u8>,start:&Checkpoint,inputs:&Vec<Vec<u8>>,dir:&Vec<u8>,time:u64)->(out:Option<Group>)
        requires k@.len()==32
        ensures out.is_some() ==> window_complete(k@,*start,out.unwrap().records@,out.unwrap().end),
            out.is_some() ==> out.unwrap().records@.len()==inputs@.len(),
            out.is_some() ==> (forall|i:int| 0<=i<inputs@.len() ==> #[trigger] out.unwrap().records@[i].data@==inputs@[i]@)
    {
        let g=match build_group(k,start,inputs) {None=>return None,Some(g)=>g};
        let token=match persist_group(dir,start,&g,time) {None=>return None,Some(t)=>t};
        if !publish_head(dir,&g.end,time,token) {return None;}
        Some(g)
    }

    #[derive(Copy,Clone)]
    pub struct SegmentMeta {
        pub start:State,
        pub end:State,
        pub committed_at:u64,
    }
    pub open spec fn eligible(anchor:State,head:State,m:SegmentMeta,now:u64)->bool {
        anchor==m.start
        && m.start.stream==m.end.stream && m.end.stream==head.stream
        && m.start.n<m.end.n<=head.n
        && (m.end.n==head.n ==> m.end==head)
        && now as int>=m.committed_at as int+86400
    }
    struct PurgeToken { meta:SegmentMeta }
    #[verifier::external_body]
    fn persist_anchor(dir:&Vec<u8>,cp:&Checkpoint,m:SegmentMeta)->(out:Option<PurgeToken>)
        requires cp.state==m.end
        ensures out.is_some() ==> out.unwrap().meta==m
    {
        if crate::io_adapter::window::persist_anchor(dir,cp).is_ok() {Some(PurgeToken{meta:m})}
        else {None}
    }
    #[verifier::external_body]
    fn erase_group(dir:&Vec<u8>,m:SegmentMeta,t:PurgeToken)->bool
        requires t.meta==m
    {
        let _=t;
        crate::io_adapter::window::erase_group(dir,m).is_ok()
    }
    // A verified guard and durable-anchor-before-delete ordering. I/O and
    // trustworthy segment metadata are contracted external primitives.
    pub fn purge(k:&Vec<u8>,anchor:State,head:State,m:SegmentMeta,now:u64,dir:&Vec<u8>)->(out:bool)
        requires k@.len()==32
        ensures out ==> eligible(anchor,head,m,now)
    {
        if !finish(anchor,m.start) || m.start.stream!=m.end.stream || m.end.stream!=head.stream
            || m.start.n>=m.end.n || m.end.n>head.n
        {return false;}
        if m.end.n==head.n && !finish(m.end,head) {return false;}
        if now<m.committed_at || now-m.committed_at<86400 {return false;}
        let cp=make_checkpoint(k,m.end);
        let token=match persist_anchor(dir,&cp,m) {None=>return false,Some(t)=>t};
        erase_group(dir,m,token)
    }
}
