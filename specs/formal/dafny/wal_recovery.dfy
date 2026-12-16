// A decoded, committed frame upserts one nullifier's full entry. No expiry
// during recovery: TTL filtering belongs after replay. Data is uninterpreted.
datatype Record = Write(n:int, data:int)
type Snapshot = map<int,int>

ghost function Apply(s:Snapshot, w:seq<Record>): Snapshot
  decreases |w|
{
  if |w| == 0 then s else
    Apply(s[w[0].n:=w[0].data],w[1..])
}

ghost function Compact(s:Snapshot, w:seq<Record>): Snapshot
{ Apply(s,w) }

// Framing abstraction: arbitrary payload bytes and a distinguished validated
// end-of-record marker carrying the decoded record. A torn tail has no marker.
datatype Token = Byte(b:bv8) | End(r:Record)

ghost function Decode(stream:seq<Token>): seq<Record>
  decreases |stream|
{
  if |stream| == 0 then [] else
    (if stream[0].End? then [stream[0].r] else []) + Decode(stream[1..])
}

ghost function Replay(s:Snapshot, w:seq<Record>): Snapshot
  decreases |w|
{
  if |w| == 0 then s else
    var last := w[|w|-1];
    Replay(s,w[..|w|-1])[last.n:=last.data]
}

lemma IgnoreTail(stream:seq<Token>, tail:seq<Token>)
  requires forall i :: 0 <= i < |tail| ==> tail[i].Byte?
  ensures Decode(stream+tail) == Decode(stream)
  decreases |stream|+|tail|
{
  if |stream| > 0 {
    assert (stream+tail)[1..] == stream[1..]+tail;
    IgnoreTail(stream[1..],tail);
  } else if |tail| > 0 {
    assert stream == [] && stream+tail == tail;
    assert tail[0].Byte? && []+tail[1..] == tail[1..];
    IgnoreTail([],tail[1..]);
  }
}

lemma Split(s:Snapshot, w:seq<Record>, k:nat)
  requires k <= |w|
  ensures Apply(Apply(s,w[..k]),w[k..]) == Apply(s,w)
  decreases k
{
  if k > 0 {
    assert w[..k][1..] == w[1..][..k-1];
    assert w[k..] == w[1..][k-1..];
    Split(s[w[0].n:=w[0].data],w[1..],k-1);
  }
}

lemma ReplayCorrect(s:Snapshot, w:seq<Record>)
  ensures Replay(s,w) == Apply(s,w)
  decreases |w|
{
  if |w| > 0 {
    var j := |w|-1;
    ReplayCorrect(s,w[..j]);
    Split(s,w,j);
    assert w[j..] == [w[j]];
  }
}

lemma Conservation(s:Snapshot, w:seq<Record>)
  ensures s.Keys <= Apply(s,w).Keys
  ensures forall i :: 0 <= i < |w| ==> w[i].n in Apply(s,w)
  decreases |w|
{
  if |w| > 0 {
    Conservation(s[w[0].n:=w[0].data],w[1..]);
    forall i | 0 <= i < |w| ensures w[i].n in Apply(s,w) {
      if i > 0 { assert w[i] == w[1..][i-1]; }
    }
  }
}

lemma Recovery(s:Snapshot, w:seq<Record>, k:nat)
  requires k <= |w|
  ensures Replay(Compact(s,w[..k]),w[k..]) == Apply(s,w)
  ensures s.Keys <= Replay(Compact(s,w[..k]),w[k..]).Keys
  ensures forall i :: 0 <= i < |w| ==> w[i].n in Replay(Compact(s,w[..k]),w[k..])
{
  Split(s,w,k);
  ReplayCorrect(Compact(s,w[..k]),w[k..]);
  Conservation(s,w);
}

lemma Crash(s:Snapshot, w:seq<Record>, k:nat, frames:seq<Token>, tail:seq<Token>, keep:nat)
  requires k <= |w| && Decode(frames) == w[k..]
  requires keep <= |tail| && forall i :: 0 <= i < |tail| ==> tail[i].Byte?
  ensures Replay(Compact(s,w[..k]),Decode(frames+tail[..keep])) == Apply(s,w)
{
  IgnoreTail(frames,tail[..keep]);
  Recovery(s,w,k);
}
