// Ordered pair hashing, parameterized by ANY total deterministic hash. No
// associativity or collision-freedom is needed. Leaves are right-padded.
type Hash = (int, int) -> int
datatype Tree = Leaf(root:int) | Branch(root:int, left:Tree, right:Tree)

ghost function Width(d:nat): nat
  ensures Width(d) > 0
{ if d == 0 then 1 else 2 * Width(d-1) }

ghost function Zeroes(h:Hash, z:int, d:nat): seq<int>
  ensures |Zeroes(h,z,d)| == d+1
{
  if d == 0 then [z] else
    var zs := Zeroes(h,z,d-1);
    zs + [h(zs[d-1],zs[d-1])]
}

ghost function Join(h:Hash, a:Tree, b:Tree): Tree
{ Branch(h(a.root,b.root),a,b) }

ghost function FullRecompute(h:Hash, xs:seq<int>, d:nat): Tree
  requires |xs| == Width(d)
{
  if d == 0 then Leaf(xs[0]) else
    var m := Width(d-1);
    Join(h,FullRecompute(h,xs[..m],d-1),FullRecompute(h,xs[m..],d-1))
}

lemma PaddingRoot(h:Hash, z:int, d:nat, xs:seq<int>)
  requires |xs| == Width(d)
  requires forall i :: 0 <= i < |xs| ==> xs[i] == z
  ensures FullRecompute(h,xs,d).root == Zeroes(h,z,d)[d]
{
  if d > 0 {
    var m := Width(d-1);
    PaddingRoot(h,z,d-1,xs[..m]);
    PaddingRoot(h,z,d-1,xs[m..]);
  }
}

// Exactly one recursive call and one Join per non-leaf level. A malformed
// tree is outside the equivalence theorem; keep the function total on it.
ghost function UpdatePath(h:Hash, t:Tree, d:nat, i:nat, v:int): Tree
  requires i < Width(d)
{
  if d == 0 || t.Leaf? then Leaf(v) else
    var m := Width(d-1);
    if i < m then Join(h,UpdatePath(h,t.left,d-1,i,v),t.right)
    else Join(h,t.left,UpdatePath(h,t.right,d-1,i-m,v))
}

lemma PathEquivalence(h:Hash, xs:seq<int>, d:nat, i:nat, v:int)
  requires |xs| == Width(d) && i < |xs|
  ensures UpdatePath(h,FullRecompute(h,xs,d),d,i,v) == FullRecompute(h,xs[i:=v],d)
{
  if d > 0 {
    var m := Width(d-1);
    if i < m {
      assert xs[i:=v][..m] == xs[..m][i:=v];
      assert xs[i:=v][m..] == xs[m..];
      PathEquivalence(h,xs[..m],d-1,i,v);
    } else {
      assert xs[i:=v][..m] == xs[..m];
      assert xs[i:=v][m..] == xs[m..][i-m:=v];
      PathEquivalence(h,xs[m..],d-1,i-m,v);
    }
  }
}

lemma Remove(h:Hash, xs:seq<int>, d:nat, i:nat, z:int)
  requires |xs| == Width(d) && i < |xs|
  ensures UpdatePath(h,FullRecompute(h,xs,d),d,i,z) == FullRecompute(h,xs[i:=z],d)
{ PathEquivalence(h,xs,d,i,z); }

lemma Insert(h:Hash, prefix:seq<int>, padding:seq<int>, d:nat, z:int, v:int)
  requires |prefix| + |padding| == Width(d) && |padding| > 0
  requires forall i :: 0 <= i < |padding| ==> padding[i] == z
  ensures UpdatePath(h,FullRecompute(h,prefix+padding,d),d,|prefix|,v)
       == FullRecompute(h,prefix+[v]+padding[1..],d)
{
  assert (prefix+padding)[|prefix|:=v] == prefix+[v]+padding[1..];
  PathEquivalence(h,prefix+padding,d,|prefix|,v);
}
