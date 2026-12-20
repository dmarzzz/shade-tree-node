// Prime-field hypothesis: every nonzero residue is a unit. The caller
// supplies this property of p; we do not certify BN254 primality here.
ghost predicate Unit(p:int, d:int)
  requires p > 1
{ exists i:int :: (d*i) % p == 1 }

ghost predicate PrimeField(p:int) {
  p > 1 && forall d:int :: d % p != 0 ==> Unit(p,d)
}

ghost function Inv(p:int, d:int): int
  requires PrimeField(p) && d % p != 0
  ensures (d * Inv(p,d)) % p == 1
{
  assert Unit(p,d);
  var i :| (d*i) % p == 1; i
}

ghost function Y(p:int, a0:int, a1:int, x:int): int
  requires p > 1
{ (a0 + a1*x) % p }

ghost function Slope(p:int, x1:int, y1:int, x2:int, y2:int): int
  requires PrimeField(p) && (x2-x1) % p != 0
{ ((y2-y1)*Inv(p,x2-x1)) % p }

ghost function Intercept(p:int, x1:int, y1:int, x2:int, y2:int): int
  requires PrimeField(p) && (x2-x1) % p != 0
{ (y1 - Slope(p,x1,y1,x2,y2)*x1) % p }

lemma Reduce(p:int, a:int, b:int, k:int)
  requires p > 1 && 0 <= b < p && a == b + k*p
  ensures a % p == b
{
  var n := a / p - b / p - k;
  assert b % p - a % p == n*p;
  if n > 0 { assert n*p >= p; }
  if n < 0 { assert n*p <= -p; }
}

lemma Expand(a0:int,a1:int,x1:int,x2:int,y1:int,y2:int,i:int,p:int,q1:int,q2:int,k:int)
  requires y1 == a0 + a1*x1 - q1*p && y2 == a0 + a1*x2 - q2*p
  requires (x2-x1)*i == 1 + k*p
  ensures (y2-y1)*i == a1 + (a1*k + (q1-q2)*i)*p
{
  calc {
    (y2-y1)*i;
    == ((a0 + a1*x2 - q2*p) - (a0 + a1*x1 - q1*p))*i;
    == a1*((x2-x1)*i) + (q1-q2)*i*p;
    == a1*(1+k*p) + (q1-q2)*i*p;
    == a1 + (a1*k + (q1-q2)*i)*p;
  }
}

lemma Recover(p:int, a0:int, a1:int, x1:int, y1:int, x2:int, y2:int)
  requires PrimeField(p) && (x2-x1) % p != 0
  requires 0 <= a0 < p && 0 <= a1 < p
  requires y1 == Y(p,a0,a1,x1) && y2 == Y(p,a0,a1,x2)
  ensures Slope(p,x1,y1,x2,y2) == a1 && Intercept(p,x1,y1,x2,y2) == a0
{
  var q1 := (a0 + a1*x1) / p;
  var q2 := (a0 + a1*x2) / p;
  var i := Inv(p,x2-x1);
  var k := ((x2-x1)*i) / p;
  assert y1 == a0 + a1*x1 - q1*p;
  assert y2 == a0 + a1*x2 - q2*p;
  assert (x2-x1)*i == 1 + k*p;
  Expand(a0,a1,x1,x2,y1,y2,i,p,q1,q2,k);
  Reduce(p,(y2-y1)*i,a1,a1*k + (q1-q2)*i);
  Reduce(p,y1-a1*x1,a0,-q1);
}

lemma Unique(p:int,a:int,b:int,c:int,d:int,x1:int,x2:int)
  requires PrimeField(p) && (x2-x1) % p != 0
  requires 0 <= a < p && 0 <= b < p && 0 <= c < p && 0 <= d < p
  requires Y(p,a,b,x1) == Y(p,c,d,x1) && Y(p,a,b,x2) == Y(p,c,d,x2)
  ensures a == c && b == d
{
  Recover(p,a,b,x1,Y(p,a,b,x1),x2,Y(p,a,b,x2));
  Recover(p,c,d,x1,Y(p,a,b,x1),x2,Y(p,a,b,x2));
}

// Idealized binding for the two admitted slope commitments, not a proof
// that the concrete hash is collision-free.
ghost const Nullifier: int -> int
lemma {:axiom} NullifierBindsSlope(b:int, d:int)
  requires Nullifier(b) == Nullifier(d)
  ensures b == d

lemma SameSlot(p:int, a0:int, b:int, d:int, x1:int, y1:int, x2:int, y2:int)
  requires PrimeField(p) && (x2-x1) % p != 0
  requires 0 <= a0 < p && 0 <= b < p && 0 <= d < p
  requires Nullifier(b) == Nullifier(d)
  requires y1 == Y(p,a0,b,x1) && y2 == Y(p,a0,d,x2)
  ensures Intercept(p,x1,y1,x2,y2) == a0
{
  NullifierBindsSlope(b,d);
  Recover(p,a0,b,x1,y1,x2,y2);
}

lemma FieldWitness()
  ensures PrimeField(2)
{
  forall d:int | d % 2 != 0 ensures Unit(2,d) {
    assert (d * 1) % 2 == 1;
  }
}
