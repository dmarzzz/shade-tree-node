// Exact field arithmetic on mathematical reals (hence also rational inputs).
// No claim here about modular reduction, circuit constraints or hash security.
ghost function Y(a0:real, a1:real, x:real): real { a0 + a1*x }

ghost function Slope(x1:real, y1:real, x2:real, y2:real): real
  requires x1 != x2
{ (y2-y1)/(x2-x1) }

ghost function Intercept(x1:real, y1:real, x2:real, y2:real): real
  requires x1 != x2
{ y1 - Slope(x1,y1,x2,y2)*x1 }

lemma Recover(a0:real, a1:real, x1:real, y1:real, x2:real, y2:real)
  requires x1 != x2 && y1 == Y(a0,a1,x1) && y2 == Y(a0,a1,x2)
  ensures Slope(x1,y1,x2,y2) == a1
  ensures Intercept(x1,y1,x2,y2) == a0
{
  assert y2-y1 == a1*(x2-x1);
  assert (y2-y1)/(x2-x1) == a1;
}

lemma Unique(a:real,b:real,c:real,d:real,x1:real,x2:real)
  requires x1 != x2 && Y(a,b,x1) == Y(c,d,x1) && Y(a,b,x2) == Y(c,d,x2)
  ensures a == c && b == d
{
  Recover(a,b,x1,Y(a,b,x1),x2,Y(a,b,x2));
  Recover(c,d,x1,Y(a,b,x1),x2,Y(a,b,x2));
}

// Same message slot as well as same identity and external nullifier:
// different message IDs need not determine the same polynomial.
lemma SameSlot(derive:(real,int,int)->real, a0:real, externalNullifier:int,
               messageId:int, x1:real, x2:real)
  requires x1 != x2
  ensures var a1 := derive(a0,externalNullifier,messageId);
          Intercept(x1,Y(a0,a1,x1),x2,Y(a0,a1,x2)) == a0
{
  var a1 := derive(a0,externalNullifier,messageId);
  Recover(a0,a1,x1,Y(a0,a1,x1),x2,Y(a0,a1,x2));
}
