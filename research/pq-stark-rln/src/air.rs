//! The two AIRs. Both run Poseidon2 at one round per row, 32 rows per permutation:
//!
//! - row 0 holds the raw input, and the step to row 1 is the initial linear layer;
//! - rows 1..=31 hold the state before rounds 0..=30;
//! - the output of round 30 is not stored. It is an expression on row 31, and the constraint that
//!   links row 31 to the next permutation consumes it.
//!
//! The schedule (round constants, round type, which permutation links to what) is public and
//! fixed, so it lives in periodic columns the verifier evaluates itself. A prover cannot choose it.

use std::borrow::Cow;
use std::sync::LazyLock;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear as Linear, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;

use crate::hash::{scalar, sponge_input, Digest, Tag, DIGEST, F, RATE, WIDTH};
use crate::rln::{Admission, Identity, Path, Withdrawal, LIMIT_BITS, TREE_DEPTH};

/// Rows per permutation.
const PERIOD: usize = 32;
const LAST: usize = PERIOD - 1;
/// Largest constraint degree in both AIRs: selector times cubed state.
const DEGREE: usize = 4;

// Period-32 columns.
const RC: usize = 0;
const IS_LINEAR: usize = WIDTH;
const IS_FULL: usize = WIDTH + 1;
const IS_PARTIAL: usize = WIDTH + 2;
const ROUND_COLS: usize = WIDTH + 3;

type State<T> = [T; WIDTH];

#[derive(Clone, Copy, PartialEq)]
enum Round {
    Linear,
    Full,
    Partial,
}

/// Round type and constants for each of the 32 rows.
static ROUNDS: LazyLock<Vec<(Round, State<F>)>> = LazyLock::new(|| {
    let mut rows = vec![(Round::Linear, [F::ZERO; WIDTH])];
    rows.extend(KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL.map(|rc| (Round::Full, rc)));
    rows.extend(KOALABEAR_POSEIDON2_RC_24_INTERNAL.map(|rc| {
        let mut row = [F::ZERO; WIDTH];
        row[0] = rc;
        (Round::Partial, row)
    }));
    rows.extend(KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL.map(|rc| (Round::Full, rc)));
    assert_eq!(rows.len(), PERIOD);
    rows
});

fn linear<R: PrimeCharacteristicRing>(mut s: State<R>) -> State<R> {
    Linear::external_linear_layer(&mut s);
    s
}

fn full<R: PrimeCharacteristicRing, C: Copy + Into<R>>(s: State<R>, rc: &[C]) -> State<R> {
    let mut constants = rc.iter();
    linear(s.map(|v| {
        let c: R = (*constants.next().expect("one constant per lane")).into();
        (v + c).cube()
    }))
}

fn partial<R: PrimeCharacteristicRing, C: Copy + Into<R>>(mut s: State<R>, rc: C) -> State<R> {
    s[0] = (s[0].clone() + rc.into()).cube();
    Linear::internal_linear_layer(&mut s);
    s
}

fn round_columns() -> Vec<Vec<F>> {
    let mut cols = vec![vec![F::ZERO; PERIOD]; ROUND_COLS];
    for (row, (kind, rc)) in ROUNDS.iter().enumerate() {
        for lane in 0..WIDTH {
            cols[RC + lane][row] = rc[lane];
        }
        match kind {
            Round::Linear => cols[IS_LINEAR][row] = F::ONE,
            Round::Partial => cols[IS_PARTIAL][row] = F::ONE,
            // Row 31 is a full round too, but its result goes to the links, not to the next row.
            Round::Full if row == LAST => {}
            Round::Full => cols[IS_FULL][row] = F::ONE,
        }
    }
    cols
}

/// A column of the given period that is one on exactly the given rows.
fn gate(period: usize, rows: impl IntoIterator<Item = usize>) -> Vec<F> {
    let mut col = vec![F::ZERO; period];
    for row in rows {
        col[row] = F::ONE;
    }
    col
}

const fn last_row_of(perm: usize) -> usize {
    perm * PERIOD + LAST
}

/// Constrain every in-permutation step, and return round 30 applied to this row: the hash output
/// when the row is a row 31, meaningless elsewhere.
fn eval_rounds<AB: AirBuilder<F = F>>(
    b: &mut AB,
    local: &[AB::Var],
    next: &[AB::Var],
    periodic: &[AB::PeriodicVar],
) -> State<AB::Expr> {
    let s: State<AB::Expr> = core::array::from_fn(|i| local[i].into());
    let after_linear = linear(s.clone());
    let after_full = full::<AB::Expr, _>(s.clone(), &periodic[RC..RC + WIDTH]);
    let after_partial = partial::<AB::Expr, _>(s, periodic[RC]);
    for i in 0..WIDTH {
        let n: AB::Expr = next[i].into();
        // At most one selector is one on any row, so the sum is one constraint per lane.
        b.assert_zero(
            periodic[IS_LINEAR].into() * (n.clone() - after_linear[i].clone())
                + periodic[IS_FULL].into() * (n.clone() - after_full[i].clone())
                + periodic[IS_PARTIAL].into() * (n - after_partial[i].clone()),
        );
    }
    after_full
}

/// Under `when`, `state` is the sponge input for `tag`. A `None` half is left to the caller.
fn assert_input<AB: AirBuilder<F = F>>(
    b: &mut AB,
    when: AB::Expr,
    state: &[AB::Var],
    left: Option<&[AB::Expr]>,
    right: Option<&[AB::Expr]>,
    tag: Tag,
    tweak: AB::Expr,
) {
    let mut b = b.when(when);
    for i in 0..DIGEST {
        if let Some(left) = left {
            b.assert_eq(state[i], left[i].clone());
        }
        if let Some(right) = right {
            b.assert_eq(state[DIGEST + i], right[i].clone());
        }
    }
    b.assert_eq(state[RATE], AB::Expr::from_u32(tag as u32));
    b.assert_eq(state[RATE + 1], tweak);
    for v in &state[RATE + 2..WIDTH] {
        b.assert_zero(*v);
    }
}

/// Write one permutation's 32 rows and return its output.
fn fill_permutation(trace: &mut [F], width: usize, perm: usize, input: State<F>) -> Digest {
    let mut s = input;
    for (row, (kind, rc)) in ROUNDS.iter().enumerate() {
        let at = (perm * PERIOD + row) * width;
        trace[at..at + WIDTH].copy_from_slice(&s);
        s = match kind {
            Round::Linear => linear(s),
            Round::Full => full(s, rc),
            Round::Partial => partial(s, rc[0]),
        };
    }
    core::array::from_fn(|i| s[i])
}

fn exprs<E, V: Copy + Into<E>>(values: &[V]) -> Vec<E> {
    values.iter().map(|v| (*v).into()).collect()
}

// ---------------------------------------------------------------------------------------------
// Admission
// ---------------------------------------------------------------------------------------------

/// Permutation order: slope, nullifier, identity commitment, leaf, then 20 tree nodes.
/// Permutations 24..32 are padding that no constraint links to.
const SLOPE: usize = 0;
const NULLIFIER: usize = 1;
const IDENTITY: usize = 2;
const LEAF: usize = 3;
const FIRST_NODE: usize = 4;
const LAST_NODE: usize = FIRST_NODE + TREE_DEPTH - 1;
pub const ADMISSION_ROWS: usize = 1024;

// Main columns after the 24 state lanes.
const SECRET: usize = WIDTH; // 8 lanes, constant over the trace
const MESSAGE_ID: usize = SECRET + DIGEST; // constant
const LIMIT: usize = MESSAGE_ID + 1; // constant
const BIT: usize = LIMIT + 1; // range-check bits in permutation 0, path bit on row 0 of a node
const ACC: usize = BIT + 1; // running value of 16 bits
const ADMISSION_WIDTH: usize = ACC + 1;

// Periodic columns after the round columns.
const BIT_RUN: usize = ROUND_COLS; // period 32: the next row continues the accumulator
const BIT_START: usize = BIT_RUN + 1; // period 32: the next row starts a new one
const END_SLOPE: usize = BIT_START + 1;
const END_NULLIFIER: usize = END_SLOPE + 1;
const END_IDENTITY: usize = END_NULLIFIER + 1;
const INTO_NODE: usize = END_IDENTITY + 1;
const END_TREE: usize = INTO_NODE + 1;
const CHECK_MESSAGE_ID: usize = END_TREE + 1;

// Public values.
const PUB_ROOT: usize = 0;
const PUB_EXTERNAL: usize = 8;
const PUB_X: usize = 16;
const PUB_Y: usize = 24;
const PUB_NULLIFIER: usize = 32;
const ADMISSION_PUBLICS: usize = 40;

pub struct AdmissionAir {
    periodic: Vec<Vec<F>>,
}

impl Default for AdmissionAir {
    fn default() -> Self {
        let n = ADMISSION_ROWS;
        let mut periodic = round_columns();
        periodic.push(gate(PERIOD, (0..LAST).filter(|row| *row != LIMIT_BITS - 1)));
        periodic.push(gate(PERIOD, [LIMIT_BITS - 1]));
        periodic.push(gate(n, [last_row_of(SLOPE)]));
        periodic.push(gate(n, [last_row_of(NULLIFIER)]));
        periodic.push(gate(n, [last_row_of(IDENTITY)]));
        periodic.push(gate(n, (LEAF..LAST_NODE).map(last_row_of)));
        periodic.push(gate(n, [last_row_of(LAST_NODE)]));
        periodic.push(gate(n, [SLOPE * PERIOD + LIMIT_BITS - 1]));
        Self { periodic }
    }
}

impl BaseAir<F> for AdmissionAir {
    fn width(&self) -> usize {
        ADMISSION_WIDTH
    }
    fn num_public_values(&self) -> usize {
        ADMISSION_PUBLICS
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(DEGREE)
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for AdmissionAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let (local, next) = (main.current_slice(), main.next_slice());
        let periodic = b.periodic_values().to_vec();
        let publics: Vec<AB::Expr> = exprs(b.public_values());
        let public = |at: usize| &publics[at..at + DIGEST];
        let secret: Vec<AB::Expr> = exprs(&local[SECRET..SECRET + DIGEST]);
        let zero = vec![AB::Expr::ZERO; DIGEST];
        let out = eval_rounds(b, local, next, &periodic);

        // Secret, message id and limit are the same on every row.
        for col in SECRET..=LIMIT {
            b.when_transition().assert_eq(next[col], local[col]);
        }

        // Range check: 16 bits of message_id, then 16 bits of limit - 1 - message_id. Both are
        // below 2^16, so the field cannot wrap and message_id < limit holds over the integers.
        b.assert_bool(local[BIT]);
        b.when_first_row().assert_eq(local[ACC], local[BIT]);
        b.when(periodic[BIT_RUN])
            .assert_eq(next[ACC], local[ACC].into().double() + next[BIT].into());
        b.when(periodic[BIT_START]).assert_eq(next[ACC], next[BIT]);
        b.when(periodic[CHECK_MESSAGE_ID])
            .assert_eq(local[ACC], local[MESSAGE_ID]);
        b.when(periodic[END_SLOPE]).assert_eq(
            local[ACC].into() + local[MESSAGE_ID].into() + AB::Expr::ONE,
            local[LIMIT],
        );

        // a1 = H(a0, externalNullifier, messageId)
        let first = b.is_first_row();
        assert_input(
            b,
            first,
            local,
            Some(&secret),
            Some(public(PUB_EXTERNAL)),
            Tag::Slope,
            local[MESSAGE_ID].into(),
        );

        // nullifier = H(a1), and y = a0 + a1 * x in F[u]/(u^8 - 3)
        assert_input(
            b,
            periodic[END_SLOPE].into(),
            next,
            Some(&out[..DIGEST]),
            Some(&zero),
            Tag::Nullifier,
            AB::Expr::ZERO,
        );
        for i in 0..DIGEST {
            let mut y = secret[i].clone();
            for j in 0..DIGEST {
                let term = publics[PUB_X + (i + DIGEST - j) % DIGEST].clone() * next[j].into();
                y += if j <= i {
                    term
                } else {
                    term.double() + term.clone()
                };
            }
            b.when(periodic[END_SLOPE])
                .assert_eq(publics[PUB_Y + i].clone(), y);
        }

        // Publish the nullifier, then identity commitment = H(a0)
        for (o, p) in out.iter().zip(public(PUB_NULLIFIER)) {
            b.when(periodic[END_NULLIFIER])
                .assert_eq(o.clone(), p.clone());
        }
        assert_input(
            b,
            periodic[END_NULLIFIER].into(),
            next,
            Some(&secret),
            Some(&zero),
            Tag::Identity,
            AB::Expr::ZERO,
        );

        // leaf = H(identity commitment, limit)
        let mut limit = zero;
        limit[0] = local[LIMIT].into();
        assert_input(
            b,
            periodic[END_IDENTITY].into(),
            next,
            Some(&out[..DIGEST]),
            Some(&limit),
            Tag::Leaf,
            AB::Expr::ZERO,
        );

        // Each node takes the running hash on the side the path bit picks. The other side is the
        // sibling, a free witness.
        assert_input(
            b,
            periodic[INTO_NODE].into(),
            next,
            None,
            None,
            Tag::Node,
            AB::Expr::ZERO,
        );
        for i in 0..DIGEST {
            let (l, r): (AB::Expr, AB::Expr) = (next[i].into(), next[DIGEST + i].into());
            let running = l.clone() + next[BIT].into() * (r - l);
            b.when(periodic[INTO_NODE])
                .assert_eq(out[i].clone(), running);
            b.when(periodic[END_TREE])
                .assert_eq(out[i].clone(), public(PUB_ROOT)[i].clone());
        }
    }
}

pub fn admission_publics(s: &Admission) -> Vec<F> {
    [s.root, s.external_nullifier, s.x, s.y, s.nullifier].concat()
}

/// Build the trace without judging the witness: a bad one gives a trace that breaks a constraint.
pub fn admission_trace(
    id: &Identity,
    path: &Path,
    external_nullifier: &Digest,
    message_id: u32,
) -> RowMajorMatrix<F> {
    let w = ADMISSION_WIDTH;
    let mut t = F::zero_vec(ADMISSION_ROWS * w);
    let zero = scalar(0);

    let input = sponge_input(
        Tag::Slope,
        F::from_u32(message_id),
        &id.secret,
        external_nullifier,
    );
    let slope = fill_permutation(&mut t, w, SLOPE, input);
    let input = sponge_input(Tag::Nullifier, F::ZERO, &slope, &zero);
    let _nullifier = fill_permutation(&mut t, w, NULLIFIER, input);
    let input = sponge_input(Tag::Identity, F::ZERO, &id.secret, &zero);
    let commitment = fill_permutation(&mut t, w, IDENTITY, input);
    let input = sponge_input(Tag::Leaf, F::ZERO, &commitment, &scalar(id.limit));
    let mut running = fill_permutation(&mut t, w, LEAF, input);
    for (depth, sibling) in path.siblings.iter().enumerate() {
        let bit = (path.index >> depth) & 1;
        let (l, r) = if bit == 1 {
            (sibling, &running)
        } else {
            (&running, sibling)
        };
        let input = sponge_input(Tag::Node, F::ZERO, l, r);
        let perm = FIRST_NODE + depth;
        running = fill_permutation(&mut t, w, perm, input);
        t[perm * PERIOD * w + BIT] = F::from_u32(bit);
    }
    for perm in LAST_NODE + 1..ADMISSION_ROWS / PERIOD {
        let _padding = fill_permutation(&mut t, w, perm, [F::ZERO; WIDTH]);
    }

    let slack = id.limit.wrapping_sub(1).wrapping_sub(message_id);
    for i in 0..LIMIT_BITS {
        let shift = LIMIT_BITS - 1 - i;
        t[i * w + BIT] = F::from_u32((message_id >> shift) & 1);
        t[(LIMIT_BITS + i) * w + BIT] = F::from_u32((slack >> shift) & 1);
    }
    let mut acc = F::ZERO;
    for (row, cells) in t.chunks_exact_mut(w).enumerate() {
        cells[SECRET..SECRET + DIGEST].copy_from_slice(&id.secret);
        cells[MESSAGE_ID] = F::from_u32(message_id);
        cells[LIMIT] = F::from_u32(id.limit);
        acc = if row % LIMIT_BITS == 0 {
            cells[BIT]
        } else {
            acc.double() + cells[BIT]
        };
        cells[ACC] = acc;
    }
    RowMajorMatrix::new(t, w)
}

// ---------------------------------------------------------------------------------------------
// Withdrawal
// ---------------------------------------------------------------------------------------------

/// Two permutations of work; the rest is height the hiding PCS needs for its masks.
pub const WITHDRAWAL_ROWS: usize = 256;
const WITHDRAWAL_PUBLICS: usize = DIGEST + 1 + 16;
const W_INTO_LEAF: usize = ROUND_COLS;
const W_END_LEAF: usize = ROUND_COLS + 1;

/// `leaf = H(H(a0), limit)` for a public leaf and limit. The context is a public value with no
/// constraint: it is absorbed before the first challenge, so a proof is valid for one context.
pub struct WithdrawalAir {
    periodic: Vec<Vec<F>>,
}

impl Default for WithdrawalAir {
    fn default() -> Self {
        let mut periodic = round_columns();
        periodic.push(gate(WITHDRAWAL_ROWS, [last_row_of(0)]));
        periodic.push(gate(WITHDRAWAL_ROWS, [last_row_of(1)]));
        Self { periodic }
    }
}

impl BaseAir<F> for WithdrawalAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        WITHDRAWAL_PUBLICS
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(DEGREE)
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for WithdrawalAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let (local, next) = (main.current_slice(), main.next_slice());
        let periodic = b.periodic_values().to_vec();
        let publics: Vec<AB::Expr> = exprs(b.public_values());
        let zero = vec![AB::Expr::ZERO; DIGEST];
        let out = eval_rounds(b, local, next, &periodic);

        let first = b.is_first_row();
        assert_input(
            b,
            first,
            local,
            None,
            Some(&zero),
            Tag::Identity,
            AB::Expr::ZERO,
        );
        let mut limit = zero;
        limit[0] = publics[DIGEST].clone();
        assert_input(
            b,
            periodic[W_INTO_LEAF].into(),
            next,
            Some(&out[..DIGEST]),
            Some(&limit),
            Tag::Leaf,
            AB::Expr::ZERO,
        );
        for i in 0..DIGEST {
            b.when(periodic[W_END_LEAF])
                .assert_eq(out[i].clone(), publics[i].clone());
        }
    }
}

pub fn withdrawal_publics(s: &Withdrawal) -> Vec<F> {
    let mut out = s.leaf.to_vec();
    out.push(F::from_u32(s.limit));
    // 16-bit limbs, so distinct contexts are distinct public values.
    out.extend(
        s.context
            .as_chunks::<2>()
            .0
            .iter()
            .map(|limb| F::from_u32(u32::from(u16::from_be_bytes(*limb)))),
    );
    out
}

pub fn withdrawal_trace(id: &Identity) -> RowMajorMatrix<F> {
    let mut t = F::zero_vec(WITHDRAWAL_ROWS * WIDTH);
    let input = sponge_input(Tag::Identity, F::ZERO, &id.secret, &scalar(0));
    let commitment = fill_permutation(&mut t, WIDTH, 0, input);
    let input = sponge_input(Tag::Leaf, F::ZERO, &commitment, &scalar(id.limit));
    let _leaf = fill_permutation(&mut t, WIDTH, 1, input);
    for perm in 2..WITHDRAWAL_ROWS / PERIOD {
        let _padding = fill_permutation(&mut t, WIDTH, perm, [F::ZERO; WIDTH]);
    }
    RowMajorMatrix::new(t, WIDTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::permute;

    /// The row-per-round schedule is the library's Poseidon2, not a look-alike.
    #[test]
    fn schedule_matches_the_library_permutation() {
        for seed in 0..50u32 {
            let input: State<F> = core::array::from_fn(|i| F::from_u32(seed * 7919 + i as u32));
            let mut trace = F::zero_vec(PERIOD * WIDTH);
            let out = fill_permutation(&mut trace, WIDTH, 0, input);
            assert_eq!(out, permute(input)[..DIGEST]);
        }
    }

    /// Change one cell at a time in an honest trace: some constraint must notice.
    #[test]
    fn every_sampled_cell_is_constrained() {
        use std::panic::{catch_unwind, set_hook, take_hook, AssertUnwindSafe};

        use rand::RngExt;

        use crate::rln::{external_nullifier, Tree};

        let mut rng = rand::rng();
        let id = Identity::random(&mut rng, 8);
        let tree = Tree::new(vec![id.leaf(); 3]);
        let epoch = external_nullifier(7, 1);
        let statement = id.admission(tree.root(), epoch, 7, b"signal");
        let honest = admission_trace(&id, &tree.path(2), &epoch, 7);
        let air = AdmissionAir::default();
        let publics = admission_publics(&statement);
        p3_air::check_constraints(&air, &honest, &publics);

        // The one don't-care cell: the bit on row 0 of a permutation that is neither the range
        // check nor a tree node. It is boolean and nothing reads it.
        let unread = |row: usize, col: usize| {
            let perm = row / PERIOD;
            col == BIT
                && row.is_multiple_of(PERIOD)
                && perm != SLOPE
                && !(FIRST_NODE..=LAST_NODE).contains(&perm)
        };
        let hook = take_hook();
        set_hook(Box::new(|_| {}));
        let mut missed = Vec::new();
        for n in 0..5000 {
            let (row, col) = (rng.random_range(0..ADMISSION_ROWS), n % ADMISSION_WIDTH);
            let mut bad = honest.clone();
            bad.values[row * ADMISSION_WIDTH + col] += F::ONE;
            let check = || p3_air::check_constraints(&air, &bad, &publics);
            if catch_unwind(AssertUnwindSafe(check)).is_ok() && !unread(row, col) {
                missed.push((row, col));
            }
        }
        set_hook(hook);
        assert_eq!(missed, vec![], "unconstrained (row, column) cells");
    }
}
