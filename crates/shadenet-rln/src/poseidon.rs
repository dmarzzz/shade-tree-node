//! Circomlib's x^5 permutation. light-poseidon 0.4 allocates a fresh Vec for
//! every MDS step, even with a reused hasher. Keep its parameter source, but
//! specialize the small widths, use stack state, and expose the S-box trace
//! needed by the Circom witness. All setup depends only on public constants.
use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, Field};
use light_poseidon::parameters::bn254_x5;

type Matrix<const T: usize> = [[Fr; T]; T];

// Only called during parameter setup. The MDS matrix and its trailing
// principal minors are nonsingular by construction.
fn inverse<const T: usize>(mut a: Matrix<T>) -> Matrix<T> {
    let mut inv = [[Fr::ZERO; T]; T];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = Fr::ONE;
    }
    for i in 0..T {
        let scale = a[i][i].inverse().expect("nonzero Poseidon pivot");
        for j in 0..T {
            a[i][j] *= scale;
            inv[i][j] *= scale;
        }
        for k in 0..T {
            if i != k {
                let factor = a[k][i];
                for j in 0..T {
                    a[k][j] -= factor * a[i][j];
                    inv[k][j] -= factor * inv[i][j];
                }
            }
        }
    }
    inv
}

#[inline(always)]
fn dot<const T: usize>(row: &[Fr; T], state: &[Fr; T]) -> Fr {
    Fr::sum_of_products(row, state)
}

#[inline(always)]
fn mix<const T: usize>(m: &Matrix<T>, state: &[Fr; T]) -> [Fr; T] {
    std::array::from_fn(|i| dot(&m[i], state))
}

// Sparse partial round: only the first row and column differ from identity.
struct Partial<const T: usize> {
    constant: Fr,
    row: [Fr; T],
    column: [Fr; T],
}

pub(crate) struct Poseidon<const T: usize> {
    initial: [Fr; T],
    full: [[Fr; T]; 8],
    mds: Matrix<T>,
    transition: Matrix<T>,
    partial: Vec<Partial<T>>,
}

impl<const T: usize> Poseidon<T> {
    pub(crate) fn new() -> Self {
        let params = bn254_x5::get_poseidon_parameters::<Fr>(T as u8).expect("circom parameters");
        let mds: Matrix<T> = std::array::from_fn(|i| std::array::from_fn(|j| params.mds[i][j]));
        let inv = inverse(mds);
        let ark = |r: usize| std::array::from_fn(|i| params.ark[r * T + i]);
        let n = params.partial_rounds;
        let mut full = [[Fr::ZERO; T]; 8];
        for i in [0, 1, 2, 4, 5, 6] {
            full[i] = mix(&inv, &ark(i + 1 + if i >= 4 { n } else { 0 }));
        }
        // Work backwards: move each next-round constant through the MDS.
        // In a partial round only lane zero crosses a nonlinear operation;
        // carry the other constants back through the preceding rounds.
        let mut carry = ark(n + 4);
        let mut partial = Vec::with_capacity(n);
        let mut transition = mds;
        for r in (4..n + 4).rev() {
            let mut c = mix(&inv, &carry);
            let constant = std::mem::replace(&mut c[0], Fr::ZERO);
            let add = ark(r);
            carry = std::array::from_fn(|i| c[i] + add[i]);
            // Factor transition = sparse * D. D = diag(1, lower block)
            // commutes with the partial S-box, so absorb it into the previous mix.
            let mut d = transition;
            let column = std::array::from_fn(|i| d[i][0]);
            for row in &mut d {
                row[0] = Fr::ZERO;
            }
            d[0] = [Fr::ZERO; T];
            d[0][0] = Fr::ONE;
            let product = |a: Matrix<T>, b: Matrix<T>| -> Matrix<T> {
                std::array::from_fn(|i| {
                    std::array::from_fn(|j| dot(&a[i], &std::array::from_fn(|k| b[k][j])))
                })
            };
            let row = product(transition, inverse(d))[0];
            partial.push(Partial {
                constant,
                row,
                column,
            });
            transition = product(d, mds);
        }
        partial.reverse();
        full[3] = mix(&inv, &carry);
        Self {
            initial: ark(0),
            full,
            mds,
            transition,
            partial,
        }
    }

    /// The callback sees (round, lane, x², x⁴, wire). The wire is x⁵ +
    /// folded constant in a full round or the next lane zero in a partial
    /// round. The no-op callback disappears entirely for tree hashes.
    #[inline]
    pub(crate) fn run(
        &self,
        mut state: [Fr; T],
        mut trace: impl FnMut(usize, usize, Fr, Fr, Fr),
    ) -> Fr {
        for (s, c) in state.iter_mut().zip(self.initial) {
            *s += c;
        }
        for r in 0..8 {
            for (i, x) in state.iter_mut().enumerate() {
                let sq = x.square();
                let fourth = sq.square();
                *x = fourth * *x + self.full[r][i];
                trace(r, i, sq, fourth, *x);
            }
            if r == 7 {
                return dot(&self.mds[0], &state);
            }
            if r != 3 {
                state = mix(&self.mds, &state);
                continue;
            }
            state = mix(&self.transition, &state);
            for (i, round) in self.partial.iter().enumerate() {
                let sq = state[0].square();
                let fourth = sq.square();
                let fifth = fourth * state[0] + round.constant;
                state[0] = fifth;
                state[0] = dot(&round.row, &state);
                for (s, c) in state[1..].iter_mut().zip(&round.column[1..]) {
                    *s += fifth * c;
                }
                trace(8 + i, 0, sq, fourth, state[0]);
            }
        }
        unreachable!()
    }
}

thread_local! {
    pub(crate) static POSEIDON1: Poseidon<2> = Poseidon::new();
    pub(crate) static POSEIDON2: Poseidon<3> = Poseidon::new();
    #[cfg(feature="prove")]
    pub(crate) static POSEIDON3: Poseidon<4> = Poseidon::new();
}
