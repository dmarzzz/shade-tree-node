//! Property, differential-oracle and mutant-control suite for `shadenet-proto`.
//!
//! Everything here is deterministic: a small seeded xoshiro256** generator (seeded through
//! splitmix64) drives every randomized case, so a failure reproduces exactly from the seed.
//!
//! The suite has four layers:
//!
//! 1. Differential oracles. Each optimized primitive is compared with an independent reference
//!    written here from the public spec (`BigUint` for the signal hash, the `data_encoding`
//!    codecs for base32/base64url, `hex` + `sha2` for the session digests, `serde_json` for
//!    JSON string escaping, a straight port of the EIP-191 recovery for operator auth).
//! 2. Panic freedom. Every public parser, validator, verifier and canonical encoder is driven
//!    with arbitrary, truncated, oversized, control-character and non-ASCII input.
//! 3. Canonical-encoding properties: valid JSON, field roundtrip, injectivity, and domain
//!    separation between every signed/hashed byte family.
//! 4. Mutant negative controls: single-bit and single-field mutations must change a digest or
//!    fail verification, and deliberately broken reference implementations must be caught.

use std::collections::{HashMap, HashSet};

use data_encoding::{Specification, BASE64URL_NOPAD};
use k256::ecdsa::{
    RecoveryId, Signature as Secp256k1Signature, SigningKey as Secp256k1SigningKey,
    VerifyingKey as Secp256k1Key,
};
use num_bigint::BigUint;
use serde_json::Value;
use sha2::Sha256;
use sha3::{Digest, Keccak256, Sha3_256};
use shadenet_proto::session::{
    build_ticket_book, decode_ticket_secret, encode_ticket_secret, is_class_id, is_hex64,
    is_nonce32, is_session_onion, normalize_onion, session_signal, spend_digest,
    ticket_book_digest, ticket_commitment, TICKET_BOOK_DOMAIN, TICKET_DOMAIN, TICKET_SPEND_DOMAIN,
};
use shadenet_proto::{
    accept_envelope_version, artifact_id_of, calculate_signal_hash, canonical_admits,
    canonical_announce_bytes, canonical_caps, canonical_caps_bytes, canonical_caps_json_text,
    canonical_directory_bytes, canonical_pay, canonical_rate, canonical_receipt_bytes,
    canonical_session, canonical_unknown_caps, clamp_weight, ed25519_public_key, ed25519_sign,
    ed25519_verify, has_caps, is_artifact_id, is_region_bucket, is_set_address, normalize_own_node,
    onion_to_pubkey, operator_auth_message, parse_own_node_list, pubkey_to_onion, request_signal,
    select_artifact, select_proto_version, sign_receipt, signal_field_safe,
    signal_hash_from_digest, verify_announce, verify_caps_sig, verify_directory,
    verify_directory_threshold, verify_directory_with_signers, verify_listed_entry,
    verify_operator_sig, verify_receipt, Announce, Caps, CapsValue, Directory, EnvelopeVersion,
    Error, GatewayEntry, PayCaps, ProtoCaps, RateCaps, Receipt, SessionCaps, CAPS_DOMAIN,
    RECEIPT_DOMAIN,
};

// --------------------------------------------------------------------------
// Deterministic PRNG (splitmix64 seeding + xoshiro256**)
// --------------------------------------------------------------------------

struct Rng {
    s: [u64; 4],
}

impl Rng {
    fn new(seed: u64) -> Self {
        let mut x = seed;
        let mut next = || {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Rng {
            s: [next(), next(), next(), next()],
        }
    }

    fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform in `0..n` (n > 0). Modulo bias is irrelevant for test generation.
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    fn array32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for b in &mut out {
            *b = self.next_u64() as u8;
        }
        out
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    /// A string drawn from an adversarial character pool: the onion/hex/base64url alphabets,
    /// their uppercase forms, every C0 control, JSON metacharacters, and multi-byte UTF-8
    /// including characters whose Unicode lowercase maps INTO ASCII (KELVIN SIGN) or changes
    /// byte length.
    fn adversarial_string(&mut self, max_len: usize) -> String {
        const POOL: &[char] = &[
            'a',
            'b',
            'f',
            'z',
            'q',
            '2',
            '7',
            '8',
            '9',
            '0',
            '1',
            'A',
            'F',
            'Z',
            'Q',
            'x',
            'X',
            '.',
            ':',
            '-',
            '_',
            '=',
            '+',
            '/',
            '"',
            '\\',
            '\n',
            '\r',
            '\t',
            '\u{0}',
            '\u{1}',
            '\u{8}',
            '\u{b}',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            ' ',
            '#',
            ',',
            '{',
            '}',
            '[',
            ']',
            '\u{e9}',
            '\u{130}',
            '\u{212a}',
            '\u{17f}',
            '\u{2028}',
            '\u{fffd}',
            '\u{1f600}',
            '\u{10ffff}',
        ];
        let len = self.below(max_len + 1);
        (0..len)
            .map(|_| {
                if self.chance(4) {
                    // any scalar value
                    char::from_u32(self.next_u64() as u32 % 0x11_0000).unwrap_or('\u{fffd}')
                } else {
                    *self.pick(POOL)
                }
            })
            .collect()
    }

    /// A string over `alphabet` of exactly `len` chars.
    fn string_over(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len).map(|_| char::from(*self.pick(alphabet))).collect()
    }
}

const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const LOWER_HEX: &[u8] = b"0123456789abcdef";
const B64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/vectors.json");
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&raw).expect("vectors.json is valid JSON")
}

fn vstr<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str()
        .unwrap_or_else(|| panic!("vector field {k} missing"))
}

fn seed_of(v: &Value, k: &str) -> [u8; 32] {
    hex::decode(vstr(v, k)).unwrap().try_into().unwrap()
}

// --------------------------------------------------------------------------
// Independent reference implementations (the oracles)
// --------------------------------------------------------------------------

/// `uint256_be(digest) >> 8` rendered decimal, via arbitrary-precision arithmetic.
fn ref_shr8_decimal(digest: &[u8; 32]) -> String {
    (BigUint::from_bytes_be(digest) >> 8u32).to_str_radix(10)
}

fn ref_signal_hash(message: &str) -> String {
    let digest: [u8; 32] = Keccak256::digest(message.as_bytes()).into();
    ref_shr8_decimal(&digest)
}

fn ref_base32() -> data_encoding::Encoding {
    let mut spec = Specification::new();
    spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
    spec.encoding().unwrap()
}

/// The original allocation-based `onionToPubkey` port, reason strings included.
fn ref_onion_to_pubkey(onion: &str) -> Result<[u8; 32], Error> {
    let lower = onion.to_lowercase();
    let addr = lower.strip_suffix(".onion").unwrap_or(&lower);
    if addr.len() != 56 {
        return Err(Error::Onion("not a v3 onion (expected 56 chars)"));
    }
    let decoded = ref_base32()
        .decode(addr.as_bytes())
        .map_err(|_| Error::Onion("bad base32 char in onion"))?;
    if decoded.len() != 35 {
        return Err(Error::Onion("v3 onion decodes to 35 bytes"));
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&decoded[..32]);
    if decoded[34] != 0x03 {
        return Err(Error::Onion("not onion version 3"));
    }
    if decoded[32..34] != ref_onion_checksum(&pubkey) {
        return Err(Error::Onion("onion checksum mismatch"));
    }
    Ok(pubkey)
}

fn ref_onion_checksum(pubkey: &[u8; 32]) -> [u8; 2] {
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(pubkey);
    h.update([0x03u8]);
    let d = h.finalize();
    [d[0], d[1]]
}

fn ref_onion_body(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut body = pubkey.to_vec();
    body.extend_from_slice(&ref_onion_checksum(pubkey));
    body.push(0x03);
    body
}

fn ref_pubkey_to_onion(pubkey: &[u8; 32]) -> String {
    format!("{}.onion", ref_base32().encode(&ref_onion_body(pubkey)))
}

fn ref_ticket_book_digest(commitments: &[String]) -> Result<String, String> {
    if commitments.is_empty() || commitments.len() > 64 {
        return Err("a ticket book holds 1..64 commitments".into());
    }
    let mut h = Sha256::new();
    h.update(TICKET_BOOK_DOMAIN.as_bytes());
    h.update((commitments.len() as u16).to_be_bytes());
    for c in commitments {
        let ok = c.len() == 64 && c.bytes().all(|b| LOWER_HEX.contains(&b));
        if !ok {
            return Err("commitments are 64 lowercase hex characters".into());
        }
        h.update(hex::decode(c).unwrap());
    }
    Ok(hex::encode(h.finalize()))
}

fn ref_spend_digest(digest: &str, index: u16, target: &str, nonce: &str) -> Result<String, String> {
    let lower_hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| LOWER_HEX.contains(&b));
    if !lower_hex(digest, 64) {
        return Err("ticketBookDigest must be 64 hex characters".into());
    }
    if !lower_hex(nonce, 32) {
        return Err("requestNonce must be 32 hex characters".into());
    }
    let t = target.as_bytes();
    if t.is_empty() || t.len() > 256 {
        return Err("target must be 1..256 bytes".into());
    }
    let mut h = Sha256::new();
    h.update(TICKET_SPEND_DOMAIN.as_bytes());
    h.update(hex::decode(digest).unwrap());
    h.update(index.to_be_bytes());
    h.update((t.len() as u16).to_be_bytes());
    h.update(t);
    h.update(hex::decode(nonce).unwrap());
    Ok(hex::encode(h.finalize()))
}

fn ref_ticket_commitment(index: u16, secret: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(TICKET_DOMAIN.as_bytes());
    h.update(index.to_be_bytes());
    h.update(secret);
    hex::encode(h.finalize())
}

fn ref_decode_ticket_secret(s: &str) -> Option<[u8; 32]> {
    if s.len() != 43 {
        return None;
    }
    BASE64URL_NOPAD.decode(s.as_bytes()).ok()?.try_into().ok()
}

/// The original EIP-191 operator-signature check, allocation-based.
fn ref_verify_operator_sig(onion: &str, operator: &str, operator_sig: &str) -> bool {
    let claimed = operator.to_ascii_lowercase();
    let Some(address_hex) = claimed.strip_prefix("0x") else {
        return false;
    };
    if address_hex.len() != 40 || hex::decode(address_hex).is_err() {
        return false;
    }
    let sig_hex = operator_sig
        .strip_prefix("0x")
        .or_else(|| operator_sig.strip_prefix("0X"))
        .unwrap_or(operator_sig);
    let Ok(raw) = hex::decode(sig_hex) else {
        return false;
    };
    if raw.len() != 65 {
        return false;
    }
    let Ok(sig) = Secp256k1Signature::from_slice(&raw[..64]) else {
        return false;
    };
    let parity = match raw[64] {
        0 | 1 => raw[64],
        27 | 28 => raw[64] - 27,
        v if v >= 35 => (v - 35) & 1,
        _ => return false,
    };
    let Some(recovery_id) = RecoveryId::from_byte(parity) else {
        return false;
    };
    let message = format!(
        "Shade Tree gateway operator authorization\nonion={onion}\noperator={}",
        operator.to_lowercase()
    );
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut hasher = Keccak256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(message.as_bytes());
    let digest = hasher.finalize();
    let Ok(key) = Secp256k1Key::recover_from_prehash(&digest, &sig, recovery_id) else {
        return false;
    };
    let encoded = key.to_sec1_point(false);
    let recovered = Keccak256::digest(&encoded.as_bytes()[1..]);
    hex::encode(&recovered[12..]) == address_hex
}

/// Ethereum address (lowercase `0x` + 40 hex) of a secp256k1 key.
fn eth_address(key: &Secp256k1SigningKey) -> String {
    let point = key.verifying_key().to_sec1_point(false);
    let h = Keccak256::digest(&point.as_bytes()[1..]);
    format!("0x{}", hex::encode(&h[12..]))
}

/// EIP-191 `personal_sign` of [`operator_auth_message`] as 65-byte `r || s || v` hex.
fn eip191_sign(key: &Secp256k1SigningKey, onion: &str, operator: &str, v_base: u8) -> String {
    let message = operator_auth_message(onion, operator);
    let mut hasher = Keccak256::new();
    hasher.update(format!("\x19Ethereum Signed Message:\n{}", message.len()).as_bytes());
    hasher.update(message.as_bytes());
    let digest = hasher.finalize();
    let (sig, rid) = key.sign_prehash_recoverable(&digest);
    let mut raw = sig.to_bytes().to_vec();
    raw.push(v_base + rid.to_byte());
    format!("0x{}", hex::encode(raw))
}

// --------------------------------------------------------------------------
// 1. Differential oracle: calculate_signal_hash
// --------------------------------------------------------------------------

/// A digest whose shifted value is exactly `n` (n < 2^248): `n << 8`, big-endian.
fn digest_for_shifted(n: &BigUint) -> [u8; 32] {
    let bytes = (n << 8u32).to_bytes_be();
    assert!(bytes.len() <= 32);
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

/// Targeted digest edge cases: zero, max, every single bit, leading-zero runs, exact powers
/// of ten (and their neighbours) across the whole 248-bit range, and 19-digit chunk
/// boundaries where a naive base-10^19 formatter would drop or add padding zeros.
fn signal_hash_edge_digests() -> Vec<[u8; 32]> {
    let mut out = vec![[0u8; 32], [0xff; 32]];
    for bit in 0..256 {
        let mut d = [0u8; 32];
        d[bit / 8] = 0x80 >> (bit % 8);
        out.push(d);
        let mut inv = [0xffu8; 32];
        inv[bit / 8] ^= 0x80 >> (bit % 8);
        out.push(inv);
    }
    for zeros in 0..=32 {
        let mut d = [0xa5u8; 32];
        d[..zeros].fill(0);
        out.push(d);
        let mut d1 = [0u8; 32];
        if zeros < 32 {
            d1[zeros] = 1;
        }
        out.push(d1);
    }
    let max248 = (BigUint::from(1u8) << 248u32) - 1u8;
    out.push(digest_for_shifted(&max248));
    let ten = BigUint::from(10u8);
    let mut p = BigUint::from(1u8);
    for _k in 0..=74 {
        for delta in [-1i32, 0, 1] {
            let n = match delta {
                -1 if p > BigUint::from(0u8) => &p - 1u8,
                0 => p.clone(),
                _ => &p + 1u8,
            };
            if n <= max248 {
                out.push(digest_for_shifted(&n));
            }
        }
        // 10^19k exactly straddles a chunk; also a value whose low chunk is all zeros.
        p *= &ten;
    }
    out
}

#[test]
fn signal_hash_matches_bigint_oracle_on_edge_digests() {
    let edges = signal_hash_edge_digests();
    assert!(edges.len() > 700, "edge set too small: {}", edges.len());
    for d in &edges {
        assert_eq!(
            signal_hash_from_digest(d),
            ref_shr8_decimal(d),
            "digest {}",
            hex::encode(d)
        );
    }
    // Zero renders as "0" (not an empty string), the max as the 75-digit 2^248 - 1.
    assert_eq!(signal_hash_from_digest(&[0u8; 32]), "0");
    assert_eq!(signal_hash_from_digest(&[0xff; 32]).len(), 75);
}

#[test]
fn signal_hash_matches_bigint_oracle_on_random_digests() {
    let mut rng = Rng::new(0x5157_4a11_0000_0001);
    for _ in 0..20_000 {
        let mut d = rng.array32();
        // Skew some digests towards small magnitudes so short outputs get coverage.
        if rng.chance(4) {
            let zeros = rng.below(32);
            d[..zeros].fill(0);
        }
        assert_eq!(signal_hash_from_digest(&d), ref_shr8_decimal(&d));
    }
}

#[test]
fn signal_hash_matches_bigint_oracle_on_random_messages() {
    let mut rng = Rng::new(0x5157_4a11_0000_0002);
    let mut messages: Vec<String> = vec![
        String::new(),
        "a".into(),
        "\u{0}".into(),
        "\u{0}".repeat(4096),
        "\u{ff}".repeat(2048),
        "x".repeat(135),
        "x".repeat(136), // keccak rate boundary
        "x".repeat(137),
        "shade-tree:v4\nexample.com:443\nabcdef0123456789abcdef0123456789".into(),
    ];
    for len in [1usize, 2, 31, 32, 33, 64, 255, 256, 1024, 8192] {
        messages.push("\u{7f}".repeat(len));
    }
    for _ in 0..10_000 {
        let m = match rng.below(4) {
            0 => rng.adversarial_string(64),
            1 => {
                let len = rng.below(300);
                String::from_utf8_lossy(&rng.bytes(len)).into_owned()
            }
            2 => request_signal(&rng.adversarial_string(40), &rng.string_over(LOWER_HEX, 32)),
            _ => {
                let len = 1024 + rng.below(4096);
                String::from_utf8_lossy(&rng.bytes(len)).into_owned()
            }
        };
        messages.push(m);
    }
    assert!(messages.len() >= 10_000);
    for m in &messages {
        assert_eq!(calculate_signal_hash(m), ref_signal_hash(m));
    }
}

/// A candidate signal-hash formatter under test.
type ShiftMutant = fn(&[u8; 32]) -> String;

/// Mutant control (d): deliberately broken shifts are caught by the oracle immediately.
#[test]
fn signal_hash_oracle_catches_broken_shift_mutants() {
    let mutants: [(&str, ShiftMutant); 3] = [
        ("shift by 7", |d| {
            (BigUint::from_bytes_be(d) >> 7u32).to_str_radix(10)
        }),
        ("unshifted", |d| BigUint::from_bytes_be(d).to_str_radix(10)),
        ("shift by 9", |d| {
            (BigUint::from_bytes_be(d) >> 9u32).to_str_radix(10)
        }),
    ];
    let mut rng = Rng::new(0x5157_4a11_0000_0003);
    for (name, mutant) in mutants {
        let mut caught_at = None;
        for i in 0..64 {
            let d = rng.array32();
            if mutant(&d) != signal_hash_from_digest(&d) {
                caught_at = Some(i);
                break;
            }
        }
        assert_eq!(
            caught_at,
            Some(0),
            "mutant `{name}` not caught on first input"
        );
    }
    // A formatter that forgets to strip leading zeros, or pads every chunk, is caught by the
    // small-magnitude edges.
    let small = digest_for_shifted(&BigUint::from(42u8));
    assert_eq!(signal_hash_from_digest(&small), "42");
    assert_ne!(format!("{:0>75}", 42), signal_hash_from_digest(&small));
}

#[test]
fn signal_hash_matches_pinned_vectors() {
    let v = vectors();
    let sh = &v["signalHash"];
    assert_eq!(
        calculate_signal_hash(vstr(sh, "message")),
        vstr(sh, "signalHashDecimal")
    );
    let st = &v["sessionTickets"];
    assert_eq!(
        calculate_signal_hash(vstr(st, "signal")),
        vstr(st, "signalHashDecimal")
    );
}

// --------------------------------------------------------------------------
// 1b. Differential oracles: onion codec, session codecs, JSON string escaping
// --------------------------------------------------------------------------

/// Mutated / adversarial onion-shaped inputs: valid onions, every single-symbol substitution
/// class, case changes, suffix variants, truncation, extension and non-ASCII look-alikes.
fn onion_like_inputs(rng: &mut Rng, n: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let pk = rng.array32();
        let valid = ref_pubkey_to_onion(&pk);
        let body = valid.strip_suffix(".onion").unwrap().to_string();
        let s = match rng.below(12) {
            0 => valid,
            1 => body,
            2 => valid.to_uppercase(),
            3 => format!("{body}.ONION"),
            4 => {
                let mut b = body.into_bytes();
                let i = rng.below(56);
                b[i] = *rng.pick(B32);
                format!("{}.onion", String::from_utf8(b).unwrap())
            }
            5 => {
                let mut b = body.into_bytes();
                let i = rng.below(56);
                b[i] = *rng.pick(b"01890=+/_-. AZ");
                String::from_utf8(b).unwrap()
            }
            6 => {
                let cut = rng.below(62);
                valid[..cut].to_string()
            }
            7 => format!("{valid}{}", rng.adversarial_string(4)),
            8 => {
                // KELVIN SIGN lowercases to ASCII `k`; a long-s lowercases to itself.
                let i = rng.below(56);
                let repl = *rng.pick(&["\u{212a}", "\u{17f}", "\u{130}", "K"]);
                format!("{}{}{}.onion", &body[..i], repl, &body[i + 1..])
            }
            9 => rng.string_over(B32, 56),
            10 => format!("{}.onion", rng.string_over(B32, 56)),
            _ => rng.adversarial_string(70),
        };
        out.push(s);
    }
    out
}

#[test]
fn onion_to_pubkey_matches_reference_decoder() {
    let mut rng = Rng::new(0x0710_0000_0000_0001);
    let inputs = onion_like_inputs(&mut rng, 12_000);
    let mut accepted = 0;
    for s in &inputs {
        let got = onion_to_pubkey(s);
        assert_eq!(got, ref_onion_to_pubkey(s), "input {s:?}");
        if got.is_ok() {
            accepted += 1;
        }
    }
    // Both branches are genuinely exercised.
    assert!(accepted > 2_000 && accepted < 10_000, "accepted {accepted}");
}

#[test]
fn pubkey_to_onion_matches_reference_encoder_and_roundtrips() {
    let mut rng = Rng::new(0x0710_0000_0000_0002);
    let mut keys = vec![[0u8; 32], [0xff; 32]];
    keys.extend((0..5_000).map(|_| rng.array32()));
    for pk in &keys {
        let onion = pubkey_to_onion(pk);
        assert_eq!(onion, ref_pubkey_to_onion(pk));
        assert_eq!(onion.len(), 62);
        assert!(is_session_onion(&onion));
        assert_eq!(onion_to_pubkey(&onion), Ok(*pk));
    }
}

#[test]
fn session_digests_match_reference_oracles() {
    let mut rng = Rng::new(0x5e55_0000_0000_0001);
    for _ in 0..5_000 {
        let secret = rng.array32();
        let index = rng.next_u64() as u16;
        assert_eq!(
            ticket_commitment(index, &secret),
            ref_ticket_commitment(index, &secret)
        );

        let n = rng.below(70);
        let mut commitments: Vec<String> = (0..n).map(|_| rng.string_over(LOWER_HEX, 64)).collect();
        if n > 0 && rng.chance(3) {
            // a single malformed commitment somewhere
            let i = rng.below(n);
            commitments[i] = match rng.below(3) {
                0 => commitments[i].to_uppercase(),
                1 => commitments[i][..63].to_string(),
                _ => format!("{}g", &commitments[i][..63]),
            };
        }
        assert_eq!(
            ticket_book_digest(&commitments),
            ref_ticket_book_digest(&commitments)
        );

        let digest = if rng.chance(5) {
            rng.adversarial_string(70)
        } else {
            rng.string_over(LOWER_HEX, 64)
        };
        let nonce = if rng.chance(5) {
            rng.string_over(b"0123456789abcdefABCDEF", 32)
        } else {
            rng.string_over(LOWER_HEX, 32)
        };
        let target = match rng.below(4) {
            0 => String::new(),
            1 => "x".repeat(250 + rng.below(10)),
            _ => rng.adversarial_string(40),
        };
        assert_eq!(
            spend_digest(&digest, index, &target, &nonce),
            ref_spend_digest(&digest, index, &target, &nonce)
        );
    }
}

#[test]
fn ticket_secret_codec_matches_reference_and_roundtrips() {
    let mut rng = Rng::new(0x5e55_0000_0000_0002);
    for _ in 0..10_000 {
        let secret = rng.array32();
        let enc = encode_ticket_secret(&secret);
        assert_eq!(enc.len(), 43);
        assert_eq!(decode_ticket_secret(&enc), Some(secret));

        let probe = match rng.below(5) {
            0 => rng.string_over(B64URL, 43),
            1 => {
                let len = 42 + rng.below(3);
                rng.string_over(B64URL, len)
            }
            2 => format!("{}=", &enc[..42]),
            3 => {
                let mut b = enc.clone().into_bytes();
                let i = rng.below(43);
                b[i] = *rng.pick(b"+/=.!~ ");
                String::from_utf8(b).unwrap()
            }
            _ => rng.adversarial_string(44),
        };
        assert_eq!(
            decode_ticket_secret(&probe),
            ref_decode_ticket_secret(&probe),
            "probe {probe:?}"
        );
    }
}

/// `JSON.stringify` of a string == `serde_json::to_string` for every Rust `str` (no lone
/// surrogates exist): `"`, `\`, `\b \t \n \f \r` short forms, other C0 as lowercase `\u00xx`,
/// everything else verbatim. The receipt encoder embeds two such strings.
#[test]
fn json_string_escaping_matches_serde_json_and_roundtrips() {
    let mut rng = Rng::new(0x15_0000_0000_0001);
    let mut cases: Vec<String> = (0u32..0x80)
        .map(|c| char::from_u32(c).unwrap().to_string())
        .collect();
    cases.push((0u32..0x20).map(|c| char::from_u32(c).unwrap()).collect());
    cases.push("\"\\\"\\\\".into());
    for _ in 0..8_000 {
        cases.push(rng.adversarial_string(48));
    }
    for s in &cases {
        let bytes = canonical_receipt_bytes(1, s, s, true);
        let json = std::str::from_utf8(&bytes[RECEIPT_DOMAIN.len()..]).unwrap();
        let lit = serde_json::to_string(s).unwrap();
        assert_eq!(
            json,
            format!("{{\"v\":1,\"onion\":{lit},\"epoch\":{lit},\"ok\":true}}")
        );
        // No raw control byte survives the encoder.
        assert!(json.bytes().all(|b| b >= 0x20), "raw control in {json:?}");
        let parsed: Value = serde_json::from_str(json).expect("canonical bytes are JSON");
        assert_eq!(parsed["onion"].as_str(), Some(s.as_str()));
        assert_eq!(parsed["epoch"].as_str(), Some(s.as_str()));
    }
}

#[test]
fn operator_sig_matches_reference_recovery() {
    let v = vectors();
    let onion = vstr(&v, "onion").to_string();
    let mut rng = Rng::new(0xe1_9100_0000_0001);
    let mut accepted = 0;
    for i in 0..48 {
        let key = loop {
            if let Ok(k) = Secp256k1SigningKey::from_slice(&rng.array32()) {
                break k;
            }
        };
        let addr = eth_address(&key);
        let v_base = [0u8, 27, 35, 37][i % 4];
        let sig = eip191_sign(&key, &onion, &addr, v_base);
        let checksum_cased = format!("0x{}", addr[2..].to_uppercase());
        let probes = [
            (onion.clone(), addr.clone(), sig.clone()),
            (onion.clone(), checksum_cased, sig.clone()),
            (
                onion.clone(),
                addr.clone(),
                sig.trim_start_matches("0x").to_string(),
            ),
            (onion.clone(), addr.clone(), sig.to_uppercase()),
            (
                onion.clone(),
                addr.clone(),
                sig[..sig.len() - 2].to_string(),
            ),
            (onion.clone(), addr.clone(), format!("{sig}00")),
            (onion.to_uppercase(), addr.clone(), sig.clone()),
            (onion.clone(), addr[..41].to_string(), sig.clone()),
            (onion.clone(), addr.replacen("0x", "", 1), sig.clone()),
            (
                onion.clone(),
                format!("0x{}", "\u{e9}".repeat(20)),
                sig.clone(),
            ),
        ];
        for (o, a, s) in &probes {
            let got = verify_operator_sig(o, a, s);
            assert_eq!(got, ref_verify_operator_sig(o, a, s), "{o} {a} {s}");
            accepted += usize::from(got);
        }
        assert!(verify_operator_sig(&onion, &addr, &sig));
    }
    assert!(accepted >= 48 * 3, "accepted {accepted}");
}

// --------------------------------------------------------------------------
// 2. Panic freedom over every public parser / validator / verifier / encoder
// --------------------------------------------------------------------------

fn arbitrary_caps_value(rng: &mut Rng, depth: usize) -> CapsValue {
    match rng.below(if depth > 9 { 6 } else { 8 }) {
        0 => CapsValue::Null,
        1 => CapsValue::Bool(rng.chance(2)),
        2 => CapsValue::Int(rng.next_u64() as i64),
        3 => CapsValue::UInt(rng.next_u64()),
        4 => CapsValue::Float(f64::from_bits(rng.next_u64())),
        5 => CapsValue::Str(rng.adversarial_string(16)),
        6 => CapsValue::Array(
            (0..rng.below(4))
                .map(|_| arbitrary_caps_value(rng, depth + 1))
                .collect(),
        ),
        _ => CapsValue::Object(
            (0..rng.below(4))
                .map(|_| {
                    (
                        rng.adversarial_string(6),
                        arbitrary_caps_value(rng, depth + 1),
                    )
                })
                .collect(),
        ),
    }
}

fn arbitrary_caps(rng: &mut Rng) -> Caps {
    let opt = |rng: &mut Rng| rng.chance(2);
    Caps {
        ports: opt(rng).then(|| {
            (0..rng.below(6))
                .map(|_| *rng.pick(&[0i64, 1, 80, 443, 65535, 65536, -1, i64::MIN, i64::MAX]))
                .collect()
        }),
        region: opt(rng).then(|| {
            if rng.chance(2) {
                rng.pick(&["eu", "na", "unknown", "EU", "mars"]).to_string()
            } else {
                rng.adversarial_string(8)
            }
        }),
        proto: opt(rng).then(|| ProtoCaps {
            min: *rng.pick(&[i64::MIN, -1, 0, 1, 4, 5, i64::MAX]),
            max: *rng.pick(&[i64::MIN, -1, 0, 1, 4, 5, i64::MAX]),
        }),
        artifacts: opt(rng).then(|| {
            (0..rng.below(10))
                .map(|_| {
                    if rng.chance(2) {
                        format!("rln-{}", rng.string_over(LOWER_HEX, 16))
                    } else {
                        rng.adversarial_string(70)
                    }
                })
                .collect()
        }),
        admits: opt(rng).then(|| {
            (0..rng.below(5))
                .map(|_| {
                    rng.pick(&["invited", "STAKED", "paid", "x", ""])
                        .to_string()
                })
                .collect()
        }),
        pay: opt(rng).then(|| PayCaps {
            protocols: opt(rng).then(|| vec!["x402".into(), rng.adversarial_string(5)]),
            onion: opt(rng).then(|| rng.adversarial_string(64)),
            port: opt(rng).then(|| *rng.pick(&[0i64, 1, 443, 70000, -5])),
            asset: opt(rng).then(|| {
                if rng.chance(2) {
                    format!("0x{}", rng.string_over(b"0123456789abcdefABCDEF", 40))
                } else {
                    rng.adversarial_string(42)
                }
            }),
            chain: opt(rng).then(|| {
                rng.pick(&["eip155:1", "eip155:01", "eip155:", "eip155:8453", "x"])
                    .to_string()
            }),
            tiers: opt(rng).then(|| {
                (0..rng.below(10))
                    .map(|_| (rng.adversarial_string(6), rng.adversarial_string(6)))
                    .collect()
            }),
        }),
        rate: opt(rng).then(|| RateCaps {
            scope: rng.pick(&["grove-v4", "other", ""]).to_string(),
            window: rng.pick(&["fixed", "sliding"]).to_string(),
            epoch_seconds: *rng.pick(&[0i64, 1, 60, 86_400, 86_401, -1]),
            previous_epochs_accepted: *rng.pick(&[-1i64, 0, 16, 17]),
            root_freshness_seconds: *rng.pick(&[0i64, 1, 86_400, i64::MAX]),
            payload_bytes_per_slot: *rng.pick(&[i64::MIN, 0, 1, i64::MAX]),
        }),
        session: opt(rng).then(|| SessionCaps {
            version: *rng.pick(&[0i64, 1, 65535, 65536, -1]),
            classes: (0..rng.below(12))
                .map(|_| {
                    rng.pick(&["research-v1", "research-v2", "Bad", "", "a-"])
                        .to_string()
                })
                .collect(),
        }),
        draining: opt(rng).then(|| rng.chance(2)),
        sets: opt(rng).then(|| {
            (0..rng.below(10))
                .map(|_| format!("0x{}", rng.string_over(b"0123456789abcdefABCDEFg", 40)))
                .collect()
        }),
        unknown: opt(rng).then(|| {
            (0..rng.below(20))
                .map(|_| {
                    let k = if rng.chance(5) {
                        rng.pick(&["ports", "sets", "future"]).to_string()
                    } else {
                        rng.adversarial_string(8)
                    };
                    (k, arbitrary_caps_value(rng, 0))
                })
                .collect()
        }),
    }
}

fn arbitrary_hexish(rng: &mut Rng, len: usize) -> String {
    match rng.below(4) {
        0 => rng.string_over(LOWER_HEX, len),
        1 => rng.string_over(b"0123456789abcdefABCDEF", len),
        2 => {
            let l = len + 1 - rng.below(3);
            rng.string_over(LOWER_HEX, l)
        }
        _ => rng.adversarial_string(len + 2),
    }
}

fn arbitrary_gateway(rng: &mut Rng) -> GatewayEntry {
    let onions = onion_like_inputs(rng, 1);
    GatewayEntry {
        onion: onions[0].clone(),
        pubkey: arbitrary_hexish(rng, 64),
        weight: rng.next_u64(),
        health: rng.adversarial_string(6),
        operator: rng.chance(2).then(|| rng.adversarial_string(42)),
        staked: rng.chance(2).then(|| rng.chance(2)),
        caps: rng.chance(2).then(|| arbitrary_caps(rng)),
        caps_sig: rng.chance(2).then(|| arbitrary_hexish(rng, 128)),
    }
}

#[test]
fn every_public_entry_point_is_panic_free_on_adversarial_input() {
    let mut rng = Rng::new(0xfa11_0000_0000_0001);
    let v = vectors();
    let pinned = vstr(&v, "signerPub").to_string();
    let mut iterations = 0usize;
    for _ in 0..6_000 {
        let s1 = if iterations.is_multiple_of(256) {
            "\0é\n".repeat(2048)
        } else {
            rng.adversarial_string(80)
        };
        let _ = shadenet_proto::session::class_policy(&s1);
        let _ = shadenet_proto::session::preferred_class(std::slice::from_ref(&s1));
        let s2 = onion_like_inputs(&mut rng, 1).remove(0);
        let n = rng.next_u64();

        // parsers / validators / predicates
        let _ = onion_to_pubkey(&s1);
        let _ = onion_to_pubkey(&s2);
        let _ = normalize_own_node(&s1);
        let _ = normalize_own_node(&format!("{s2}:{}", n % 100_000));
        let _ = parse_own_node_list(&format!("{s1}\n{s2},#{s1}"));
        let _ = is_region_bucket(&s1);
        let _ = is_set_address(&s1);
        let _ = is_artifact_id(&s1);
        let _ = is_class_id(&s1);
        let _ = is_hex64(&s1);
        let _ = is_nonce32(&s1);
        let _ = is_session_onion(&s2);
        let _ = normalize_onion(&s1);
        let _ = decode_ticket_secret(&s1);
        let _ = signal_field_safe(&s1, rng.below(300));
        let _ = canonical_admits(&[s1.clone(), s2.clone()]);
        let _ = select_artifact(
            Some(std::slice::from_ref(&s1)),
            &[s2.clone(), "rln-x".into()],
        );
        let _ = select_artifact(None, std::slice::from_ref(&s1));
        let _ = artifact_id_of(&s1, s2.as_bytes());
        let version = match rng.below(3) {
            0 => EnvelopeVersion::Absent,
            1 => EnvelopeVersion::Int(n as i64),
            _ => EnvelopeVersion::Garbage(s1.clone()),
        };
        let _ = accept_envelope_version(&version, (rng.next_u64() % 8, rng.next_u64() % 8));
        let _ = select_proto_version(
            rng.chance(2).then(|| (n % 9, rng.next_u64() % 9)),
            (rng.next_u64() % 9, rng.next_u64() % 9),
        );
        let _ = clamp_weight(Some(f64::from_bits(n)));

        // session codecs
        let _ = spend_digest(&arbitrary_hexish(&mut rng, 64), n as u16, &s1, &s1);
        let _ = ticket_book_digest(&[arbitrary_hexish(&mut rng, 64), s1.clone()]);
        let _ = session_signal(&s2, &s1, &arbitrary_hexish(&mut rng, 32), &s1);
        let secrets: Vec<[u8; 32]> = (0..rng.below(70)).map(|_| rng.array32()).collect();
        let _ = build_ticket_book(&secrets);

        // signal + operator auth
        let _ = calculate_signal_hash(&s1);
        let _ = request_signal(&s1, &s2);
        let _ = operator_auth_message(&s2, &s1);
        let _ = verify_operator_sig(&s2, &s1, &arbitrary_hexish(&mut rng, 130));
        let _ = verify_operator_sig(
            &s2,
            &format!("0x{}", arbitrary_hexish(&mut rng, 40)),
            &format!("0x{}", arbitrary_hexish(&mut rng, 130)),
        );

        // caps canonicalization + encoders + verifiers
        let caps = arbitrary_caps(&mut rng);
        let _ = canonical_caps(&caps);
        let _ = has_caps(&caps);
        let _ = canonical_unknown_caps(&caps);
        let _ = canonical_caps_json_text(&caps);
        let _ = canonical_caps_bytes(&s2, &caps);
        let _ = verify_caps_sig(&s2, &caps, Some(&arbitrary_hexish(&mut rng, 128)));
        let _ = canonical_pay(&caps.pay.clone().unwrap_or_default());
        let _ = canonical_rate(&caps.rate.clone().unwrap_or_default());
        let _ = canonical_session(&caps.session.clone().unwrap_or_default());

        let ann = Announce {
            v: rng.next_u64() % 3,
            onion: s2.clone(),
            weight: n,
            ts: rng.next_u64(),
            nonce: s1.clone(),
            onion_sig: rng.chance(2).then(|| arbitrary_hexish(&mut rng, 128)),
            operator: rng.chance(2).then(|| s1.clone()),
            operator_sig: rng.chance(2).then(|| arbitrary_hexish(&mut rng, 130)),
            caps: rng.chance(2).then(|| caps.clone()),
            caps_sig: rng.chance(2).then(|| arbitrary_hexish(&mut rng, 128)),
        };
        let _ = canonical_announce_bytes(&ann);
        let mut seen = HashSet::new();
        let _ = verify_announce(&ann, rng.next_u64(), rng.next_u64(), Some(&mut seen));
        let gw = arbitrary_gateway(&mut rng);
        let _ = shadenet_proto::is_draining(&gw);
        let _ = shadenet_proto::exclude_own_nodes(
            &mut vec![gw.clone()],
            &std::collections::BTreeSet::from([s1.clone()]),
        );
        let _ = verify_listed_entry(&gw, &ann, rng.chance(2).then(|| rng.next_u64()));

        let gateways: Vec<GatewayEntry> = (0..rng.below(3))
            .map(|_| arbitrary_gateway(&mut rng))
            .collect();
        let dir = Directory {
            version: rng.next_u64(),
            issued: rng.next_u64(),
            gateways,
            signer: rng.chance(2).then(|| arbitrary_hexish(&mut rng, 64)),
            signature: rng.chance(2).then(|| arbitrary_hexish(&mut rng, 128)),
            signers: rng.chance(3).then(|| {
                (0..rng.below(4))
                    .map(|_| arbitrary_hexish(&mut rng, 64))
                    .collect()
            }),
            signatures: rng.chance(3).then(|| {
                (0..rng.below(4))
                    .map(|_| arbitrary_hexish(&mut rng, 128))
                    .collect()
            }),
            threshold: rng.chance(3).then(|| rng.next_u64() as i64 % 5),
        };
        let _ = canonical_directory_bytes(&dir);
        let _ = verify_directory(&dir, &pinned);
        let _ = verify_directory(&dir, &s1);
        let _ = verify_directory_threshold(&dir, &[&pinned, &s1]);
        let _ = verify_directory_with_signers(&dir, &[&s1, "0X", ""]);

        let rec = Receipt {
            v: rng.next_u64() % 3,
            onion: s2.clone(),
            epoch: if rng.chance(2) {
                (n % 100_000).to_string()
            } else {
                s1.clone()
            },
            ok: !rng.chance(4),
            sig: rng.chance(2).then(|| arbitrary_hexish(&mut rng, 128)),
        };
        let _ = canonical_receipt_bytes(rec.v, &rec.onion, &rec.epoch, rec.ok);
        let _ = verify_receipt(
            &rec,
            rng.chance(2).then_some(s2.as_str()),
            rng.chance(2).then_some(s1.as_str()),
            rng.next_u64(),
        );
        iterations += 1;
    }
    assert_eq!(iterations, 6_000);
}

#[test]
fn signature_and_key_primitives_are_panic_free_on_random_bytes() {
    let mut rng = Rng::new(0xfa11_0000_0000_0002);
    for _ in 0..5_000 {
        let mut pk = rng.array32();
        if rng.chance(2) {
            pk[31] |= 0x80; // non-canonical / off-curve encodings
        }
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&rng.array32());
        sig[32..].copy_from_slice(&rng.array32());
        let len = rng.below(200);
        let msg = rng.bytes(len);
        assert!(!ed25519_verify(&msg, &sig, &pk));
    }
}

// --------------------------------------------------------------------------
// 3. Canonical encodings: valid JSON, roundtrip, injectivity, domain separation
// --------------------------------------------------------------------------

/// A JSON object's keys in document order (serde_json without `preserve_order` sorts maps,
/// so key order is checked on the raw text).
fn top_level_key_order(json: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut depth = 0i32;
    let mut chars = json.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            '"' => {
                let start = i;
                let mut end = i;
                let mut escaped = false;
                for (j, d) in chars.by_ref() {
                    if escaped {
                        escaped = false;
                    } else if d == '\\' {
                        escaped = true;
                    } else if d == '"' {
                        end = j;
                        break;
                    }
                }
                let is_key = chars.peek().map(|&(_, d)| d) == Some(':');
                if depth == 1 && is_key {
                    keys.push(serde_json::from_str(&json[start..=end]).unwrap());
                }
            }
            _ => {}
        }
    }
    keys
}

#[test]
fn announce_bytes_are_json_roundtrip_and_injective() {
    let mut rng = Rng::new(0xca40_0000_0000_0001);
    let mut seen: HashMap<Vec<u8>, (u64, String, u64, u64, String)> = HashMap::new();
    for _ in 0..6_000 {
        let fields = (
            rng.next_u64() % 4,
            rng.adversarial_string(24),
            if rng.chance(2) {
                rng.next_u64()
            } else {
                rng.next_u64() % 4
            },
            if rng.chance(2) {
                rng.next_u64()
            } else {
                rng.next_u64() % 4
            },
            rng.adversarial_string(24),
        );
        let ann = Announce {
            v: fields.0,
            onion: fields.1.clone(),
            weight: fields.2,
            ts: fields.3,
            nonce: fields.4.clone(),
            onion_sig: Some(rng.adversarial_string(8)),
            operator: Some(rng.adversarial_string(8)),
            operator_sig: Some(rng.adversarial_string(8)),
            caps: None,
            caps_sig: Some(rng.adversarial_string(8)),
        };
        let bytes = canonical_announce_bytes(&ann);
        let json = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(
            top_level_key_order(json),
            ["v", "onion", "weight", "ts", "nonce"]
        );
        let parsed: Value = serde_json::from_str(json).unwrap();
        assert_eq!(parsed["v"].as_u64(), Some(fields.0));
        assert_eq!(parsed["onion"].as_str(), Some(fields.1.as_str()));
        assert_eq!(parsed["weight"].as_u64(), Some(fields.2));
        assert_eq!(parsed["ts"].as_u64(), Some(fields.3));
        assert_eq!(parsed["nonce"].as_str(), Some(fields.4.as_str()));
        // Unsigned labels never reach the signed bytes.
        assert_eq!(parsed.as_object().unwrap().len(), 5);
        if let Some(prev) = seen.insert(bytes, fields.clone()) {
            assert_eq!(prev, fields, "two announces collide on canonical bytes");
        }
    }
}

#[test]
fn receipt_bytes_are_json_roundtrip_and_injective() {
    let mut rng = Rng::new(0xca40_0000_0000_0002);
    let mut seen: HashMap<Vec<u8>, (u64, String, String, bool)> = HashMap::new();
    for _ in 0..8_000 {
        let fields = (
            rng.next_u64() % 3,
            rng.adversarial_string(20),
            rng.adversarial_string(8),
            rng.chance(2),
        );
        let bytes = canonical_receipt_bytes(fields.0, &fields.1, &fields.2, fields.3);
        assert!(bytes.starts_with(RECEIPT_DOMAIN.as_bytes()));
        let json = std::str::from_utf8(&bytes[RECEIPT_DOMAIN.len()..]).unwrap();
        assert_eq!(top_level_key_order(json), ["v", "onion", "epoch", "ok"]);
        let parsed: Value = serde_json::from_str(json).unwrap();
        assert_eq!(parsed["v"].as_u64(), Some(fields.0));
        assert_eq!(parsed["onion"].as_str(), Some(fields.1.as_str()));
        assert_eq!(parsed["epoch"].as_str(), Some(fields.2.as_str()));
        assert_eq!(parsed["ok"].as_bool(), Some(fields.3));
        if let Some(prev) = seen.insert(bytes, fields.clone()) {
            assert_eq!(prev, fields, "two receipts collide on canonical bytes");
        }
    }
}

/// The caps encoders agree with each other and with the `canonical_caps` structure: every
/// emitted caps object is valid JSON in the fixed key order, unknown fields ride after the
/// known ones, and the announce/directory/caps-sig byte families embed the same text.
#[test]
fn caps_encoders_are_consistent_valid_json_in_fixed_order() {
    const ORDER: [&str; 10] = [
        "ports",
        "region",
        "proto",
        "artifacts",
        "admits",
        "pay",
        "rate",
        "session",
        "draining",
        "sets",
    ];
    let mut rng = Rng::new(0xca40_0000_0000_0003);
    let onion = vstr(&vectors(), "onion").to_string();
    let mut nonempty = 0;
    let mut with_unknown = 0;
    for _ in 0..5_000 {
        let caps = arbitrary_caps(&mut rng);
        let text = canonical_caps_json_text(&caps);
        let parsed: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        let keys = top_level_key_order(&text);
        let known: Vec<&String> = keys
            .iter()
            .filter(|k| ORDER.contains(&k.as_str()))
            .collect();
        let positions: Vec<usize> = known
            .iter()
            .map(|k| ORDER.iter().position(|o| o == k).unwrap())
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "order {keys:?}");
        let unknown = canonical_unknown_caps(&caps);
        let unknown_keys: Vec<String> = unknown
            .as_ref()
            .map(|u| u.iter().map(|(k, _)| k.clone()).collect())
            .unwrap_or_default();
        assert_eq!(&keys[known.len()..], unknown_keys.as_slice());
        if !unknown_keys.is_empty() {
            with_unknown += 1;
        }

        let cc = canonical_caps(&caps);
        assert_eq!(parsed.get("draining").is_some(), cc.draining == Some(true));
        if let Some(ports) = &cc.ports {
            let got: Vec<u64> = parsed["ports"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_u64().unwrap())
                .collect();
            assert_eq!(&got, ports);
        }
        assert_eq!(has_caps(&caps), text != "{}");

        // caps-sig bytes embed exactly this text
        let caps_bytes = canonical_caps_bytes(&onion, &caps);
        let expected = format!(
            "{CAPS_DOMAIN}{{\"onion\":{},\"caps\":{text}}}",
            serde_json::to_string(&onion).unwrap()
        );
        assert_eq!(caps_bytes, expected.into_bytes());

        // directory bytes embed exactly this text when present
        let g = GatewayEntry {
            onion: onion.clone(),
            pubkey: "00".repeat(32),
            weight: 1,
            health: "up".into(),
            operator: None,
            staked: None,
            caps: Some(caps.clone()),
            caps_sig: Some("ab".into()),
        };
        let dir = Directory {
            version: 1,
            issued: 2,
            gateways: vec![g],
            signer: None,
            signature: None,
            signers: None,
            signatures: None,
            threshold: None,
        };
        let dir_json = String::from_utf8(canonical_directory_bytes(&dir)).unwrap();
        let dir_val: Value = serde_json::from_str(&dir_json).unwrap();
        if has_caps(&caps) {
            nonempty += 1;
            assert!(dir_json.contains(&format!(",\"caps\":{text},\"capsSig\":\"ab\"}}")));
        } else {
            assert!(dir_val["gateways"][0].get("caps").is_none());
        }

        // announce bytes carry the KNOWN members only (the unknowns ride in the directory)
        let ann = Announce {
            v: 1,
            onion: onion.clone(),
            weight: 1,
            ts: 2,
            nonce: "n".into(),
            onion_sig: None,
            operator: None,
            operator_sig: None,
            caps: Some(caps.clone()),
            caps_sig: None,
        };
        let ann_json = String::from_utf8(canonical_announce_bytes(&ann)).unwrap();
        let ann_val: Value = serde_json::from_str(&ann_json).unwrap();
        if has_caps(&caps) {
            let known_only = Caps {
                unknown: None,
                ..caps.clone()
            };
            assert_eq!(
                ann_val["caps"],
                serde_json::from_str::<Value>(&canonical_caps_json_text(&known_only)).unwrap()
            );
        } else {
            assert!(ann_val.get("caps").is_none());
        }
    }
    assert!(nonempty > 1_000, "nonempty {nonempty}");
    assert!(with_unknown > 200, "with_unknown {with_unknown}");
}

#[test]
fn directory_bytes_are_injective_over_signed_fields_only() {
    let mut rng = Rng::new(0xca40_0000_0000_0004);
    let mut seen: HashMap<Vec<u8>, String> = HashMap::new();
    for _ in 0..3_000 {
        let n = rng.below(3);
        let gateways: Vec<GatewayEntry> = (0..n)
            .map(|_| GatewayEntry {
                onion: rng.adversarial_string(10),
                pubkey: rng.adversarial_string(10),
                weight: rng.next_u64() % 5,
                health: rng.adversarial_string(4),
                operator: Some(rng.adversarial_string(4)),
                staked: Some(rng.chance(2)),
                caps: None,
                caps_sig: Some(rng.adversarial_string(4)),
            })
            .collect();
        let key = format!(
            "{:?}",
            gateways
                .iter()
                .map(|g| (&g.onion, &g.pubkey, g.weight, &g.health))
                .collect::<Vec<_>>()
        );
        let dir = Directory {
            version: rng.next_u64() % 2,
            issued: rng.next_u64() % 3,
            gateways,
            signer: Some(rng.adversarial_string(4)),
            signature: Some(rng.adversarial_string(4)),
            signers: None,
            signatures: None,
            threshold: None,
        };
        let key = format!("{}:{}:{key}", dir.version, dir.issued);
        let bytes = canonical_directory_bytes(&dir);
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["gateways"].as_array().unwrap().len(), n);
        if let Some(prev) = seen.insert(bytes, key.clone()) {
            assert_eq!(prev, key, "two directories collide on canonical bytes");
        }
    }
}

#[test]
fn domain_tags_are_distinct_newline_terminated_and_prefix_free() {
    let tags = [
        CAPS_DOMAIN,
        RECEIPT_DOMAIN,
        TICKET_DOMAIN,
        TICKET_BOOK_DOMAIN,
        TICKET_SPEND_DOMAIN,
        shadenet_proto::session::SESSION_SIGNAL_PREFIX,
        "shade-tree:v4\n",
        "Shade Tree gateway operator authorization\n",
    ];
    for (i, a) in tags.iter().enumerate() {
        assert!(a.ends_with('\n'), "{a:?}");
        // Canonical JSON families start with `{`; no tag can be confused with them.
        assert!(!a.starts_with('{'));
        for (j, b) in tags.iter().enumerate() {
            if i != j {
                assert!(!a.starts_with(b), "{a:?} has prefix {b:?}");
            }
        }
    }
}

/// Cross-domain separation: one onion key signs receipts, caps and announces. A signature
/// from any one family never verifies as another family's message, and the session digests
/// are separated by their domain tags even over identical payload bytes.
#[test]
fn signatures_and_digests_do_not_cross_domains() {
    let v = vectors();
    let seed = seed_of(&v, "onionSeed");
    let pk = ed25519_public_key(&seed);
    let onion = pubkey_to_onion(&pk);
    let caps = Caps {
        ports: Some(vec![443]),
        ..Default::default()
    };
    let ann = Announce {
        v: 1,
        onion: onion.clone(),
        weight: 100,
        ts: 8333,
        nonce: "abcdef0123456789abcdef0123456789".into(),
        onion_sig: None,
        operator: None,
        operator_sig: None,
        caps: None,
        caps_sig: None,
    };
    let families: Vec<(&str, Vec<u8>)> = vec![
        ("receipt", canonical_receipt_bytes(1, &onion, "8333", true)),
        ("caps", canonical_caps_bytes(&onion, &caps)),
        ("announce", canonical_announce_bytes(&ann)),
        (
            "directory",
            canonical_directory_bytes(&Directory {
                version: 1,
                issued: 8333,
                gateways: vec![],
                signer: None,
                signature: None,
                signers: None,
                signatures: None,
                threshold: None,
            }),
        ),
        (
            "operator-auth",
            operator_auth_message(&onion, "0x00").into_bytes(),
        ),
        (
            "request-signal",
            request_signal(&onion, "8333").into_bytes(),
        ),
    ];
    for (i, (na, a)) in families.iter().enumerate() {
        let sig = ed25519_sign(a, &seed);
        assert!(ed25519_verify(a, &sig, &pk));
        for (j, (nb, b)) in families.iter().enumerate() {
            if i != j {
                assert_ne!(a, b, "{na} == {nb}");
                assert!(!ed25519_verify(b, &sig, &pk), "{na} sig verifies as {nb}");
            }
        }
    }

    // Session digests over byte-identical payloads differ by domain alone.
    let secret = [7u8; 32];
    let c = ticket_commitment(0, &secret);
    let book = ticket_book_digest(std::slice::from_ref(&c)).unwrap();
    let spend = spend_digest(&c, 0, "x", &"0".repeat(32)).unwrap();
    let all = [c.clone(), book.clone(), spend.clone()];
    let unique: HashSet<&String> = all.iter().collect();
    assert_eq!(unique.len(), 3);
    // A book of one commitment never equals the commitment, nor a book under another domain.
    let mut h = Sha256::new();
    h.update(TICKET_DOMAIN.as_bytes());
    h.update(1u16.to_be_bytes());
    h.update(hex::decode(&c).unwrap());
    assert_ne!(hex::encode(h.finalize()), book);
}

// --------------------------------------------------------------------------
// 4. Bit-flip sensitivity and deliberate mutant negative controls
// --------------------------------------------------------------------------

/// Replace the hex digit at `i` with a different lowercase hex digit.
fn flip_hex_char(s: &str, i: usize, rng: &mut Rng) -> String {
    let mut b = s.as_bytes().to_vec();
    let old = b[i];
    while b[i] == old {
        b[i] = *rng.pick(LOWER_HEX);
    }
    String::from_utf8(b).unwrap()
}

/// Mutant control (c): every single-field / single-character change to a spend input changes
/// the spend digest; every malformed spelling is rejected.
#[test]
fn spend_digest_is_sensitive_to_every_field() {
    let v = vectors();
    let st = &v["sessionTickets"];
    let book = vstr(st, "ticketBookDigest").to_string();
    let spend = &st["spend"];
    let target = vstr(spend, "target").to_string();
    let nonce = vstr(spend, "requestNonce").to_string();
    let index = spend["index"].as_u64().unwrap() as u16;
    let base = spend_digest(&book, index, &target, &nonce).unwrap();
    assert_eq!(base, vstr(spend, "spendDigest"));

    let mut rng = Rng::new(0xb17f_0000_0000_0001);
    let mut variants = HashSet::new();
    variants.insert(base.clone());
    for i in 0..64 {
        let d = spend_digest(&flip_hex_char(&book, i, &mut rng), index, &target, &nonce).unwrap();
        assert!(variants.insert(d), "book char {i}");
    }
    for bit in 0..16 {
        let d = spend_digest(&book, index ^ (1 << bit), &target, &nonce).unwrap();
        assert!(variants.insert(d), "index bit {bit}");
    }
    for i in 0..target.len() {
        let mut t = target.clone().into_bytes();
        t[i] ^= 0x01;
        let t = String::from_utf8(t).unwrap();
        let d = spend_digest(&book, index, &t, &nonce).unwrap();
        assert!(variants.insert(d), "target byte {i}");
    }
    // Length-prefix: appending to the target vs prepending to the nonce cannot collide.
    let d1 = spend_digest(&book, index, &format!("{target}a"), &nonce).unwrap();
    assert!(variants.insert(d1));
    for i in 0..32 {
        let d = spend_digest(&book, index, &target, &flip_hex_char(&nonce, i, &mut rng)).unwrap();
        assert!(variants.insert(d), "nonce char {i}");
    }

    // Strict spelling: uppercase, short, long, non-hex and empty/oversized targets fail.
    assert!(spend_digest(&book.to_uppercase(), index, &target, &nonce).is_err());
    assert!(spend_digest(&book[..63], index, &target, &nonce).is_err());
    assert!(spend_digest(&format!("{book}0"), index, &target, &nonce).is_err());
    assert!(spend_digest(&book, index, &target, &nonce.to_uppercase()).is_err());
    assert!(spend_digest(&book, index, &target, &format!("{}g", &nonce[..31])).is_err());
    assert!(spend_digest(&book, index, "", &nonce).is_err());
    assert!(spend_digest(&book, index, &"a".repeat(257), &nonce).is_err());
    assert!(spend_digest(&book, index, &"a".repeat(256), &nonce).is_ok());
}

/// Mutant control (c): every single-character change, reorder, drop or append in a ticket
/// book changes its digest; malformed commitments are rejected.
#[test]
fn ticket_book_digest_is_sensitive_to_every_commitment() {
    let v = vectors();
    let st = &v["sessionTickets"];
    let commitments: Vec<String> = st["commitments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    let base = ticket_book_digest(&commitments).unwrap();
    assert_eq!(base, vstr(st, "ticketBookDigest"));
    let secrets: Vec<[u8; 32]> = st["secretsHex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            hex::decode(s.as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        })
        .collect();
    let book = build_ticket_book(&secrets).unwrap();
    assert_eq!(book.commitments, commitments);
    assert_eq!(book.ticket_book_digest, base);

    let mut rng = Rng::new(0xb17f_0000_0000_0002);
    let mut variants = HashSet::new();
    variants.insert(base.clone());
    for (ci, c) in commitments.iter().enumerate() {
        for i in 0..64 {
            let mut m = commitments.clone();
            m[ci] = flip_hex_char(c, i, &mut rng);
            assert!(
                variants.insert(ticket_book_digest(&m).unwrap()),
                "c{ci} char {i}"
            );
        }
        let mut upper = commitments.clone();
        upper[ci] = c.to_uppercase();
        assert!(ticket_book_digest(&upper).is_err());
        let mut short = commitments.clone();
        short[ci] = c[..62].to_string();
        assert!(ticket_book_digest(&short).is_err());
    }
    let mut swapped = commitments.clone();
    swapped.swap(0, 1);
    assert!(variants.insert(ticket_book_digest(&swapped).unwrap()));
    assert!(variants.insert(ticket_book_digest(&commitments[1..]).unwrap()));
    let mut longer = commitments.clone();
    longer.push(commitments[0].clone());
    assert!(variants.insert(ticket_book_digest(&longer).unwrap()));
    assert!(ticket_book_digest(&[]).is_err());
    assert!(ticket_book_digest(&vec![commitments[0].clone(); 65]).is_err());
    assert!(ticket_book_digest(&vec![commitments[0].clone(); 64]).is_ok());

    // Each ticket commitment depends on every secret bit and every index bit.
    let mut cvariants = HashSet::new();
    let c0 = ticket_commitment(3, &secrets[0]);
    cvariants.insert(c0);
    for bit in 0..256 {
        let mut s = secrets[0];
        s[bit / 8] ^= 1 << (bit % 8);
        assert!(
            cvariants.insert(ticket_commitment(3, &s)),
            "secret bit {bit}"
        );
    }
    for bit in 0..16 {
        assert!(cvariants.insert(ticket_commitment(3 ^ (1 << bit), &secrets[0])));
    }
    // Commitments bind the index, so a repeated secret at a different index still yields a
    // distinct commitment (and the book builds). Pinned here as existing behaviour: the
    // duplicate guard in `build_ticket_book` is over commitments, not raw secrets.
    let repeated = build_ticket_book(&[secrets[0], secrets[0]]).unwrap();
    assert_ne!(repeated.commitments[0], repeated.commitments[1]);
}

/// Mutant control (b): strict validators reject non-canonical spellings.
#[test]
fn strict_validators_reject_non_canonical_spellings() {
    let v = vectors();
    let onion = vstr(&v, "onion").to_string();
    let body = onion.strip_suffix(".onion").unwrap().to_string();

    // Session-layer validators are lowercase-only and exact-length.
    assert!(is_session_onion(&onion));
    assert!(!is_session_onion(&onion.to_uppercase()));
    assert!(!is_session_onion(&body));
    assert!(!is_session_onion(&format!("{body}=.onion")));
    assert!(!is_session_onion(&format!("{}.onion", &body[..55])));
    assert!(!is_session_onion(&format!("{}1.onion", &body[..55])));
    assert!(is_hex64(&"a".repeat(64)));
    assert!(!is_hex64(&"A".repeat(64)));
    assert!(!is_hex64(&"a".repeat(63)));
    assert!(!is_hex64(&format!("0x{}", "a".repeat(62))));
    assert!(!is_nonce32(&"F".repeat(32)));
    assert!(!is_nonce32(&"g".repeat(32)));
    assert!(!is_class_id("Research-v1"));
    assert!(!is_set_address(&format!("0x{}", "A".repeat(40))));
    assert!(!is_artifact_id("Rln-x"));

    // Base32: padding, non-alphabet digits and bad lengths fail. Case folding is the
    // reference behaviour (the JS lowercases first) and is preserved, not widened.
    assert!(onion_to_pubkey(&onion.to_uppercase()).is_ok());
    for bad in ['0', '1', '8', '9', '=', '+', '/'] {
        let mutated = format!("{}{bad}", &body[..55]);
        assert_eq!(
            onion_to_pubkey(&mutated),
            Err(Error::Onion("bad base32 char in onion")),
            "{bad}"
        );
    }
    for bad in [
        format!("{body}a"),
        format!("{body}=="),
        format!("{body}.onion.onion"),
        String::new(),
        body[..55].to_string(),
    ] {
        assert_eq!(
            onion_to_pubkey(&bad),
            Err(Error::Onion("not a v3 onion (expected 56 chars)")),
            "{bad:?}"
        );
    }

    // Base64url ticket secrets: padding, standard-alphabet chars and non-canonical trailing
    // bits are refused. 43 symbols carry 258 bits; the last symbol's low 2 bits must be 0.
    let enc = encode_ticket_secret(&[9u8; 32]);
    assert!(decode_ticket_secret(&format!("{enc}=")).is_none());
    assert!(decode_ticket_secret(&format!("{}+", &enc[..42])).is_none());
    assert!(decode_ticket_secret(&format!("{}/", &enc[..42])).is_none());
    let last = B64URL
        .iter()
        .position(|&c| c == enc.as_bytes()[42])
        .unwrap();
    for low in 1..4 {
        let mut nc = enc.clone().into_bytes();
        nc[42] = B64URL[(last & !3) | low];
        assert!(decode_ticket_secret(std::str::from_utf8(&nc).unwrap()).is_none());
    }

    // Hex signatures: wrong lengths never verify.
    let good_sig = vstr(&v["receipt"], "receiptOnionSig").to_string();
    let rec = Receipt {
        v: 1,
        onion: onion.clone(),
        epoch: "8333".into(),
        ok: true,
        sig: Some(good_sig.clone()),
    };
    assert!(verify_receipt(&rec, None, None, 1).is_ok());
    for bad in [
        format!("{good_sig}0"),
        format!("{good_sig}00"),
        good_sig[..126].to_string(),
        format!("0x{good_sig}"),
        format!("{}g", &good_sig[..127]),
    ] {
        let r = Receipt {
            sig: Some(bad.clone()),
            ..rec.clone()
        };
        assert_eq!(
            verify_receipt(&r, None, None, 1).unwrap_err(),
            Error::Reason("bad-sig".into()),
            "{bad}"
        );
    }
    // Non-canonical epoch spellings are rejected before any signature work.
    for epoch in ["08333", "+8333", "8333.0", "0x208d", " 8333", ""] {
        let r = Receipt {
            epoch: epoch.into(),
            ..rec.clone()
        };
        assert_eq!(
            verify_receipt(&r, None, None, 1).unwrap_err(),
            Error::Reason("bad-epoch".into()),
            "{epoch:?}"
        );
    }
}

/// Mutant control (a): flipping any bit of the onion pubkey, checksum or version byte breaks
/// the onion binding, and a directory entry whose pubkey label is off by one bit fails the
/// onion<->pubkey binding check.
#[test]
fn onion_binding_rejects_every_single_bit_flip() {
    let v = vectors();
    let pk: [u8; 32] = hex::decode(vstr(&v, "onionPub"))
        .unwrap()
        .try_into()
        .unwrap();
    let body = ref_onion_body(&pk);
    let mut checksum_failures = 0;
    let mut version_failures = 0;
    for bit in 0..(35 * 8) {
        let mut m = body.clone();
        m[bit / 8] ^= 0x80 >> (bit % 8);
        let mutated = format!("{}.onion", ref_base32().encode(&m));
        let got = onion_to_pubkey(&mutated);
        if bit / 8 == 34 {
            assert_eq!(got, Err(Error::Onion("not onion version 3")), "bit {bit}");
            version_failures += 1;
        } else {
            assert_eq!(
                got,
                Err(Error::Onion("onion checksum mismatch")),
                "bit {bit}"
            );
            checksum_failures += 1;
        }
    }
    assert_eq!((checksum_failures, version_failures), (272, 8));

    // Directory binding: a gateway whose pubkey label differs from its onion by one bit.
    let seed = seed_of(&v, "signerSeed");
    let signer = hex::encode(ed25519_public_key(&seed));
    let onion = vstr(&v, "onion").to_string();
    let make = |pubkey: String| {
        let mut dir = Directory {
            version: 1,
            issued: 1_000_000,
            gateways: vec![GatewayEntry {
                onion: onion.clone(),
                pubkey,
                weight: 100,
                health: "up".into(),
                operator: None,
                staked: None,
                caps: None,
                caps_sig: None,
            }],
            signer: Some(signer.clone()),
            signature: None,
            signers: None,
            signatures: None,
            threshold: None,
        };
        dir.signature = Some(hex::encode(ed25519_sign(
            &canonical_directory_bytes(&dir),
            &seed,
        )));
        dir
    };
    assert_eq!(verify_directory(&make(hex::encode(pk)), &signer), Ok(()));
    // The label comparison is case-insensitive (JS `toLowerCase`), unchanged.
    assert_eq!(
        verify_directory(&make(hex::encode(pk).to_uppercase()), &signer),
        Ok(())
    );
    let mismatch = Err(Error::Reason(format!(
        "pubkey-onion-mismatch:{}..",
        &onion[..12]
    )));
    for bit in 0..256 {
        let mut m = pk;
        m[bit / 8] ^= 0x80 >> (bit % 8);
        assert_eq!(
            verify_directory(&make(hex::encode(m)), &signer),
            mismatch,
            "bit {bit}"
        );
    }
    let pk_hex = hex::encode(pk);
    for bad in [
        String::new(),
        pk_hex[..62].to_string(),
        format!("{pk_hex}00"),
        format!("0x{pk_hex}"),
        format!("{}\u{212a}", &pk_hex[..63]),
        format!("{}\u{e9}", &pk_hex[..63]),
    ] {
        assert_eq!(
            verify_directory(&make(bad.clone()), &signer),
            mismatch,
            "{bad:?}"
        );
    }
}

/// Every single-bit / single-field change to a signed announce, receipt, caps attestation or
/// directory makes the (otherwise valid) signature fail verification.
#[test]
fn signed_records_reject_single_field_mutations() {
    let v = vectors();
    let seed = seed_of(&v, "onionSeed");
    let onion = vstr(&v, "onion").to_string();

    // receipt: v, epoch, ok, and every signature bit
    let sig = sign_receipt(1, &onion, "8333", true, &seed);
    assert_eq!(hex::encode(sig), vstr(&v["receipt"], "receiptOnionSig"));
    let good = Receipt {
        v: 1,
        onion: onion.clone(),
        epoch: "8333".into(),
        ok: true,
        sig: Some(hex::encode(sig)),
    };
    assert!(verify_receipt(&good, Some(&onion), Some("8333"), 1).is_ok());
    let r_v = Receipt {
        v: 2,
        ..good.clone()
    };
    let r_epoch = Receipt {
        epoch: "8334".into(),
        ..good.clone()
    };
    let r_ok = Receipt {
        ok: false,
        ..good.clone()
    };
    for r in [r_v, r_epoch, r_ok] {
        assert!(verify_receipt(&r, None, None, 1).is_err(), "{r:?}");
    }
    let other = pubkey_to_onion(&ed25519_public_key(&[3u8; 32]));
    let r_onion = Receipt {
        onion: other,
        ..good.clone()
    };
    assert_eq!(
        verify_receipt(&r_onion, None, None, 1).unwrap_err(),
        Error::Reason("bad-sig".into())
    );
    for bit in 0..512 {
        let mut s = sig;
        s[bit / 8] ^= 0x80 >> (bit % 8);
        let r = Receipt {
            sig: Some(hex::encode(s)),
            ..good.clone()
        };
        assert!(verify_receipt(&r, None, None, 1).is_err(), "sig bit {bit}");
    }

    // announce: every scalar field and grafted caps
    let a = &v["announce"];
    let ann = Announce {
        v: 1,
        onion: onion.clone(),
        weight: a["weight"].as_u64().unwrap(),
        ts: a["ts"].as_u64().unwrap(),
        nonce: vstr(a, "nonce").into(),
        onion_sig: Some(vstr(&v, "announceOnionSig").into()),
        operator: None,
        operator_sig: None,
        caps: None,
        caps_sig: None,
    };
    assert!(verify_announce(&ann, ann.ts, 0, None).is_ok());
    let mut rng = Rng::new(0xb17f_0000_0000_0003);
    let mut mutants = Vec::new();
    let mut m = ann.clone();
    m.weight += 1;
    mutants.push(m);
    let mut m = ann.clone();
    m.ts += 1;
    mutants.push(m);
    for i in 0..ann.nonce.len() {
        let mut m = ann.clone();
        m.nonce = flip_hex_char(&ann.nonce, i, &mut rng);
        mutants.push(m);
    }
    let mut m = ann.clone();
    m.caps = Some(Caps {
        ports: Some(vec![443]),
        ..Default::default()
    });
    mutants.push(m);
    for (i, m) in mutants.iter().enumerate() {
        assert_eq!(
            verify_announce(m, m.ts, 0, None).unwrap_err(),
            Error::Reason("bad-onion-sig".into()),
            "mutant {i}"
        );
    }

    // caps attestation: every signature bit + every caps field
    let caps = Caps {
        ports: Some(vec![80, 443]),
        region: Some("eu".into()),
        proto: Some(ProtoCaps { min: 4, max: 4 }),
        ..Default::default()
    };
    let caps_sig = ed25519_sign(&canonical_caps_bytes(&onion, &caps), &seed);
    assert_eq!(hex::encode(caps_sig), vstr(&v["capabilities"], "capsSig"));
    let caps_sig_hex = hex::encode(caps_sig);
    assert!(verify_caps_sig(&onion, &caps, Some(&caps_sig_hex)));
    for bit in 0..512 {
        let mut s = caps_sig;
        s[bit / 8] ^= 0x80 >> (bit % 8);
        assert!(!verify_caps_sig(&onion, &caps, Some(&hex::encode(s))));
    }
    let caps_mutants = [
        Caps {
            ports: Some(vec![80]),
            ..caps.clone()
        },
        Caps {
            region: Some("na".into()),
            ..caps.clone()
        },
        Caps {
            proto: Some(ProtoCaps { min: 4, max: 5 }),
            ..caps.clone()
        },
        Caps {
            draining: Some(true),
            ..caps.clone()
        },
        Caps {
            unknown: Some(vec![("future".into(), CapsValue::Bool(true))]),
            ..caps.clone()
        },
    ];
    for m in &caps_mutants {
        assert!(!verify_caps_sig(&onion, m, Some(&caps_sig_hex)), "{m:?}");
    }
    assert!(!verify_caps_sig(&onion, &caps, None));
    assert!(!verify_caps_sig(&onion, &caps, Some("")));
    assert!(!verify_caps_sig(
        &onion,
        &caps,
        Some(&format!("0x{caps_sig_hex}"))
    ));

    // directory: version/issued/weight/health mutations break the signer signature
    let signer_seed = seed_of(&v, "signerSeed");
    let signer = vstr(&v, "signerPub").to_string();
    let dir = Directory {
        version: 1,
        issued: 1_000_000,
        gateways: vec![GatewayEntry {
            onion: onion.clone(),
            pubkey: vstr(&v, "onionPub").into(),
            weight: 100,
            health: "up".into(),
            operator: None,
            staked: None,
            caps: None,
            caps_sig: None,
        }],
        signer: Some(signer.clone()),
        signature: Some(vstr(&v, "directorySignature").into()),
        signers: None,
        signatures: None,
        threshold: None,
    };
    assert_eq!(
        hex::encode(ed25519_sign(&canonical_directory_bytes(&dir), &signer_seed)),
        vstr(&v, "directorySignature")
    );
    assert_eq!(verify_directory(&dir, &signer), Ok(()));
    let mut muts = Vec::new();
    let mut m = dir.clone();
    m.version = 2;
    muts.push(m);
    let mut m = dir.clone();
    m.issued += 1;
    muts.push(m);
    let mut m = dir.clone();
    m.gateways[0].weight = 101;
    muts.push(m);
    let mut m = dir.clone();
    m.gateways[0].health = "down".into();
    muts.push(m);
    for (i, m) in muts.iter().enumerate() {
        assert_eq!(
            verify_directory(m, &signer),
            Err(Error::Reason("bad-signature".into())),
            "mutant {i}"
        );
    }
    // Unsigned labels are excluded from the signed bytes: changing them keeps it valid.
    let mut label = dir.clone();
    label.gateways[0].operator = Some("0xabc".into());
    label.gateways[0].staked = Some(true);
    assert_eq!(verify_directory(&label, &signer), Ok(()));
}

/// EIP-191 operator auth: the pinned vector verifies; any change to the onion, the claimed
/// operator, or any bit of `r || s` fails; every accepted `v` encoding is honoured.
#[test]
fn operator_auth_rejects_single_bit_and_field_mutations() {
    let v = vectors();
    let onion = vstr(&v, "onion").to_string();
    let op = &v["operatorAnnounce"];
    let operator = vstr(op, "operator").to_string();
    let sig = vstr(op, "operatorSig").to_string();
    assert!(verify_operator_sig(&onion, &operator, &sig));
    assert_eq!(
        operator_auth_message(&onion, &operator),
        vstr(op, "operatorAuthMessage")
    );
    assert_eq!(
        operator_auth_message(&onion, vstr(&v, "operator")),
        vstr(&v, "operatorAuthMessage")
    );

    let raw = hex::decode(sig.trim_start_matches("0x")).unwrap();
    for bit in 0..(64 * 8) {
        let mut m = raw.clone();
        m[bit / 8] ^= 0x80 >> (bit % 8);
        let s = format!("0x{}", hex::encode(&m));
        assert!(!verify_operator_sig(&onion, &operator, &s), "bit {bit}");
    }
    // v byte: 27/28 <-> 0/1 <-> EIP-155 forms are equivalent; flipped parity fails.
    let parity = raw[64] - 27;
    for (enc, ok) in [
        (parity, true),
        (27 + parity, true),
        (35 + parity, true),
        (37 + parity, true),
        (1 - parity, false),
        (28 - parity, false),
        (2, false),
        (26, false),
        (29, false),
    ] {
        let mut m = raw.clone();
        m[64] = enc;
        assert_eq!(
            verify_operator_sig(&onion, &operator, &hex::encode(&m)),
            ok,
            "v={enc}"
        );
    }
    let other_onion = pubkey_to_onion(&[1u8; 32]);
    assert!(!verify_operator_sig(&other_onion, &operator, &sig));
    let mut rng = Rng::new(0xe1_9100_0000_0002);
    let lower = operator.to_ascii_lowercase();
    for i in 2..42 {
        let mutated = format!("{}{}", &lower[..i], flip_hex_char(&lower[i..], 0, &mut rng));
        assert!(
            !verify_operator_sig(&onion, &mutated, &sig),
            "operator char {i}"
        );
    }
}

/// The request-signal binding: distinct `(target, nonce)` pairs that pass the field guard
/// never collide onto one signal (or one signal hash).
#[test]
fn request_signal_binding_is_injective_under_the_field_guard() {
    let mut rng = Rng::new(0x5167_0000_0000_0001);
    let mut seen: HashMap<String, (String, String)> = HashMap::new();
    let mut hashes = HashSet::new();
    let mut checked = 0;
    while checked < 5_000 {
        let t = rng.adversarial_string(12);
        let n = rng.adversarial_string(12);
        if !(signal_field_safe(&t, 256) && signal_field_safe(&n, 128)) {
            continue;
        }
        let sig = request_signal(&t, &n);
        assert_eq!(sig, format!("shade-tree:v4\n{t}\n{n}"));
        match seen.insert(sig.clone(), (t.clone(), n.clone())) {
            Some(prev) => assert_eq!(prev, (t, n)),
            None => {
                hashes.insert(calculate_signal_hash(&sig));
            }
        }
        checked += 1;
    }
    assert_eq!(hashes.len(), seen.len(), "signal hash collision");
}

#[test]
fn request_and_session_fields_bind_the_signal_hash() {
    let target = "example.com:443";
    let nonce = "ab".repeat(16);
    let original = calculate_signal_hash(&request_signal(target, &nonce));
    for field in 0..2 {
        let mut pair = [target.to_owned(), nonce.clone()];
        for i in 0..pair[field].len() {
            let mut bytes = pair[field].as_bytes().to_vec();
            bytes[i] ^= 1;
            let old = std::mem::replace(&mut pair[field], String::from_utf8(bytes).unwrap());
            assert_ne!(
                original,
                calculate_signal_hash(&request_signal(&pair[0], &pair[1]))
            );
            pair[field] = old;
        }
    }
    let onion = pubkey_to_onion(&[1; 32]);
    let other = pubkey_to_onion(&[2; 32]);
    let book = "ab".repeat(32);
    let hash = |o: &str, c: &str, n: &str, b: &str| {
        calculate_signal_hash(&session_signal(o, c, n, b).unwrap())
    };
    let class = "research-v1";
    let values = [
        original,
        hash(&onion, class, &nonce, &book),
        hash(&other, class, &nonce, &book),
        hash(&onion, "research-v2", &nonce, &book),
        hash(&onion, class, &"bb".repeat(16), &book),
        hash(&onion, class, &nonce, &"bb".repeat(32)),
    ];
    assert_eq!(values.iter().collect::<HashSet<_>>().len(), values.len());
}
