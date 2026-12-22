//! Exhaustive and mutation-complete checks of the wire parsers (issue #477, `docs/FORMAL.md`).
//! Each loop covers its whole stated domain; nothing here is sampled.

use std::collections::HashMap;

use shadenet_proto::session::{
    decode_ticket_secret, encode_ticket_secret, spend_digest, ticket_book_digest, ticket_commitment,
};
use shadenet_proto::{
    accept_envelope_version, onion_to_pubkey, pubkey_to_onion, request_signal,
    select_proto_version, signal_field_safe, EnvelopeVersion,
};

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn keys() -> Vec<[u8; 32]> {
    let mut keys = vec![[0; 32], [0xff; 32]];
    // Every single-bit key: each output character depends on some of these.
    for bit in 0..256 {
        let mut key = [0; 32];
        key[bit / 8] = 1 << (bit % 8);
        keys.push(key);
    }
    keys
}

#[test]
fn onions_round_trip_and_no_single_character_change_survives() {
    for key in keys() {
        let onion = pubkey_to_onion(&key);
        assert_eq!(onion_to_pubkey(&onion), Ok(key));
        assert_eq!(onion_to_pubkey(&onion[..56]), Ok(key));
    }
    // Every byte value at every position. What is accepted is the same address in another case.
    for key in [[0; 32], [0x5a; 32], [0xff; 32]] {
        let onion = pubkey_to_onion(&key);
        for at in 0..56 {
            for byte in 0..=0x7f_u8 {
                let mut changed = onion.clone().into_bytes();
                changed[at] = byte;
                let changed = String::from_utf8(changed).unwrap();
                match onion_to_pubkey(&changed) {
                    Ok(decoded) => {
                        assert_eq!(changed.to_ascii_lowercase(), onion);
                        assert_eq!(decoded, key);
                    }
                    // The checksum is two bytes, so a change elsewhere must be caught by it here.
                    Err(_) => assert_ne!(changed.to_ascii_lowercase(), onion),
                }
            }
        }
        for len in 0..onion.len() {
            assert_eq!(onion_to_pubkey(&onion[..len]).is_ok(), len == 56);
        }
    }
}

/// `to_lowercase` is Unicode lowercasing, and U+212A KELVIN SIGN lowercases to `k`. The address
/// check therefore accepts an onion that is not ASCII, as the JavaScript reference also does.
/// Changing one side alone would split the two implementations, so this pins today's behaviour.
#[test]
fn known_edge_an_onion_spelled_with_a_kelvin_sign_is_accepted() {
    let (key, onion) = (0..=255_u8)
        .map(|b| ([b; 32], pubkey_to_onion(&[b; 32])))
        .find(|(_, onion)| onion[..56].contains('k'))
        .unwrap();
    let spelled = onion.replacen('k', "\u{212a}", 1);
    assert!(!spelled.is_ascii());
    assert_eq!(onion_to_pubkey(&spelled), Ok(key));
}

/// A field that passes `signal_field_safe` cannot move the delimiter, so distinct (target, nonce)
/// pairs give distinct signals. All pairs over a small alphabet, delimiters included.
#[test]
fn request_signals_are_injective_on_safe_fields() {
    let alphabet = ['a', ':', '\n', '\r', '\u{e9}'];
    let mut fields = vec![String::new()];
    for start in 0.. {
        if start == fields.len() || fields[start].chars().count() == 3 {
            break;
        }
        for c in alphabet {
            fields.push(format!("{}{c}", fields[start]));
        }
    }
    assert_eq!(fields.len(), 1 + 5 + 25 + 125);
    let (safe, unsafe_): (Vec<_>, Vec<_>) = fields.iter().partition(|f| signal_field_safe(f, 3));
    for field in &unsafe_ {
        assert!(field.is_empty() || field.contains(['\n', '\r']));
    }
    let mut seen = HashMap::new();
    for target in &safe {
        for nonce in &safe {
            let clash = seen.insert(request_signal(target, nonce), (target, nonce));
            assert!(clash.is_none(), "{clash:?} and {target:?} {nonce:?}");
        }
    }
    // The check is what makes it so: without it two pairs collide.
    assert_eq!(request_signal("a\nb", "c"), request_signal("a", "b\nc"));
}

/// The specification bounds the length in UTF-16 units (`WIRE-SPEC.md` 6.3, JavaScript's
/// `length`), this port in characters. They part only on text outside the basic plane, which no
/// valid target holds; a nonce can, and then this node accepts what the JavaScript node refuses.
#[test]
fn known_divergence_the_length_bound_counts_characters_not_utf16_units() {
    let nonce = "\u{1f600}".repeat(128);
    assert_eq!(nonce.encode_utf16().count(), 256);
    assert!(signal_field_safe(&nonce, 128));
}

#[test]
fn a_ticket_secret_has_exactly_one_spelling() {
    for key in keys() {
        assert_eq!(decode_ticket_secret(&encode_ticket_secret(&key)), Some(key));
    }
    let text = encode_ticket_secret(&[0x5a; 32]);
    for at in 0..text.len() {
        for byte in 0..=0x7f_u8 {
            let mut changed = text.clone().into_bytes();
            changed[at] = byte;
            let changed = String::from_utf8(changed).unwrap();
            if let Some(secret) = decode_ticket_secret(&changed) {
                assert_eq!(encode_ticket_secret(&secret), changed);
            }
        }
    }
}

/// Every index under two secrets: a commitment names its position, so a ticket cannot be moved.
#[test]
fn ticket_hashes_bind_every_field() {
    let mut seen = HashMap::new();
    for secret in [[0; 32], [1; 32]] {
        for index in 0..=u16::MAX {
            let clash = seen.insert(ticket_commitment(index, &secret), (index, secret));
            assert!(clash.is_none());
        }
    }
    let c: Vec<String> = (0..65).map(|i| ticket_commitment(i, &[7; 32])).collect();
    let mut books = std::collections::HashSet::new();
    for n in 0..=65 {
        match ticket_book_digest(&c[..n]) {
            Ok(digest) => assert!((1..=64).contains(&n) && books.insert(digest)),
            Err(_) => assert!(n == 0 || n == 65),
        }
    }
    let (book, nonce) = ("0".repeat(64), "0".repeat(32));
    let base = spend_digest(&book, 1, "a:443", &nonce).unwrap();
    for other in [
        spend_digest(&"1".repeat(64), 1, "a:443", &nonce),
        spend_digest(&book, 2, "a:443", &nonce),
        spend_digest(&book, 1, "a:44", &nonce),
        spend_digest(&book, 1, "a:443", &"1".repeat(32)),
    ] {
        assert_ne!(other.unwrap(), base);
    }
    for (len, ok) in [(0, false), (1, true), (256, true), (257, false)] {
        assert_eq!(spend_digest(&book, 1, &"a".repeat(len), &nonce).is_ok(), ok);
    }
}

/// All range pairs over 0..6: the pick is the highest version both accept, or a refusal.
#[test]
fn version_negotiation_is_the_highest_common_version() {
    let ranges = || (0..6_u64).flat_map(|lo| (lo..6).map(move |hi| (lo, hi)));
    let accepts = |range, v| accept_envelope_version(&EnvelopeVersion::Int(v), range).is_ok();
    for client in ranges() {
        for node in ranges() {
            let common = (0..6_i64)
                .rev()
                .find(|v| accepts(client, *v) && accepts(node, *v));
            let picked = select_proto_version(Some(node), client).ok();
            assert_eq!(picked, common.map(i64::unsigned_abs));
        }
        for v in [i64::MIN, -1, 6, i64::MAX] {
            assert!(!accepts(client, v));
        }
        let garbage = EnvelopeVersion::Garbage("x".into());
        assert!(accept_envelope_version(&garbage, client).is_err());
        let legacy = accept_envelope_version(&EnvelopeVersion::Absent, client).ok();
        assert_eq!(legacy, (client.0 <= 3 && 3 <= client.1).then_some(3));
    }
}

/// The alphabet used above is the one the parser uses.
#[test]
fn every_base32_character_occurs_in_some_address() {
    let mut text = String::new();
    for key in keys() {
        text.push_str(&pubkey_to_onion(&key)[..56]);
    }
    for c in BASE32 {
        assert!(text.contains(char::from(*c)));
    }
}
