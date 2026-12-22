//! Exhaustive small-domain check of the real frame reader (issue #477, `docs/FORMAL.md`): the
//! answer depends on the bytes, never on how the network split them, and the reader neither panics
//! nor buffers past its bound.

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::ReadBuf;

use super::*;

/// Hands out `bytes` with a read boundary after byte `i` wherever bit `i` of `cuts` is set.
struct Split<'a> {
    bytes: &'a [u8],
    cuts: u32,
    at: usize,
}

impl AsyncRead for Split<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        while self.at < self.bytes.len() && out.remaining() > 0 {
            out.put_slice(&self.bytes[self.at..=self.at]);
            self.at += 1;
            if (self.cuts >> (self.at - 1)) & 1 == 1 {
                break;
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// The specification: cut at the first newline, parse what is before it, keep what is after.
fn specified(bytes: &[u8]) -> Result<(Value, &[u8]), &'static str> {
    let Some(end) = bytes.iter().position(|b| *b == b'\n') else {
        return Err("closed");
    };
    match serde_json::from_slice::<Value>(&bytes[..end]) {
        Ok(v) if v.is_object() || v.is_array() => Ok((v, &bytes[end + 1..])),
        Ok(_) => Err("not-object"),
        Err(_) => Err("json"),
    }
}

#[tokio::test]
async fn every_short_input_under_every_split_reads_as_specified() {
    const ALPHABET: [u8; 7] = [b'{', b'}', b'[', b']', b'\n', b'5', 0xff];
    let (mut accepted, mut refused) = (0_u32, 0_u32);
    for len in 0..=5_u32 {
        for code in 0..7_usize.pow(len) {
            let bytes: Vec<u8> = (0..len)
                .map(|i| ALPHABET[code / 7_usize.pow(i) % 7])
                .collect();
            for cuts in 0..1_u32 << len.saturating_sub(1) {
                let mut reader = Split {
                    bytes: &bytes,
                    cuts,
                    at: 0,
                };
                let got = read_envelope(&mut reader, None).await;
                // What the reader has not pulled yet is still early data for the relay.
                let unread = &bytes[reader.at..];
                match (got, specified(&bytes)) {
                    (Ok((value, mut early)), Ok((want, rest))) => {
                        early.extend_from_slice(unread);
                        assert_eq!((value, &early[..]), (want, rest), "{bytes:?} {cuts:b}");
                        accepted += 1;
                    }
                    (Err(FrameError::ClosedBeforeEnvelope), Err("closed"))
                    | (Err(FrameError::NotObject), Err("not-object"))
                    | (Err(FrameError::Json(_)), Err("json")) => refused += 1,
                    (got, want) => panic!("{bytes:?} {cuts:b}: {got:?}, specified {want:?}"),
                }
            }
        }
    }
    eprintln!("frames: {accepted} accepted, {refused} refused");
    assert!(accepted > 0 && refused > 0);
}

/// Around the 64 KiB limit the verdict follows the line's length alone, wherever the read
/// boundaries fall, and at most one chunk past the limit is ever pulled from the peer.
#[tokio::test]
async fn the_limit_is_exact_and_bounds_the_buffer() {
    for first_cut in [0, 1, READ_CHUNK - 1, READ_CHUNK] {
        for len in MAX_ENVELOPE - 2..=MAX_ENVELOPE + 2 {
            for early in [0, 1, 2 * READ_CHUNK] {
                let mut bytes = b"[".to_vec();
                bytes.resize(len - 1, b' ');
                bytes.extend_from_slice(b"]\n");
                bytes.resize(len + 1 + early, b'x');
                let (head, tail) = bytes.split_at(first_cut);
                let mut reader = head.chain(tail);
                let got = read_envelope(&mut reader, None).await;
                if len <= MAX_ENVELOPE {
                    assert_eq!(got.unwrap().0, serde_json::json!([]));
                } else {
                    assert!(matches!(got, Err(FrameError::TooLarge)), "{len}");
                }
                let (head, tail) = reader.into_inner();
                let pulled = bytes.len() - head.len() - tail.len();
                assert!(pulled <= MAX_ENVELOPE + READ_CHUNK, "{pulled}");
            }
        }
    }
}

/// The deepest line that fits is refused, not recursed into.
#[tokio::test]
async fn nesting_cannot_exhaust_the_stack() {
    for open in ["[", "{\"a\":"] {
        let mut line = open.repeat(MAX_ENVELOPE / open.len()).into_bytes();
        line.push(b'\n');
        let got = read_envelope(&mut &line[..], None).await;
        assert!(matches!(got, Err(FrameError::Json(_))));
    }
}
