//! Exhaustive small-domain check of the real ticket `Books` (issue #477, `docs/FORMAL.md`).
//!
//! One book, three of its tickets, under limits of two streams and one pending connect. Every
//! sequence of six events is run, late and repeated callbacks included: a reservation stays in
//! the caller's hands after it is released, spent or closed, and may be used again. The books take
//! one lock per operation, so concurrent callers are some order of these events.

use shadenet_proto::session::build_ticket_book;

use super::*;

static SMALL: Policy = Policy {
    class: "bounded",
    tickets: 3,
    max_concurrent_streams: 2,
    max_pending_connects: 1,
    ..RESEARCH_V1
};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Unused,
    Reserved(usize),
    Spent,
}

/// One reservation the caller was given, by the order it was given in.
struct Held {
    reservation: Reservation,
    ticket: usize,
    /// It still counts against the stream limit.
    open: bool,
}

struct World {
    books: Books,
    init: Init,
    secrets: Vec<[u8; 32]>,
    held: Vec<Held>,
    phase: [Phase; 3],
    spends: [u32; 3],
    expired: bool,
    gone: bool,
}

impl World {
    fn new() -> Self {
        let secrets: Vec<[u8; 32]> = (1..=3_u8).map(|i| [i; 32]).collect();
        let built = build_ticket_book(&secrets).unwrap();
        let init = Init {
            policy: &SMALL,
            class: SMALL.class.into(),
            gateway: String::new(),
            nonce: String::new(),
            commitments: built.commitments,
            digest: built.ticket_book_digest,
        };
        let books = Books::new(1, None);
        assert!(matches!(books.open(&init, "n", "e"), Ok(Opened::New)));
        Self {
            books,
            init,
            secrets,
            held: Vec::new(),
            phase: [Phase::Unused; 3],
            spends: [0; 3],
            expired: false,
            gone: false,
        }
    }

    fn pending(&self) -> usize {
        let reserved = |p: &&Phase| matches!(p, Phase::Reserved(_));
        self.phase.iter().filter(reserved).count()
    }

    fn open_streams(&self) -> usize {
        self.held.iter().filter(|h| h.open).count()
    }

    fn reserve(&mut self, ticket: usize) -> &'static str {
        let request = Ticket {
            book: self.init.digest.clone(),
            index: u16::try_from(ticket).unwrap(),
            secret: self.secrets[ticket],
            request_nonce: NONCE.into(),
        };
        let expected = if self.gone {
            "session-unknown"
        } else if self.expired {
            "session-expired"
        } else {
            match self.phase[ticket] {
                Phase::Spent => "ticket-spent",
                Phase::Reserved(_) => "ticket-inflight",
                Phase::Unused if self.open_streams() >= 2 => "session-streams",
                Phase::Unused if self.pending() >= 1 => "session-pending",
                Phase::Unused => "ok",
            }
        };
        match self.books.reserve(&request, "example.com:443") {
            Ok(reservation) => {
                assert_eq!(expected, "ok");
                self.phase[ticket] = Phase::Reserved(self.held.len());
                self.held.push(Held {
                    reservation,
                    ticket,
                    open: true,
                });
            }
            Err(reason) => assert_eq!(reason, expected),
        }
        expected
    }

    /// Does reservation `h` still own its ticket?
    fn owns(&self, h: usize) -> bool {
        !self.gone && self.phase[self.held[h].ticket] == Phase::Reserved(h)
    }

    fn release(&mut self, h: usize) {
        self.books.release(&self.held[h].reservation);
        if self.owns(h) {
            self.phase[self.held[h].ticket] = Phase::Unused;
            self.held[h].open = false;
        }
    }

    fn spend(&mut self, h: usize) {
        let owned = self.owns(h);
        assert_eq!(self.books.spend(&self.held[h].reservation), owned);
        if owned {
            let ticket = self.held[h].ticket;
            self.phase[ticket] = Phase::Spent;
            self.spends[ticket] += 1;
        }
    }

    fn close(&mut self, h: usize) {
        self.books.stream_closed(&self.held[h].reservation);
        if self.gone {
            return;
        }
        // Closing a connect that never finished burns the ticket.
        if self.owns(h) {
            self.phase[self.held[h].ticket] = Phase::Spent;
        }
        self.held[h].open = false;
        // An expired book goes away with its last established stream.
        self.gone = self.expired && !self.established();
    }

    fn established(&self) -> bool {
        (0..self.held.len()).any(|h| self.held[h].open && !self.owns(h))
    }

    fn expire(&mut self) {
        if self.gone || self.expired {
            return;
        }
        let mut inner = self.books.inner.lock().unwrap();
        let book = inner.books.get_mut(&self.init.digest).unwrap();
        book.expires_at = Instant::now();
        Books::expire(book);
        self.expired = true;
    }

    fn check(&self) {
        let inner = self.books.inner.lock().unwrap();
        let Some(book) = inner.books.get(&self.init.digest) else {
            assert!(self.gone);
            assert!(inner.by_slot.is_empty(), "the slot goes with its book");
            return;
        };
        assert!(!self.gone);
        assert_eq!(inner.by_slot.len(), 1);
        for (state, phase) in book.tickets.iter().zip(self.phase) {
            match (state, phase) {
                (State::Unused, Phase::Unused) | (State::Spent, Phase::Spent) => {}
                (State::Reserved { stream, .. }, Phase::Reserved(h)) => {
                    assert_eq!(*stream, self.held[h].reservation.stream);
                }
                _ => panic!("ticket state differs from the model: {phase:?}"),
            }
        }
        assert_eq!(book.pending_connects, self.pending());
        assert_eq!(book.open_streams, self.open_streams());
        assert_eq!(book.streams.len(), self.open_streams());
        assert!(book.open_streams <= 2 && book.pending_connects <= 1);
        assert!(self.spends.iter().all(|n| *n <= 1), "one spend per ticket");
    }
}

#[test]
fn every_interleaving_of_six_events_agrees_with_the_model() {
    /// Three reservations, three callbacks on each of the first three reservations, expiry.
    const EVENTS: u32 = 13;
    const DEPTH: usize = 6;

    // Depth first over the event tree, replaying each prefix; a prefix whose last event had no
    // reservation to act on is cut, since it equals a shorter one.
    let mut path = vec![0_u32];
    let (mut histories, mut stale) = (0_u64, 0_u64);
    let mut answers = std::collections::BTreeSet::new();
    while let Some(last) = path.last().copied() {
        if last == EVENTS {
            path.pop();
            if let Some(event) = path.last_mut() {
                *event += 1;
            }
            continue;
        }
        let mut world = World::new();
        let mut meaningful = true;
        for event in &path {
            let event = *event as usize;
            match event {
                0..=2 => {
                    answers.insert(world.reserve(event));
                }
                3..=11 => {
                    let h = (event - 3) / 3;
                    meaningful = h < world.held.len();
                    if meaningful {
                        stale += u64::from(!world.owns(h));
                        match event % 3 {
                            0 => world.release(h),
                            1 => world.spend(h),
                            _ => world.close(h),
                        }
                    }
                }
                _ => {
                    meaningful = !world.expired;
                    world.expire();
                }
            }
        }
        if meaningful {
            world.check();
            histories += 1;
        }
        if meaningful && path.len() < DEPTH {
            path.push(0);
        } else if let Some(event) = path.last_mut() {
            *event += 1;
        }
    }
    eprintln!("tickets: {histories} histories, {stale} stale callbacks, {answers:?}");
    assert!(stale > 0);
    for reason in [
        "ok",
        "ticket-spent",
        "ticket-inflight",
        "session-streams",
        "session-pending",
        "session-expired",
        "session-unknown",
    ] {
        assert!(answers.contains(reason), "{reason} was never reached");
    }
}
