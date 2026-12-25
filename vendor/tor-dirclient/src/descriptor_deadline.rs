//! Deterministic directory phase-budget tests using Arti's existing mock runtime.
use crate as tor_dirclient;
use futures::io::{AsyncRead, AsyncWrite};
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tor_rtcompat::{SleepProvider, SleepProviderExt};
use tor_rtmock::MockRuntime;
const COMPRESSED: &[u8] = &[
    120, 156, 43, 174, 204, 43, 201, 72, 45, 201, 76, 86, 200, 201, 79, 78, 204, 81, 72, 73, 45,
    78, 46, 202, 44, 40, 201, 47, 82, 72, 203, 172, 40, 41, 45, 74, 5, 0, 236, 174, 13, 141,
];

struct Fixture {
    start: Instant,
    clock: MockRuntime,
    events: std::collections::VecDeque<(u64, Vec<u8>)>,
    sleep: Option<futures::future::BoxFuture<'static, ()>>,
    offset: usize,
    eof: bool,
    mode: u8,
    writes: Vec<u8>,
    calls: usize,
}
impl Fixture {
    fn new(mode: u8, clock: &MockRuntime) -> Self {
        let body = b"synthetic local descriptor fixture";
        let header =
            format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        let events=match mode {
   1|13=>vec![(if mode==1{600}else{333},header),(610,body.to_vec())],
   2=>vec![(100,header),(120,body[..8].to_vec()),(600,body[8..].to_vec())],
   3=>vec![(50,header),(50,body[..8].to_vec()),(500,body[8..16].to_vec()),(2000,body[16..].to_vec())],
   4|6|7|11=>vec![(50,header),(75,body[..8].to_vec())],
   5=>vec![],
   8=>vec![(25,b"HTTP/1.0 403 Denied\r\n\r\n".to_vec())],
   9=>vec![(25,b"HTTP/1.0 429 Limited\r\nRetry-After: 120\r\n\r\n".to_vec())],
   12=>vec![(50,header),(75,body.to_vec())],
   16=>vec![(50,format!("HTTP/1.0 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n",COMPRESSED.len()).into_bytes()),(100,COMPRESSED[..8].to_vec()),(600,COMPRESSED[8..].to_vec())],
   _=>vec![(20,header),(30,body.to_vec())],
  };
        let mut events: std::collections::VecDeque<_> = events.into();
        if mode == 11 {
            events.push_back((11000, body[8..].to_vec()));
        }
        Self {
            start: clock.now(),
            clock: clock.clone(),
            events,
            sleep: None,
            offset: 0,
            eof: ![4, 5, 12].contains(&mode),
            mode,
            writes: vec![],
            calls: 0,
        }
    }
}
impl AsyncWrite for Fixture {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.mode == 14 {
            return Poll::Pending;
        }
        self.calls += 1;
        self.writes.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.mode == 15 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for Fixture {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        use std::future::Future;
        if self.events.is_empty() {
            return if self.mode == 7 {
                Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()))
            } else if self.eof {
                Poll::Ready(Ok(0))
            } else {
                Poll::Pending
            };
        }
        let (at, _) = self.events.front().unwrap();
        let ready = self.start + Duration::from_millis(*at);
        if self.clock.now() < ready {
            if self.sleep.is_none() {
                self.sleep = Some(Box::pin(self.clock.sleep(ready - self.clock.now())));
            }
            if self.sleep.as_mut().unwrap().as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
        self.sleep = None;
        let data = &self.events.front().unwrap().1;
        let n = buf.len().min(data.len() - self.offset);
        buf[..n].copy_from_slice(&data[self.offset..self.offset + n]);
        self.offset += n;
        if self.offset == self.events.front().unwrap().1.len() {
            self.events.pop_front();
            self.offset = 0;
        }
        Poll::Ready(Ok(n))
    }
}
fn classification(r: &tor_dirclient::Result<tor_dirclient::DirResponse>) -> &'static str {
    match r {
        Ok(r) if r.status_code() == 403 => "denied",
        Ok(r) if r.status_code() == 429 => "rate_limited",
        Ok(_) => "http_complete",
        Err(tor_dirclient::Error::RequestFailed(e))
            if matches!(e.error, tor_dirclient::RequestError::DirTimeout) =>
        {
            "timeout"
        }
        Err(_) => "io_or_size_error",
    }
}
#[test]
fn descriptor_phase_budget_preserves_bounds_and_request_count() {
    MockRuntime::test_with_various(|clock| async move {
        let run_clock = clock.clone();
        let done = clock.spawn_join("descriptor phase budget", async move {
            let clock = run_clock;
            let budget = Duration::from_millis(332);
            // Scenario timings are offsets from each request's own start.
            for (mode, case) in [
                (0, "fast response"),
                (1, "late headers"),
                (2, "delayed body"),
                (3, "incremental body"),
                (4, "body stall"),
                (5, "missing headers"),
                (6, "early EOF"),
                (7, "read error"),
                (8, "HTTP refusal"),
                (9, "rate limit"),
                (10, "size bound"),
                (11, "body beyond fixed bound"),
                (12, "missing EOF"),
                (13, "headers just beyond deadline"),
                (14, "blocked write"),
                (15, "blocked flush"),
                (16, "compressed body"),
            ] {
                let id = [9u8; 32].into();
                let mut req = tor_dirclient::request::HsDescDownloadRequest::new(id);
                if mode == 10 {
                    req.set_max_len(8)
                }
                let mut baseline = Fixture::new(mode, &clock);
                let started = clock.now();
                let before = clock
                    .timeout(
                        budget,
                        tor_dirclient::send_request(&clock, &req, &mut baseline, None),
                    )
                    .await;
                let before_ms = (clock.now() - started).as_millis();
                let before_key = match &before {
                    Ok(r) => classification(r),
                    Err(_) => "timeout",
                };
                let mut candidate = Fixture::new(mode, &clock);
                let started = clock.now();
                let result = tor_dirclient::send_request_with_header_timeout(
                    &clock,
                    &req,
                    &mut candidate,
                    None,
                    budget,
                )
                .await;
                let after_ms = (clock.now() - started).as_millis();
                let key = classification(&result);
                let improved = [2, 3, 16].contains(&mode);
                assert_eq!(
                    key,
                    if improved {
                        "http_complete"
                    } else {
                        before_key
                    },
                    "case {case}"
                );
                assert_eq!(
                    candidate.writes, baseline.writes,
                    "request changed in case {case}"
                );
                assert_eq!(candidate.calls, baseline.calls);
                assert!(candidate.calls <= 1);
                if improved {
                    assert_eq!(before_key, "timeout");
                    assert_eq!(before_ms, 332);
                    assert_eq!(after_ms, if mode == 3 { 2000 } else { 600 });
                } else if [4, 11, 12].contains(&mode) {
                    assert_eq!(before_ms, 332);
                    assert_eq!(after_ms, 10050);
                } else {
                    assert_eq!(before_ms, after_ms, "case {case}");
                }
                assert!(after_ms <= 10332, "fixed upper bound lost");
                if let Ok(response) = result {
                    if response.status_code() == 200 {
                        let body = response.into_output_string().unwrap();
                        assert!(
                            tor_netdoc::doc::hsdesc::HsDesc::parse_decrypt_validate(
                                &body,
                                &[9u8; 32].into(),
                                &[7u8; 32].into(),
                                None
                            )
                            .is_err(),
                            "synthetic/missing descriptor validation unexpectedly accepted"
                        );
                    }
                }
            }
        });
        clock.advance_until_stalled().await;
        done.await;
    });
}
