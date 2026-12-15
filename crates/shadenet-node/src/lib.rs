//! ShadeNet node (ADR 0014): a proof-gated egress node published as a Tor onion service.
//!
//! The binary is a thin shell: `main.rs` resolves a [`Config`] from the environment and
//! hands it to [`ShadeNode`], which owns every subsystem for the life of the process.
//! Wire formats follow `docs/WIRE-SPEC.md` section 6 and the refusal reasons the JavaScript
//! node emits, so existing clients need no change. [`Operator`] holds the other front-door
//! commands (`check`, `identity`, `authorize`, `status`, `retire`), which never start a node.

#![forbid(unsafe_op_in_unsafe_fn)]

mod alerts;
mod canary;
mod chain;
mod config;
mod drain;
mod egress;
mod envelope;
mod error;
mod heartbeat;
mod knobs;
mod light;
mod members;
mod metrics;
mod mpt;
mod node;
mod operator;
mod receipt;
mod record;
mod roots;
mod session;
mod slash;
mod spent;
mod status;
mod tally;
mod telemetry;
mod tor;
mod tunnel;
mod verify;

pub use config::Config;
pub use error::Error;
pub use node::ShadeNode;
pub use operator::Operator;

/// Deterministic state machines for trace replay.
#[doc(hidden)]
pub mod det {
    pub use crate::session::{
        class_policy, validate_init, validate_ticket, Books, Init, Opened, Policy, Reservation,
        Ticket,
    };
    pub use crate::spent::{Admission, Share, SpentSet};
    #[doc(hidden)]
    pub use crate::{
        members::MemberSet,
        receipt::Signer,
        roots::Roots,
        verify::{wire_field, ArtifactSet, Binding, Refusal, Verified, Verifier},
    };
    pub use shadenet_service::clock::{Clock, ManualClock, SystemClock};
}
#[cfg(feature = "bench")]
pub mod bench {
    use super::det::*;
    use std::{io, path::PathBuf, sync::Arc, time::Duration};
    pub struct Spent(Arc<SpentSet>);
    impl Spent {
        pub fn new(
            epoch_seconds: u64,
            replay_window: Duration,
            path: impl Into<Option<PathBuf>>,
        ) -> Result<Self, String> {
            Ok(Self(Arc::new(SpentSet::new(
                epoch_seconds,
                replay_window,
                path.into(),
            )?)))
        }
        pub fn admit(&self, nullifier: &str, x: &str, y: &str, nonce: Option<&str>) -> Admission {
            self.0.admit(
                nullifier,
                Share {
                    x: x.into(),
                    y: y.into(),
                },
                nonce,
            )
        }
        pub fn flush(&self) -> io::Result<()> {
            self.0.flush_checked()
        }
        pub fn compact(&self) -> io::Result<()> {
            self.0.compact()
        }
    }
}
