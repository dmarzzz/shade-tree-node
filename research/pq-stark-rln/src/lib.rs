//! Research prototype for issue #476: ShadeNet's RLN admission and withdrawal relations as
//! zero-knowledge STARKs whose only assumptions are hash functions.
//!
//! Not audited, not wired to a node or a contract. See `MIGRATION-DESIGN.md`.

pub mod air;
pub mod hash;
pub mod rln;
pub mod stark;
