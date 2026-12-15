//! Wire-form types for client/daemon RPC. They stay separate from the [`crate::core`] types so
//! the wire schema can change independently of the TOML loadout schema. Enums carry an explicit
//! `kind` tag and rich error sources collapse at the boundary (see [`errors`]).

pub mod errors;
pub mod policy;
pub mod primitives;
pub mod request;
