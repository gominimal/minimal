//! The init a box's program runs under, as a program of its own.
//!
//! The kernel delivers a signal sent from outside a PID namespace to the
//! namespace's first process only when that process has a handler for it. A
//! program with none, such as a shell running a script, ignores a stop's
//! SIGTERM there, and the stop then ends it with SIGKILL after its grace
//! period. Under an init the program is the init's child, not the first
//! process, so SIGTERM ends it as it ends any process.
//!
//! The box's first process makes the process that will run the program,
//! and then becomes the init by an exec of the init's image
//! ([`Image::fork_under_init`]). The image is a static program of a few
//! kilobytes that is part of this crate ([`image`]), so nothing is
//! installed for it and nothing of the box's root is run. After the exec
//! the first process holds the image, the program's pid, and its report
//! when it has one: no memory, environment or descriptor of the process it
//! was.
//!
//! What the init decides is in [`logic`], which the image compiles too.

pub mod logic;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{Failed, Image, Unavailable, image};
