//! The names the installed name service's sockets are handed over by. The service itself is the
//! `minzoned` program, built on the `zoneanswerer` crate.

pub use zoneanswerer::answerer::{CHANNEL_SOCKET_NAME, LISTENER_SOCKET_NAME};
