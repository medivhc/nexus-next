//! Experimental isolated benchmark only. Worker-local transmit counters and replay windows
//! cannot ensure nonce uniqueness or replay protection across workers or restarts.
//! No encrypted packet processing API is available in a default build.

#![forbid(unsafe_code)]

pub mod fib;
pub mod slab;
#[cfg(feature = "insecure-dataplane-lab")]
pub mod udp_server;
#[cfg(feature = "insecure-dataplane-lab")]
pub mod worker;
