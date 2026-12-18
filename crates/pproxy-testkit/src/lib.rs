//! Test support for PProxy:
//! - [`mock_proxy`]: in-process mock SOCKS5 / HTTP CONNECT proxy that records
//!   every handshake and echoes tunneled data.
//! - [`harness`]: helpers to launch and control the `pproxy-test-target`
//!   process (the "靶机") from integration tests.

pub mod harness;
pub mod mock_proxy;
