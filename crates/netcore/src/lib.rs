//! Spectra's network analysis that does no I/O, so it builds for the desktop and for Android and
//! iOS alike: the X.509 certificate reader and its signature checks ([`x509`]), chain
//! verification against given roots with rustls-webpki and Go's verification texts ([`verify`]),
//! what a handshake's presented chain says ([`chain`]), host:port joining ([`hostport`]), and
//! the DNS, TLS ClientHello and HTTP/1.x metadata parsers ([`netproto`]).
//!
//! Nothing here opens a socket, reads a file or the clock: the verification time is a parameter.
//! `kae-spectra-host` keeps the probes, the platform verifier and the trust stores, and
//! re-exports these modules under their old paths.

#![forbid(unsafe_code)]

pub mod chain;
mod ecdsa;
pub mod hostport;
pub mod netproto;
pub mod verify;
pub mod x509;

#[cfg(test)]
mod tests;
