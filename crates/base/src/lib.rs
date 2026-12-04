//! The seams every Spectra collector is built on. Collectors take these as arguments instead of
//! calling the clock, the environment, subprocesses or the filesystem directly, so tests can fake
//! them (AGENTS.md, "Time, randomness, env, subprocess, filesystem").

pub mod clock;
pub mod env;
pub mod fs;
pub mod fsutil;
pub mod goduration;
pub mod goerr;
pub mod gojson;
pub mod gojsondecode;
pub mod gopath;
pub mod goquote;
mod goquote_print;
pub mod goregexp;
pub mod goscan;
pub mod hostos;
pub mod idgen;
pub mod logger;
pub mod plist;
pub mod proc;
pub mod units;
