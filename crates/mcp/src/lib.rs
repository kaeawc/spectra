//! Spectra's MCP server (Go's `internal/mcp` and `cmd/spectra-mcp`): the stdio transport,
//! the tool registry and detached jobs.
//!
//! The wire is written by hand rather than with `rmcp`: the Go build's bytes are the contract,
//! and rmcp's typed results cannot produce them (its `InitializeResult` puts `protocolVersion`
//! first where go-sdk writes `capabilities` first, its list results lack go-sdk's `ttlMs` and
//! `cacheScope`, and its raw `CustomResult` is a `serde_json::Value`, whose maps sort keys).
//! Tool definitions are Go's own `tools/list` bytes ([`surface`]); the contract cases under
//! `contract/cases/mcp/` are stdio transcripts recorded from the Go server.
//!
//! Tool handlers are registered in a [`registry::Registry`] ([`tools::registry`] fills it with
//! every listed tool); a bare registry answers [`registry::not_ported`] for the tools it lacks.

pub mod args;
pub mod artifacts;
pub mod completion;
pub mod ctx;
pub mod daemon;
mod godecode;
pub mod jobs;
mod jobtools;
pub mod live;
mod params;
pub mod prompts;
pub mod protocol;
mod reader;
pub mod registry;
pub mod resources;
pub mod result;
pub mod server;
pub mod sessionless;
pub mod surface;
mod tasks;
pub mod tools;
pub mod wire;

pub use ctx::{CallCtx, Cancel};
pub use registry::{Registry, RegistryError, ToolHandler};
pub use result::{ToolResult, tool_error, tool_text};
pub use server::{Config, Server, Stopper};
