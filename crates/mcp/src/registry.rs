//! The tool registry: the seam w9.2 (#813) fills with handlers on the command layer.
//!
//! The tool surface is fixed by [`crate::surface`] (Go's `tools/list`). A [`Registry`] maps a
//! listed tool's name to its [`ToolHandler`]; a listed tool with no handler answers
//! [`not_ported`]. A tool `job_start` may wrap ([`crate::surface::JOB_WRAPPED_TOOLS`]) also
//! needs a [`JobValidator`] (Go's `jobSpec.validate`) before `job_start` accepts it: it repeats
//! the handler's argument checks, and their error text, without running the tool.
//!
//! ```ignore
//! let mut reg = Registry::new();
//! reg.register("lineage", |ctx, args| lineage_tool(&deps, ctx, args))?;
//! reg.register_job("spawns", |ctx, args| spawns_tool(&deps, ctx, args), validate_spawns_args)?;
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde_json::value::RawValue;

use crate::ctx::CallCtx;
use crate::protocol::Protocol;
use crate::result::{ToolResult, tool_error};
use crate::surface;

/// Runs one tool call with the call's raw `arguments` (`None` when the request had none).
/// The handler must return promptly once `ctx` is cancelled; its result is then dropped.
pub type ToolHandler = Arc<dyn Fn(&CallCtx, Option<&RawValue>) -> ToolResult + Send + Sync>;

/// Checks a job's arguments as the wrapped tool would and returns the operation the job runs
/// (`""` for single-purpose tools), or the tool's error result.
pub type JobValidator = Arc<dyn Fn(Option<&RawValue>) -> Result<String, ToolResult> + Send + Sync>;

/// Why a registration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// Not in Go's `tools/list`.
    UnknownTool(String),
    /// A job tool, served by the server itself.
    JobTool(String),
    /// Registered twice.
    Duplicate(String),
    /// `job_start` does not wrap this tool.
    NotWrappable(String),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::UnknownTool(n) => write!(f, "{n}: not a tool Go's tools/list advertises"),
            RegistryError::JobTool(n) => write!(f, "{n}: the job tools are served by the server"),
            RegistryError::Duplicate(n) => write!(f, "{n}: already registered"),
            RegistryError::NotWrappable(n) => write!(f, "{n}: job_start does not wrap this tool"),
        }
    }
}

impl std::error::Error for RegistryError {}

#[derive(Clone)]
struct Entry {
    handler: ToolHandler,
    validate: Option<JobValidator>,
}

/// Tool handlers by name.
#[derive(Clone, Default)]
pub struct Registry {
    tools: BTreeMap<String, Entry>,
    /// The seams of resources, prompts, completions and subscriptions ([`crate::protocol`]).
    protocol: Option<Arc<Protocol>>,
}

impl Registry {
    /// No handlers: every listed tool answers [`not_ported`].
    pub fn new() -> Registry {
        Registry::default()
    }

    /// Registers the handler for a listed, non-job tool.
    pub fn register(
        &mut self,
        name: &str,
        handler: impl Fn(&CallCtx, Option<&RawValue>) -> ToolResult + Send + Sync + 'static,
    ) -> Result<(), RegistryError> {
        self.insert(name, Arc::new(handler), None)
    }

    /// Registers a tool `job_start` wraps, with its argument check.
    pub fn register_job(
        &mut self,
        name: &str,
        handler: impl Fn(&CallCtx, Option<&RawValue>) -> ToolResult + Send + Sync + 'static,
        validate: impl Fn(Option<&RawValue>) -> Result<String, ToolResult> + Send + Sync + 'static,
    ) -> Result<(), RegistryError> {
        if !surface::JOB_WRAPPED_TOOLS.contains(&name) {
            return Err(RegistryError::NotWrappable(name.to_string()));
        }
        self.insert(name, Arc::new(handler), Some(Arc::new(validate)))
    }

    fn insert(&mut self, name: &str, handler: ToolHandler, validate: Option<JobValidator>) -> Result<(), RegistryError> {
        if surface::is_job_tool(name) {
            return Err(RegistryError::JobTool(name.to_string()));
        }
        if !surface::is_tool(name) {
            return Err(RegistryError::UnknownTool(name.to_string()));
        }
        if self.tools.contains_key(name) {
            return Err(RegistryError::Duplicate(name.to_string()));
        }
        self.tools.insert(name.to_string(), Entry { handler, validate });
        Ok(())
    }

    /// Replaces every registered handler with `f(name, handler)` (a deadline around each, say);
    /// the job tools see the replaced handler too.
    pub fn wrap(&mut self, f: impl Fn(&str, ToolHandler) -> ToolHandler) {
        for (name, e) in &mut self.tools {
            e.handler = f(name, Arc::clone(&e.handler));
        }
    }

    /// The handler for a listed tool: the registered one, else [`not_ported`].
    pub fn handler(&self, name: &str) -> ToolHandler {
        match self.tools.get(name) {
            Some(e) => Arc::clone(&e.handler),
            None => {
                let name = name.to_string();
                Arc::new(move |_: &CallCtx, _: Option<&RawValue>| not_ported(&name))
            }
        }
    }

    /// The handler and argument check `job_start` uses, when the tool is registered as a job.
    pub fn job(&self, name: &str) -> Option<(ToolHandler, JobValidator)> {
        let e = self.tools.get(name)?;
        Some((Arc::clone(&e.handler), Arc::clone(e.validate.as_ref()?)))
    }

    /// Sets what serves the non-tool methods ([`crate::protocol::register`]).
    pub fn set_protocol(&mut self, protocol: Arc<Protocol>) {
        self.protocol = Some(protocol);
    }

    /// What serves the non-tool methods, when the registry has one.
    pub fn protocol(&self) -> Option<&Arc<Protocol>> {
        self.protocol.as_ref()
    }

    /// Whether `name` has a handler.
    pub fn is_registered(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }
}

/// The result of a listed tool with no Rust handler yet, worded like the CLI's not-yet-ported
/// commands.
pub fn not_ported(tool: &str) -> ToolResult {
    tool_error(format!("spectra-mcp {tool}: not yet ported to the Rust build; use the Go build of spectra-mcp for this tool"))
}
