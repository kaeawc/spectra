//! One descriptor per command. Each command module exports a [`Command`] (its name, help line,
//! help position, OS support, run function and advertised interfaces), and [`COMMANDS`] lists
//! them, one sorted line each. Everything that used to be a hand-kept table derives from it:
//! dispatch, the help text's `Subcommands:` list and its `[macOS only]` marks, the macOS-only
//! gate, the capabilities manifest and its local result schemas, and the MCP tools' OS gate.
//!
//! Adding a command: a module exporting its descriptor, plus one line in [`COMMANDS`]. Changing
//! where a command runs: its descriptor alone.

use spectra_protocol::{OUTPUT_JSON, OUTPUT_TEXT};

use crate::api::Cli;

/// A command's entry point: it gets the arguments after the subcommand name.
pub type RunFn = fn(&mut Cli<'_>, &[String]) -> i32;

/// What runs a subcommand.
#[derive(Clone, Copy)]
pub enum Handler {
    /// Ported: the handler gets the arguments after the subcommand name.
    Run(RunFn),
    /// Not ported yet; see [`crate::dispatch::not_yet_ported`].
    NotYetPorted,
}

/// Why a command has no implementation off macOS: the feature its unsupported report names, and
/// the hint pointing at what to use instead (empty for none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DarwinOnly {
    pub feature: &'static str,
    pub hint: &'static str,
}

/// Where a command runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    /// macOS and Linux.
    Any,
    /// macOS only: elsewhere the gate answers with the uniform unsupported report.
    DarwinOnly(DarwinOnly),
}

/// A result schema an interface emits: its name and current version. Bump the version on any
/// breaking change to that command's JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schema {
    pub name: &'static str,
    pub version: i64,
}

/// A machine-readable interface `spectra capabilities` advertises for a command. Listed on
/// macOS always, and on Linux when its command runs there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: &'static str,
    /// Position in the manifest: interfaces are listed by ascending rank.
    pub rank: u16,
    pub output: &'static str,
    pub schema: Option<Schema>,
    pub argv: &'static [&'static str],
}

impl Interface {
    /// An interface printing JSON in `schema` at `version`.
    pub const fn json(rank: u16, name: &'static str, schema: &'static str, version: i64, argv: &'static [&'static str]) -> Interface {
        Interface { name, rank, output: OUTPUT_JSON, schema: Some(Schema { name: schema, version }), argv }
    }

    /// An interface printing text, with no result schema.
    pub const fn text(rank: u16, name: &'static str, argv: &'static [&'static str]) -> Interface {
        Interface { name, rank, output: OUTPUT_TEXT, schema: None, argv }
    }
}

/// One command's descriptor.
#[derive(Clone, Copy)]
pub struct Command {
    pub name: &'static str,
    /// Position in help's `Subcommands:` list: commands are listed by ascending rank.
    pub help_rank: u16,
    /// The help line.
    pub desc: &'static str,
    pub os: Os,
    pub handler: Handler,
    pub interfaces: &'static [Interface],
}

impl Command {
    /// A ported command that runs on every OS and advertises no interface.
    pub const fn new(name: &'static str, help_rank: u16, desc: &'static str, run: RunFn) -> Command {
        Command { name, help_rank, desc, os: Os::Any, handler: Handler::Run(run), interfaces: &[] }
    }

    /// The same command, macOS-only.
    #[must_use]
    pub const fn macos_only(mut self, feature: &'static str, hint: &'static str) -> Command {
        self.os = Os::DarwinOnly(DarwinOnly { feature, hint });
        self
    }

    /// The same command, advertising `interfaces` in the capabilities manifest.
    #[must_use]
    pub const fn interfaces(mut self, interfaces: &'static [Interface]) -> Command {
        self.interfaces = interfaces;
        self
    }

    /// The gate entry, when the command is macOS-only.
    pub fn darwin_gate(&self) -> Option<DarwinOnly> {
        match self.os {
            Os::Any => None,
            Os::DarwinOnly(d) => Some(d),
        }
    }
}

/// Every command, one line each, sorted by path.
pub const COMMANDS: &[&Command] = &[
    &crate::alerts::COMMAND,
    &crate::anomalies::COMMAND,
    &crate::baseline::COMMAND,
    #[cfg(feature = "rules")]
    &crate::bisect::COMMAND,
    &crate::cache::COMMAND,
    &crate::capabilities::COMMAND,
    &crate::core::COMMAND,
    &crate::crash::COMMAND,
    &crate::daemon::COMMAND,
    &crate::db::COMMAND,
    &crate::devices::COMMAND,
    &crate::diff::COMMAND,
    &crate::dispatch::VERSION,
    &crate::du::COMMAND,
    #[cfg(feature = "rules")]
    &crate::fleet::COMMAND,
    &crate::fswatch::COMMAND,
    &crate::help::COMMAND,
    &crate::idle::COMMAND,
    &crate::impact::COMMAND,
    &crate::inspect::COMMAND,
    &crate::inspect::LIST,
    &crate::install_helper::COMMAND,
    #[cfg(feature = "rules")]
    &crate::issues::COMMAND,
    &crate::jvm::COMMAND,
    &crate::lineage::COMMAND,
    &crate::load::COMMAND,
    &crate::logs::COMMAND,
    &crate::lsmp::COMMAND,
    &crate::malloc_history::COMMAND,
    &crate::memory::COMMAND,
    &crate::memtrace::COMMAND,
    &crate::native::FLAMEGRAPH,
    &crate::native::HANG,
    &crate::native::SAMPLE,
    &crate::native::SPINDUMP,
    &crate::network::COMMAND,
    &crate::orphans::COMMAND,
    &crate::owner::COMMAND,
    &crate::playbook::COMMAND,
    &crate::power::COMMAND,
    &crate::pressure::COMMAND,
    &crate::procdiag::COMMAND,
    &crate::process::COMMAND,
    #[cfg(feature = "rules")]
    &crate::reconcile::COMMAND,
    #[cfg(feature = "rules")]
    &crate::rules::COMMAND,
    &crate::runtime::COMMAND,
    &crate::schedule::COMMAND,
    &crate::services::COMMAND,
    &crate::snapshot::COMMAND,
    &crate::spawns::COMMAND,
    &crate::startup::COMMAND,
    &crate::storage::COMMAND,
    &crate::symbolicate::COMMAND,
    &crate::system::COMMAND,
    &crate::thermal::COMMAND,
    &crate::timeline::COMMAND,
    &crate::timemachine::COMMAND,
    &crate::toolchain::COMMAND,
    &crate::uninstall::COMMAND,
    &crate::updates::COMMAND,
    &crate::vmmap::COMMAND,
    &crate::vmregions::COMMAND,
    &crate::web::COMMAND,
    &crate::whatswrong::COMMAND,
    &crate::whois::COMMAND,
    &crate::xattr::COMMAND,
];

/// The command named `name`.
pub fn find(name: &str) -> Option<&'static Command> {
    COMMANDS.iter().copied().find(|c| c.name == name)
}

/// Every command in help order (Go's `subcommandList()` order).
pub fn in_help_order() -> Vec<&'static Command> {
    let mut all = COMMANDS.to_vec();
    all.sort_by_key(|c| c.help_rank);
    all
}

/// The interfaces the capabilities manifest lists, in manifest order: on macOS every command's,
/// elsewhere only those of commands that run there.
pub fn manifest_interfaces(darwin: bool) -> Vec<&'static Interface> {
    let mut all: Vec<&Interface> = COMMANDS.iter().filter(|c| darwin || c.os == Os::Any).flat_map(|c| c.interfaces).collect();
    all.sort_by_key(|i| i.rank);
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn names_and_ranks_are_unique() {
        let names: BTreeSet<_> = COMMANDS.iter().map(|c| c.name).collect();
        assert_eq!(names.len(), COMMANDS.len(), "two commands share a name");
        let ranks: BTreeSet<_> = COMMANDS.iter().map(|c| c.help_rank).collect();
        assert_eq!(ranks.len(), COMMANDS.len(), "two commands share a help_rank");
        let ifaces: Vec<_> = COMMANDS.iter().flat_map(|c| c.interfaces).collect();
        let ranks: BTreeSet<_> = ifaces.iter().map(|i| i.rank).collect();
        assert_eq!(ranks.len(), ifaces.len(), "two interfaces share a rank");
        let names: BTreeSet<_> = ifaces.iter().map(|i| i.name).collect();
        assert_eq!(names.len(), ifaces.len(), "two interfaces share a name");
    }

    // One sorted line per command keeps two lanes that each add one from colliding.
    #[test]
    fn registrations_are_sorted_one_per_line() {
        let src = include_str!("command.rs");
        let lines: Vec<&str> = src.lines().filter(|l| l.starts_with("    &crate::")).collect();
        assert_eq!(lines.len(), COMMANDS.len(), "one line per registration");
        let mut sorted = lines.clone();
        sorted.sort_unstable();
        assert_eq!(lines, sorted, "COMMANDS is not sorted");
    }

    #[test]
    fn help_order_is_gos() {
        let names: Vec<_> = in_help_order().iter().map(|c| c.name).collect();
        assert_eq!(names.first(), Some(&"inspect"));
        assert_eq!(names.last(), Some(&"help"));
        assert_eq!(names.len(), 66, "Go's subcommandList has 66 entries");
    }
}
