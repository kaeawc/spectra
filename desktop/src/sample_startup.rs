//! Sample startup items for the Startup page's headless scenes and tests: a real listing from a
//! Mac, trimmed (tests/fixtures/startup), the confirmation before disabling a running agent, and
//! a read that failed.

use crate::app::App;
use crate::groups::Nav;
use crate::sample::sample_scene;
use crate::startup::{Action, Inventory, Listing, Report, from_inventory, from_report, merge};

pub const LIST: &str = include_str!("../tests/fixtures/startup/startup-list.json");
pub const SERVICES: &str = include_str!("../tests/fixtures/startup/services.json");

/// The trimmed startup listing, as the command layer answers it.
pub fn report() -> Report {
    serde_json::from_str(LIST).expect("the startup fixture reads as the command layer's report")
}

/// The trimmed launchd jobs, as the command layer (or the daemon) answers them.
pub fn inventory() -> Inventory {
    serde_json::from_str(SERVICES).expect("the services fixture reads as the command layer's")
}

/// What disabling `com.github.domt4.homebrew-autoupdate` comes to when it works, in the shape
/// of Spectra's `spectra.startup.change` result.
#[cfg(test)]
pub fn disabled() -> crate::startup::Change {
    use spectra_macos::startup::{Command, Item};
    let label = "com.github.domt4.homebrew-autoupdate";
    // The item's crate-private fields rule out a struct literal.
    let agent = |disabled: bool| {
        let mut it = Item::default();
        it.label = label.into();
        it.kind = "launch_agent".into();
        it.disabled = disabled;
        if disabled {
            it.disabled_by = "launchctl override".into();
        }
        it.sources = vec!["launchd_plist".into()];
        it
    };
    crate::startup::Change {
        action: "disable".into(),
        label: label.into(),
        domain: "gui/501".into(),
        commands: vec![Command {
            argv: [
                "launchctl",
                "disable",
                "gui/501/com.github.domt4.homebrew-autoupdate",
            ]
            .map(String::from)
            .to_vec(),
            exit_code: 0,
            stderr: String::new(),
        }],
        before: Some(agent(false)),
        after: Some(agent(true)),
        ..crate::startup::Change::default()
    }
}

/// What it comes to when a second plist defines the label: nothing ran.
#[cfg(test)]
pub fn refused() -> crate::startup::Change {
    crate::startup::Change {
        action: "disable".into(),
        label: "com.github.domt4.homebrew-autoupdate".into(),
        refused: true,
        reason: "duplicate_label".into(),
        message: "refusing to disable com.github.domt4.homebrew-autoupdate: the label is defined by 2 plists (/Users/me/Library/LaunchAgents/a.plist, /Users/me/Library/LaunchAgents/b.plist) and launchd loads only one; remove or rename the extra plist first".into(),
        ..crate::startup::Change::default()
    }
}

/// The trimmed listing, as a read lands it.
pub fn listing() -> Listing {
    let (items, notes) = from_report(report());
    Listing {
        items: merge(items, from_inventory(inventory())),
        notes,
        apple: false,
    }
}

/// The page as the sidebar opens it, without running Spectra.
fn startup_page(s: &mut App) {
    s.select(None);
    s.nav = Nav::Startup;
}

/// What starts at login on a Mac: apps with their login items, agents and daemons; the
/// person's own agents (one of them disabled); and background services.
pub fn startup_scene(s: &mut App) {
    sample_scene(s);
    let mut l = listing();
    if let Some(i) = l
        .items
        .iter_mut()
        .find(|i| i.label == "com.github.domt4.homebrew-autoupdate")
    {
        i.disabled = true;
    }
    s.startup.listing = Some(l);
    startup_page(s);
}

/// The confirmation before disabling watchman, which is running.
pub fn startup_confirm_scene(s: &mut App) {
    startup_scene(s);
    s.ask_startup(
        "com.github.facebook.watchman",
        "/Users/me/Library/LaunchAgents/com.github.facebook.watchman.plist",
        Action::Disable,
    );
}

/// A read that failed before any listing landed.
pub fn startup_failed_scene(s: &mut App) {
    sample_scene(s);
    s.startup.error = Some("spectra took longer than 60 s and was stopped".into());
    startup_page(s);
}
