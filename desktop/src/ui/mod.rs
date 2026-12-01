//! The view: a sidebar of places (the overview, every process, categories and runtimes) beside
//! the place's page, or one process's page over it.

mod activity;
mod app_page;
mod card;
mod chart;
mod codeview;
mod compare;
mod crash_strip;
mod crashes;
mod detail;
mod growth;
mod home;
mod hosts;
mod list;
mod logs;
pub mod menubar;
mod network;
mod process;
mod quit;
mod startup;
mod storage;
mod system;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_activity;
#[cfg(test)]
mod tests_codeview;
#[cfg(test)]
mod tests_compare;
#[cfg(test)]
mod tests_crashes;
#[cfg(test)]
mod tests_crashes_plus;
#[cfg(test)]
mod tests_growth;
#[cfg(test)]
mod tests_hosts;
#[cfg(test)]
mod tests_logs;
#[cfg(test)]
mod tests_network;
#[cfg(test)]
mod tests_startup;
#[cfg(test)]
mod tests_storage;
#[cfg(test)]
mod tests_system;
#[cfg(test)]
mod tests_timeline;
#[cfg(test)]
mod tests_toolchains;
#[cfg(test)]
mod tests_whatswrong;
mod timeline;
mod toolchains;
mod tools;

use rune::{Cx, El, Key, KeyEvent, ScrollSpec, Tx, col};
use rune_kit::shell::{self, Sidebar, SidebarRow, SidebarSection, SplitView, Toolbar};
use rune_kit::{Button, ButtonVariant, Kit, root};

use crate::app::App;
use crate::data::JvmFigures;
use crate::groups::{Category, Nav};
use crate::procs::{ProcRow, Runtime, fmt_count};
use card::dot;

/// Keys nothing focused took: the sidebar toggle, Esc or Cmd-[ to go back from a page, and
/// ⌥⌘Q to open the Quit confirmation (which a key never answers on its own).
pub fn on_key(s: &mut App, ev: &KeyEvent, tx: &mut Tx) -> bool {
    // Esc closes the code view (and stops its tools) rather than going back, unless a
    // confirmation is showing: Esc answers that first. Other keys work as without the panel.
    if s.codeview.open.is_some()
        && ev.key == Key::Escape
        && s.confirm.is_none()
        && s.startup.confirm.is_none()
    {
        s.close_code();
        return true;
    }
    if s.startup.confirm.is_some() {
        // Like Quit's: Esc cancels the Disable or Enable confirmation; nothing else answers it.
        if ev.key == Key::Escape {
            s.cancel_startup();
            return true;
        }
        return false;
    }
    if s.confirm.is_some() {
        // The confirmation's own controls take keys; Esc cancels it rather than going back.
        if ev.key == Key::Escape {
            s.cancel();
            return true;
        }
        return false;
    }
    if quit::shortcut().matches_tx(ev, tx) {
        if let Some(pid) = s.shortcut_target() {
            s.ask(pid, crate::signal::Signal::Term);
        }
        return true;
    }
    if shell::is_sidebar_toggle(ev) {
        s.sidebar.toggle();
        return true;
    }
    if s.on_page() && (ev.key == Key::Escape || ev.is_command('[')) {
        s.back();
        return true;
    }
    false
}

fn place(s: &App, nav: Nav, key: String, count: Option<usize>, k: &Kit) -> El {
    let mut r = SidebarRow::new(nav.title())
        .height(30.0)
        .selected(s.nav == nav && !s.on_page())
        .on_select(move |s: &mut App, _| s.show(nav));
    if let Some(n) = count {
        r = r.detail(fmt_count(n as u64));
    }
    r.build(k).key(key)
}

fn sidebar(s: &App, k: &Kit) -> El {
    let problems = s.problems();
    let overview = place(
        s,
        Nav::Overview,
        "overview".into(),
        Some(problems).filter(|n| *n > 0),
        k,
    );
    let mut sb = Sidebar::new().header(overview);
    // The whole machine, right under the overview, whatever the process feed is doing.
    sb = sb.child(place(s, Nav::System, "system".into(), None, k));
    sb = sb.child(place(s, Nav::Growth, "growth".into(), None, k));
    sb = sb.child(place(s, Nav::Activity, "activity".into(), None, k));
    sb = sb.child(place(s, Nav::Timeline, "timeline".into(), None, k));
    sb = sb.child(place(s, Nav::Crashes, "crashes".into(), None, k));
    sb = sb.child(place(s, Nav::Network, "network".into(), None, k));
    sb = sb.child(place(s, Nav::Startup, "startup".into(), None, k));
    sb = sb.child(place(s, Nav::Storage, "storage".into(), None, k));
    sb = sb.child(place(s, Nav::Compare, "compare".into(), None, k));
    sb = sb.child(place(s, Nav::Toolchains, "toolchains".into(), None, k));
    let listed = Some(s.hosts.list.len()).filter(|n| *n > 0);
    sb = sb.child(place(s, Nav::Hosts, "hosts".into(), listed, k));
    // Each other Mac right under the list of them, ahead of this Mac's long process sections.
    for row in hosts::sidebar_rows(s, k) {
        sb = sb.child(row);
    }
    if s.has_processes() {
        sb = sb.child(place(s, Nav::All, "all".into(), Some(s.procs.len()), k));
        let kinds = Category::ALL
            .iter()
            .zip(s.stats.kinds)
            .map(|(&c, n)| place(s, Nav::Category(c), format!("cat-{}", c.id()), Some(n), k));
        sb = sb.section(SidebarSection::new("Kinds").key("kinds").rows(kinds));
        let runtimes: Vec<El> = Runtime::ALL
            .iter()
            .zip(s.stats.runtimes)
            .filter(|(_, n)| *n > 0)
            .map(|(&r, n)| place(s, Nav::Runtime(r), format!("rt-{}", r.id()), Some(n), k))
            .collect();
        sb = sb.section(
            SidebarSection::new("Runtimes")
                .key("runtimes")
                .rows(runtimes),
        );
    } else if !s.jvms.is_empty() {
        // Without the process feed, the JVMs are listed as before.
        let jvms = s.jvms.iter().map(|j| {
            let pid = j.pid32();
            SidebarRow::new(j.name())
                .height(44.0)
                .avatar(dot(s.worst(pid), k))
                .subtitle(format!("pid {pid} · JDK {}", j.jdk_version))
                .selected(s.selected == Some(pid))
                .on_select(move |s: &mut App, _| s.select(Some(pid)))
                .build(k)
                .key(format!("jvm-{pid}"))
        });
        sb = sb.section(SidebarSection::new("JVMs").key("jvms").rows(jvms));
    }
    sb.build(k)
}

/// What the main pane shows and the toolbar's title for it.
enum Page<'a> {
    Process(&'a crate::procs::Info),
    /// A process the app stopped, gone since.
    Ended(&'a crate::signal::Target),
    Jvm(&'a crate::data::Jvm),
    /// An app, by its bundle's path.
    App(&'a str),
    Home,
    /// The whole machine.
    System,
    /// Processes starting and exiting.
    Activity,
    /// Which processes move bytes, and what is listening.
    Network,
    /// What starts at login or boot.
    Startup,
    /// Where disk space went.
    Storage,
    /// What changed since an earlier snapshot.
    Compare,
    /// The developer toolchains installed here.
    Toolchains,
    /// Memory jumps and alerts.
    Growth,
    /// What changed before it got slow.
    Timeline,
    /// What has been crashing.
    Crashes,
    /// Other Macs through Spectra Remote.
    Hosts,
    /// One other Mac, read-only.
    Host(&'a crate::remote::HostState),
    List,
}

fn page_of(s: &App) -> Page<'_> {
    if let Some(t) = s.ended_page() {
        return Page::Ended(t);
    }
    if let Some(pid) = s.selected {
        if let Some(p) = s.process(pid) {
            return Page::Process(p);
        }
        if let Some(j) = s.jvm(pid) {
            return Page::Jvm(j);
        }
    }
    if let Some(path) = &s.app_page {
        return Page::App(path);
    }
    match s.nav {
        Nav::Overview => Page::Home,
        Nav::System => Page::System,
        Nav::Activity => Page::Activity,
        Nav::Network => Page::Network,
        Nav::Startup => Page::Startup,
        Nav::Storage => Page::Storage,
        Nav::Compare => Page::Compare,
        Nav::Toolchains => Page::Toolchains,
        Nav::Growth => Page::Growth,
        Nav::Timeline => Page::Timeline,
        Nav::Crashes => Page::Crashes,
        Nav::Hosts => Page::Hosts,
        Nav::Host(id) => s.hosts.get(id).map_or(Page::Hosts, Page::Host),
        _ => Page::List,
    }
}

/// What a page is called: a JVM by what it runs, anything else by its name.
pub(super) fn page_name(s: &App, pid: u32) -> String {
    match (s.jvm(pid), s.process(pid)) {
        (Some(j), _) => j.name(),
        (None, Some(p)) => p.name().into_owned(),
        (None, None) => format!("pid {pid}"),
    }
}

pub fn view(s: &App, cx: &mut Cx<App>) -> El {
    let k = Kit::neutral(cx.system_dark());
    let page = page_of(s);
    let (body, title) = match page {
        Page::Process(p) => (process::page(s, p, &k), page_name(s, p.pid32())),
        Page::Ended(t) => (quit::ended(s, t, &k), t.name.clone()),
        Page::Jvm(j) => (detail::detail(s, j, &k), j.name()),
        Page::App(path) => (app_page::page(s, path, &k), s.app_name(path)),
        Page::List => (list::list(s, &k), s.nav.title().to_owned()),
        Page::System => (system::page(s, &k), s.nav.title().to_owned()),
        Page::Activity => (activity::page(s, &k), s.nav.title().to_owned()),
        Page::Network => (network::page(s, &k), s.nav.title().to_owned()),
        Page::Startup => (startup::page(s, &k), s.nav.title().to_owned()),
        Page::Storage => (storage::page(s, &k), s.nav.title().to_owned()),
        Page::Compare => (compare::page(s, &k), s.nav.title().to_owned()),
        Page::Toolchains => (toolchains::page(s, &k), s.nav.title().to_owned()),
        Page::Growth => (growth::page(s, &k), s.nav.title().to_owned()),
        Page::Timeline => (timeline::page(s, &k), s.nav.title().to_owned()),
        Page::Crashes => (crashes::page(s, &k), s.nav.title().to_owned()),
        Page::Hosts => (hosts::page(s, &k), Nav::Hosts.title().to_owned()),
        Page::Host(h) => (hosts::host_page(s, h, &k), h.host.name.clone()),
        Page::Home => {
            // Lines in "Right now" are something to look at too.
            let problems = match s.problems() {
                0 => s.right_now().len(),
                n => n,
            };
            let title = if problems == 0 {
                "Nothing needs attention".to_owned()
            } else {
                format!("{problems} to look at")
            };
            (home::home(s, &k), title)
        }
    };
    // The list scrolls inside its table; every other page scrolls as a whole.
    let main = match page {
        Page::List => col().w_full().h_full().min_h(0.0).child(body),
        _ => col()
            .w_full()
            .h_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body),
    };
    let mut toolbar = Toolbar::new().title(title);
    if s.on_page() {
        let to = match s.back_page() {
            Some(crate::app::PageRef {
                app: Some(path), ..
            }) => s.app_name(path),
            Some(p) => page_name(s, p.pid),
            None => s.nav.title().to_owned(),
        };
        let back = Button::new(format!("‹ {to}"))
            .variant(ButtonVariant::Ghost)
            .on_press(|s: &mut App| s.back())
            .build(&k)
            .key("back");
        toolbar = toolbar.leading(back);
    }
    if !s.jvms.is_empty() && matches!(page, Page::Home | Page::Jvm(_)) || page_is_jvm(s, &page) {
        let pin = Button::new(if s.baseline.is_empty() {
            "Pin baseline"
        } else {
            "Clear baseline"
        })
        .variant(ButtonVariant::Ghost)
        .on_press(|s: &mut App| s.toggle_baseline())
        .build(&k)
        .key("pin-baseline");
        toolbar = toolbar.trailing(pin);
    }
    let split = SplitView::new(main)
        .sidebar(&s.sidebar, |s: &mut App| &mut s.sidebar, sidebar(s, &k))
        .toolbar(toolbar)
        .titlebar_inset(cx.titlebar_inset())
        .reduced_motion(cx.is_reduced_motion())
        .build(&k);
    let mut layer = Vec::new();
    // Under the confirmations, so one opened over the panel takes Esc first.
    codeview::dialog(s, &k, &mut layer);
    quit::dialog(s, &k, &mut layer);
    startup::dialog(s, &k, &mut layer);
    root(split, layer)
}

/// A process page for a process that is a JVM: its JVM numbers can be pinned too.
fn page_is_jvm(s: &App, page: &Page<'_>) -> bool {
    matches!(page, Page::Process(p) if s.jvm(p.pid32()).is_some())
}
