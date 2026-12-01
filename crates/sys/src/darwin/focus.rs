//! The focused (frontmost) application through AppKit's `NSWorkspace`, and its
//! `NSWorkspaceDidActivateApplicationNotification`s.

use std::ptr::NonNull;
use std::time::Duration;

use block2::RcBlock;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2_app_kit::{NSRunningApplication, NSWorkspace, NSWorkspaceApplicationKey, NSWorkspaceDidActivateApplicationNotification};
use objc2_foundation::{NSDate, NSDefaultRunLoopMode, NSNotification, NSPort, NSRunLoop, NSString};

/// One running application as `NSRunningApplication` describes it. Strings are empty when AppKit
/// has no value (no `Info.plist`, no bundle).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrontApp {
    pub pid: i32,
    pub bundle_id: String,
    pub name: String,
    /// The bundle's path, or the executable's when the app has no bundle.
    pub path: String,
}

fn text(s: Option<Retained<NSString>>) -> String {
    s.map(|s| s.to_string()).unwrap_or_default()
}

fn describe(app: &NSRunningApplication) -> Option<FrontApp> {
    let pid = app.processIdentifier();
    if pid <= 0 {
        return None;
    }
    let path = app.bundleURL().or_else(|| app.executableURL()).and_then(|u| u.path());
    Some(FrontApp { pid, bundle_id: text(app.bundleIdentifier()), name: text(app.localizedName()), path: text(path) })
}

/// `NSWorkspace.sharedWorkspace.frontmostApplication`: the app that receives key events now, or
/// `None` when there is none (no GUI session, as on a headless CI runner or over SSH).
///
/// AppKit refreshes this value on the main run loop; a process that never runs it (a one-shot
/// CLI) reads the value as of its first call, which is what a one-shot report needs.
pub fn frontmost_app() -> Option<FrontApp> {
    autoreleasepool(|_| NSWorkspace::sharedWorkspace().frontmostApplication().as_deref().and_then(describe))
}

/// Calls `on_activate` with each app `NSWorkspaceDidActivateApplicationNotification` names, while
/// running this thread's run loop in `tick`-long turns; after each turn it calls `keep_going` and
/// returns once that says `false`. The observer is removed before returning.
///
/// AppKit may post the notification on another thread than this one, so `on_activate` must be
/// `Send + Sync`.
pub fn watch_activations<F>(on_activate: F, tick: Duration, mut keep_going: impl FnMut() -> bool)
where
    F: Fn(FrontApp) + Send + Sync + 'static,
{
    let block = RcBlock::new(move |note: NonNull<NSNotification>| {
        // SAFETY: AppKit hands the block a valid notification for the duration of the call.
        let note = unsafe { note.as_ref() };
        let app = autoreleasepool(|_| {
            let info = note.userInfo()?;
            // SAFETY: the key is an immutable NSString constant AppKit exports.
            let key: &AnyObject = unsafe { NSWorkspaceApplicationKey };
            let value = info.objectForKey(key)?;
            value.downcast::<NSRunningApplication>().ok().and_then(|a| describe(&a))
        });
        if let Some(app) = app {
            on_activate(app);
        }
    });
    let center = NSWorkspace::sharedWorkspace().notificationCenter();
    // SAFETY: the name is AppKit's constant; no object filter and no queue (the block runs on the
    // posting thread); the block is `Send + Sync` because `F` is, as the call requires.
    let observer = unsafe {
        center.addObserverForName_object_queue_usingBlock(Some(NSWorkspaceDidActivateApplicationNotification), None, None, &block)
    };
    let run_loop = NSRunLoop::currentRunLoop();
    // A run loop with no input source returns at once; a port that never fires keeps each turn
    // waiting for `tick`.
    let port = NSPort::port();
    // SAFETY: `port` is a fresh NSPort and the mode is Foundation's default mode constant.
    unsafe { run_loop.addPort_forMode(&port, NSDefaultRunLoopMode) };
    loop {
        autoreleasepool(|_| {
            let until = NSDate::dateWithTimeIntervalSinceNow(tick.as_secs_f64());
            // SAFETY: Foundation's default mode constant.
            run_loop.runMode_beforeDate(unsafe { NSDefaultRunLoopMode }, &until);
        });
        if !keep_going() {
            break;
        }
    }
    let token: &AnyObject = ProtocolObject::as_ref(&*observer);
    // SAFETY: `token` is the observer this center returned for the block registered above.
    unsafe { center.removeObserver(token) };
    // SAFETY: as above; the port was added to this run loop in this mode.
    unsafe { run_loop.removePort_forMode(&port, NSDefaultRunLoopMode) };
}

#[cfg(test)]
mod tests;
