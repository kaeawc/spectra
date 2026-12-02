//! The focused (frontmost) application through AppKit's `NSWorkspace`, and its
//! `NSWorkspaceDidActivateApplicationNotification`s.
//!
//! AppKit is not linked: it is `dlopen`ed on first use and reached through the Objective-C
//! runtime, so binaries that never ask for focus (the privileged helper) do not load it.

use std::ffi::{CStr, c_char};
use std::sync::OnceLock;
use std::time::Duration;

use block2::RcBlock;
use objc2::msg_send;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyClass, AnyObject, Bool};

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

const APPKIT: &CStr = c"/System/Library/Frameworks/AppKit.framework/AppKit";

/// Loads AppKit once; `false` when it cannot be loaded.
fn appkit_loaded() -> bool {
    static LOADED: OnceLock<bool> = OnceLock::new();
    *LOADED.get_or_init(|| {
        // SAFETY: a valid NUL-terminated path; the handle is kept for the life of the process.
        !unsafe { libc::dlopen(APPKIT.as_ptr(), libc::RTLD_LAZY | libc::RTLD_GLOBAL) }.is_null()
    })
}

/// The value of an exported `NSString *const` constant, looked up after AppKit is loaded.
fn constant(name: &CStr) -> Option<&'static AnyObject> {
    // SAFETY: `name` is NUL-terminated; RTLD_DEFAULT searches every loaded image.
    let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) }.cast::<*const AnyObject>();
    if sym.is_null() {
        return None;
    }
    // SAFETY: the symbol is an immutable `NSString *const` global AppKit or Foundation exports,
    // valid for the life of the process.
    unsafe { (*sym).as_ref() }
}

fn class(name: &CStr) -> Option<&'static AnyClass> {
    if !appkit_loaded() {
        return None;
    }
    AnyClass::get(name)
}

/// `-[NSString UTF8String]` as an owned string; empty for nil.
fn text(s: *mut AnyObject) -> String {
    // SAFETY: `s` is nil or an NSString valid within the caller's autorelease pool.
    let Some(s) = (unsafe { s.as_ref() }) else { return String::new() };
    // SAFETY: NSString answers UTF8String with a NUL-terminated buffer (or NULL).
    let p: *const c_char = unsafe { msg_send![s, UTF8String] };
    if p.is_null() {
        return String::new();
    }
    // SAFETY: non-null and NUL-terminated, valid until the pool drains.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// Describes an `NSRunningApplication`; `None` for nil or an app without a pid.
fn describe(app: *mut AnyObject) -> Option<FrontApp> {
    // SAFETY: `app` is nil or an NSRunningApplication valid within the caller's pool.
    let app = unsafe { app.as_ref() }?;
    // SAFETY: the NSRunningApplication accessors take no arguments; the object ones return nil
    // or autoreleased objects, the pid a pid_t.
    unsafe {
        let pid: i32 = msg_send![app, processIdentifier];
        if pid <= 0 {
            return None;
        }
        let mut url: *mut AnyObject = msg_send![app, bundleURL];
        if url.is_null() {
            url = msg_send![app, executableURL];
        }
        let path: *mut AnyObject = match url.as_ref() {
            Some(u) => msg_send![u, path],
            None => std::ptr::null_mut(),
        };
        let bundle_id: *mut AnyObject = msg_send![app, bundleIdentifier];
        let name: *mut AnyObject = msg_send![app, localizedName];
        Some(FrontApp { pid, bundle_id: text(bundle_id), name: text(name), path: text(path) })
    }
}

fn shared_workspace() -> Option<&'static AnyObject> {
    let cls = class(c"NSWorkspace")?;
    // SAFETY: +sharedWorkspace takes no arguments and returns the process-wide singleton.
    let ws: *mut AnyObject = unsafe { msg_send![cls, sharedWorkspace] };
    // SAFETY: the singleton lives for the life of the process.
    unsafe { ws.as_ref() }
}

/// `NSWorkspace.sharedWorkspace.frontmostApplication`: the app that receives key events now, or
/// `None` when there is none (no GUI session, as on a headless CI runner or over SSH) or AppKit
/// cannot be loaded.
///
/// AppKit refreshes this value on the main run loop; a process that never runs it (a one-shot
/// CLI) reads the value as of its first call, which is what a one-shot report needs.
pub fn frontmost_app() -> Option<FrontApp> {
    autoreleasepool(|_| {
        let ws = shared_workspace()?;
        // SAFETY: -frontmostApplication takes no arguments and returns nil or an
        // NSRunningApplication autoreleased into this pool.
        let app: *mut AnyObject = unsafe { msg_send![ws, frontmostApplication] };
        describe(app)
    })
}

/// Calls `on_activate` with each app `NSWorkspaceDidActivateApplicationNotification` names, while
/// running this thread's run loop in `tick`-long turns; after each turn it calls `keep_going` and
/// returns once that says `false`. The observer is removed before returning. Without AppKit only
/// the turns run (each `tick` long).
///
/// AppKit may post the notification on another thread than this one, so `on_activate` must be
/// `Send + Sync`.
pub fn watch_activations<F>(on_activate: F, tick: Duration, mut keep_going: impl FnMut() -> bool)
where
    F: Fn(FrontApp) + Send + Sync + 'static,
{
    let observer = shared_workspace().and_then(|ws| observe(ws, on_activate));
    run_turns(tick, &mut keep_going);
    if let (Some(ws), Some(observer)) = (shared_workspace(), observer) {
        // SAFETY: -notificationCenter returns the workspace's center; `observer` is the token it
        // returned for the block registered in `observe`.
        unsafe {
            let center: *mut AnyObject = msg_send![ws, notificationCenter];
            if let Some(center) = center.as_ref() {
                let _: () = msg_send![center, removeObserver: &*observer];
            }
        }
    }
}

/// Registers the activation block on the workspace's notification center; the returned token
/// removes it.
fn observe<F>(ws: &AnyObject, on_activate: F) -> Option<Retained<AnyObject>>
where
    F: Fn(FrontApp) + Send + Sync + 'static,
{
    let name = constant(c"NSWorkspaceDidActivateApplicationNotification")?;
    let key = constant(c"NSWorkspaceApplicationKey")?;
    let key_addr = key as *const AnyObject as usize;
    let block = RcBlock::new(move |note: *mut AnyObject| {
        let app = autoreleasepool(|_| {
            // SAFETY: AppKit hands the block a valid NSNotification for the duration of the
            // call; `key_addr` is the immutable NSWorkspaceApplicationKey constant.
            unsafe {
                let note = note.as_ref()?;
                let info: *mut AnyObject = msg_send![note, userInfo];
                let info = info.as_ref()?;
                let key = &*(key_addr as *const AnyObject);
                let app: *mut AnyObject = msg_send![info, objectForKey: key];
                describe(app)
            }
        });
        if let Some(app) = app {
            on_activate(app);
        }
    });
    let nil: *mut AnyObject = std::ptr::null_mut();
    // SAFETY: the center is the workspace's; the name is AppKit's constant; no object filter and
    // no queue (the block runs on the posting thread, which is why `F` is `Send + Sync`). The
    // center copies the block and returns a retained observer token.
    unsafe {
        let center: *mut AnyObject = msg_send![ws, notificationCenter];
        let center = center.as_ref()?;
        msg_send![center, addObserverForName: name, object: nil, queue: nil, usingBlock: &*block]
    }
}

/// Runs this thread's run loop in `tick`-long turns until `keep_going` says `false`.
fn run_turns(tick: Duration, keep_going: &mut dyn FnMut() -> bool) {
    let parts = autoreleasepool(|_| -> Option<(Retained<AnyObject>, Retained<AnyObject>, &'static AnyObject)> {
        let mode = constant(c"NSDefaultRunLoopMode")?;
        // SAFETY: +currentRunLoop and +port take no arguments; both return autoreleased objects,
        // retained here. -addPort:forMode: takes the port and Foundation's mode constant. A run
        // loop with no input source returns at once; a port that never fires keeps each turn
        // waiting for `tick`.
        unsafe {
            let run_loop: Option<Retained<AnyObject>> = msg_send![class(c"NSRunLoop")?, currentRunLoop];
            let port: Option<Retained<AnyObject>> = msg_send![class(c"NSPort")?, port];
            let (run_loop, port) = (run_loop?, port?);
            let _: () = msg_send![&*run_loop, addPort: &*port, forMode: mode];
            Some((run_loop, port, mode))
        }
    });
    loop {
        match &parts {
            Some((run_loop, _, mode)) => autoreleasepool(|_| {
                let Some(date_cls) = class(c"NSDate") else { return };
                // SAFETY: +dateWithTimeIntervalSinceNow: takes a double and returns an
                // autoreleased NSDate; -runMode:beforeDate: takes the mode and that date.
                unsafe {
                    let until: *mut AnyObject = msg_send![date_cls, dateWithTimeIntervalSinceNow: tick.as_secs_f64()];
                    if let Some(until) = until.as_ref() {
                        let _: Bool = msg_send![&**run_loop, runMode: *mode, beforeDate: until];
                    }
                }
            }),
            None => wait(tick),
        }
        if !keep_going() {
            break;
        }
    }
    if let Some((run_loop, port, mode)) = &parts {
        // SAFETY: the port was added to this run loop in this mode above.
        let _: () = unsafe { msg_send![&**run_loop, removePort: &**port, forMode: *mode] };
    }
}

/// Waits `d` without a run loop (AppKit or Foundation missing).
fn wait(d: Duration) {
    let ts = libc::timespec {
        tv_sec: libc::time_t::try_from(d.as_secs()).unwrap_or(libc::time_t::MAX),
        tv_nsec: libc::c_long::from(d.subsec_nanos()),
    };
    // SAFETY: `ts` is a valid timespec and the remainder pointer may be null.
    unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
}

#[cfg(test)]
mod tests;
