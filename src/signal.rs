//! Minimal Ctrl-C handling without a crate.
//!
//! The OS handler only sets `CTRL_C_PRESSED` (all that is safe inside a Unix
//! signal handler). `install` starts a watcher thread that polls the flag and
//! runs the real callback on an ordinary thread, where locking and printing
//! are fine. A second Ctrl-C while the callback runs exits immediately.

use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::CTRL_C_PRESSED;

/// How often the watcher thread checks for Ctrl-C
const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[cfg(unix)]
mod os {
    use std::ffi::c_int;
    use std::sync::atomic::Ordering;

    use crate::CTRL_C_PRESSED;

    /// SIGINT is 2 on every Unix
    const SIGINT: c_int = 2;
    /// SIG_ERR is (sighandler_t)-1
    const SIG_ERR: usize = usize::MAX;

    unsafe extern "C" {
        fn signal(signum: c_int, handler: usize) -> usize;
        fn _exit(status: c_int) -> !;
    }

    extern "C" fn on_sigint(_: c_int) {
        // swap is a single atomic op: async-signal-safe
        if CTRL_C_PRESSED.swap(true, Ordering::SeqCst) {
            // second Ctrl-C: give up waiting and exit now (128 + SIGINT)
            unsafe { _exit(130) };
        }
    }

    pub fn register() -> std::io::Result<()> {
        let handler = on_sigint as extern "C" fn(c_int) as usize;
        // SAFETY: on_sigint only touches an atomic and calls _exit, both
        // async-signal-safe
        if unsafe { signal(SIGINT, handler) } == SIG_ERR {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
mod os {
    use std::sync::atomic::Ordering;

    use crate::CTRL_C_PRESSED;

    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;

    type HandlerRoutine = unsafe extern "system" fn(u32) -> i32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(handler: Option<HandlerRoutine>, add: i32) -> i32;
    }

    unsafe extern "system" fn on_ctrl(ctrl_type: u32) -> i32 {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => {
                if CTRL_C_PRESSED.swap(true, Ordering::SeqCst) {
                    // second Ctrl-C: exit now. Windows runs this on its own
                    // thread, so a normal exit is fine here.
                    std::process::exit(130);
                }
                1 // handled: keep running so the watcher can print results
            }
            _ => 0, // close/logoff/shutdown: let the default handler run
        }
    }

    pub fn register() -> std::io::Result<()> {
        // SAFETY: on_ctrl matches the HandlerRoutine signature
        if unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
mod os {
    pub fn register() -> std::io::Result<()> {
        Ok(()) // no console signals here: Ctrl-C just uses the default behaviour
    }
}

/// Register the Ctrl-C handler and start the watcher thread that calls
/// `on_ctrl_c` once Ctrl-C is pressed. `on_ctrl_c` is expected to exit.
pub fn install<F>(on_ctrl_c: F) -> std::io::Result<()>
where
    F: FnOnce() + Send + 'static,
{
    os::register()?;
    std::thread::Builder::new()
        .name("ctrl-c-watcher".into())
        .spawn(move || {
            while !CTRL_C_PRESSED.load(Ordering::SeqCst) {
                std::thread::sleep(POLL_INTERVAL);
            }
            on_ctrl_c();
        })?;
    Ok(())
}
