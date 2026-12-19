//! Local wall-clock time with its UTC offset, straight from the OS, so we need no time crate.
//!
//! Only very old, universally available APIs are used:
//! - Windows: `GetSystemTimeAsFileTime` + `FileTimeToLocalFileTime` (kernel32, since Windows 95 / NT 3.1).
//! - Unix: POSIX `localtime_r`, reading only the standard `struct tm` fields, so it works whether or
//!   not the libc has the `tm_gmtoff` extension (Linux, the BSDs, macOS, illumos/Solaris, ...).
//!
//! Anything else, or any OS call failing, falls back to UTC.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current local time as `YYYY-MM-DD HH:MM:SS +HH:MM`
pub fn now_string() -> String {
    let (local, offset) = now();
    format_timestamp(local, offset)
}

/// `(local seconds since the Unix epoch, UTC offset in seconds)` for the current instant
pub fn now() -> (i64, i64) {
    let utc = unix_now();
    match os::offset_at(utc) {
        Some(offset) if offset.abs() <= 26 * 3600 => (utc + offset, offset),
        _ => (utc, 0),
    }
}

fn unix_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

/// Formats local seconds since the epoch plus an offset, like chrono's `%Y-%m-%d %H:%M:%S %Z`
/// does for `Local` (which prints the offset, e.g. `+11:00`)
pub fn format_timestamp(local_secs: i64, offset_secs: i64) -> String {
    let days = local_secs.div_euclid(86_400);
    let secs = local_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let off_min = offset_secs.abs() / 60;
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} {sign}{:02}:{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60,
        off_min / 60,
        off_min % 60
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian (Howard Hinnant's algorithm)
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// (year, month 1-12, day) to days since 1970-01-01, the inverse of [`civil_from_days`]
#[cfg(any(unix, test))]
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(windows)]
mod os {
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemTimeAsFileTime(ft: *mut FileTime);
        fn FileTimeToLocalFileTime(ft: *const FileTime, local: *mut FileTime) -> i32;
    }

    /// The offset in effect right now. `FileTimeToLocalFileTime` applies the current bias
    /// (daylight saving included), which is exactly what we want for "now"; the `_utc` argument
    /// is ignored because we read a fresh UTC time from the same call that converts it.
    pub fn offset_at(_utc: i64) -> Option<i64> {
        let mut utc = FileTime::default();
        let mut local = FileTime::default();
        // SAFETY: both pointers are to live, correctly laid out FILETIME structs
        let ok = unsafe {
            GetSystemTimeAsFileTime(&mut utc);
            FileTimeToLocalFileTime(&utc, &mut local)
        };
        if ok == 0 {
            return None;
        }
        let as_i64 = |f: &FileTime| ((u64::from(f.high) << 32) | u64::from(f.low)) as i64;
        // 100 ns ticks; the difference is always a whole number of minutes
        Some((as_i64(&local) - as_i64(&utc)) / 10_000_000)
    }
}

#[cfg(unix)]
mod os {
    use std::ffi::c_int;

    // time_t as the plain `localtime_r` symbol expects it. It is 64-bit on every 64-bit Unix.
    // On 32-bit, the plain symbol takes a 32-bit time_t on glibc, musl (its legacy symbol),
    // macOS, illumos and FreeBSD i386, but a 64-bit one on OpenBSD and on FreeBSD for every
    // other 32-bit architecture. NetBSD binds `__localtime_r50` (see below), 64-bit everywhere.
    #[cfg(any(
        target_pointer_width = "64",
        target_os = "openbsd",
        target_os = "netbsd",
        all(target_os = "freebsd", not(target_arch = "x86"))
    ))]
    type TimeT = i64;
    #[cfg(not(any(
        target_pointer_width = "64",
        target_os = "openbsd",
        target_os = "netbsd",
        all(target_os = "freebsd", not(target_arch = "x86"))
    )))]
    type TimeT = i32;

    /// Room for any libc's `struct tm` (glibc's is 56 bytes). Only the first six standard
    /// `int` fields are read: tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year.
    #[repr(C, align(8))]
    struct TmBuf([c_int; 32]);

    unsafe extern "C" {
        // NetBSD 6.0+ moved to a 64-bit time_t and renamed the real function; its plain
        // `localtime_r` is a compatibility shim for the old 32-bit time_t (as the libc crate does)
        #[cfg_attr(target_os = "netbsd", link_name = "__localtime_r50")]
        fn localtime_r(t: *const TimeT, tm: *mut TmBuf) -> *mut TmBuf;
    }

    pub fn offset_at(utc: i64) -> Option<i64> {
        let t = TimeT::try_from(utc).ok()?;
        let mut tm = TmBuf([0; 32]);
        // SAFETY: valid pointer to a time_t of the width this libc expects, and a buffer
        // larger and at least as aligned as any struct tm
        let r = unsafe { localtime_r(&t, &mut tm) };
        if r.is_null() {
            return None;
        }
        let [sec, min, hour, mday, mon, year, ..] = tm.0;
        if !(0..12).contains(&mon) || !(1..=31).contains(&mday) {
            return None;
        }
        let days = super::days_from_civil(i64::from(year) + 1900, mon as u32 + 1, mday as u32);
        let local = days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec);
        // a leap second (tm_sec 60) would add 1; offsets are whole minutes, so round to those
        let off = local - utc;
        Some((off as f64 / 60.0).round() as i64 * 60)
    }
}

#[cfg(not(any(windows, unix)))]
mod os {
    pub fn offset_at(_utc: i64) -> Option<i64> {
        None
    }
}
