//! A window station and a desktop for a relaunched copy (design 0010,
//! "Windows": "Another desktop"; the plan's T8): Microsoft says to run a
//! restricted process on a desktop of its own, so it can't send window
//! messages to the user's applications, and a window station of its own
//! keeps the clipboard and the atom table apart too (Chromium's alternate
//! window station).
//!
//! - **Made** with a security descriptor from SDDL, and no inheritable
//!   handle. [`WindowStation`] and [`Desktop`] close their handle on drop
//!   (`CloseWindowStation`, `CloseDesktop`). A child started on them keeps
//!   them alive after that, until it exits.
//! - **The desktop is made on the process's window station**
//!   (`CreateDesktopW`), so [`WindowStation::enter`] switches the process
//!   to the new one, and [`Entered`] switches it back, on drop or through
//!   [`Entered::restore`]. Only one switch is held at a time: a process's
//!   window station is the whole process's, so [`WindowStation::enter`]
//!   waits for any other [`Entered`] to end first. Another thread's user32
//!   calls during a switch still see the new window station.
//! - **Names** are read back (`GetUserObjectInformationW`, `UOI_NAME`), and
//!   a child's `lpDesktop` is [`WindowStation::desktop_path`]:
//!   `station\desktop`. A child reads its own with
//!   [`process_window_station_name`] and [`thread_desktop_name`].
//! - **An unnamed window station** is the logon session's: Windows names it
//!   from the logon session's identifier (only administrators may name one),
//!   so two made in one logon session while the first is open are the same
//!   object, and the second's security descriptor is ignored. A process
//!   that runs as a service already has that window station as its own.
//! - **A desktop's name** must be unique on its window station:
//!   `CreateDesktopW` opens a desktop that already has the name, and its
//!   security descriptor is then ignored too.
//!
//! The security descriptor is SDDL text here, converted with
//! `ConvertStringSecurityDescriptorToSecurityDescriptorW` and freed with
//! `LocalFree`; WSB-1a's descriptor type can replace it.

use std::cell::Cell;
use std::ffi::{OsStr, OsString};
use std::io;
use std::marker::PhantomData;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsHandle, BorrowedHandle};
use std::sync::{Mutex, MutexGuard, PoisonError};

use windows_sys::Win32::Foundation::{ERROR_BUSY, ERROR_INSUFFICIENT_BUFFER, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC, WRITE_OWNER};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW, DESKTOP_CREATEWINDOW,
    DESKTOP_READOBJECTS, GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW,
    HDESK, HWINSTA, SetProcessWindowStation, UOI_NAME,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

use super::process::{invalid_parameter, last_error_unless_null, wide, win32, win32_error};

/// `WINSTA_READATTRIBUTES` (winuser.h): read the window station's
/// attributes. windows-sys keeps the `WINSTA_*` rights in
/// `Win32_UI_WindowsAndMessaging`, which this crate doesn't enable.
const WINSTA_READATTRIBUTES: u32 = 0x0002;
/// `WINSTA_CREATEDESKTOP` (winuser.h): make a desktop on the window station.
const WINSTA_CREATEDESKTOP: u32 = 0x0008;
/// `CWF_CREATE_ONLY` (winuser.h): a named window station that already
/// exists fails the call instead of being opened.
const CWF_CREATE_ONLY: u32 = 0x0001;

/// The access [`WindowStation::create`] asks for: make desktops on it, read
/// its name, and read and change its DACL (for the grant SID G, WSB-4).
const STATION_ACCESS: u32 = WINSTA_CREATEDESKTOP | WINSTA_READATTRIBUTES | READ_CONTROL | WRITE_DAC;
/// The access [`Desktop::create`] asks for, Chromium's for its alternate
/// desktop: windows on it, its objects read (its name), and its DACL and
/// owner read and changed.
const DESKTOP_ACCESS: u32 =
    DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | READ_CONTROL | WRITE_DAC | WRITE_OWNER;

/// A security descriptor made from SDDL
/// (`ConvertStringSecurityDescriptorToSecurityDescriptorW`), owned from the
/// moment the call returns and freed (`LocalFree`) once, on drop. NULL,
/// which a failed call leaves, is never freed.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    /// `sddl` as a self-relative security descriptor. The call's own code
    /// (such as `ERROR_INVALID_PARAMETER`) for text it can't read, and
    /// `ERROR_INVALID_PARAMETER` for a NUL inside it.
    #[allow(unsafe_code)]
    fn from_sddl(sddl: &str) -> io::Result<Descriptor> {
        let text = wide(OsStr::new(sddl))?;
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `text` is NUL-terminated UTF-16 that lives for the call,
        // which only reads it; `descriptor` is ours, borrowed mutably for the
        // call, which writes into it the buffer it allocates (LocalAlloc),
        // owned by the Descriptor below on every path; the size pointer may
        // be NULL.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        let error = win32(ok);
        let owned = Descriptor(descriptor);
        error.map(|()| owned)
    }

    /// Security attributes with this descriptor and no inheritable handle,
    /// valid while `self` lives.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Descriptor {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        // SAFETY: `self.0` is the buffer the conversion allocated for this
        // value alone, freed once, here; no pointer into it outlives `self`
        // (the attributes that carry it are used only during a call).
        unsafe { LocalFree(self.0) };
    }
}

const _: () = assert!(size_of::<SECURITY_ATTRIBUTES>() <= u32::MAX as usize);

/// The longest window station or desktop name read, in UTF-16 units, NUL
/// included: one `GetUserObjectInformationW` asks more room for fails.
const NAME_UNITS_MAX: usize = 32_768;

/// The name of the window station or desktop `object` (open for the call)
/// names (`GetUserObjectInformationW`, `UOI_NAME`), into a buffer the call
/// sizes when the first is short.
fn user_object_name(object: HANDLE) -> io::Result<OsString> {
    let mut buffer = vec![0u16; 256];
    let mut needed = 0u32;
    match name_into(object, &mut buffer, &mut needed) {
        Ok(()) => return Ok(until_nul(&buffer)),
        Err(error) if error.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) => {}
        Err(error) => return Err(error),
    }
    let units = (needed as usize).div_ceil(2);
    if units <= buffer.len() || units > NAME_UNITS_MAX {
        return Err(win32_error(ERROR_INSUFFICIENT_BUFFER));
    }
    buffer = vec![0u16; units];
    name_into(object, &mut buffer, &mut needed)?;
    Ok(until_nul(&buffer))
}

/// The UTF-16 units before the first NUL (all of them, if none).
fn until_nul(buffer: &[u16]) -> OsString {
    let end = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    OsString::from_wide(&buffer[..end])
}

/// One `GetUserObjectInformationW(UOI_NAME)` into `buffer`, which the call
/// fills with the NUL-terminated name; when `buffer` is short, it fails
/// with `ERROR_INSUFFICIENT_BUFFER` and writes the bytes needed, NUL
/// included, into `needed`.
#[allow(unsafe_code)]
fn name_into(object: HANDLE, buffer: &mut [u16], needed: &mut u32) -> io::Result<()> {
    let bytes = buffer
        .len()
        .checked_mul(2)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(invalid_parameter)?;
    // SAFETY: `buffer` is ours, `bytes` bytes long, borrowed mutably for the
    // call, which writes at most that many; `needed` is ours, borrowed
    // mutably for the call. The callers pass a window station or desktop
    // handle open for the call; any other handle fails it.
    let ok = unsafe {
        GetUserObjectInformationW(object, UOI_NAME, buffer.as_mut_ptr().cast(), bytes, needed)
    };
    win32(ok)
}

/// A window station this process made or opened, its handle closed
/// (`CloseWindowStation`) on drop.
#[derive(Debug)]
pub struct WindowStation(HWINSTA);

impl WindowStation {
    /// A window station (`CreateWindowStationW`) with the security
    /// descriptor `sddl`, no inheritable handle, and access to make desktops
    /// on it, read its name, and read and change its DACL.
    ///
    /// - `name` `None`: the logon session's window station, which Windows
    ///   names (the module's notes), made now or opened if it exists.
    /// - `name` `Some`: that window station, made now
    ///   (`CWF_CREATE_ONLY`: one that exists fails the call); only an
    ///   administrator may name one (`ERROR_ACCESS_DENIED` otherwise).
    ///   `ERROR_INVALID_PARAMETER` for a backslash or a NUL in it.
    #[allow(unsafe_code)]
    pub fn create(name: Option<&OsStr>, sddl: &str) -> io::Result<WindowStation> {
        let name = name.map(object_name).transpose()?;
        let descriptor = Descriptor::from_sddl(sddl)?;
        let attributes = descriptor.attributes();
        let (name_ptr, flags) = match &name {
            Some(name) => (name.as_ptr(), CWF_CREATE_ONLY),
            None => (std::ptr::null(), 0),
        };
        // SAFETY: `name_ptr` is NULL or the NUL-terminated UTF-16 in `name`,
        // and `attributes` points to `descriptor`'s security descriptor; all
        // three live for the call, which only reads them and keeps no
        // reference.
        let station =
            unsafe { CreateWindowStationW(name_ptr, flags, STATION_ACCESS, &raw const attributes) };
        last_error_unless_null(station).map(WindowStation)
    }

    /// The window station `name` (`OpenWindowStationW`, no inheritable
    /// handle), with `access`: a probe of what a sandboxed child can open
    /// (the plan's W2: `WinSta0` refused).
    #[cfg(feature = "test-sandbox")]
    #[allow(unsafe_code)]
    pub fn open(name: &OsStr, access: u32) -> io::Result<WindowStation> {
        use windows_sys::Win32::System::StationsAndDesktops::OpenWindowStationW;
        let name = object_name(name)?;
        // SAFETY: `name` is NUL-terminated UTF-16 that lives for the call,
        // which only reads it.
        let station = unsafe { OpenWindowStationW(name.as_ptr(), 0, access) };
        last_error_unless_null(station).map(WindowStation)
    }

    /// Its name, as `lpDesktop` spells it before the backslash.
    pub fn name(&self) -> io::Result<OsString> {
        user_object_name(self.0)
    }

    /// `station\desktop`, the `lpDesktop` that starts a process on
    /// `desktop`, a desktop made on this window station.
    pub fn desktop_path(&self, desktop: &Desktop) -> io::Result<OsString> {
        let mut path = self.name()?;
        path.push("\\");
        path.push(desktop.name()?);
        Ok(path)
    }

    /// Switches this process to this window station
    /// (`SetProcessWindowStation`), after reading the one it had
    /// (`GetProcessWindowStation`), until the [`Entered`] it returns ends.
    /// Waits for another thread's [`Entered`] to end first; `ERROR_BUSY` if
    /// this thread holds one, which would never end while it waits.
    pub fn enter(&self) -> io::Result<Entered<'_>> {
        if ENTERED_HERE.get() {
            return Err(win32_error(ERROR_BUSY));
        }
        let lock = STATION.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = own_window_station()?;
        set_process_window_station(self.0)?;
        ENTERED_HERE.set(true);
        Ok(Entered {
            previous,
            restored: false,
            _lock: lock,
            _station: PhantomData,
        })
    }
}

impl AsHandle for WindowStation {
    #[allow(unsafe_code)]
    fn as_handle(&self) -> BorrowedHandle<'_> {
        // SAFETY: `self.0` is the window station handle this value opened
        // and owns, open until drop, so for the borrow of `self`.
        unsafe { BorrowedHandle::borrow_raw(self.0) }
    }
}

impl Drop for WindowStation {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `self.0` is the window station handle this value opened
        // and owns, closed once, here. While an `Entered` borrows `self`,
        // this can't run, so the process is never switched to this handle
        // when it closes.
        unsafe { CloseWindowStation(self.0) };
    }
}

/// Held by an [`Entered`]: one window-station switch at a time in this
/// process.
static STATION: Mutex<()> = Mutex::new(());

thread_local! {
    /// Whether this thread holds an [`Entered`] (which, holding a mutex
    /// guard, never leaves its thread).
    static ENTERED_HERE: Cell<bool> = const { Cell::new(false) };
}

/// This process switched to a [`WindowStation`] by
/// [`WindowStation::enter`], until this ends: on drop, or through
/// [`Entered::restore`], the process's window station is the one it had
/// before.
#[must_use = "the process's window station is switched back when this is dropped"]
#[derive(Debug)]
pub struct Entered<'a> {
    /// The window station the process had, which `GetProcessWindowStation`
    /// returned: the process's own, never closed.
    previous: HWINSTA,
    restored: bool,
    _lock: MutexGuard<'static, ()>,
    _station: PhantomData<&'a WindowStation>,
}

impl Entered<'_> {
    /// Switches the process back to the window station it had, and says
    /// whether that worked; drop tries again if it didn't.
    pub fn restore(mut self) -> io::Result<()> {
        set_process_window_station(self.previous)?;
        self.restored = true;
        Ok(())
    }
}

impl Drop for Entered<'_> {
    fn drop(&mut self) {
        if !self.restored {
            let _ = set_process_window_station(self.previous);
        }
        ENTERED_HERE.set(false);
    }
}

/// `GetProcessWindowStation`: this process's window station, a handle the
/// process holds and that is never closed here.
#[allow(unsafe_code)]
fn own_window_station() -> io::Result<HWINSTA> {
    // SAFETY: GetProcessWindowStation takes nothing and reads no memory of
    // ours.
    let station = unsafe { GetProcessWindowStation() };
    last_error_unless_null(station)
}

/// `SetProcessWindowStation` to `station`, a window station handle open for
/// the call.
#[allow(unsafe_code)]
fn set_process_window_station(station: HWINSTA) -> io::Result<()> {
    // SAFETY: the callers pass a window station handle open for the call: a
    // `WindowStation`'s, borrowed by the `Entered` that switches to it, or
    // the process's own from GetProcessWindowStation. The call reads no
    // memory of ours.
    let ok = unsafe { SetProcessWindowStation(station) };
    win32(ok)
}

/// The name of this process's window station (`GetProcessWindowStation`):
/// in a relaunched child, the one its `lpDesktop` named (the plan's W1).
pub fn process_window_station_name() -> io::Result<OsString> {
    user_object_name(own_window_station()?)
}

/// The name of the calling thread's desktop (`GetThreadDesktop`): in a
/// relaunched child, the one its `lpDesktop` named (the plan's W1). The
/// handle is the thread's own and isn't closed.
#[allow(unsafe_code)]
pub fn thread_desktop_name() -> io::Result<OsString> {
    // SAFETY: GetCurrentThreadId takes nothing and reads no memory of ours.
    let thread = unsafe { GetCurrentThreadId() };
    // SAFETY: GetThreadDesktop takes a thread ID and reads no memory of
    // ours; the handle it returns is the thread's and needs no closing.
    let desktop = unsafe { GetThreadDesktop(thread) };
    user_object_name(last_error_unless_null(desktop)?)
}

/// A desktop this process made or opened, its handle closed
/// (`CloseDesktop`) on drop.
#[derive(Debug)]
pub struct Desktop(HDESK);

impl Desktop {
    /// The desktop `name` (`CreateDesktopW`) on the window station the
    /// [`Entered`] switched this process to, with the security descriptor `sddl`, no
    /// inheritable handle, and Chromium's access for its alternate desktop
    /// (windows on it, its objects read, its DACL and owner read and
    /// changed). A desktop of that name that exists is opened instead (the
    /// module's notes), so the caller makes the name unique.
    /// `ERROR_INVALID_PARAMETER` for a backslash or a NUL in `name`.
    #[allow(unsafe_code)]
    pub fn create(_entered: &Entered<'_>, name: &OsStr, sddl: &str) -> io::Result<Desktop> {
        let name = object_name(name)?;
        let descriptor = Descriptor::from_sddl(sddl)?;
        let attributes = descriptor.attributes();
        // SAFETY: `name` is NUL-terminated UTF-16 and `attributes` points to
        // `descriptor`'s security descriptor; both live for the call, which
        // only reads them and keeps no reference. The device and mode are
        // NULL, as the call requires.
        let desktop = unsafe {
            CreateDesktopW(
                name.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DESKTOP_ACCESS,
                &raw const attributes,
            )
        };
        last_error_unless_null(desktop).map(Desktop)
    }

    /// The desktop `name` on this process's window station (`OpenDesktopW`,
    /// no inheritable handle), with `access`: a probe of what a sandboxed
    /// child can open (the plan's W2: `Default` refused).
    #[cfg(feature = "test-sandbox")]
    #[allow(unsafe_code)]
    pub fn open(name: &OsStr, access: u32) -> io::Result<Desktop> {
        use windows_sys::Win32::System::StationsAndDesktops::OpenDesktopW;
        let name = object_name(name)?;
        // SAFETY: `name` is NUL-terminated UTF-16 that lives for the call,
        // which only reads it.
        let desktop = unsafe { OpenDesktopW(name.as_ptr(), 0, 0, access) };
        last_error_unless_null(desktop).map(Desktop)
    }

    /// Its name, as `lpDesktop` spells it after the backslash.
    pub fn name(&self) -> io::Result<OsString> {
        user_object_name(self.0)
    }
}

impl AsHandle for Desktop {
    #[allow(unsafe_code)]
    fn as_handle(&self) -> BorrowedHandle<'_> {
        // SAFETY: `self.0` is the desktop handle this value opened and owns,
        // open until drop, so for the borrow of `self`.
        unsafe { BorrowedHandle::borrow_raw(self.0) }
    }
}

impl Drop for Desktop {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `self.0` is the desktop handle this value opened and owns,
        // closed once, here. A desktop a thread of this process uses fails
        // the call and stays open, which is harmless.
        unsafe { CloseDesktop(self.0) };
    }
}

/// A window station's or desktop's name as NUL-terminated UTF-16:
/// `ERROR_INVALID_PARAMETER` for one that is empty or holds a backslash,
/// which would name another object, or a NUL.
fn object_name(name: &OsStr) -> io::Result<Vec<u16>> {
    let wide = wide(name)?;
    if wide.len() < 2 || wide.contains(&u16::from(b'\\')) {
        return Err(invalid_parameter());
    }
    Ok(wide)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::io::Write;

    /// This process's user's SID, as `whoami /user` prints it.
    fn user_sid() -> String {
        let output = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        assert!(output.status.success(), "whoami /user");
        let line = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let sid = line
            .rsplit(',')
            .next()
            .unwrap()
            .trim_matches('"')
            .to_owned();
        assert!(sid.starts_with("S-1-"), "{line}");
        sid
    }

    /// A protected DACL granting SYSTEM and this process's user every right,
    /// as the broker grants the user (and later G).
    pub(in crate::sandbox) fn user_sddl() -> String {
        format!("D:P(A;;GA;;;SY)(A;;GA;;;{})", user_sid())
    }

    /// A window station and a desktop on it, both named `fc-sys-<pid>-<tag>`
    /// where a name is chosen, with the desktop's `lpDesktop` path. The
    /// unnamed window station a standard user's broker makes, unless it is
    /// this process's own (a runner that runs as a service, whose logon
    /// session's window station it already is): then a named one, which
    /// CI's administrator may make. Checks that each reads back by name and
    /// that the process's own window station is back afterwards.
    pub(in crate::sandbox) fn station_and_desktop(tag: &str) -> (WindowStation, Desktop, OsString) {
        let mut log = std::io::stderr();
        let own = process_window_station_name().unwrap();
        let sddl = user_sddl();
        let name = format!("fc-sys-{}-{tag}", std::process::id());
        let mut station = WindowStation::create(None, &sddl).unwrap();
        let mut station_name = station.name().unwrap();
        writeln!(
            log,
            "own window station {own:?}; unnamed made {station_name:?}"
        )
        .unwrap();
        if station_name.eq_ignore_ascii_case(&own) {
            station = WindowStation::create(Some(OsStr::new(&name)), &sddl).unwrap();
            station_name = station.name().unwrap();
            assert_eq!(station_name, OsStr::new(&name));
        }
        assert!(!station_name.is_empty());
        assert!(!station_name.eq_ignore_ascii_case(&own), "{station_name:?}");

        let entered = station.enter().unwrap();
        assert_eq!(process_window_station_name().unwrap(), station_name);
        let desktop = Desktop::create(&entered, OsStr::new(&name), &sddl).unwrap();
        entered.restore().unwrap();
        assert_eq!(process_window_station_name().unwrap(), own);

        assert_eq!(desktop.name().unwrap(), OsStr::new(&name));
        let path = station.desktop_path(&desktop).unwrap();
        let mut expected = station_name.clone();
        expected.push("\\");
        expected.push(&name);
        assert_eq!(path, expected);
        (station, desktop, path)
    }

    #[test]
    fn a_window_station_and_a_desktop_on_it_are_made_and_named() {
        let own = process_window_station_name().unwrap();
        let (station, desktop, path) = station_and_desktop("names");
        writeln!(std::io::stderr(), "made {path:?}").unwrap();
        // Dropping the switch without `restore` switches back too. A second
        // switch on the same thread meanwhile is refused, not waited for.
        {
            let _entered = station.enter().unwrap();
            assert_eq!(
                process_window_station_name().unwrap(),
                station.name().unwrap()
            );
            let nested = station.enter().unwrap_err();
            assert_eq!(nested.raw_os_error(), Some(ERROR_BUSY as i32));
        }
        assert_eq!(process_window_station_name().unwrap(), own);
        drop(desktop);
        drop(station);
        assert_eq!(process_window_station_name().unwrap(), own);
    }

    #[test]
    fn a_thread_s_desktop_is_named() {
        let name = thread_desktop_name().unwrap();
        assert!(!name.is_empty());
    }

    #[test]
    fn a_name_with_a_backslash_or_nothing_is_refused() {
        let invalid = Some(windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER as i32);
        for name in ["", "a\\b", "a\0b"] {
            let error = WindowStation::create(Some(OsStr::new(name)), "D:").unwrap_err();
            assert_eq!(error.raw_os_error(), invalid, "{name:?}");
        }
    }

    #[test]
    fn sddl_windows_can_t_read_keeps_its_code() {
        let error = WindowStation::create(None, "D:(nonsense)").unwrap_err();
        assert!(
            error.raw_os_error().is_some_and(|code| code != 0),
            "{error}"
        );
    }

    #[cfg(feature = "test-sandbox")]
    #[test]
    fn the_made_window_station_and_desktop_open_by_name() {
        let (station, desktop, _) = station_and_desktop("open");
        let opened = WindowStation::open(&station.name().unwrap(), WINSTA_READATTRIBUTES).unwrap();
        assert_eq!(opened.name().unwrap(), station.name().unwrap());
        let entered = station.enter().unwrap();
        let again = Desktop::open(&desktop.name().unwrap(), DESKTOP_READOBJECTS).unwrap();
        assert_eq!(again.name().unwrap(), desktop.name().unwrap());
        let missing = Desktop::open(OsStr::new("fc-sys-no-such-desktop"), DESKTOP_READOBJECTS);
        entered.restore().unwrap();
        let code = missing.unwrap_err().raw_os_error();
        assert!(code.is_some_and(|code| code != 0), "{code:?}");
    }
}
