//! A file the OS won't let the user read, for the unit tests of the
//! stores' loads (a read [`fc_store::file::Read::Failed`] answers): on Unix
//! its mode `000`, on Windows a handle that shares nothing, as a scanner's
//! or a backup's may hold it. Readable again once the guard drops.

#![allow(clippy::unwrap_used)]

use std::path::Path;

pub struct Unreadable {
    #[cfg(unix)]
    path: std::path::PathBuf,
    #[cfg(windows)]
    _held: std::fs::File,
}

impl Unreadable {
    /// `path` made unreadable; `None` where the user reads it all the same
    /// (root, on Unix).
    pub fn make(path: &Path) -> Option<Unreadable> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(path).is_ok() {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
                return None;
            }
            Some(Unreadable {
                path: path.to_path_buf(),
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let held = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(path)
                .unwrap();
            Some(Unreadable { _held: held })
        }
    }
}

#[cfg(unix)]
impl Drop for Unreadable {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600));
    }
}
