//! The command line (design 0007, "Spawn" and "Lifetime lock").
//!
//! ```text
//! freedom-ipfsd serve     --data-dir <dir> --lock-dir <dir> --network <policy> [--parent-pid <pid>]
//! freedom-ipfsd serve     --ephemeral --network <policy> [--parent-pid <pid>]
//! freedom-ipfsd hold-lock --data-dir <dir> --lock-dir <dir>
//! ```
//!
//! Each flag appears at most once. `--ephemeral` takes no data directory,
//! no lock directory and no lock. `--network` is `direct`,
//! `socks5:<ip>:<port>` (`fc_service::network`) or `none` (`policy.rs`):
//! every `serve` takes it, and `hold-lock` none.
//!
//! **`serve`'s `--data-dir` and `--lock-dir` are absolute,** or the command
//! line is a usage error, on every OS. On Windows `serve` relaunches under
//! the restricted token (`main.rs`'s `relaunch`), and the relaunched process
//! parses the same arguments with another current directory (its grant, or
//! `System32`), where a relative path names another directory. Main passes
//! absolute paths. A relative one is refused, never resolved: before the
//! relaunch, nothing has started. `hold-lock`, which doesn't relaunch, takes
//! them as given.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::policy::NetworkPolicy;

pub const USAGE: &str = "usage: freedom-ipfsd serve (--data-dir <dir> --lock-dir <dir> | --ephemeral) --network (direct | socks5:<ip>:<port> | none) [--parent-pid <pid>] | freedom-ipfsd hold-lock --data-dir <dir> --lock-dir <dir>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Serve {
        mode: Mode,
        network: NetworkPolicy,
        parent_pid: Option<u32>,
    },
    HoldLock {
        data_dir: PathBuf,
        lock_dir: PathBuf,
    },
}

/// Which process `serve` runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// The profile's process: one disk instance, under the data directory's
    /// gate.
    Persistent {
        data_dir: PathBuf,
        lock_dir: PathBuf,
    },
    /// The private windows' process: memory instances, no lock.
    Ephemeral,
}

/// Parses the arguments after the program name; `None` is a usage error.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Option<Command> {
    let mut args = args.into_iter();
    let command = args.next()?.into_string().ok()?;
    let mut data_dir = None;
    let mut lock_dir = None;
    let mut parent_pid = None;
    let mut network = None;
    let mut ephemeral = false;
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--data-dir" if data_dir.is_none() => data_dir = Some(PathBuf::from(args.next()?)),
            "--lock-dir" if lock_dir.is_none() => lock_dir = Some(PathBuf::from(args.next()?)),
            "--parent-pid" if parent_pid.is_none() => {
                parent_pid = Some(args.next()?.to_str()?.parse::<u32>().ok()?);
            }
            "--network" if network.is_none() => {
                network = Some(NetworkPolicy::parse(args.next()?.to_str()?)?);
            }
            "--ephemeral" if !ephemeral => ephemeral = true,
            _ => return None,
        }
    }
    match (command.as_str(), ephemeral, data_dir, lock_dir, network) {
        ("serve", false, Some(data_dir), Some(lock_dir), Some(network))
            if data_dir.is_absolute() && lock_dir.is_absolute() =>
        {
            Some(Command::Serve {
                mode: Mode::Persistent { data_dir, lock_dir },
                network,
                parent_pid,
            })
        }
        ("serve", true, None, None, Some(network)) => Some(Command::Serve {
            mode: Mode::Ephemeral,
            network,
            parent_pid,
        }),
        ("hold-lock", false, Some(data_dir), Some(lock_dir), None) if parent_pid.is_none() => {
            Some(Command::HoldLock { data_dir, lock_dir })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(args: &[&str]) -> Option<Command> {
        parse(args.iter().map(OsString::from))
    }

    /// An absolute data directory and lock directory on this OS.
    const D: &str = if cfg!(windows) {
        r"C:\p\ipfs"
    } else {
        "/p/ipfs"
    };
    const L: &str = if cfg!(windows) {
        r"C:\p\locks"
    } else {
        "/p/locks"
    };

    #[test]
    fn the_three_forms() {
        assert_eq!(
            parse_str(&[
                "serve",
                "--data-dir",
                D,
                "--lock-dir",
                L,
                "--network",
                "direct",
                "--parent-pid",
                "7"
            ]),
            Some(Command::Serve {
                mode: Mode::Persistent {
                    data_dir: D.into(),
                    lock_dir: L.into()
                },
                network: NetworkPolicy::Direct,
                parent_pid: Some(7),
            })
        );
        assert_eq!(
            parse_str(&[
                "serve",
                "--ephemeral",
                "--network",
                "socks5:127.0.0.1:9150",
                "--parent-pid",
                "7"
            ]),
            Some(Command::Serve {
                mode: Mode::Ephemeral,
                network: NetworkPolicy::Socks5 {
                    proxy: "127.0.0.1:9150".parse().unwrap()
                },
                parent_pid: Some(7),
            })
        );
        assert_eq!(
            parse_str(&[
                "serve",
                "--network",
                "direct",
                "--lock-dir",
                L,
                "--data-dir",
                D
            ]),
            Some(Command::Serve {
                mode: Mode::Persistent {
                    data_dir: D.into(),
                    lock_dir: L.into()
                },
                network: NetworkPolicy::Direct,
                parent_pid: None,
            })
        );
        assert_eq!(
            parse_str(&["hold-lock", "--data-dir", "d", "--lock-dir", "l"]),
            Some(Command::HoldLock {
                data_dir: "d".into(),
                lock_dir: "l".into()
            })
        );
    }

    /// `--network none`, for either process: the cache-only node is a
    /// persistent one (freedom-browser #1476).
    #[test]
    fn none_is_a_network_policy() {
        assert_eq!(
            parse_str(&[
                "serve",
                "--data-dir",
                D,
                "--lock-dir",
                L,
                "--network",
                "none",
                "--parent-pid",
                "7"
            ]),
            Some(Command::Serve {
                mode: Mode::Persistent {
                    data_dir: D.into(),
                    lock_dir: L.into()
                },
                network: NetworkPolicy::None,
                parent_pid: Some(7),
            })
        );
        assert_eq!(
            parse_str(&["serve", "--ephemeral", "--network", "none"]),
            Some(Command::Serve {
                mode: Mode::Ephemeral,
                network: NetworkPolicy::None,
                parent_pid: None,
            })
        );
        for args in [
            &["serve", "--ephemeral", "--network", "None"][..],
            &["serve", "--ephemeral", "--network", "offline"],
            &[
                "serve",
                "--ephemeral",
                "--network",
                "none",
                "--network",
                "none",
            ],
            &[
                "serve",
                "--ephemeral",
                "--network",
                "none",
                "--network",
                "direct",
            ],
            &[
                "hold-lock",
                "--data-dir",
                "d",
                "--lock-dir",
                "l",
                "--network",
                "none",
            ],
        ] {
            assert_eq!(parse_str(args), None, "{args:?}");
        }
    }

    #[test]
    fn usage_errors() {
        for args in [
            &[][..],
            &["serve"],
            // `--network` is required, once, and in its forms.
            &["serve", "--data-dir", "d", "--lock-dir", "l"],
            &["serve", "--ephemeral"],
            &["serve", "--ephemeral", "--network"],
            &["serve", "--ephemeral", "--network", "tor"],
            &["serve", "--ephemeral", "--network", "socks5:localhost:9150"],
            &["serve", "--ephemeral", "--network", "socks5:::1:9150"],
            &["serve", "--ephemeral", "--network", "socks5:127.0.0.1:0"],
            &[
                "serve",
                "--ephemeral",
                "--network",
                "direct",
                "--network",
                "direct",
            ],
            &[
                "hold-lock",
                "--data-dir",
                "d",
                "--lock-dir",
                "l",
                "--network",
                "direct",
            ],
            &["serve", "--data-dir", "d"],
            &["serve", "--lock-dir", "l"],
            &["serve", "--ephemeral", "--data-dir", "d", "--lock-dir", "l"],
            &["serve", "--ephemeral", "--lock-dir", "l"],
            &["serve", "--ephemeral", "--ephemeral"],
            &[
                "serve",
                "--data-dir",
                "d",
                "--data-dir",
                "e",
                "--lock-dir",
                "l",
            ],
            &["serve", "--ephemeral", "--parent-pid"],
            &["serve", "--ephemeral", "--parent-pid", "-1"],
            &["serve", "--ephemeral", "--parent-pid", "x"],
            &["serve", "--ephemeral", "--frobnicate"],
            &["hold-lock", "--ephemeral"],
            &["hold-lock", "--data-dir", "d"],
            &[
                "hold-lock",
                "--data-dir",
                "d",
                "--lock-dir",
                "l",
                "--parent-pid",
                "7",
            ],
            &["frobnicate", "--data-dir", "d", "--lock-dir", "l"],
        ] {
            assert_eq!(parse_str(args), None, "{args:?}");
        }
    }

    /// `serve` refuses a relative data or lock directory, either one, which
    /// would mean another directory once relaunched; `hold-lock` takes it.
    #[test]
    fn serve_refuses_a_relative_data_or_lock_directory() {
        let serve = |data: &str, locks: &str| {
            parse_str(&[
                "serve",
                "--data-dir",
                data,
                "--lock-dir",
                locks,
                "--network",
                "direct",
            ])
        };
        assert!(serve(D, L).is_some());
        let mut relative = vec!["d", "p/ipfs", "./ipfs", "../ipfs"];
        if cfg!(windows) {
            // Rooted but driveless, and a drive's own current directory:
            // neither is absolute on Windows.
            relative.extend([r"\p\ipfs", r"C:p\ipfs"]);
        }
        for path in relative {
            assert_eq!(serve(path, L), None, "--data-dir {path}");
            assert_eq!(serve(D, path), None, "--lock-dir {path}");
        }
        assert!(parse_str(&["hold-lock", "--data-dir", "d", "--lock-dir", "l"]).is_some());
    }
}
