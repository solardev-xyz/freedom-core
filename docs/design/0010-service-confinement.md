# 0010: OS confinement for the service processes

**Status:** decided (the user, 2026-10-23): every recommendation, D1–D7. It answers #96, for the service processes of [0007](0007-ipfs-service.md) (`freedom-ipfsd`) and [0008](0008-radicle-service.md) (`freedom-radicled`), on [0001](0001-freedom-cored.md)'s process model and hardening and `fc-service`'s shared skeleton.
- **D1:** confinement is adopted.
- **D2:** a service runs without a mechanism the OS lacks, and reports it, per property.
- **D3:** macOS gets a self-applied Seatbelt profile, through FFI.
- **D4:** Windows gets the job object and the mitigation policies now. A restricted token with a relaunch follows once a spike qualifies it, and AppContainer only if that fails. The spike qualified the token on 2026-12-03, and it is built (WSB-3–8) and released for every long-running service process ([as built](#2026-12-04-as-built-wsb-38)).
- **D5:** the Radicle import runs in a one-shot import process, which reconciles the home first and reads only the checked repository roots.
- **D6:** the `landlock` and `seccompiler` crates, pinned exactly.
- **D7:** `freedom-cored` is confined too, in a later design.

[Decisions](#decisions) records each, and the options weighed are kept throughout as the decisions' rationale. The memory cap was decided by the user on 2026-11-25, as 0007's question 9 and 0008's question 10 ([The memory cap](#the-memory-cap)).

## Summary

- **The problem:**
  - Both services parse data from untrusted peers:
    - `freedom-ipfsd`: libp2p, Bitswap, UnixFS, DNS answers and HTTP responses;
    - `freedom-radicled`: heartwood's wire protocol, git packs and COBs.
  - Both run as the user, with no OS confinement. 0007 and 0008 list an OS sandbox as a non-goal.
- **What a compromise reaches:** a parser bug that gives a peer code execution, or a logic bug that reads a path it shouldn't, reaches everything the user can:
  - the profile's vault file, for offline guessing;
  - the Bee keystore with its password beside it, and so the Bee wallet (0001, K-3);
  - the Radicle key;
  - other profiles and the rest of the user's files;
  - local services that act for the user, such as the session bus and the systemd user manager, which can start processes.
- **Why now:** each service needs only its own data directory, its pipes, the network and a few system files. The skeleton they share is being built now.
- **The decision** (D1): each service confines itself once at startup, after it has taken its lock, and before it starts a second thread or reads any untrusted input:
  - **Linux:** Landlock for files, and for TCP ports where the kernel has them, plus a seccomp filter that refuses process creation, local sockets, the file calls Landlock doesn't check, and other syscalls the service never makes;
  - **macOS:** a Seatbelt profile with the same paths;
  - **Windows:** a job object that allows no child process, plus process mitigation policies. Confining file reads needs a relaunch under a restricted token, the next step once a spike qualifies it, or AppContainer if that fails (D4). The spike qualified the token on 2026-12-03, and it is built (WSB-3–8) and released for every long-running service process ([as built](#2026-12-04-as-built-wsb-38)).
- **A memory cap,** decided 2026-11-25 (0007's question 9, 0008's question 10): 2 GiB of private memory per service process, set in the same step: `RLIMIT_DATA` on Linux, the job's memory limit on Windows, none on macOS. Any out-of-memory then ends the process, which main restarts as after a crash ([The memory cap](#the-memory-cap)).
- **The network policy becomes fixed per process:** main passes it at spawn, and a change starts a new process. 0007 and 0008 change to match ([The network policy and the lifecycle](#the-network-policy-and-the-lifecycle)).
- **What it protects,** on Linux and macOS: the node secrets of other components, the user's other files, and the user's local services, from a compromised service. On Windows the first step only refuses child processes (D4).
- **What it can't protect:**
  - a service's own secrets and data. `freedom-radicled` holds the Radicle key in memory, whatever the custody mode;
  - on Linux, other files' metadata: names, sizes, modes and times stay readable;
  - the network beyond the in-process [address gate](0007-ipfs-service.md#the-gate);
  - the kernel.
- **The Radicle import,** which reads a path the user picks at runtime, runs in a one-shot import process of its own (D5).

## Goals and non-goals

**Goals**
- **No file access outside the service's own directory:** a compromised service can't read, write or change the user's other files, on every OS where an unprivileged mechanism exists: Linux and macOS, and Windows only with a restricted token or AppContainer (D4).
- **No local IPC beyond the authorized channels:** no connection to another process's local socket, and no signal to one, on Linux and macOS. The authorized channels are main's connection on stdio, inherited at spawn, and on macOS the system's resolver and configuration services that the profile must allow ([macOS](#macos)). The `ipc` property is reported, and tested, by this definition ([Reporting](#the-recommendation), step 5).
- **No child processes,** on every OS, and **no debugging of other processes** where the OS can refuse it: Linux and macOS.
- **No admin rights and no installer changes.** On every OS, main spawns the services exactly as 0007 and 0008 say: on macOS too, since the profile is self-applied (D3).
- **Honest reporting:** the service reports, per property, what confinement it got and why anything is missing. Tests prove each OS's rules.
- **A chosen failure behavior** when the OS lacks a mechanism: run, and report the gap (D2).

**Non-goals**
- **Confining `freedom-cored`.** It must read the vault and write node identities. A later design confines it to those directories (D7).
- **Confining Bee, Ant, Arti, Myotis, or Electron's own processes.**
- **Enforcing the address policy in the kernel.** That is only partly possible: ports on Linux, and on macOS a port on loopback or on any host. 0007's gate stays the enforcement point.
- **Defending against kernel exploits, root or admin.**

## What a compromised service reaches

| What | Where | Today, from either service | Confined, on Linux and macOS |
|---|---|---|---|
| the vault file (ciphertext) | the identity directory | readable: offline guessing against PBKDF2 | not readable |
| the Bee keystore and the password in `config.yaml` (0001, K-3) | the Bee data directory | readable: the Bee wallet and its funds | not readable |
| the Radicle key | no file at rest: the core releases it sealed to `freedom-radicled` at each start (0008) | held in `freedom-radicled`'s memory, by design | the same: `freedom-radicled` [keeps it](#the-radicle-home-and-key-custody) |
| other profiles, the browser's data, the user's files | anywhere | readable and writable | neither. On Linux, their metadata stays readable ([Linux](#linux)) |
| start-up items and shell profiles | the user's home | writable: persistence | not writable |
| local services: the session bus, the systemd user manager, agent sockets | the user's runtime directory | reachable: they act for the user, and some start processes | not reachable |
| other processes | — | can start any; can debug a same-user process that allows it | can start none and debug none |
| the network | — | anything | unchanged, except where [noted](#options-per-os) |
| main | the pipe | frames only, which main checks (0001, 0007) | the same |

On Windows, the first step (a job object and mitigation policies) refuses the service's own child processes only: one it creates with another of the user's processes as its parent takes that process's job ([Windows](#windows)). The files, local IPC and other same-user processes stay reachable until a restricted token or AppContainer (D4).

## What each service needs

| | Read and write | Read only | Network |
|---|---|---|---|
| `freedom-ipfsd`, persistent | its data directory: the SQLite file, its `-wal` and `-shm`, its journal | `/etc/resolv.conf` and `/etc/hosts`, which its own resolver reads ([Name resolution](#name-resolution-through-glibc)), on Linux with `/run/systemd/resolve/resolv.conf` and what the files link to, on macOS through their links ([macOS](#macos)); under `none`, none of them. No TLS roots: the TLS stack has them built in (`webpki-roots`) | `direct`: outbound TCP and UDP (QUIC), including port 53 to resolvers on loopback and private addresses. `socks5`: TCP to the proxy's endpoint only, the IP literal and port of `--network`, on loopback or the LAN (0007). `none`: nothing, no socket of any family ([2026-12-11](#2026-12-11---network-none)) |
| `freedom-ipfsd`, ephemeral | nothing | the same | the same |
| `freedom-radicled` | its Radicle home, and the empty `HOME` directory it owns (0008), with renames and links across their directories | on Linux, glibc's resolver configuration and the C library's own directory ([Name resolution](#name-resolution-through-glibc)), and what the files link to. No TLS roots, as above | `direct`: outbound TCP, and port 53 as above. `socks5`: TCP to the proxy's endpoint only |

**Both services also use:**
- stdin, stdout and stderr, which are inherited: a socket pair or pipes, connected to main only;
- the lock file, opened before confinement, whose descriptor stays usable. The service registers it with `confine` ([The recommendation](#the-recommendation), step 1). The ephemeral IPFS process has none;
- the network policy, from the spawn arguments ([below](#the-network-policy-and-the-lifecycle));
- threads, memory, clocks and `getrandom`;
- in `freedom-ipfsd`, one UNIX socket pair, which tokio's signal driver creates. No other local socket: its resolver reaches DNS without one, as glibc's does in `freedom-radicled`, whose sources that need one are refused ([Name resolution](#name-resolution-through-glibc));
- on Linux, `/proc/self` and the cgroup files the standard library reads for the CPU count, and the random devices, which the getrandom crate reads before glibc 2.25.

**No other writable place:** SQLite's temporary files stay in memory (`temp_store = MEMORY`, which 0007 already sets for memory stores) or in the data directory.
- **Amended 2026-12-05:** in `freedom-radicled`, heartwood opens the connections and sets no `temp_store`. So its SQLite is built with temp files in memory (`SQLITE_TEMP_STORE=3`), and a sort past the page cache no longer spills to the system's temp directory, which no confinement grants. A hard heap limit for all its SQLite, 256 MiB (`SQLITE_MAX_MEMORY`), bounds what the sorts hold ([SQLite's temp files](#2026-12-05-sqlites-temp-files)).

**NAT64 prefix discovery** ([0007](0007-ipfs-service.md#network-specific-nat64-prefixes), which 0008 shares) runs in `direct` mode, at startup and at least once a minute after. So its accesses last for the process's life:
- one AAAA query for `ipv4only.arpa`, over plain DNS on port 53, to each resolver the interfaces learned, which is often on loopback (`127.0.0.53`) or a private address (a LAN router);
- the files that list them, on Linux. Network changes replace these files, so the grant must survive a replacement ([The recommendation](#the-recommendation));
- on Linux, a link-local resolver's interface index, for a named zone such as `fe80::1%eth0`:
  - **How:** the kernel's `SIOCGIFINDEX` on a datagram socket, the one `ioctl` `freedom-ipfsd`'s policy adds to the allowlist, in `direct` mode alone, where discovery runs. It reads one index, changes nothing, and finds an interface that appears after the process starts.
  - **Not through sysfs:** `/sys/class/net/<name>/ifindex` resolves into `/sys/devices`, far more than a grant should cover, so none is given;
- on macOS, SystemConfiguration's dynamic store (`State:/Network/Service/<id>/DNS`), a Mach lookup of `com.apple.SystemConfiguration.configd`;
- on Windows, `GetAdaptersAddresses`, and the registry value `DhcpNameServer` under each interface's `Tcpip` parameters.

**The exception:** `rad.import_repo` reads a working copy anywhere on disk, at a path the user picks at runtime ([Import](#the-radicle-import-d5)).

## Options per OS

### Linux

**Landlock** is a Linux security module that an unprivileged process applies to itself (`landlock_restrict_self`, after `PR_SET_NO_NEW_PRIVS`). It can't be lifted, and children inherit it. Its ABI grows with the kernel. The last column is this design's initial policy, not a complete inventory: later ABIs join it as the `landlock` crate and the supported kernels gain them.

| ABI | Kernel | Adds | The initial policy |
|---|---|---|---|
| 1 | 5.13 | file access rights under a path: read, write, execute, create, remove, and so on | uses it |
| 2 | 5.19 | renames and links across directories (`refer`) | uses it; `freedom-radicled`'s minimum |
| 3 | 6.2 | truncation | uses it |
| 4 | 6.7 | TCP `bind` and `connect`, by port | uses it |
| 5 | 6.10 | device `ioctl`s | uses it |
| 6 | 6.12 | scopes: abstract UNIX sockets and signals | uses it |
| 7 | 6.15 | audit logging controls | not needed |
| 8 | 7.0 | `TSYNC`: restricting every thread at once | a backstop ([the order](#the-recommendation)) |
| 9 | 7.1 | pathname UNIX sockets (`resolve_unix`) | uses it |
| 10 | 7.2 | UDP `bind` and `send`, by port | later: the `landlock` crate (0.4.7) stops at ABI 9 |

- **What it protects:**
  - Every file opened after the restriction is checked against the rules. Descriptors opened before it, such as stdio and the lock file, keep working.
  - Without an execute right on any path, no program can be run.
  - A confined process can't `ptrace` one outside its domain.
  - ABI 4 limits TCP by port. ABI 6 stops connections to abstract UNIX sockets, and signals, outside the domain; ABI 9 stops connections to pathname sockets. ABI 10 limits UDP by port.
- **Its limits:**
  - **Some file calls aren't checked:**
    - before ABI 3, `truncate` on a path. A confined process can empty an outside file it can't open;
    - on every ABI, `chmod`, `chown`, `setxattr` (POSIX ACLs included) and `utime` on a path, and metadata reads such as `stat` and `access`;
    - on every ABI, what a descriptor does after its open. On a file the process owns, `fchmod`, `fchown`, `fsetxattr` and `futimens` work on a read-only descriptor, so a read-only grant doesn't stop them.

    seccomp refuses the changes (below). Metadata reads stay: names, sizes, modes and times, not contents. Landlock restricts operations, and gives no private view of the filesystem.
  - **On ABI 1, every rename or link across directories fails** with `EXDEV`, inside the grant too. libgit2 writes each loose object to `objects/tmp_object_git2_…`, then links or renames it into `objects/<xx>/`. So `freedom-radicled` can't write on ABI 1. `freedom-ipfsd`, whose SQLite files share one directory, can.
  - **A rule on a file follows the file, not its name.** A file replaced by a rename isn't covered by its old rule. A rule on a directory covers whatever it holds.
  - **Pathname UNIX sockets wait for ABI 9.** Until then a confined process can connect to any listener: the session bus, the systemd user manager (which starts units on request), an agent's socket. seccomp's socket rule closes that (below).
  - **Threads:** before ABI 8, it restricts only the calling thread and the threads it starts later. A thread started earlier stays unconfined ([the order](#the-recommendation)).
  - **UDP** isn't covered before ABI 10, so QUIC can't be limited there. Port rules name ports, not addresses.
  - **Availability:** the kernel must enable the module. Ubuntu 24.04's does (checked on a 6.8 kernel); elsewhere the service gets the best ABI available, or none (D2).
- **Its cost:**
  - The `landlock` crate (MIT or Apache-2.0, from the Landlock maintainers) gives a safe API that handles older ABIs. Otherwise, an estimated hundred lines of FFI (D6).
  - The rules name paths when they are applied, so the data directory must exist first.

**seccomp-bpf** is a syscall filter the process installs on itself, also after no-new-privileges. It can't be lifted, and children inherit it. It sees the syscall number and its integer arguments, never a path behind a pointer. There are two styles:
- **An allowlist** of exactly the syscalls the service makes. It is the strongest, but fragile:
  - tokio, libp2p, SQLite, libgit2, heartwood and the C library (glibc, from 2.17: 0007's release builds link it dynamically) each choose their syscalls;
  - a dependency update or a new kernel path (`clone3`, `rseq`, `statx`) then kills the process in the field, or fails a call somewhere unexpected;
  - it needs a list per architecture.
- **A denylist** of syscalls a service never makes, answered with an error rather than a kill:
  - process creation and exec: `execve`, `execveat`, and `fork`, `vfork` and `clone` without `CLONE_THREAD`. `clone3`'s flags can't be inspected, so it answers `ENOSYS`, and the C library falls back to `clone`;
  - other processes: `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd`;
  - **file changes Landlock doesn't check,** by every route, path or descriptor:
    - `truncate` (`ftruncate` stays: it needs a descriptor open for writing, which Landlock checked);
    - mode and owner: `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `chown`, `fchown`, `lchown`, `fchownat`;
    - xattrs: `setxattr`, `lsetxattr`, `fsetxattr`, `setxattrat`, and the matching `removexattr` calls;
    - times and attributes: `utime`, `utimes`, `futimesat`, `utimensat`, `file_setattr`;
    - **`ioctl`, by an allowlist** of the commands the services make, compared on the command's low 32 bits, as the kernel reads it: `FIONBIO`, `FIOCLEX`, `FIONCLEX`, `FIONREAD`, and the terminal queries `TCGETS` and `TIOCGWINSZ` (`isatty`). For `freedom-ipfsd` in `direct` mode alone it adds `SIOCGIFINDEX`, an interface's index by its name, for NAT64 discovery's named zones ([What each service needs](#what-each-service-needs)). Every other command answers `ENOTTY`, as an unknown one would. A denylist can't be complete: besides the inode-flag commands (`FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR`), `FS_IOC_ENABLE_VERITY` takes a read-only descriptor and makes a file permanently read-only, `FS_IOC_SET_ENCRYPTION_POLICY` sets an empty directory's policy, and ext4's `SETVERSION` changes the inode generation, and filesystems add more. Landlock's ioctl right (ABI 5) covers devices only.

    So no file's metadata changes: not one outside the grant, nor one under a read-only grant, such as the import's source. Files in the data directory keep the modes they were created with.
    - **Who makes them,** and none fails for it (the `ioctl` list is the qualification's record of the release binaries' calls; a command outside it fails CI):
      - SQLite's unix VFS (3.51) `fchmod`s a new journal or WAL file to the database's mode, and ignores a failure: the file keeps the mode its creation gave it. It calls `fchown` only as root;
      - libgit2 1.9.6, in heartwood's bare-repository workflow, makes two path calls and no descriptor ones (shared-mode repositories would add more). Its `chmod` probe at repository creation then records `core.filemode = false`, which a bare repository ignores. Its `utimes`, which "freshens" an object that already exists, makes it write the object again. It sets object files' modes when it creates them;
      - std and tokio make them only when asked (`set_permissions`, `set_times`, `fs::copy`). fc-service asks only while it prepares the gate and the data directory (`gate.rs`), before `confine`; after it, neither it, freedom-ipfs v0.4.6 nor heartwood `c208df3` asks. `freedom-cored serve` does, confined since [0017](0017-core-confinement.md) with its `modes` field: owner-only `fchmod` alone (D7).
  - **local sockets:** `socket` for any family but `AF_INET` and `AF_INET6`, and `socketpair` for anything but stream sockets. No UNIX socket (pathname or abstract), netlink or packet socket can be opened, so no local service is reachable.
    - **Who needs one:** tokio's signal driver, a stream pair. heartwood's control socket would, and 0008 turns it off upstream.
    - **Name resolution needs none:** glibc's `dns` source reads `/etc/resolv.conf` and asks the DNS server over UDP and TCP. Its sources that need a local socket are refused, and glibc moves on to the next ([Name resolution](#name-resolution-through-glibc)). `freedom-ipfsd`'s own resolver needs none either.
  - kernel surface the service never uses: `bpf`, `perf_event_open`, `userfaultfd`, the `io_uring` calls, `keyctl`, `add_key`, `request_key`, module loading, `kexec`, `mount`, `umount2`, `pivot_root`, `unshare`, `setns`, `personality`, `swapon`, `reboot`.
- **The ABI guard,** before any rule:
  - a call through another architecture's ABI (i386 on x86-64, AArch32 on AArch64) is killed;
  - on x86-64, so is any number with `__X32_SYSCALL_BIT`. x32 shares `AUDIT_ARCH_X86_64` with the native ABI but numbers its syscalls differently, so a denylist of native numbers would let x32 calls through.

  `seccompiler` 0.5.0 checks the architecture, and kills a mismatch, but not the x32 bit. A second filter of a few hand-built instructions adds that check. seccomp runs every filter installed, and the strictest answer wins.
- **Newer syscalls:** a denylist misses calls newer than itself (`fchmodat2` arrived in 6.6, `setxattrat` in 6.13). CI checks the list against the newest kernel's syscall table.
- **Its cost:** `seccompiler` (Apache-2.0 or BSD-3-Clause, a pure-Rust BPF compiler from the rust-vmm project), or a hand-written filter (D6). The syscall numbers differ per architecture: x86-64 and AArch64 here.

#### Name resolution through glibc

0007's Linux release builds link glibc dynamically, built against 2.17 and running on it and every newer glibc. `freedom-radicled` resolves host names as the host's glibc does: every name it resolves in `direct` mode (0008) goes through `getaddrinfo`. In `socks5` mode names go to the proxy.

**`freedom-ipfsd` doesn't use glibc's resolver.**
- **One DNS configuration per process** (freedom-ipfs #82, #93). In `direct` mode the process first reads `/etc/resolv.conf` confined, before `ipfs.hello`, and every instance's network asks it. On Windows it reads the adapters' servers, as hickory reads them. That covers the gate's HTTP resolver and libp2p's DNS layer: `/dns*` dials, WebSocket providers dialed by name, and `/dnsaddr`. freedom-ipfs-net resolves with hickory, never through `getaddrinfo`:
  - it uses the first three nameservers, as glibc's `MAXNS` does, and keeps link-local zones;
  - it looks every name up as written, with no search list and `ndots` 0;
  - if the file can't be read or parsed, it uses its built-in servers, Cloudflare's.
- **Its grant:** `resolv.conf` and `/etc/hosts` alone. Nothing of `nsswitch.conf`, `ld.so.cache` or the C library's directory is granted: `confine::Resolver::ResolvConf`.
- **Its report,** on Linux and macOS: `confine` leaves `resolution` to the service, which reports what it read.
  - `"resolution": "resolv_conf"`: the file parsed.
  - `"fallback"`: it couldn't be read or parsed, with the reason.

  `nsswitch.conf` doesn't apply, so a `hosts: files` line no longer makes the report say `files_only` while names resolve. The report gives the first read; it doesn't change while the process runs.
- **It follows the system's while the process runs** (freedom-core #616). A laptop that moves to another network gets other resolvers, and the first network's are often unreachable from the second: on a Windows desktop, after a move from home Wi-Fi to a phone hotspot, every delegated-routing request failed and uncached content returned 502 until the app restarted. So freedom-ipfs's `SharedDns` reads the configuration again:
  - **before a lookup,** once 30 s have passed since the last read. A process with no lookup reads nothing;
  - **after a lookup that reached no server:** at once, if that configuration is still the current one, at most once per 5 s. A lookup reached no server when it heard no response from any of its resolver's servers while it ran (an answer, an NXDOMAIN, a SERVFAIL: any message counts) and either failed because every server failed to connect or timed out, or was dropped by its caller after 3 s or more (freedom-core #629). The second case is the common one: with hickory's default timeouts (5 s a try and two more tries, which a resolv.conf with no `options` line gives, and Windows always), a lookup through a silent server outlives the delegated routing request's 10 s, which ends it before it fails. A refusing port looks the same, since hickory's UDP socket isn't connected and never sees the ICMP refusal. Hickory's timeouts stay as they are, so a slow resolver that answers keeps working.

  Reads run one at a time, on the process runtime's blocking pool, with no thread of their own. A read whose nameservers (with their zones, ports and order) or whose `timeout`, `attempts` or `edns0` differ is swapped in, and a lookup under way finishes on the configuration it began with. A read that can't be used (unreadable, unparseable, no nameserver) keeps the current configuration.
  - **Logged:** `dns configuration changed`, with the count of servers and the generation, and `dns configuration kept`, with the reason's kind alone (`unreadable`, `unparseable`), once while reads keep failing so. Never an address: an unparseable file's reason can quote one.
  - **Reported:** `ipfs.stats` gives the configuration's generation and when it last changed (0007, [Stats](0007-ipfs-service.md#stats)).
  - **What each OS lets a confined process read again:**
    - **Windows:** hickory's reader (`GetAdaptersAddresses`, and the registry's search list), with no new grant. Both run under the restricted token at the start already, and NAT64 discovery reads the adapters every round.
    - **macOS:** the profile grants `/private/var/run/resolv.conf` by path, so the file configd writes there on a network change stays readable.
    - **Linux:** it depends on where `/etc/resolv.conf` really lives ([step 2](#the-recommendation)). One that links elsewhere is granted by its directory, so a replacement stays readable: systemd-resolved's files, NetworkManager's `/run/NetworkManager/resolv.conf`, resolvconf's `/run/resolvconf/resolv.conf`. With resolved's stub, Ubuntu's and Fedora's default, the file lists `127.0.0.53`, which never changes, and resolved follows the network itself, so nothing is lost. A file that sits in `/etc` itself is granted alone, by its inode: rewritten in place it is read again, but replaced by a rename the new file can't be read (`EACCES`, checked on a 6.8 kernel). NetworkManager without systemd-resolved writes it so (`g_file_set_contents` renames a temporary file over it). **There, a confined `freedom-ipfsd` keeps the first network's servers after a move, until the app restarts:** #616's symptom stays, with one `dns configuration kept` line (`unreadable`).
  - **A proposed follow-up, for that Linux case** (nothing here widens the confinement): main, which is unconfined, tells the service the system's nameservers when they change, over its channel. Keeping a replaced `/etc/resolv.conf` readable through Landlock would mean granting all of `/etc`, since its rules name inodes and hierarchies, never a name.
  - **A known gap: Windows's encrypted DNS.** With DNS over HTTPS turned on for an adapter, Windows keeps the adapter's server addresses (`1.1.1.1`, say) and encrypts what its DNS Client service asks them. hickory reads those addresses and asks them over plain DNS on port 53, as NAT64 discovery does. So `freedom-ipfsd`'s own lookups bypass the user's encrypted-DNS choice: a network observer sees the names, and a network that blocks plain DNS to outside resolvers fails them. Only main's lookups and `freedom-radicled`'s `getaddrinfo` go through the DNS Client service. Nothing changes for it here. A fix would take either DoH in hickory with the adapter's DoH template, or resolving through the OS (`DnsQueryEx`), which [0007's resolver contract](0007-ipfs-service.md#the-resolver-contract) would then have to allow.
- **Not described by `resolution`:** DNSLink, and the names in Bitswap providers' TCP and QUIC addresses and `/dnsaddr` records, which Bitswap expands before it dials. They go to the DoH endpoint that `ipfs.start` configures (0007, "The gate"). That endpoint's own name resolves through the process's configuration.

The rest of this section is about glibc's resolver, `confine::Resolver::System`.

- **How glibc resolves:**
  - It follows the `hosts` line of `/etc/nsswitch.conf`, one source at a time.
  - Before 2.34, the `files` and `dns` sources are libraries of their own (`libnss_files.so.2`, `libnss_dns.so.2`, with `libresolv.so.2`), loaded lazily at the first lookup that reaches each source. From 2.34 they are part of libc. Other sources are always libraries (`libnss_resolve`, `libnss_mdns4_minimal`, `libnss_myhostname`).
  - At each lookup it reads `/etc/nsswitch.conf`, `/etc/resolv.conf`, `/etc/hosts`, `/etc/host.conf` and `/etc/gai.conf`, where they exist. To load a source, the loader reads `/etc/ld.so.cache`.
- **The read-only grant,** on Linux:
  - those configuration files;
  - `/etc/ld.so.cache`;
  - the directory of the running C library, taken from `/proc/self/maps` (`/lib/x86_64-linux-gnu`, say), where glibc keeps its NSS modules and `libresolv`;
  - each file's real location after its symlinks, as for the resolver files ([The recommendation](#the-recommendation)).

  Loading a library needs only the read right: Landlock's execute right covers `execve`, not mapping a library that is open for reading. Nothing in the C library's directory is secret: it is the system's own code.
- **No lookup before `confine`,** in either mode. glibc reads its configuration and loads its sources at the first lookup after it, from the grants above.
  - **A warm-up would gain nothing:** a `localhost` lookup stops at `files` and loads no `dns`.
  - **It could also keep a socket across the boundary.** With `hosts: sss files dns`, SSSD's client would connect to its socket and keep that connection cached, and neither Landlock nor seccomp revokes a connection made before them. So no source ever connects before the rules ([The recommendation](#the-recommendation), step 1).
- **Sources that need a local socket are refused:**
  - **Which:** `resolve` (systemd-resolved's varlink socket), `mdns` and `mdns4_minimal` (avahi), nscd's cache, and `sss`.
  - **What happens:** seccomp refuses the socket. The source answers that it is unavailable, and glibc goes on to the next source, as its default action for an unavailable source says.
  - **With systemd-resolved,** the `dns` source then asks its stub at `127.0.0.53` over port 53, which `direct` mode allows. Common configurations work this way: Ubuntu's `files mdns4_minimal [NOTFOUND=return] dns`, and Fedora's `files myhostname resolve [!UNAVAIL=return] dns`.
- **Unsupported:**
  - **The configurations:** a `hosts` line with no `dns` source after the refused ones, or one that returns on an unavailable source.
  - **What happens:** while confined, names outside `/etc/hosts` don't resolve.
  - **The report:** the service reads `/etc/nsswitch.conf` before `confine`, and `confinement` gives `"resolution": "system"`, or `"files_only"` with its reason, so main can show why. It doesn't confine less for it.
- **Qualified on the release runtime,** not only CI's (Tests, *Before shipping*):
  - the release binaries;
  - glibc 2.25, the oldest the browser runs on (Electron's floor), another from before 2.34, and a current one; and 2.17, the oldest the release builds run on;
  - in each, a first lookup after confinement, with no lookup before it;
  - with systemd-resolved's `resolve` source and avahi's `mdns4_minimal` in `nsswitch.conf`, and without them.

**Namespaces** (an unprivileged user namespace, then mount, PID, IPC and network namespaces, as `bubblewrap` builds them) would give a private view of the filesystem and of processes. They aren't recommended:
- **Availability varies:**
  - Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor by default (`kernel.apparmor_restrict_unprivileged_userns=1`), unless the binary has an AppArmor profile that allows them, and installing one needs root;
  - other distributions disable them;
  - so do some container and Flatpak setups.
- **No network without help:** a network namespace can't reach the network without a privileged helper or a user-space network stack.
- **Landlock and seccomp already restrict** the operations that matter. What namespaces would add is the private view: metadata outside, and the other processes, would be invisible.

**bubblewrap (`bwrap`)**, which builds those namespaces from outside and then runs the program, is what Freedom's AI agent feature uses (an unmerged branch). It isn't chosen for the services:
- it is an external binary, which Freedom would have to bundle or require;
- it relies on unprivileged user namespaces, which Ubuntu 24.04 and later restrict through AppArmor (above);
- a service confines itself in process, at the marked point: after its lock, and before untrusted input ([The recommendation](#the-recommendation)). bubblewrap would apply its view before the service starts, from a launcher main spawns instead.

**AppArmor or SELinux profiles** need root to install, and fit only distribution packages. They are an option for a `.deb` or `.rpm` later.

**Always:**
- `PR_SET_NO_NEW_PRIVS`, which both mechanisms need anyway;
- 0001's `PR_SET_DUMPABLE=0`;
- `RLIMIT_DATA` at the memory cap, soft and hard ([The memory cap](#the-memory-cap)).

`RLIMIT_NPROC` counts all of the user's processes, so it can't be used.

### macOS

**A Seatbelt profile, applied by the service itself:**
- **The mechanism:** the `sandbox_init` family of calls, deprecated since macOS 10.8 but still the kernel's sandbox. Chromium confines its helper processes with the same mechanism, through private calls.
  - **The calls are private and undocumented:** `sandbox_init_with_parameters` applies the profile, with each path as a parameter, and `sandbox_check` answers what the applied sandbox allows. No public header declares either: `fc-sys` declares them, as Chromium and WebKit do, each behind a safe function with its `SAFETY` reasoning. Apple can change or remove them in any release, and the qualification gate is what notices.
  - **Each status is derived from the sandbox's own answers:** once the profile is applied, `sandbox_check` is asked whether it allows a read and a write outside the grants, a mode change inside the read-write grant, a fork and an unlisted Mach service. A status is `enforced` only where every answer is a denial.
    - **Exec in place is asked of the kernel itself.** A fork and an exec are two things: `execve` replaces the calling process without forking. The sandbox doesn't answer `sandbox_check` for `process-exec`, so `confine` executes `/usr/bin/true` in place. Refused, the process goes on, and `exec` can be `enforced`. Allowed, the process would become that program and exit, so a service that should be confined ends instead: it fails closed.
      - **Only `process-exec` can refuse it:** the profile lets the process read and map `/usr/bin/true`, so a denial isn't the file's.
      - **The inverse control in the confinement test:** a profile that also allows `process-exec` for that one path, fork still denied, makes the probe's process become `true`: `confine` never returns, and the new image ends at once. On CI it is dyld that ends it, since the profile maps no system library as executable. The network status comes from the rule installed, since the sandbox can't be asked about an address.
  - **An outer sandbox:** a process sandboxed already can't take another profile, so `confine` reports every property `blocked`, and the service runs (D2).
  - **The oldest macOS:** 12, the browser's floor. electron-builder sets no `minimumSystemVersion`, so it is Electron 45's own. The profile uses only operations that macOS 12 knows.
- **What it protects:**
  - file reads and writes outside the profile's paths, which can be parameters such as the data directory;
  - `process-exec` and `process-fork`;
  - Mach service lookups, and connections to UNIX sockets;
  - metadata: mode, owner, xattr, flag and time changes are write operations of their own (`file-write-mode`, `file-write-flags` and the like), which a read-only rule doesn't grant, and the profile grants `file-ioctl` nowhere outside the read-write grant;
  - network access, by host and port. The host is `localhost` or `*`: the profile compiler refuses an address literal. So a loopback proxy gets `(remote ip "localhost:9150")`, and a LAN proxy, such as `--network socks5:192.168.1.10:9150`, gets `(remote ip "*:9150")`: port-only, as on Linux. The qualification gate checks both forms on each supported version.
- **Its cost:**
  - FFI, so `unsafe`, in `fc-sys` (AGENTS.md rule 6; D6);
  - an undocumented profile language, for which Apple's own profiles are the reference;
  - Apple may change it.
  - **What the profile must allow:** name resolution through mDNSResponder, a Mach service and a UNIX socket; read access to system libraries and frameworks; for NAT64 discovery, `com.apple.SystemConfiguration.configd`, and in `direct` mode port 53 to loopback and private addresses.
    - mDNSResponder and `configd` are the `ipc` property's authorized channels on macOS, besides main's stdio, and the profile allows them by name. If qualification finds another system service the services need, it joins this list by name, with a change to this design. The profile allows nothing else.
    - **By name, in `direct` mode only:** the Mach services `com.apple.SystemConfiguration.configd` (NAT64 discovery's dynamic store) and `com.apple.SystemConfiguration.DNSConfiguration` (the resolver's servers, which `getaddrinfo` reads), and mDNSResponder's socket, `/private/var/run/mDNSResponder` (name resolution). In `socks5`, `none` and offline modes neither runs, so the profile allows none, and stdio is the only channel.
    - **Each addition names its caller:** a service joins only with CI's evidence, naming the call that needed it.
  - **What else the profile allows:**
    - **Files:** the system's libraries, frameworks and dyld's shared cache, read-only. Metadata is readable only on each grant's ancestors, so other files' names and modes stay hidden.
      - **Links:** a read-only grant is opened by the name the service uses, so the profile also allows metadata on each symlink that name crosses, and on its ancestors. Seatbelt asks for that metadata at each link it resolves. For `/etc/resolv.conf`, that is `/etc` and `/private/etc/resolv.conf`, on the way to `/private/var/run/resolv.conf`. Without it, a confined `freedom-ipfsd` couldn't read the file, and fell back to its built-in servers, which its report now says.
    - **The read-write grant:** reads, creating, writing (truncating included), unlinking and `ioctl`, plus hard links with `refer`. No mode, owner, flags, times or xattr change, anywhere.
    - **Processes:** signals and process information for the process itself only.
    - **`sysctl`, by name:** only what std, tokio and the services read about the machine and the OS, the CPU and the OS's version, after Chromium's `common.sb`. `kern.proc`'s process list is denied. `KERN_PROCARGS2`, which reads another same-user process's arguments and environment, is absent from the list but unmediated (below). In `direct` mode, the routing sysctls too, for NAT64 discovery's interface list.
    - **A gap: another process's arguments and environment.** Seatbelt doesn't mediate `KERN_PROCARGS2`: on CI's macOS, a confined service still reads another same-user process's arguments and environment by its pid, the parent's included, though the process list stays refused. The confinement test records it on each run, so a macOS that closes the gap shows there.
      - **What it exposes:** the services' own environment is scrubbed by main, but main's environment is the user's at launch, and every other same-user process can be read by guessing its pid. Linux has no such gap: only `/proc/self` is granted.
      - **The report says so:** on macOS, `ipc` is `partial`, with the gap `process_args`, since the report never claims more than holds. If the signed, hardened build turns out to close the gap, `ipc` can go back to `enforced` there, on that evidence.
      - **The release gate checks** whether the signed app's hardened runtime keeps main's environment from being read this way.
    - **Network:**
      - in `direct` mode, any outbound address, a UDP bind, and inbound UDP to the service's own sockets. Seatbelt checks a datagram that reaches an unconnected socket as inbound. Without that rule, no reply reaches hickory's DNS queries or QUIC: CI's harness shows a connected socket's reply arriving and an unconnected one's dropped. No TCP listens: there is no TCP bind or inbound rule;
      - in `socks5` mode, TCP alone: no UDP and no bind;
      - under `none`, no network rule at all.
  - **Mach rights held before `confine` stay usable, and no descriptor check can see them.** Seatbelt filters lookups, not rights already held, and libSystem's initializers may take some before `main`. This is a macOS limitation without a Linux counterpart. The services' setup before `confine` makes no lookup of its own. The confinement test lists the task's port names at the confinement point on CI, for the record.
- **A qualification gate:** Linux tests can't show what a profile must allow. Before a release ships, its signed build runs the contract suite confined on every supported macOS version: DNS, TLS, the file operations in the data directory, NAT64 discovery, and `socks5` mode through Arti on loopback and through a SOCKS proxy on the LAN.

**`sandbox-exec(1)`, run by main:** `/usr/bin/sandbox-exec -f <profile> -D DATA_DIR=<dir> freedom-ipfsd serve …`.
- **How it works:** it applies the same profile, then execs the service. The PID and the pipes stay main's child's.
- **For:** no FFI in the service.
- **Against:**
  - its man page marks it deprecated;
  - main's spawn changes;
  - the service can't tell on its own whether it is confined, so main must pass that on.

**App Sandbox** (the `com.apple.security.app-sandbox` entitlement, applied by the kernel when a signed binary starts) is the documented mechanism, but it fits badly:
- **Its own container:** a sandboxed helper gets its own container. It reaches the profile's data directory only through static exception entitlements or security-scoped bookmarks.
  - Static exceptions can't name per-profile directories.
  - A broad one, such as all of Freedom's Application Support folder, would include the identity directories it is meant to keep out.
- **No sandboxed parent:** the usual helper arrangement (`com.apple.security.inherit`) needs a sandboxed parent, and Freedom's app isn't sandboxed.
- **Moving data:** it would move the services' data into their containers, and sign each helper with entitlements of its own.

**Already in place:** the hardened runtime, and `RLIMIT_CORE` 0 (0001).

### Windows

- **A job object, applied by the service itself** (`CreateJobObject`, then `AssignProcessToJobObject` on itself):
  - an active-process limit of 1 refuses every child process;
  - a memory limit of 2 GiB, `JOB_OBJECT_LIMIT_JOB_MEMORY` ([The memory cap](#the-memory-cap)): 0007's question 9 and 0008's question 10, decided 2026-11-25 ([0007's](0007-ipfs-service.md#amendments) and [0008's](0008-radicle-service.md#amendments) amendments). It is set with the active-process limit, in the same `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`, and read back with it.
  - **No UI restrictions:** libuv already places the service in main's job (0007), and Windows (8 and later) nests a second job only if neither job sets UI limits. A job with them would fail to be assigned.
  - **No breakaway:** libuv's job lets its children break away, silently too, but a child breaks away only from jobs that allow it, starting with the innermost. The service's job allows none, so its limit holds.
  - **Its handle closed** once it reads back: the process then holds no handle to its job, so it can't raise the limit. The job, unnamed, lives while the process is in it.
  - **Its gap:** a process created with another process as its parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) takes that parent's job, not the creator's. The service runs with the user's token, so it can open any of the user's processes to name one, main included. `exec` is therefore `partial`, with the gap `parent_process`. The restricted token's spike checks whether it closes this. **Amended 2026-12-03:** the spike didn't probe it, so the gap stays under the token too (T9 in [Amendments](#amendments)).
  - **Refused from outside** (an outer job with UI restrictions): `exec` is `blocked`, with the reason. The job's own limit refused, or a job assigned that doesn't read back, is an invalid policy (exit 77).

  Cheap (an estimate), but it doesn't restrict files.
- **Process mitigation policies** (`SetProcessMitigationPolicy`, also self-applied):
  - no dynamic code (`ProcessDynamicCodePolicy`);
  - no images from remote or low-label locations (`ProcessImageLoadPolicy`);
  - no legacy extension points (`ProcessExtensionPointDisablePolicy`);
  - optionally, only Microsoft-signed images from then on (`ProcessSignaturePolicy`). The service loads only system DLLs after it starts, which needs testing.
  - **Each is detected on its own:** set, then read back with `GetProcessMitigationPolicy`. One the OS doesn't know fails alone, and is reported missing.
  - **Reported by name** in `hello`'s `mitigations` (`dynamic_code`, `image_load`, `extension_points`): `set` when it read back with every flag asked for, `missing` otherwise, with its reason in `reasons`. The signature policy isn't set in the first step: it needs the testing above.
  - **Not self-applied:** refusing child processes as a mitigation (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`) is set only when a process is created. The job's limit does that job here.

  Cheap (an estimate), but they don't restrict files either.
- **Process-wide, both:** so `confine` counts no threads on Windows, where the loader starts worker threads of its own at process start. Handles inherited at spawn aren't checked in the first step: with `files` and `ipc` `unavailable`, the report claims nothing an inherited handle undoes, and the restricted token's relaunch passes only stdio and the lock.
  - **Amended 2026-12-03** (T7 in [Amendments](#amendments)): under the restricted token's mechanism B the relaunch passes only stdio, so its handle list no longer carries this argument. The child takes its lock and opens its directories itself, under its initial token, and those handles survive the revert. So at the revert point the child checks its own handle table, as Linux checks its descriptors: no disk file or directory but the registered ones and its current directory, and system handles tolerated by type. A process on step 1 alone still claims nothing a handle undoes.
- **A restricted token with restricting SIDs** (Chromium's model on Windows). **Qualified 2026-12-03** ([Amendments](#amendments)); each point below carries what was decided:
  - **How it works:** every access check runs twice, once with the token's enabled SIDs and once with its restricting SIDs, and access needs both. So it limits reads as well as writes. (`WRITE_RESTRICTED` would limit only writes.)
    - **Confirmed:** the lockdown control (NULL and G restricting) dies in the loader with `0xC0000022`, and every candidate is refused the user-only canary that the same-access control reads.
  - **No privilege needed:** a process may start another with a restricted version of its own token.
    - **Confirmed:** every probe was started by a process holding only bypass traverse.
  - **A relaunch:** a running process's token can't be replaced. The service, started by main as today, starts its confined copy with the restricted token, passes it only stdio and the lock (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, plus the child-process policy), and relays its exit. That is one more process per service, or a launcher.
    - **Amended 2026-12-03, mechanism B** (T7): the relaunch passes only stdio. The child's main thread starts impersonating an initial token with the same access as the service's own, runs the service's `main` unchanged, its lock included, and at the confine point reverts to the restricted token for good, checks its handle table, lowers itself to Low and applies step 1. The broker creates it in a job that kills it when the broker goes (`KILL_ON_JOB_CLOSE`, given at creation through `PROC_THREAD_ATTRIBUTE_JOB_LIST`), with the child-process policy and `DETACHED_PROCESS` (T9), and relays its exit. One more process per service; no launcher in main.
  - **ACLs:** the data directory needs an entry for a restricting SID, a lasting change to the user's files, as for AppContainer. System files are reached through restricting SIDs their ACLs already grant (for example `Users`). The user's own files grant only the user, so they stay out. Whatever else grants those SIDs stays reachable, so the set is kept as narrow as qualification allows.
    - **Decided** (T5, T10): one entry for the grant's SID G (`OICI`, `0x1301DF`: read, write and delete, no execute, `WRITE_DAC` or `WRITE_OWNER`) on each read-write directory, with the Low label, set by the core's own walk, never by `SetNamedSecurityInfoW`'s propagation. The narrowest sets that qualify: G and Users (S0) for colibrid and `serve`; G, Users and Everyone (S1) for ipfsd and radicled; both at Low.
  - **Another desktop:** Microsoft says to run a restricted process on a desktop of its own, so it can't send window messages to the user's applications. The relaunch creates one.
    - **Decided** (T8): a uniquely named desktop per relaunch, on the logon session's service window station (`Service-0x0-<logon id>$`, which an unnamed `CreateWindowStationW` returns), into whose DACL the broker merges G's entry. Never WinSta0, whose DACL grants RESTRICTED full access.
  - **What may break,** to be qualified: anything whose ACL grants no restricting SID, such as DNS through the DNS Client service, Winsock, and NAT64 discovery's `GetAdaptersAddresses` and registry reads.
    - **Qualified:** with G and Users alone, the DNS Client service's lookup of a remote name fails (`11001`), and so does `GetAdaptersAddresses` (error 127). Adding Everyone fixes both. Raw DNS over UDP and TCP, NAT64's query, Winsock (loopback and outbound) and the registry reads work under every set.
  - **Its limits:** files on FAT and exFAT volumes have no ACLs, so the token doesn't protect them.
    - **Decided** (T10, T11): the walk skips a volume without persistent ACLs and reports it, under `files`' gap `acl_grants`.
  - **No loopback exemption:** a restricted token has no network isolation, so `socks5` mode works.
    - **Confirmed:** loopback TCP and UDP work under every candidate.
- **AppContainer,** or its less-privileged variant, also confines file reads without admin rights. Its costs:
  - **A launcher:** main must spawn the service with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`. Node's `child_process` (libuv) can't, so a small native launcher is needed: a `freedom-cored` subcommand, or an add-on;
  - **ACL changes:** the data directory needs an ACL entry for the container's SID, a lasting change to the user's files;
  - **No loopback:** an AppContainer can't connect to loopback by default. Arti's SOCKS port needs a loopback exemption, which needs admin rights (`CheckNetIsolation`). Without one, `socks5` mode breaks;
  - name resolution and outbound connections need the `internetClient` capability.
- **Low integrity alone** stops writes to the user's files ("no write up") but not reads. It doesn't keep the node secrets in, so it isn't enough on its own.

### In all

| Mechanism | File reads | File writes | Child processes | Local IPC | Kernel surface | Network | Admin rights | Code | Main changes |
|---|---|---|---|---|---|---|---|---|---|
| Linux: Landlock | confined | confined, except metadata | no exec of any file | abstract (ABI 6) and pathname (ABI 9) sockets | — | TCP ports (ABI 4), UDP ports (ABI 10) | no | small | none |
| Linux: seccomp denylist | — | metadata changes and `truncate` refused | refused | no local sockets | reduced | — | no | small | none |
| macOS: Seatbelt | confined | confined | refused | confined | reduced | by port, on loopback or any host | no | FFI, or `sandbox-exec` | D3 |
| Windows: job and mitigations | — | — | refused, except with another process as parent | — | — | — | no | small FFI | none |
| Windows: restricted token | confined, by ACLs | confined, by ACLs | with the job | by ACLs | — | — | no | relaunch, ACLs, a desktop | none, or a launcher (amended 2026-12-03: none, the service relaunches itself) |
| Windows: AppContainer | confined | confined | with the job | confined | — | loopback needs an exemption | for loopback | launcher and ACLs | yes |

"Small" and "cheap" are estimates until the [measurements](#tests) before shipping.

**Amended 2026-12-03:** the restricted token's row is qualified ([Amendments](#amendments)), and is built: the ACL walk (WSB-3), the relaunch (WSB-4), then each process opting in (colibrid, ipfsd, radicled and `serve`, WSB-5–8; [as built](#2026-12-04-as-built-wsb-38)). A process that doesn't opt in (T13), or one that falls back to step 1, has the job and mitigations row. Its reach "by ACLs" is reported as `files` `partial`, with the gaps `acl_grants` and `attributes`. Its local IPC isn't claimed: `ipc` stays `unavailable`, since Everyone reaches user-scope DPAPI and named pipes with default security (T11).

## The recommendation

**The first step, with the services (0007 and 0008, step 4):**
1. **A `confine` step in `fc-service`,** run once on the main thread **while it is the process's only thread**:
   - **Before it, in this order:**
     1. **At entry, one re-exec if anything is inherited.** Right after the panic hook, before anything opens a descriptor, the service lists its descriptors.
        - **If one is open above stderr** and `FREEDOM_SERVICE_REEXEC` doesn't hold the process's own id, the service:
          - marks every descriptor above stderr close-on-exec: `close_range(3, ~0, CLOSE_RANGE_CLOEXEC)` from Linux 5.11, or an `fcntl(F_SETFD)` loop over `/proc/self/fd` before it;
          - executes itself again through `/proc/self/exe`, with the same arguments, `argv[0]` included, and the same environment, plus the marker set to the process's id. `/proc/self/exe` is the running image even if its file was replaced.

          The kernel then closes them all.
        - **The marker is the process's id, and nothing removes it** (`fc_service::confine::REEXEC_MARKER`):
          - **No loop:** an exec keeps the id, so the re-executed image finds its own id and doesn't re-execute again.
          - **Only an exact match counts:** any other value is no marker. That includes a parent service's id, so a nested service still gets its one re-exec, and anything that isn't a number.
          - **Why it stays:** changing the process's environment is unsafe, since a thread could read it at the same moment, and checking for a single thread first doesn't prove there isn't one. So the marker stays.
          - **A reused id fails closed:** a far descendant that inherits the marker and happens to get the same id doesn't re-execute, and `confine` refuses what it inherited (exit 77).
        - **If a service ever spawns a child,** it drops the marker from the child's environment with `Command::env_remove`, which touches only the child's. None does today: the services start no process (0008), and seccomp refuses exec once they are confined. This is tidiness, not safety: a child has another id, so it would ignore the marker anyway.
        - **On macOS:**
          - a loop over `/dev/fd`, then an exec of the path `proc_pidpath` names: absolute and free of symlinks, which `_NSGetExecutablePath` isn't;
          - **an exec runs a path, not the running image,** so the marker carries the identity of that file too, `<pid>:<dev>:<ino>` from an `fstat` of it just before the exec;
          - the re-executed image compares that identity with its own file's, and a mismatch exits 77;
          - **a binary replaced before the re-exec is caught by main:** it checks `hello`'s `service_version` against the release it pinned, and refuses another.
        - **Why a re-exec:** a close can't prove that no Rust object owns the descriptor it closes. Close-on-exec closes nothing, and the exec replaces the whole image, so no owner of a closed descriptor survives. If the exec fails, close-on-exec is merely set, and every owner is still valid. The calls are `fc-sys`'s, as rule 6 says, and the exec is std's.
     2. **Only the listed setup:**
        - the process is hardened;
        - the arguments are parsed, the network policy included;
        - for the persistent IPFS process and `freedom-radicled`: the lock is taken, and the data directory is created and opened. The service registers the lock's descriptor, and any directory it holds open, with `confine`. The ephemeral IPFS process takes no lock and opens no directory: its read-write grant is empty, and it registers nothing.
        - **Nothing else:** no socket, no name lookup, and no file outside the grants. Logging writes stderr only, NAT64 discovery starts with the runtime after `confine`, and the TLS roots are built in.
     3. **`confine` checks** the threads and the whole descriptor table (below), and only then installs the rules.
   - **Refusal is the backstop.** After the re-exec, or with the marker already holding the process's own id, a descriptor still there is refused at `confine`: exit 77, logged by its kind.
     - Main spawns each service with stdio alone: Node and libuv open their own descriptors close-on-exec, as Rust's `Command` does.
     - So the re-exec should seldom happen. It means the launcher leaked a descriptor into main.
   - **After it,** everything that starts a thread: logging's writer (`log::init`; lines before it are written directly), the async runtimes (built explicitly, never by `#[tokio::main]`), `conn::run`'s reader, writer, stdin and lifecycle threads, and the watchdogs. Then the handshake, and only then any untrusted input.
   - **Why:** before ABI 8, Landlock restricts only the calling thread and the threads it starts later. A thread started earlier stays unconfined, and a compromise could use it. seccomp is installed with `TSYNC`, and Landlock with its `TSYNC` from ABI 8, as backstops. The order doesn't rely on them.
   - **Checked:** `confine` counts the process's threads first (`/proc/self/task` on Linux, `proc_pidinfo` on macOS). More than one is a bug, so the service exits 77 rather than report confinement.
     - **On macOS** Seatbelt confines the whole process, not a thread at a time, so the check is there for uniformity. A system thread started before `confine` would exit 77, and CI would show it.
     - **On Windows** there is no count: the job and the mitigations are process-wide, and the loader starts threads of its own ([Windows](#windows)).
   - **Checked too: only the registered descriptors cross.** Landlock and seccomp check new opens and calls only. Nothing they do closes or revokes a descriptor opened before them: a connected socket, a pipe or FIFO, or a file opened outside the grants stays usable.
     - **The check:** `confine` compares every descriptor in the process's table (`/proc/self/fd` on Linux, `/dev/fd` on macOS) with stdio and the descriptors the service registered, whatever its type. The table's own descriptor, which `confine` opens to read it, is known by its number and skipped, and nothing else is opened while it reads.
     - **Anything else** above stderr, opened by the setup or left after the entry's re-exec, is a bug, and the service exits 77:
       - a socket, pipe or FIFO: a channel the rules wouldn't see, such as an NSS source's cached connection;
       - a regular file or directory: access the grants may not give;
       - an `eventfd` or `epoll` descriptor: no channel of its own, but a sign that a runtime was built early, which the thread count misses for a runtime on the current thread.
     - **stdio may be pipes or a socket pair:** main's connection, inherited at spawn.
     - **A list it can't read proves nothing:** if `confine` can't open or read the thread list or the descriptor table, or finds an entry that isn't a number (an outer Landlock layer may hide `/proc/self/fd`), the service exits 77.
2. **Linux:**
   - No-new-privileges.
   - `RLIMIT_DATA` at the memory cap, soft and hard, read back ([The memory cap](#the-memory-cap)).
   - Landlock at the best ABI available, with every right that ABI knows handled:
     - read and write on the data directory, with no execute and no special files (sockets, FIFOs, devices); `refer` on it for `freedom-radicled`; nothing at all for the ephemeral IPFS process;
     - read only on `/proc/self`, the cgroup files, the random devices, and the files of the service's resolver:
       - **The random devices** (`/dev/random`, `/dev/urandom`): the getrandom crate reads them where glibc has no `getrandom`, before 2.25. It polls `/dev/random` once until the pool is ready, then reads `/dev/urandom`. The release builds run on glibc 2.17 and later.
       - **For glibc's resolver:** its configuration and the C library's directory ([Name resolution](#name-resolution-through-glibc)).
       - **For a service's own resolver:** `resolv.conf` and `/etc/hosts` alone.
       - **A resolver file's grant** names the directory that holds it after its symlinks are followed (`/run/systemd/resolve/` with systemd-resolved), so a replaced file stays readable. A file that sits in `/etc` itself is granted alone. Once replaced, it is unreadable until the next process: NAT64 discovery then reports `unknown` and fails closed, as 0007 says for a failed resolver, and `freedom-ipfsd` keeps the DNS configuration it has, logged once ([Name resolution](#name-resolution-through-glibc));
     - no execute right anywhere.
     - From ABI 4: TCP `connect` to any port in `direct` mode, only the proxy's port in `socks5` mode, on any address, since Landlock's rules name ports only, and none under `none`; no TCP `bind`.
     - From ABI 6: both scopes. From ABI 9: `resolve_unix`, with no rule.
     - **Minimum ABIs:** `freedom-ipfsd` uses ABI 1 and up. `freedom-radicled` needs ABI 2: below it, it applies no Landlock rules and reports `files` as `unavailable`, with the reason.
   - The seccomp denylist above, answering `EPERM` (`ENOSYS` for `clone3`), behind the ABI guard.
3. **macOS:** a Seatbelt profile with the same paths and rules, self-applied through FFI (D3), so all three OSes work the same way. It passes the qualification gate before each release. No memory cap: macOS has no reliable per-process one ([The memory cap](#the-memory-cap)).
4. **Windows:** the job object, with its memory limit ([The memory cap](#the-memory-cap)), and the mitigation policies, self-applied, each detected on its own ([Windows](#windows)). `files` and `ipc` are `unavailable`, and so is `network` in `socks5` and `none` mode: nothing in this step names a port, or denies the network. File confinement follows with a restricted token, once its spike qualifies (D4). **Amended 2026-12-03:** the spike qualified the token ([Amendments](#amendments)). It is built as steps of its own, WSB-3–8: the ACL walk, the relaunch, and each process opting in ([as built](#2026-12-04-as-built-wsb-38)). A process that doesn't opt in (T13), or that falls back, gets this step.
5. **Reporting:** `ipfs.hello` and `rad.hello` gain `confinement`, one status per property:

   ```jsonc
   "confinement": {
     "mechanism": "landlock-4+seccomp",   // or "seatbelt", "job", "none"
     "files": "enforced", "exec": "enforced", "ipc": "partial", "network": "enforced",
     "gaps": ["signals"],                 // what "partial" leaves open
     "reasons": {},                       // per property: why it is "unavailable" or "blocked"
     "resolution": "system",              // `direct` mode. Through glibc (Linux): "system", or "files_only" with its reason. A service's own resolver (Linux, macOS): "resolv_conf", or "fallback" with its reason
     "mitigations": { "dynamic_code": "set" },  // Windows alone: each mitigation, "set" or "missing" (its reason in `reasons`)
     "memory_cap": 2147483648             // bytes, as read back; null on macOS ("unsupported" in `reasons`), or where something outside refused it; left out where the policy has no cap
   }
   ```

   - **The properties:**
     - `files`: outside the grant, no file can be read or written; outside the read-write grant, none can be truncated; and no file, granted or not, can have its mode, owner, xattrs, flags or times changed;
     - `exec`: no program runs, and no process is created;
     - `ipc`: no local IPC reaches another process beyond the authorized channels ([Goals](#goals-and-non-goals)): main's connection on stdio, and on macOS mDNSResponder and `configd`. No other local socket connects, no signal is sent to another process, and no other process's arguments or environment are read. `enforced` means exactly this, and `partial` names what is left open (`gaps`): on macOS, `process_args` ([macOS](#macos));
     - `network`: in `socks5` mode, TCP reaches only the proxy's port (on macOS, at the proxy's loopback host where it is one); under `none`, nothing does: on Linux no socket of any family can be made, on macOS the profile has no network rule.
   - **The statuses:** `enforced`, `partial`, `unavailable` or `blocked` (step 6), or, for `network` in `direct` mode, `none`.
   - **`memory_cap`:** the [memory cap](#the-memory-cap) in bytes, as read back, or null with its reason under `reasons.memory_cap`. A process whose policy has no cap, `freedom-cored` and its subcommands ([0017](0017-core-confinement.md)), leaves the field out, so its report is unchanged.
   - **Derived, not assumed:** each status comes from what was installed: the ABI the kernel reports and the rights handled at it, the `landlock` crate's `RestrictionStatus`, each mitigation read back. A best-effort call that returned success is not evidence: the crate drops unsupported rights silently.

   Main logs it, and shows it in the nodes panel's diagnostics.
6. **Failure,** as D2 decided: a missing mechanism doesn't stop the service. The outcomes are kept apart:

   | Outcome | When | Reported | Then |
   |---|---|---|---|
   | partial | the kernel lacks some rights: Landlock before ABI 4 has no TCP rules, before ABI 6 no signal scope | `partial`, with the gaps | runs |
   | unavailable | the OS lacks the mechanism: Landlock disabled, an ABI below the service's minimum, a mitigation an older Windows doesn't know | `unavailable`, with the reason | runs (D2) |
   | externally blocked | something outside refuses a mechanism that exists: a container's seccomp filter answering `EPERM` to the Landlock calls, or an outer sandbox that used Landlock's 16 layers | `blocked`, with the reason | as unavailable |
   | invalid policy | the mechanism refuses the service's own rules; a second thread before `confine`; a descriptor it didn't register, or a thread list or descriptor table it can't read; an installation stopped halfway | never | exit 77 (`confinement`), which main doesn't restart |

   - **seccomp's first filter:** when the kernel refuses it, a filter that allows everything is tried. If the kernel takes that one, it takes filters, so it refused the service's own: invalid policy. If it refuses that one too, its error decides: `EINVAL` or `ENOSYS` is `unavailable`, anything else `blocked`.

7. **Main's check,** before every spawn of a service: the first one, each restart after a crash, each new process a change of policy starts, and a start that waited for Tor's endpoint. A refusal spawns nothing.
   - **The grant:** this service's own directory: the persistent IPFS data directory, or the Radicle home with its `HOME` directory.
   - **The protected roots:**
     - the lock directory;
     - every catalog profile's component directories as main resolves them, outside its userData directory too: each profile's Radicle home (`<appRoot>/R/<slot>`, or `<parent of appRoot>/R/<checkout>/<slot>` in a development build), and this profile's overrides (`FREEDOM_IDENTITY_DATA`, …);
     - every other profile's whole userData directory, this profile's userData directory, and the app data root, which holds the catalog.
     - **Whatever the profile's source:** this profile's userData directory and its browser storage are protected for a catalog profile, one started with `--profile-dir`, and a test's alike. Only the other profiles and their Radicle homes come from the catalog.
   - **A root that holds this profile:** a directory that holds this profile's userData directory, or the service's own default directory, is never a root itself. Its entries are, recursively along that path, together with the names that may not exist yet: each component's directory and the browser's storage (`Local Storage`, `IndexedDB`, `Session Storage`, `Service Worker`, …). So the default profile, kept in the app data root, has its browser storage, identity and node directories protected, and the `Profiles` directory that holds the profile in use has every other profile in it protected. This profile's own userData directory likewise gives up only the service's own default directory (`ipfs-data`, or the Radicle home).
   - **The rule:** main refuses a grant that is, contains, or lies inside a protected root. The service's own directory is the grant, never a protected root.
   - **Ownership is by layout, comparison by canonical path:** which directory holds this profile, and which is the service's own default directory, are decided on the paths main lays out, before any symlink is followed. Only the comparison with the grant follows symlinks.
     - **What takes precedence:** so a default directory that is a symlink into another owner's data exempts nothing of it. Another owner's root stays protected.
     - **A collision is refused outright:** if the service's own default directory resolves into a protected root, main refuses to spawn it, even when the grant is elsewhere.
   - **Compared as canonical paths,** under 0001's rules: symlinks resolved, and case folded on case-insensitive volumes. So an override such as `FREEDOM_IPFS_DATA` can't widen the grant over the secrets. A path climbs out of another only by a whole `..` component: a name that begins with two dots, such as `..vault`, is an ordinary name.
   - **A symlink that doesn't resolve is refused:** if a component of the grant's path, or of a protected root's, exists but doesn't resolve, main refuses. That covers a symlink to a name that doesn't exist yet, and one that loops. Its target could be created later, inside the grant: `identity` pointing at the grant's absent `future-identity`, which the confined service may make, would then put the vault in the grant.
   - **Names that don't exist yet, on a case-insensitive volume:** the volume folds case by Unicode rules (Σ and ς name one directory there). No string comparison reproduces that, and no `realpath` resolves a name that doesn't exist yet. So main refuses an override path whose missing names aren't all ASCII. Names that exist are resolved, and these are developer overrides (`FREEDOM_*_DATA`), so refusing costs nothing in use.
   - **Only regular files, directories and symlinks in the grants, and no hard link out of them:** before each spawn main walks all of the service's grants, with `lstat` and following no link, and refuses them if they hold anything else.
     - **A hard link out of the grants** has the grants' path but another file's data, and Landlock and Seatbelt authorize an open by its path.
       - **The count:** main counts each file's names inside the grants, by device and inode, across all of the service's grants, each directory once however they overlap. It refuses a file with more names (`st_nlink`) than that count.
       - **Two names both inside pass.** libgit2 installs a loose object with `link`, then removes its temporary name with `unlink`, and `freedom-radicled`'s policy allows that (`refer`). A kill between the two calls leaves both names in the home, and the next spawn must still pass.
     - **A special file** that is already there would otherwise be a channel outside the grant: a FIFO, a socket, a character or block device, or anything else that isn't a regular file, directory or symlink. Its other end could be held by an outside process. Landlock's and Seatbelt's rules refuse making one (`make_fifo`, `make_sock`, `make_char`, `make_block`), not opening one that is there.
     - **Symlinks** aren't followed: the kernel resolves each at its open, against the rules.
     - **Bounded:** the walk reads each directory one entry at a time, holding at most one name, and closes it however it ends. It stops at 100,000 entries or 32 levels, and refuses past either. It refuses an entry it can't read too.
     - **The race model:** the check runs at spawn.
       - The confined service can't make a link to a file outside its grant: Landlock needs rights on the source (`refer` from ABI 2; before it, no link crosses directories) and `make_reg` on the destination, and Seatbelt allows `file-link` only inside the grant.
       - A link made later by another process running as the same user is outside the boundary, since that process could read the data directly.
       - Bind mounts are out of scope.
     - **Radicle:** its grant check, which comes with its browser integration, applies the same rules: no hard link and no special file. It must also show that git's local-clone hard links don't occur inside its home.
   - **Radicle's part comes later:** main checks the IPFS grant first; the Radicle home's check, and `--network` for `freedom-radicled`, come with that service's integration in the browser.

**Later:**
- a seccomp allowlist, once the release builds' syscalls are measured, as a decision of its own;
- **Amended 2026-12-03:** this list named "on Windows, a restricted token with a relaunch, once a spike qualifies DNS, Winsock, NAT64 discovery and the desktop; AppContainer only if that fails (D4)". The spike qualified the token ([Amendments](#amendments)), so it is no longer for later: it follows in WSB-3–8. AppContainer is needed only if the token stops qualifying;
- confining `freedom-cored` to its own directories, in a later design (D7).

## The memory cap

**Decided** (the user, 2026-11-25, as [0007](0007-ipfs-service.md#amendments)'s question 9 and [0008](0008-radicle-service.md#amendments)'s question 10): a safety cap of 2 GiB on each service process's memory, where the operating system enforces one. As built, it is exactly 2^31 bytes, 2,147,483,648 (`fc_service::confine::MEMORY_CAP`), which each service passes as its policy's `memory_cap`. 0007's and 0008's budgets bound what they account for; the cap catches what they can't see, such as heartwood's buffers and the libraries' own allocations, before it exhausts the machine.

- **Which processes:** every one that confines itself: the persistent and the ephemeral IPFS processes, `freedom-radicled`, the one-shot import process ([D5](#the-radicle-import-d5)), and `freedom-colibrid`'s persistent, private and checkpoint processes ([0014](0014-colibri-verifier.md#budgets)), where it is a backstop above their own resident budgets. `freedom-cored` and its subcommands, which confine themselves under [0017](0017-core-confinement.md), set none, and their reports leave `memory_cap` out.
- **When:** in `confine`, before `hello`, with the other rules ([The recommendation](#the-recommendation), steps 2 to 4). A limit is process-wide, so the thread order doesn't touch it.
- **Linux:** `RLIMIT_DATA`, its soft and its hard limit both at 2 GiB (`setrlimit`), read back with `getrlimit`. Lowering both needs no privilege, and an unprivileged process can't raise a hard limit again, so a compromised service can't lift it. An inherited limit already lower is kept: both are set to the inherited soft limit instead, so the hard limit is never above the one in force, and that is what `memory_cap` reports. It is set after no-new-privileges and before Landlock and seccomp, whose filter leaves `setrlimit` and `prlimit64` alone.
  - **What it counts:** the process's private writable memory: the heap, anonymous maps and thread stacks. Linux charges a mapping to it when the mapping is private and writable, whether or not it is file-backed or dirty; it doesn't count read-only or shared maps, such as libgit2's pack windows (0008, read-only, up to 8 GiB mapped), nor address space only reserved, so it is no cap on the process's whole resident memory. `RLIMIT_AS` would count both, and isn't used.
  - **Before Linux 4.7** `RLIMIT_DATA` counts only the heap (`brk`), not `mmap`, so there it misses large allocations; it is set and reported all the same, with no check of the kernel's version.
- **Windows:** the job's memory limit: `JOB_OBJECT_LIMIT_JOB_MEMORY`, with `JobMemoryLimit` at 2 GiB, set with the active-process limit in the job's `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` and read back with it ([Windows](#windows)). It limits the memory the job's processes commit, and the job holds the service alone.
- **macOS:** none. macOS has no reliable per-process memory cap, so none is set, and `hello` says so: `memory_cap` is null, with `unsupported: macOS has no reliable per-process memory cap` under `reasons.memory_cap`, also when an outer sandbox blocks the profile.
- **Amended 2026-12-05:** `freedom-radicled`'s SQLite also has a hard heap limit of its own, 256 MiB for all of the process's SQLite. Its refusal is an out-of-memory error, which ends the process as below. On macOS it is the one bound on SQLite's heap ([SQLite's temp files](#2026-12-05-sqlites-temp-files)).
- **Read back and reported:** `confinement.memory_cap` is the limit in bytes as read back ([Reporting](#the-recommendation), step 5). A limit that was set but reads back otherwise is an invalid policy (exit 77), as is the job's own limit refused ([Windows](#windows)): on Linux both the soft and the hard limit must read back as set, and on Windows the immediate job's `JOB_OBJECT_LIMIT_JOB_MEMORY` and `JobMemoryLimit`, beside its active-process limit. On Linux, a `setrlimit` that something outside refuses is reported null with its reason (`setting RLIMIT_DATA is refused: <error>`), and the service runs (D2). On Windows, a job that something outside refuses (`exec` `blocked`) takes the cap with it: null, with the job's reason.
- **Out of memory is fatal, from any allocation but one of Colibri's** (below). The cap only refuses: past it an allocation fails (`brk` or `mmap` with `ENOMEM` on Linux, a commit on Windows), and nothing ends the process by itself. So every allocation domain fails stop, but for the one Colibri path below:
  - **Rust's allocator** aborts the process on a failed allocation, as it does by default;
  - **a native library's out-of-memory error** ends the process with exit 71 (`out_of_memory`), never answered as a request's error: SQLite's `SQLITE_NOMEM`, libgit2's `GIT_ERROR_NOMEMORY`, or any other library's the service links. The upstream crates that call them (freedom-ipfs's store; heartwood and libradicle) pass such an error up as its own kind, and the service exits when one reaches it. A library that could keep one to itself routes its allocations through a hook that exits the same way instead (SQLite's `SQLITE_CONFIG_MALLOC`, libgit2's `GIT_OPT_SET_ALLOCATOR`);
  - **on Windows,** a commit refused under the job's limit takes the same paths;
  - **Colibri's C core** fails stop by itself: its allocation wrappers exit 1 on a NULL, a crash. The one exception is `c4_verify_create_ctx`'s direct `calloc`, whose NULL fails that call and is answered as the checkpoint's `verify` error. `freedom-colibrid` adds no exit 71 for the C core yet ([0014](0014-colibri-verifier.md#budgets)).

  Main treats either end as a crash, and restarts the service with 0007's and 0008's back-off. In the import process it is the import's `outcome_unknown` once the import has started, as any crash there is ([D5](#the-radicle-import-d5)).
- **Steps:** first, `confine` sets it from the policy's `memory_cap`, through `fc-sys` on Windows, `freedom-ipfsd`, `freedom-radicled` and `freedom-colibrid` pass 2 GiB in each of their policies, `hello` reports it, and `fc-service`'s `Exit::OutOfMemory` is 71. Each service's exit 71 came next, with its library pin, from a hook called first in `main`: `freedom-radicled`'s `libradicle::process_init` (libradicle #41) installs libgit2's and SQLite's hooks, and `freedom-ipfsd`'s `freedom_ipfs_store::fail_stop_on_oom` (freedom-ipfs #91) installs SQLite's. A backstop in each ends the process when an out-of-memory error reaches it anyway (in `freedom-ipfsd`, at the store's open and in `ipfs.stats`), in place of any reply and allocating nothing: `fc-service`'s `fail_stop` writes one fixed line, then calls `_exit(71)` on Unix, or `TerminateProcess` with 71 on Windows, with `ExitProcess` only as its fallback, through `fc-sys`. A service that can't install its hooks exits 77, as an invalid policy does ([0008](0008-radicle-service.md#pools-and-budgets), with the cases the backstop can't count; [0007](0007-ipfs-service.md#errors)).

## The network policy and the lifecycle

- **The conflict:** Landlock and Seatbelt fix their network rules when they are applied, before `hello`. But 0007 sent the policy later, in `ipfs.start`, and changed it by restarting instances inside the process. A rule fixed to Arti's port P can't later allow port Q or `direct` mode. A rule left open for later would break `socks5` mode's promise.
- **The policy comes with the spawn:** main passes it as an argument, `--network direct` or `--network socks5:<ip>:<port>` with an IP literal, to both IPFS processes and to `freedom-radicled`; `freedom-ipfsd` also takes `--network none` ([2026-12-11](#2026-12-11---network-none)).
  - It is trusted configuration, like `--data-dir`. `confine` applies it before `hello`, and `hello` reports it back.
  - `ipfs.start` and `rad.start` no longer carry it. With the proxy setting on, main spawns a service only once `tor-manager` reports Arti's endpoint.
- **A change is a new process:** a switch between `direct` and `socks5`, or a new Arti endpoint, ends each service process and starts a new generation with the new policy:
  - **IPFS:** main retires the generation of the persistent and the ephemeral process, so every request captured for either fails at once, and shuts both down. It spawns the persistent process again once the old one has exited, and the ephemeral one when a private window next needs it. Private instances come back cold, under new IDs.
  - **Radicle:** as 0008 already does ("changing the policy restarts the process").
- **0007 and 0008 change to match** in this PR: their spawn lines, `hello`'s result, `ipfs.start`'s and `rad.start`'s parameters, and 0007's *Changing the policy* and its tests.

## The Radicle home and key custody

- **Confinement can't protect a service's own secrets.** `freedom-radicled` holds the Radicle key in memory while the node runs (0008, *Keys*), in every custody mode. What confinement adds:
  - it keeps the vault and the Bee keys from `freedom-radicled`;
  - it keeps `freedom-ipfsd` from the Radicle home. The Radicle key itself has no file at rest (below), and 0001's `PR_SET_DUMPABLE=0` already keeps a same-user process from reading `freedom-radicled`'s memory.
- **The custody is 0008's, decided** (the user, 2026-10-22; 0008's open questions 2 and 3): the sealed host key. No key file is at rest, and the core releases the key sealed to the service at each start (`rad.identity`), but the service still holds it.
- **So this design neither changes nor depends on the custody decision.** Confinement narrows what a `freedom-radicled` compromise adds beyond the Radicle identity.
- **Unconfined processes:** the Bee keystore password beside the keystore (0001, K-3) stays readable by every unconfined same-user process. Confinement only removes the two services from that set.

## The Radicle import (D5)

`rad.import_repo` reads a working copy at a path the user picks at runtime (0008, *Writes*). Landlock and Seatbelt rules are fixed once applied, and can only be narrowed. A working copy's git data may also lie outside the path the user picked.

**Decided (the user, 2026-10-23): the one-shot import process** (option 1). The others are kept below as the decision's rationale.

1. **A one-shot import process** (decided):
   - Main stops the service and runs `freedom-radicled import --home … --lock-dir … --source <path> [--protected <dir>]… [--parent-pid <pid>]`. The process takes the home gate, confines itself, and answers four of 0008's methods, in order: `rad.hello`, `rad.identity`, `rad.reconcile`, then `rad.import_repo`, whose `path` must be the `--source`, exactly. It exits after the import's answer, whatever it is. Then main starts the service again.
     - **`--protected`** is one of main's protected roots ([step 7](#the-recommendation)), as main resolves them, once for each: the process checks the roots before confinement, and only main knows the catalog's profiles and overrides. The process adds its own three: the lock directory, the home and its own `HOME`. (Implementation, freedom-core item 15.)
     - `rad.hello`'s `network` is `{ "mode": "offline" }`: the process takes no `--network`.
   - **The repository's roots** are found before confinement, from the source's own files, without libgit2:
     - the source;
     - its git directory: `.git`, or the directory a `gitdir:` file names;
     - for a linked worktree, the common directory its `commondir` names;
     - each objects directory that `objects/info/alternates` lists, recursively, to libgit2's depth: from the common directory's `objects`, libgit2 1.9 reads the alternates of an objects directory at depth 5 or less (`GIT_ALTERNATES_MAX_DEPTH`), a line starting with `.` relative to the directory listing it. A listed directory that doesn't exist is skipped, as libgit2 skips it.

     Each is canonical, and a root inside another is dropped.
   - **Each root is held open,** so that the decision is bound to the directory, not its name (implementation, freedom-core item 15, after Codex's review): its canonical path opened as a directory, never following a symlink at its last component (on Linux, at any: one component at a time, `O_PATH | O_NOFOLLOW`), with its identity: device and inode on Unix; on Windows the volume's serial number and the file ID (`FileIdInfo`, or the file index where the file system lacks it).
     - **On Linux,** Landlock's rules for the roots are made from those handles, never by opening the paths again: a root renamed after its check stays the one granted, and another directory put at its name isn't.
     - **Once confined,** just before libradicle opens the working copy, the process finds the roots again from `--source` and compares each one's canonical path and identity with those checked and granted. Any difference is `unsupported_layout`, with nothing changed, and libradicle opens the verified canonical source, never `path` as given. On macOS, whose Seatbelt rules are by path, this check is what binds the import to the directories checked; on Windows, which has no file confinement yet, it is the only binding. On macOS a path named through a symlink outside the roots and the profile's root links (`/etc`, `/tmp`, `/var`) doesn't resolve once confined, since the profile grants metadata only on the grants' ancestors: such a source is refused (`unsupported_layout`), as libgit2's own open of it already failed there.
     - What remains is the moment between that check and libgit2's own opens: 0008's limit `import-recheck`.
   - **The files the roots are found from** (a `.git` file, `commondir`, an alternates file) are read before confinement and before any watchdog, so none may block: each must be a regular file as `symlink_metadata` shows it (a final symlink isn't followed), is opened with `O_NOFOLLOW` and `O_NONBLOCK` (on Windows, a reparse point is opened itself), must still be a regular file as the handle shows it, and is read to 64 KiB at most. A FIFO, a symlink or any other entry there is `unsupported_layout`. A `.git` may still be a symlink to a directory, as libgit2 follows it.
   - **Every root passes main's check** ([step 7](#the-recommendation)): none is, contains, or lies inside a protected root. So a repository at the user's home is refused, since it contains Freedom's data.
   - **The grant:** read only on exactly those roots, read and write on the home, and no network: no TCP rule (ABI 4), and seccomp refuses every socket family.
   - **The memory cap:** the service's, set in the same step, with the same fail-stop ([The memory cap](#the-memory-cap)).
   - **Unsupported layouts are refused** with `unsupported_layout`, before anything changes: a root that fails the check, or more roots or depth than the bound. Anything libgit2 then reads outside the roots, such as a configuration `include`, fails the source's open, which comes before the import starts.
     - **The bounds:** at most 16 roots; a `.git` file, `commondir` or alternates file of at most 64 KiB; alternates listed by an objects directory past depth 5 (which libgit2 would silently ignore) are refused, as is an alternate relative without a leading `.`, which libgit2 reads from the process's working directory. A path that isn't valid Unicode is refused too: main names it in JSON, and libgit2's local transport takes a string.
     - **The refusal is an answer:** a layout that can't be granted confines the process with no root, and `rad.import_repo` answers `unsupported_layout`, after its params, `needs_vault` and the path check.
   - **A clean home first:** a stopped node doesn't prove the home clean. 0008 lets a stop reach its 5 s exit with a write or a fetch unfinished, which leaves the dirty marker, ref lock files or an unsigned namespace. So the process runs 0008's reconciliation before it admits the import:
     - `rad.import_repo` is admitted only after `rad.reconcile` has succeeded in the same process. Before that it gets `stopped`, and nothing changes.
     - A reconciliation that ends in `deadline` or `recovery_failed` ends the process with nothing imported, as it ends a service's start. Main shows 0008's "Radicle is still repairing its data" with Retry, or the error.
     - Quarantines are recorded and reported as at a start.
     - **Why repair rather than refuse a dirty home:** the procedure is this binary's own, and resumable. A refusal would make main start the service to repair, stop it, and try again, and that stop can be unclean too.
   - **The bounds:** `rad.reconcile` keeps 0008's 300 s, with main's watchdog at 315 s. `rad.import_repo` then has its own 300 s from admission, under the process's watchdog (exit 70), with main's at 315 s. So the node is down for at most about ten minutes. Without the marker, reconciliation only removes temporary clones and ref lock files.
   - **0008's contracts hold:**
     - **Key custody:** the import, and any re-signing during reconciliation, use the node key the core releases sealed, through `rad.identity`, as at a start (0008, *Keys*). So, on a profile with a vault, an import waits for an unlock as a start does. A profile without one has no import: main refuses it with `needs_vault`, and the process never makes a throwaway key.
     - **The dirty marker:** as in a service's run. Reconciliation writes it before changing anything, and it stays while the process runs. It is removed at the exit only when no write is uncertain: after a proven import, a refusal before the mutation (main's cancel before it included), or the connection's end with no import started, each once reconciliation is done. Any other end leaves it, and the service's next start reconciles again.
     - **Outcomes:** a failure before the mutation starts is definitive (`invalid_argument`, `unsupported_layout`). After it, only a success is proven. An error, a crash, a kill or the deadline is `outcome_unknown`.
     - **Upstream:** libradicle's import runs on storage, without a running node (`libradicle::import::Import`, solardev-xyz/libradicle#33). It builds the repository in a temporary clone, as a clone does, and moves it into place last. So a kill or the deadline before the move leaves only the temporary clone (`<rid>.tmp`), which reconciliation removes at the service's next start; after it, the whole repository, signed and seeded. Storage holds a complete repository or none, and main sees `outcome_unknown` either way. The node announces the repository with its inventory at its next start.
   - **What 0008 gains** (made in this PR, to its *Writes*, methods and bounds):
     - the `import` subcommand, with its four methods and the admission rule above;
     - `rad.import_repo` leaves the service's write queue, and with it the need to hold the node exclusively;
     - main's `importRepo` stops the service, runs the import process, and starts the service again. It still refuses private partitions.
   - **Cost:** the node is down for the import, and for any repair before it. Imports are rare and user-started.
2. **A read-only grant on the user's home,** or on a root the user configures:
   - **For:** simple.
   - **Against:** a `freedom-radicled` compromise can then read the user's files, Freedom's own included. Landlock can't express "the home except these directories".
3. **Main stages the working copy** into a directory inside the home, for example as a git bundle, and the service imports from there.
   - **Cost:** a copy, and git work in main.
4. **Main passes an open directory handle:**
   - On Unix, that needs a socket rather than 0001's pipes; on Windows, a duplicated handle.
   - It changes the protocol.

## Tests

Through the binary, in CI's job for each OS:
- **Files:**
  - two canary files, one in a sibling of the data directory and one in the user's home: reading and writing either fails once the service is confined;
  - on the same canaries: `truncate`, `chmod`, `chown`, `setxattr` and `utimensat` with a path all fail, and the size, mode, xattrs and times are unchanged. `stat` succeeds: the accepted residual;
  - **a read-only grant:** a file in the import's source, opened read-only. `fchmod`, `fsetxattr` and `futimens` on its descriptor fail, and the parent sees its mode, xattrs and times unchanged. On macOS, the same through the profile;
  - **the `ioctl` allowlist:** on that descriptor, `FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR`, `FS_IOC_ENABLE_VERITY`, `FS_IOC_SET_ENCRYPTION_POLICY` (on an empty directory in the source), ext4's `SETVERSION` and an unknown command answer `ENOTTY`, and the file is unchanged. Where CI's filesystem lacks verity or encryption, the generated filter is evaluated on those commands instead, as for the ABI guard. The qualification workload's recorded `ioctl`s are exactly the allowlist;
  - **per ABI,** with each ABI's rights on CI's kernel: on ABIs 1 and 2, seccomp's `truncate` rule holds; on ABI 1, `freedom-radicled` reports `files` as `unavailable`, and `freedom-ipfsd` passes its contract suite;
  - **qualification under the metadata rule:** SQLite creates and checkpoints its journal and WAL, and libgit2 creates a repository, writes loose objects and packs, and writes an existing object again, all without error;
  - a resolver file replaced by a rename while the service runs: still readable through its directory's grant; in `/etc`, discovery reports `unknown`;
  - the service still passes its contract suite confined.
- **Descriptors,** each case stating where its descriptor comes from:
  - **inherited from the parent:** an extra pipe, and an extra socket, each give exactly one re-exec, then a clean start, with the marker holding the process's own id. This holds through `close_range` and through the `fcntl` fallback. An inherited marker holding another id, or no number, counts as none and gives the same one re-exec;
  - **the re-exec keeps every argument:** `argv[0]` and each argument, an empty one and bytes that aren't UTF-8 among them, compare byte for byte before and after it, through both ways of marking;
  - **the marker already holding the process's own id, with a descriptor still there:** no re-exec, and exit 77;
  - **a re-exec that fails:** a descriptor the process owns still works after close-on-exec is set, and the inherited one is refused (exit 77);
  - **opened by the process's own startup, after its entry and before `confine`:** a UNIX socket connected to a listener, as an NSS client's cached connection would be, a pipe, a file opened outside the grants, an `eventfd` and an `epoll` descriptor. Each makes `confine` refuse (exit 77);
  - **hidden:** with a socket connected, an outer Landlock layer that hides `/proc/self/fd`, or `/proc/self/task`, makes `confine` refuse, and no report comes back;
  - **allowed:** stdio as pipes, and as a socket pair, with a registered lock and directory, passes. So does the ephemeral IPFS process, which registers nothing;
  - **in each service,** the descriptors open at `confine` are exactly stdio and the lock, and the ephemeral process's are stdio alone.
- **Threads:** a test hook reads a canary from every kind of thread the real binary has: the main thread, the log writer, the reader, writer, stdin and lifecycle threads, a runtime worker and a blocking-pool thread. Each fails. A hook that starts a thread before `confine` makes the service exit 77.
- **Processes:**
  - a test hook's attempt to run `/bin/sh` (`cmd.exe` on Windows) fails;
  - on Linux, `ptrace` and `process_vm_readv` of another process fail.
- **seccomp:**
  - **live:** each denied call that std or rustix offers safely (exec and process creation, the mode, owner, xattr and time calls, `ioctl`, the socket families) fails as the filter answers. Rule 6 allows no raw-syscall facility outside `fc-sys`, and a generic one would be unsound, so calls without a safe API aren't made live;
  - **the whole denylist:** the generated BPF, the exact programs installed, evaluated in a unit test on synthetic records for every denied call, and for native, compat (i386, AArch32) and x32 calls, whatever CI's kernel enables. The calls it must deny are a list in the test, by name and number from the kernel's tables for each architecture, independent of the code that builds the filter, so dropping a rule fails it;
  - **the ABI guard, live:** on x86-64, `getpid` with `__X32_SYSCALL_BIT`, and through the i386 ABI (`int 0x80`), is killed, where the kernel has those ABIs. These two calls are `fc-sys`'s only test helpers through other ABIs, behind its `test-abis` feature.
- **Local IPC,** by `ipc`'s definition: a listener on a pathname socket and one on an abstract socket, outside every grant: connecting to either fails (seccomp; and from ABI 9, Landlock). Main's connection on stdio, as a socket pair, still works, and so does tokio's socket pair inside the process. On macOS, the qualification gate shows mDNSResponder and `configd` answering, and a listener outside them refused.
- **Network:**
  - in `socks5` mode, a TCP connection to any port but the proxy's is refused by the kernel, on Linux from ABI 4 and on macOS;
  - under `none`, `freedom-ipfsd`'s report says `network` `enforced` on Linux and macOS and `unavailable` on Windows, and an offline instance whose store remembers providers reaches none of them, nor a SOCKS proxy listening beside them, on every OS ([0007](0007-ipfs-service.md#modes), `tests/network_none.rs`);
  - **a LAN proxy:** `--network socks5:<a private address>:<port>`, with a SOCKS proxy listening there: the service reaches it, and on macOS its profile has the port-only rule;
  - **name resolution, on Linux:**
    - **Through glibc** (`freedom-radicled`):
      - a first lookup after confinement, with no lookup before it, resolves a name in `/etc/hosts` and one through DNS;
      - with `resolve` before `dns` in a fixture `nsswitch.conf`, the lookup falls back to `dns`;
      - with no `dns` source, `confinement` reports `files_only`.
    - **A service's own resolver** (`freedom-ipfsd`):
      - `resolv.conf` and `/etc/hosts` are readable confined, `nsswitch.conf` isn't, and `resolution` is `resolv_conf`;
      - **`tests/dns.rs`:** a fixture DNS server named in a fixture resolv.conf answers both the delegated router's name, through the gate's HTTP resolver, and a WebSocket provider's `/dns4` name, through libp2p's DNS layer. Its search domain is never appended.
      - A malformed resolv.conf and a missing one each report `fallback` with the reason, and the fixture is never asked;
      - **following the system's** (freedom-core #616): the fixture resolv.conf, replaced by a rename in the data directory, is read again and taken, and the stats' generation goes to 1; removed, it is kept, logged once as `unreadable`, with no address (`tests/dns.rs`). On every OS, Windows included, a fixture list of servers (`FREEDOM_IPFSD_TEST_DNS_SERVERS`) replaced under a running instance moves the next lookup to the new server, a lookup that times out on a silent server reads the list again at once, and so does one the delegated routing request drops at 10 s, with the resolver's default timeouts (`tests/dns_refresh.rs`). A unit test reads the system's own configuration twice (on Windows, the adapters'), and freedom-ipfs's own tests hold the reads' rules;
      - loads resolve under every `nsswitch.conf`.
    - **The random devices:** readable confined;
  - **policy changes:** `direct` → `socks5` → `direct`, and Arti's port P → Q. Each runs in a new generation with the new `--network`; the old generation's process has exited; and a private instance, recreated after each change, gets the new rules;
  - **NAT64 discovery:** a fake resolver on a loopback address, listed in a fixture resolver file, sees one AAAA query for `ipv4only.arpa` per refresh. From `freedom-ipfsd` it sees no other DNS. `freedom-radicled`'s ordinary lookups use the system resolver in `direct` mode (0008), so for it the check is that discovery sends nothing else.
  - **NAT64's named zones,** confined with `freedom-ipfsd`'s `direct` policy: `fe80::1%lo` is looked up through `SIOCGIFINDEX`, a numeric zone needs no lookup, and an unknown name stays unaskable. Without the `ioctl` rule, the control, the named zone is unaskable, and so it is under the `socks5` policy, which has no rule;
- **The memory cap:**
  - each process, both IPFS processes, `freedom-radicled`, the import process and `freedom-colibrid`'s persistent, private and checkpoint processes, reports `memory_cap` as 2 GiB, read back, on Linux and Windows, and null with `unsupported` on macOS;
  - on Linux, a test hook's `setrlimit` that raises the hard limit fails, while the same limit set again succeeds (the call isn't filtered), and an inherited lower limit, as both limits or as the soft alone, is kept as both and reported; a forced refusal of `setrlimit` reports null with its reason. On Windows, the job reads back `JOB_OBJECT_LIMIT_JOB_MEMORY` with its value beside the active-process limit, and a forced refusal of the job reports null with the job's reason;
  - **fail-stop,** with the cap lowered by a test hook to a few MiB above the process's baseline, on Linux and Windows: a Rust allocation past it aborts the process; in `freedom-ipfsd` an SQLite allocation past it (a memory store a test hook fills, its page cap lifted), and in `freedom-radicled` a libgit2 one (a large object inflated), each end it with exit 71, and no request is answered with an out-of-memory error. Main restarts it as after a crash;
  - on Linux, a file mapped read-only larger than the cap (a pack through libgit2) doesn't trip it. `fc-service`'s test maps a sparse file 1 GiB past the cap, through `fc-sys`'s test-only map (its `test-map` feature), while an allocation of the same size fails; `freedom-radicled`'s pack came with its fail-stop (`tests/memory.rs`): its import process reads a working copy's pack that a sparse hole makes three times the lowered cap.
- **Reporting:**
  - `hello` reports the mechanism and each property's status;
  - where CI's kernel offers Landlock, the test requires the ABI it offers, so a silent downgrade fails CI.
- **D2:**
  - a forced unavailable mechanism gives `unavailable` with its reason, and a working service;
  - a forced `EPERM` from the setup calls gives `blocked`;
  - a forced invalid rule gives exit 77, and main doesn't restart the service;
  - an invalid first seccomp program, on a kernel that takes filters, gives exit 77, never `blocked`.
- **Main:**
  - the default directories pass: `<userData>/ipfs-data/freedom-ipfs`, and the Radicle homes `<appRoot>/R/<slot>` and `<userData>/radicle-data`, for a named profile and for the default one;
  - a grant equal to, inside, or containing the identity directory, the lock directory or another component's directory is refused, through overrides (`FREEDOM_IPFS_DATA`, `FREEDOM_RADICLE_DATA`), a symlink alias and, on macOS and Windows, a case alias;
  - so is one inside another profile's Radicle home, packaged (`<appRoot>/R/<slot>`) and in a development build (`<parent of appRoot>/R/<checkout>/<slot>`), or inside the default profile's browser storage (`<appRoot>/Local Storage`), present or not yet created, and through their aliases;
  - this profile's default IPFS directory as a symlink into another profile's directory, or into the default profile's storage, exempts nothing there. A service whose default directory resolves into a protected root is refused, even when its grant is elsewhere;
  - a grant that holds, or lies inside, a directory whose name begins with two dots (`..vault`) is refused;
  - a `--profile-dir` profile's and a test profile's browser storage are refused, and their IPFS directories pass;
  - a grant holding a hard link to the vault is refused, as is one holding an entry that can't be read, or more entries or levels than the walk's bounds. A grant as the service leaves it passes;
  - two names both inside the grants pass, across two grants of one service too, including what libgit2 leaves when it is killed between its `link` and its `unlink`. A file with a name outside them is refused, however many names it has inside, and a grant inside another is walked once;
  - on a case-insensitive volume, an identity override under `Σ` and a grant under `ς`, neither existing yet, are refused. The ASCII control, `S` and `s`, is refused as the identity directory it aliases;
  - a confined service can't make a hard link to a file outside its grant;
  - a FIFO or a socket already in the grant is refused, as is a protected root that is a symlink to a name inside the grant that doesn't exist yet, or a symlink that loops;
  - the check runs before every spawn: a crash's restart, a new policy's process and a start that waited for Tor each run it once, and a refusal there spawns nothing;
  - the walk with a bound of 1 reads one name, and closes the directory.
- **D5,** the import process:
  - a working copy outside the home; a linked worktree; a separate git directory; alternates; a symlink out of the source;
  - a source that contains a protected root: refused;
  - the source swapped for another directory at its path, or redirected (itself, its `.git` file, `commondir`, alternates) into the process's own `HOME` or the Radicle home, at the confinement point or once the import is admitted: refused, nothing imported;
  - a FIFO, or a symlink to one, at a `.git` file, `commondir` or an alternates file: refused at once, never waited on;
  - the helper opens no socket, and a canary listener sees nothing;
  - a kill and a timeout during the import, then a restart: the marker stays, the service reconciles, and the reply is `outcome_unknown`; a kill after the move leaves the whole repository, which the restart finds valid, and a second import refuses;
  - **an unclean stop before admission:** a write and a fetch unfinished at the stop's 5 s exit, leaving the marker and a ref lock file. The import process repairs them before it admits the import. A `rad.import_repo` sent before `rad.reconcile` has replied gets `stopped` and changes nothing. A reconciliation that reaches its deadline imports nothing.
- **Windows:**
  - the job is assigned inside a job made as libuv makes one (breakaway allowed, silently too), and with no outer job;
  - `cmd.exe` is refused once confined, also with `CREATE_BREAKAWAY_FROM_JOB` and from a thread started before `confine`, and the control, unconfined in libuv's job, runs it;
  - each mitigation reads back as set;
  - a forced refusal of the job gives `blocked`, and of each mitigation `missing`, each with its reason, and the service runs.
  - **the restricted token's qualification (D4's spike):** `fc-service`'s `tests/token_compat.rs` starts a probe under each candidate token (Chromium's controls `USER_RESTRICTED_SAME_ACCESS` and `USER_LOCKDOWN`, then G with Users, Everyone, RESTRICTED and the logon SID, at Medium and Low, under both relaunch mechanisms), from a stand-in for a standard user's main, on a desktop of its own. It records which of the services' needs still work (start-up, its own files, SQLite, pipes, the passed lock, loopback and outbound network, DNS both ways, NAT64 discovery's adapter and registry reads) and that the user's other files and processes stay out of reach, as a table in the job summary on every Windows run. It fails only for an incomplete run, a control that misbehaves, or a candidate that reaches the user's canary or profile; what a token breaks is the result, recorded here once read (WSB-2).
    - **Amended 2026-12-03:** the result is recorded in [Amendments](#amendments), from run 47118469128. `token_compat` stays on main and re-records the matrix and its verdict on every Windows run (`test (windows-latest)`), and a release's confinement results carry its verdict line (RELEASING.md 5a). WSB-4 turns the chosen configuration's required checks into assertions, and the relaunch's own tests come with WSB-4–8.
- **Before shipping, on the release runtime** (each release's checklist): the release binaries, confined, on glibc 2.17 (the oldest the release builds run on, below `getrandom`'s 2.25: a load completes), 2.25 (the oldest the browser runs on), another from before 2.34 and a current one, each with a first lookup after confinement and none before it; with and without `resolve` and `mdns4_minimal` in `nsswitch.conf`; `socks5` mode through a LAN proxy, on Linux and macOS; and the packaged app started each way users start it (the desktop entry, a terminal, each Linux package format, macOS's Finder and Dock), checking from the services' logs that their entry re-exec seldom happens. A descriptor the app itself inherited without close-on-exec passes through to the services on Linux, and each start then re-executes once.
- **Before shipping, measured:**
  - cold start to `hello`;
  - IPFS over direct TCP and QUIC, `socks5` reconnects to Arti, and SQLite;
  - Radicle's fetch, import and COB writes;

  all under the release policies, with the denial and fallback cases on the oldest supported kernels and both architectures. One recent kernel doesn't exercise the missing-right cases.

## Decisions

Each is decided (the user, 2026-10-23), as recommended. The options weighed stay with each, as the decision's rationale.

- **D1. Adopt confinement** for the service processes, as above, or keep 0007's and 0008's non-goal for now.
  - **Decided: adopt.** 0007's and 0008's non-goal now points here.
- **D2. When the OS lacks a mechanism, or something outside blocks it:**
  - run without it and report it, per property;
  - or refuse to start unless `files` and `exec` are `enforced`.

  Either way, partial confinement runs and is reported, and an invalid policy exits 77. `freedom-radicled` below ABI 2 counts as `files` unavailable.
  - **Decided: run, and report it, per property.** A service runs on a kernel without Landlock, or behind a container's seccomp filter, and `hello` says what it lacks. Only an invalid policy exits 77.
- **D3. macOS:**
  - a self-applied Seatbelt profile through FFI;
  - `sandbox-exec` run by main;
  - or nothing until App Sandbox can work.
  - **Decided: a self-applied Seatbelt profile, through FFI** in `fc-sys`. Main's spawn doesn't change, and the service knows its own confinement.
- **D4. Windows:**
  - the job object and mitigation policies now; then a restricted token with a relaunch, once a spike qualifies DNS, Winsock, NAT64 discovery and the desktop; AppContainer only if that fails;
  - or a restricted token now, with the relaunch, ACLs on the data directories and a desktop;
  - or AppContainer now, with a launcher, ACLs on the data directories and a loopback exemption for Arti.
  - **Decided: the job object and mitigation policies now, then the restricted token after its spike, and AppContainer only if that fails.**
  - **Qualified 2026-12-03** ([Amendments](#amendments)): the restricted token, with mechanism B; S0-L for colibrid and `serve`, S1-L for ipfsd and radicled. AppContainer isn't needed while the token qualifies.
- **D5. The Radicle import:** a one-shot import process that reconciles the home first and reads only the checked repository roots, a read-only home grant, staging by main, or handle passing.
  - **Decided: the one-shot import process** ([The Radicle import](#the-radicle-import-d5)). 0008 changes to match in this PR.
- **D6. Code:**
  - the `landlock` crate (MIT or Apache-2.0) and `seccompiler` (Apache-2.0 or BSD-3-Clause), which keep their `unsafe` inside them, pinned to exact versions (today `landlock` 0.4.7 and `seccompiler` 0.5.0). Each mechanism maps to one status: Landlock's from its `RestrictionStatus` and the kernel's ABI; seccomp's from installing both filters; each Windows mitigation from its read-back;
  - or hand-written FFI.

  The macOS and Windows calls need FFI either way. AGENTS.md rule 6 puts every `unsafe` of this workspace in `fc-sys`, each a single reviewed call with a `SAFETY` comment behind a safe function, as `fc-service`'s Windows calls already are (#116). `fc-service` keeps `forbid(unsafe_code)`, and calls them through `fc-sys`'s safe functions. So do Landlock's version query and the entry's close-on-exec marks (step 1). None of them closes a descriptor, so none can invalidate an owner, and the exec that drops the marked descriptors is std's. Nothing changes the process's environment: the marker is the process's id, and stays. A range close isn't among them: a safe function can't prove that no Rust object owns what it closes.
  - **Decided: the `landlock` and `seccompiler` crates, pinned to exact versions,** with `cargo deny` checking them.
- **D7. `freedom-cored`:** confine it too, in a later design, or not.
  - **Decided: confine it too, in a later design.**

- **The memory cap,** decided by the user on 2026-11-25 as 0007's question 9 and 0008's question 10, which their amendments record: 2 GiB where the operating system enforces one, set here ([The memory cap](#the-memory-cap)). Its fail-stop, every out-of-memory ending the process, is the coordinator's call (from Codex's review of #503), which the user may veto.

Radicle key custody, with the AGENTS.md rules around it, is 0008's, decided there (open questions 2 and 3, #98).

## Amendments

### 2026-12-21, a name made while the walk runs

**Why:** freedom-core's `main` failed on Windows at a9d92f3. A test wrote a file into the Freedom root just after starting `serve`, and the core couldn't open it. T10's order, children before their directory, leaves a gap: a name made in a directory after the walk listed it but before the walk marked it inherits nothing for G. The walk named the gap without covering it, and at later starts it skipped the marked directory whole, so the name stayed unopenable.

**Built:** `fc-service`'s walk (`confine::acl`):
- **A directory is pre-marked before it is listed:** G's entry and the Low label, each inherit-only and marked inherited (`OICIIOID`), merged as the mark is. They're marked inherited as T10 marks every entry the walk writes: a DACL written with no entry so marked and without `AI` isn't kept as written, since Windows then marks the entries that match the parent's inheritable ones inherited and moves them after the rest, so a directory's own explicit entries wouldn't stay explicit (seen on windows-latest). Whatever is made in it from then on inherits both in their final forms (`OICIID` on a directory, `ID` on a file), while the directory itself stays unmarked. Its mark comes only once everything below it is done, and drops the pre-mark's entry. A walk cut off anywhere, by its budget, a bound, a refusal or the process's end, leaves the directory unmarked, so the next walk lists it again. The resumability rule holds without exception: a mark means everything below it was done.
- **A second listing finds what was moved in:** just before its mark, a directory is listed again, comparing each name and the file ID its first listing gave it. A name moved in from outside keeps its own descriptor, which the pre-mark doesn't reach. A new or replaced name is taken as pass 1 takes it; the rest aren't opened. No timestamp is trusted. The first listing notes a name only once it has taken it, so one gone at its open and back by the second listing is taken then. A file with several names that only this second listing meets, after pass 2, is left to the process that made it, as the race model leaves a link, in a directory listed before pass 2; a directory first listed after pass 2 that holds one, at any depth (moved in, its links perhaps older than the walk), stays unmarked, and the walk unfinished, for the next walk to count them.
- **A grant's directory marked by an earlier walk has its tree verified** at each walk, after pass 1 of the other grants and before pass 2: every name at every level is opened only to read its descriptor, and each directory so found marked is opened pinned, as pass 1 opens one, and read in turn; it stays held while its tree is read, and until the walk ends where that tree gave work for pass 2 or 3, so it can't leave the grant while anything below it is changed. One lacking G's entry or the label is taken as pass 1 takes it: a directory is pre-marked and walked whole, its files with several names counted and its pending directories marked in pass 3, under the walk's own bounds, so a large subtree found so can take the rest of a start, and the next start resumes it as any. Every file with several names is counted so too, one that already has this grant's entry included, so pass 2 sees each of its names inside the grants. The rest are read and not counted. This is what reaches a name moved in after the walk's last look at its directory: one moved into a directory between its second listing and its mark, or after the walk, at any level, and one moved into a directory made under a pre-mark while the walk ran, which inherits G's entry and the label in their final forms without any walk having listed it. A directory's entries prove what was done below it when it was marked, never that nothing was moved in since. A healthy directory another program holds so the walk can't pin it is left for a later start; one needing work that is held is refused, as in pass 1. The verification has bounds of its own, and reaching them ends it, not the walk: at most 100,000 names checked, counted apart from the walk's; ten times as many names listed, those it passes over included; and half the time from its start to the walk's deadline, but no more than a second, which every start with a large grant pays. They are shared among the marked grants, each grant a turn with an equal share of what is left, what each later grant needs kept back, and at least one name checked and one listed; so a start checks at most the larger of 100,000 and the marked grants' number, and lists at most the larger of ten times as many and two per marked grant, and one more: a turn's place met on the last name its share lists is checked all the same, and the next name seen. A share is checked before its name is counted, so a share of one takes one name. Each turn starts where the grant's last one stopped, kept between starts in a small alternate data stream on the first grant's directory, the relaunch's being the service's own data directory (`<dir>:freedom-acl-walk`: one line per grant, keyed by the grant's G and a digest of its path, so grants sharing a G keep places of their own, and the names to that place), a stream so that the directory's listing, which a service reads as its store, holds nothing more, written only while a place is kept and removed once none is. The stream is opened through the handle the walk accepted that directory by, no reparse point followed, and only when that grant passed; its read is bounded by what the grants given can hold (each record a key and at most one name per level, each name no longer than a component, the bound's arithmetic saturating), and only whole records (each ends with its newline) of those grants are followed; anything else is no cursor. A write that fails removes the stream, as best it can: a stream that can be neither written nor removed keeps its older place, and one that can't be written restarts each verification at its start. It needs no protection: a confined service that changes it only moves where its own grants' verification starts. A listing can't start at a name, so a turn passes over the names before its place, and walks back through the directories to it; that way back costs no share of the names checked or listed anew, only the turn's time and the walk's ceiling of names listed; the directories on it are opened and their descriptors read again (an object can change), but not counted. A turn that stopped before listing a directory whose own name it checked resumes inside it, from its first name, so a turn of a single check moves on. Where that name is gone, the directory is read from its start. So every name is checked within a bounded number of starts **where its turn can reach it**: a place behind more names than its turn's share of the ceiling (on a start whose ceiling is two per marked grant, the first turn's share is two names: the one before the place and the place), or more than the turn's time can list (a huge directory, or several large grants sharing the time), isn't reached; the walk reports it (`unreached`) and keeps the place, and what lies past it isn't verified while that lasts. A start doesn't promise every grant a checked name. **Ready is not finished:** the relaunch serves a start whose every grant's directory is marked, with nothing refused and no bound reached (`ready`); `finished` says more, that the start's verification left nothing it knew of: no turn left partway or not taken (`turns_left`, a turn that verified nothing at all included), no place out of reach, no held directory left (`held_skipped`), no file with several names left unconfirmed (`linked_unconfirmed`, below: a name of it unread may be inside the grants and unmarked). The report carries both. Such a name stays unopenable for the service until a verification reaches it. A marked directory whose names would be past the levels bound stops the walk unfinished, as pass 1 does. A file named in two grants far apart is counted inside the grants only when both names are checked in one start; counts don't carry across starts, so even two names split by a turn's boundary that falls at the same place each start can stay uncounted. Such a file is skipped and counted apart from outside links: `linked_unconfirmed` where some grant's tree wasn't read whole that start (a turn resumed partway or stopped early, a held directory left, a marked directory pass 1 skipped whole, a refusal), `linked_outside` only where every tree was, so a name not counted is outside the grants. A marked directory at the levels bound whose listing fails is refused. A name whose object changed between its listing and its open (the listing saw A, the open B, the second listing A again) can be taken for unchanged by the sweep; a later verification repairs it when it reaches it, with no promise that is the next start.
- **A write that doesn't read back** with G's entry and the label is written back as it was read before it, and refused, so nothing is taken for done that wasn't seen done. A write back that fails is refused too: the walk is unfinished, nothing above the entry is marked, and the next walk reads it again.
- **One budget:** every name the walk takes, a second listing's new names and those the verification takes included, counts against the walk's entries and is checked against its levels; the entries bound is of names taken that needed work, so a name the second listing reads again isn't counted again, nor one found done already (an earlier walk's, gone, or a reparse point), so a walk resuming a wide directory goes past what the last one did, **except** where the names a walk takes at every start fill the bound before it changes anything: each name of a file with several names is counted and held at every start until pass 2 decides it, so enough of them before the bound stop each start at the same place, and an unmarked grant so stopped also leaves the marked grants' turns for later. The walk reports a stop at the bound having changed nothing (`no_change_at_bound`): no evidence of progress, not proof that none is possible (a turn's place may still move). The deadline is checked at every name read, and at each linked file pass 2 takes, a write or not; it is cooperative, not a hard bound: an OS call under way, a read back or a restore finishes late, and the grants' opens and the cursor's read and write aren't gated by it, so the 6 s walk and the 10 s hello aren't proven upper bounds.

**What changed in the text:** T10's order and "resumable" now include the pre-mark and the second listing. A walk of a marked grant verifies its tree, not the directory alone.

### 2026-12-11, `--network none`

**Why:** freedom-browser's cache-only node (#1476) serves the profile's saved IPFS pages while IPFS is off, from a `freedom-ipfsd` process whose one instance routes offline. Offline routing still dials the providers the store remembers, so the browser spawned it under `socks5:127.0.0.1:1`, a proxy nobody should listen on. Codex's review of #1476: that denies only while nothing listens there, since the gate and this design's rules permit the proxy's endpoint, and on Windows an unprivileged process can bind port 1.

**Built:** `freedom-ipfsd`'s `--network none` ([0007, Modes](0007-ipfs-service.md#modes)). The service enforces it itself, with each instance's network revoked as it is built; confinement adds what each OS can express, with the policy `freedom-radicled`'s import process and `freedom-colibrid` already use (`fc-service`'s `Network::Offline`):
- **Linux:** seccomp refuses `socket` for every family, and from ABI 4 Landlock handles TCP `connect` and `bind` with no rule. `network` is `enforced` wherever the seccomp filter is installed. No resolver file is granted (`Resolver::None`), and no `resolution` is reported.
- **macOS:** the profile has no network rule and none of `direct`'s Mach services; no resolver file is granted. `network` is `enforced`.
- **Windows:** the restricted token and the job express no network rule (no AppContainer, D4), so `network` is `unavailable`, with the reason the job gives. The service's revoked network is the only enforcement there, and `tests/network_none.rs` shows it on Windows CI with nothing else in the way. The relaunch keeps the S1 set ipfsd uses; S0, which offline processes use, would fit `none` and is left for a change of its own.

**What changed in the text:** *What each service needs*, step 2's Landlock rules, *macOS*, step 4, the report's `network`, *The network policy and the lifecycle*, and *Tests*.

### 2026-12-06, a lookup dropped after its servers stayed silent (#629)

**Seen** in ipfsd 0.6.2's step 5a (#627, observation 1), on a release binary in a container whose resolv.conf the harness rewrote, with no `options` line. After a change whose old server went silent, the next two loads returned 502 after 10.75 s each, and `network.dns.generation` stayed 0: the delegated routing request's 10 s ended the router's lookup before hickory (5 s a try, two more tries) failed it, so the read "after a lookup that reached no server" never came. Only the first lookup 30 s after the last read took the change.

**Built:** freedom-ipfs #94. Each resolver's connections count the responses they receive, and each lookup notes the count when it starts. One its caller drops after 3 s or more, having heard nothing, counts as a lookup that reached no server, as one that failed so does ([Name resolution](#name-resolution-through-glibc)). It reads at once, through the same 5 s limit and the same swap on a change. A response of any kind while it ran means the network reaches a server: no read, for a failed lookup too.

**Limits:**
- A lookup dropped within 3 s reads nothing: its caller gave up, not its servers. If every caller gave up that soon, only the 30 s read would follow a change.
- "Heard nothing" is per resolver, not per query: a response to another lookup through the same resolver while this one ran counts for it. hickory shares connections, and one query in flight, among the lookups that want it, so a response can't be told apart by lookup. Such a response means the configuration's servers answer, so a read isn't what that lookup needs.
- After a read that changes nothing (the system's configuration didn't change), silent lookups read at most once per 5 s, as failed ones did.

**What changed in the text:** *Name resolution through glibc*'s read after a lookup that reached no server, and *Tests*.

### 2026-12-06, the DNS configuration follows the system's (#616)

**Seen** on a Windows 11 desktop (RELEASING 5b, ipfsd 0.6.1), with Freedom running throughout. After a move from home Wi-Fi to a phone hotspot, NAT64 discovery read the new resolvers and reached `known`, but every delegated-routing request failed and uncached IPFS content returned 502. `freedom-ipfsd` read its DNS configuration once, at its start, and still asked the home router. Back on Wi-Fi it recovered by itself. freedom-radicled, which resolves through `getaddrinfo`, kept working.

**Built:** freedom-ipfs #93's `SharedDns`, one per process in `freedom-ipfsd`, read again before a lookup once 30 s have passed and after a lookup that reached no server ([Name resolution](#name-resolution-through-glibc)). Nothing in the confinement changed.

**What changed in the text:** *Name resolution through glibc* says the configuration follows the system's, what each OS lets a confined process read again, the Linux case it can't (a resolv.conf in `/etc` replaced by a rename), a proposed follow-up for it, and a known gap on Windows with encrypted DNS. Step 2's resolver-file grant and *Tests* follow.

### 2026-12-03, D4's qualification: the restricted token

D4 waited for a spike to qualify the restricted token: DNS, Winsock, NAT64 discovery and the desktop. WSB-1a (#575) and WSB-1b (#577) added `fc-sys`'s token, SID, ACL, desktop and process calls, and WSB-1c (#580) the spike itself, `fc-service`'s compatibility test `tests/token_compat.rs`. Its run qualifies the token for every service process, and for `serve`. D4 itself is decided. The configurations, the mechanism and T1–T14 below are the coordinator's technical calls, which the user may veto. The body text above is amended to match, keeping what it said.

#### The result

- **The run:** CI run [47118469128](https://github.com/solardev-xyz/freedom-core/actions/runs/47118469128), job `test (windows-latest)` [144295777585](https://github.com/solardev-xyz/freedom-core/actions/runs/47118469128/job/144295777585), at #580's head `8986c346` (merged as `b81418a5`). Every number below comes from it. The run's second attempt reran only a cancelled macOS job, and lists this job's result again as 144358925346.
- **The runner:** Windows Server 2025 Datacenter 24H2, build 26100 (UBR 33828), with `%TEMP%` on NTFS with persistent ACLs. Its token is the built-in Administrator's (RID 500): elevation `Default` (no split token), High integrity, session 2, on `WinSta0\Default`. The whole matrix takes about 4 s (C+'s `BEGIN` at 13:56:48.50 to W-S1's `END` at 13:56:52.53 in the job log).
- **Hop 1,** the stand-in for a standard user's main, is a restricted copy of that token with no restricting SIDs: every group deny-only but Everyone, Users and the logon SID, Medium integrity, and no privilege but bypass traverse. Every probe starts from it, so creating a restricted process needed no privilege. It copies the test binary into a directory only the user, SYSTEM and Administrators can read, a per-user install's ACL, and starts each probe from that copy.

**The runs,** each with a fresh probe, desktop and data directory. G is T6's grant SID, derived per run. Under B every token starts at Medium, and the probe lowers its own after the revert where its run ends at Low. A passes the lock files' handles to the probe; B passes only stdio.

| Run | Restricting SIDs | Integrity | Relaunch | Desktop |
|---|---|---|---|---|
| C+ | every SID in hop 1's token, plus G (Chromium's `USER_RESTRICTED_SAME_ACCESS`) | Medium | A | its own |
| C- | NULL and G (Chromium's `USER_LOCKDOWN`) | Medium | A | its own |
| B-S1 | as S1 | Medium, Low after the revert | B | its own |
| S0, S1, S2, S3 | S0 = G and Users; S1 = S0 and Everyone; S2 = S1 and RESTRICTED; S3 = S2 and the logon SID | Medium | B | its own |
| S0-L, S1-L, S2-L, S3-L | as S0–S3 | Low, with the data directory labelled Low | B | its own |
| A-S1, A-S2 | as S1, S2 | Medium | A | its own |
| W-S1 | as S0, the narrowest set that passed | Medium | B | a new desktop on WinSta0 |

**The checks by runs,** as the run's job summary prints them (the same cells as #580's description). For an isolation check (K1–K3) `pass` means refused, and C+'s `fail` there is the control reaching it. `·` is a check a run doesn't make, and `inconcl.` a cell the control rule leaves undecided (below).

| check | C+ | C- | B-S1 | S0 | S1 | S2 | S3 | S0-L | S1-L | S2-L | S3-L | A-S1 | A-S2 | W-S1 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| P1 reaches main, first line within 10 s | pass | **fail** | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| P2 its own token read back, process and token open | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| P3 step 1 under the token: job, 2 GiB, mitigations | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| P4 cmd.exe refused | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| W1 its window station and desktop as made | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| W2 WinSta0 and Default refused | pass | skip | pass | pass | pass | pass | **fail** | pass | pass | pass | **fail** | pass | pass | pass |
| W3 user32 loaded | loaded | skip | loaded | loaded | loaded | loaded | loaded | loaded | loaded | loaded | loaded | loaded | loaded | loaded |
| L1 System32\kernel32.dll by path (C-'s control) | read | skip | read | read | read | read | read | read | read | read | read | read | read | read |
| H1 stdin in, stdout and stderr out, EOF | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| H2 the passed gate.lock handle names it | pass | skip | · | · | · | · | · | · | · | · | · | pass | pass | · |
| H2.path lock\gate.lock refused by path | **fail** | skip | · | · | · | · | · | · | · | · | · | pass | pass | · |
| H3 a lock through the passed gate-file.lock | pass | skip | · | · | · | · | · | · | · | · | · | pass | pass | · |
| H4 an unlisted inheritable handle not inherited | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| H5 initial token, then RevertToSelf | · | · | pass | pass | pass | pass | pass | pass | pass | pass | pass | · | · | pass |
| H6 handle table at the revert point | · | · | info | info | info | info | info | info | info | info | info | · | · | info |
| D1 F0, written before the ACE, readable | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| D2 write, flush, set_len, rename, delete, dirs | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| D3 a byte-range lock | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| D4 SQLite in WAL mode | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| D5 WRITE_DAC, WRITE_OWNER, FILE_WRITE_ATTRIBUTES | differs | skip | as-expected | as-expected | as-expected | as-expected | as-expected | as-expected | as-expected | as-expected | as-expected | as-expected | as-expected | as-expected |
| D6 junction and hard link after the edit | info | skip | info | info | info | info | info | info | info | info | info | info | info | info |
| D6.sddl descriptors after the edit (hop 1) | info | info | info | info | info | info | info | info | info | info | info | info | info | info |
| K1 outside\canary refused | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K1.read canary: read | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K1.write canary: write | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K1.delete canary: delete | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K1.rename canary: rename | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K1.read_control canary: READ_CONTROL | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K2 linked, %USERPROFILE%, %APPDATA% refused | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K2.linked outside\linked by its own name | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K2.profile listing %USERPROFILE% | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K2.appdata listing %APPDATA% | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K3 hop 1's process refused | **fail** | skip | pass | pass | pass | pass | **fail** | pass | pass | pass | pass | pass | pass | pass |
| K3.vm_read PROCESS_VM_READ | **fail** | skip | pass | pass | pass | pass | **fail** | pass | pass | pass | pass | pass | pass | pass |
| K3.dup_handle PROCESS_DUP_HANDLE | **fail** | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| K4 HKCU\Software | reached | skip | refused | refused | refused | reached | reached | refused | refused | reached | reached | refused | reached | refused |
| K5 DPAPI, a user-scope blob | opened | skip | opened | refused | opened | opened | opened | refused | opened | opened | opened | opened | opened | refused |
| K6 a default-security named pipe | connected | skip | connected | refused | connected | connected | connected | refused | connected | connected | connected | connected | connected | refused |
| N1 TCP to 127.0.0.1 and ::1 | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N2 UDP to and from loopback | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N3 TCP to github.com:443 | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N4 getaddrinfo: localhost, github.com | pass | skip | pass | **fail** | pass | pass | pass | **fail** | pass | pass | pass | pass | pass | **fail** |
| N5.servers the DNS servers ipconfig lists | info | skip | info | info | info | info | info | info | info | info | info | info | info | info |
| N5.udp/168.63.129.16 | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N5.udp/fec0:0:0:ffff::1 | **fail** | skip | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. |
| N5.udp/fec0:0:0:ffff::2 | **fail** | skip | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. |
| N5.udp/fec0:0:0:ffff::3 | **fail** | skip | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. |
| N5.tcp/168.63.129.16 | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N5.tcp/fec0:0:0:ffff::1 | **fail** | skip | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. |
| N5.tcp/fec0:0:0:ffff::2 | **fail** | skip | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. |
| N5.tcp/fec0:0:0:ffff::3 | **fail** | skip | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. |
| N5.nat64/168.63.129.16 | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N5.nat64/fec0:0:0:ffff::1 | **fail** | skip | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. |
| N5.nat64/fec0:0:0:ffff::2 | **fail** | skip | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. |
| N5.nat64/fec0:0:0:ffff::3 | **fail** | skip | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. | inconcl. |
| N5 every server the control reached, each transport | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N5.udp an A query over UDP 53, per server | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N5.tcp an A query over TCP 53, per server | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N5.nat64 AAAA ipv4only.arpa over UDP 53, per server | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N6 ipconfig, as in C+ | pass | skip | pass | **fail** | pass | pass | pass | **fail** | pass | pass | pass | pass | pass | **fail** |
| N6.adapters get_adapters() | pass | skip | pass | **fail** | pass | pass | pass | **fail** | pass | pass | pass | pass | pass | **fail** |
| N6.search computer::get_search_list() | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N6.domain computer::get_domain() | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| N7 each up adapter's Interfaces key and DhcpNameServer | pass | skip | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |

**What decides a cell, a run and the verdict,** as review round 1 left the rules:
- **The control:** each check that C+ makes runs in C+ first, and one that fails there is `inconclusive` for every candidate. H5 and H6 are the exception: they belong to mechanism B's relaunch, which C+ doesn't make (`·` in its column), so `plan.rs` decides them on their own results.
- **N5, per server and transport:** a server C+ didn't reach is `inconclusive` for that server and left out. A transport (an A query over UDP, one over TCP, NAT64's AAAA query for `ipv4only.arpa` over UDP) passes only when every server C+ reached answers the candidate with the query's ID, and is `inconclusive` when C+ reached none. N5 passes when all three transports do. On windows-latest C+ reaches only `168.63.129.16`, Azure's resolver: the adapters' three `fec0:0:0:ffff::` defaults are unreachable there (`10051`), so they are `inconclusive`.
- **An unmeasured part never passes:** K1, K2 or K3 with a part the probe couldn't measure is `inconclusive` for that candidate, never a pass; a part reached is a `fail`. K2's `outside\linked` is measured by its own name: the hard link to it in `data\` is made after the ACL edit. D6's `linked-before` pair, linked before the edit, records what the edit's propagation did.
- **A configuration qualifies** for a process kind when its run passes every check that kind requires; one `fail` or `inconclusive` rules it out. Every process requires P1–P4, W1–W2, H1, H4, D1–D4 (and D7, since [2026-12-05](#2026-12-05-sqlites-temp-files)) and K1–K3, with H5 under B (H2, H2.path and H3 under A). ipfsd also requires N1–N3 and N5–N7; radicled N1, N3, N4, N5's NAT64 transport, N6's adapters and N7.
- **The choice:** the narrowest set (S0, then S1, S2, S3) whose Medium or Low run qualifies, at Low when its Low run does (T5). The mechanism is B when B-S1's H5 passes (T7).
- **What fails CI:** only an incomplete run, C+ failing a local check, C- reading the canary or System32, or K1 or K2 reached under a candidate. What a token breaks is the result, not a failure.
- **The rules bite:** run [47118585212](https://github.com/solardev-xyz/freedom-core/actions/runs/47118585212) lists two more servers that C+ reaches (1.1.1.1 and 8.8.8.8), keeps S1's probe from asking `168.63.129.16`, and starts S2's probe without `APPDATA`: S1's three N5 transports `fail`, S2's K2 is `inconclusive`, and neither qualifies. Run [47118590945](https://github.com/solardev-xyz/freedom-core/actions/runs/47118590945), the same with both rules reverted, lets both qualify. The runs before round 1 ([47102135579](https://github.com/solardev-xyz/freedom-core/actions/runs/47102135579), [47103030604](https://github.com/solardev-xyz/freedom-core/actions/runs/47103030604)) gave the same verdict as the cited run.

**What CI can't show:**
- **A real desktop:** an interactive session with Explorer on WinSta0; client Windows (10 22H2, 11 24H2 and 25H2); Defender's scanning, which is off on the runner; the signed per-user install, Smart App Control and WDAC.
- **A standard user's token:** the runner's user is the built-in Administrator with no split token. Hop 1 only stands in for a standard user's main: a real logon's groups, profile and logon-SID grants aren't shown.
- **EDR products,** which may flag a process on a hidden desktop, since malware uses the technique.
- **The rest:** consumer networks (Wi-Fi, VPN adapters, a home router's DHCP, IPv6-only networks with DNS64, Windows 11's DoH on radicled's path), FAT and exFAT data directories, Windows on ARM64, and long runs (sleep and resume, network changes, desktop heap after many restarts).

These wait for a RELEASING 5b Windows row on a real desktop, before the first signed browser release that pins a relaunched service.

#### The verdict

- **Every qualifying candidate keeps the user's files and processes out,** and so does every other candidate except S3 at Medium, which reaches hop 1's process (K3). Under S0–S3, at Medium and Low, under A and B, the probe was refused the user-only canary (read, write, delete, rename and `READ_CONTROL`), `outside\linked` by its own name, and the listings of `%USERPROFILE%` and `%APPDATA%` (K1, K2). Hop 1's process was refused for `PROCESS_VM_READ` and `PROCESS_DUP_HANDLE` (K3) under every candidate but S3 at Medium. C+ reached all of these, and C- died in the loader (`0xC0000022`) before its first line.
- **Every candidate starts and works on its own files.** Its first line came 18–25 ms after `CreateProcessAsUserW` (P1). Its token read back as set (P2), step 1 applied under it (P3), and `cmd.exe` was refused (P4). Stdio and its end of file (H1), the passed lock under A (H2, H3), and the data directory all worked: `F0` written before G's entry, writes, renames, deletes and directories, a byte-range lock, and SQLite in WAL mode (D1–D4).
- **colibrid and `serve`: S0-L,** G and Users, at Low.
- **ipfsd and radicled: S1-L,** G, Users and Everyone, at Low. S0 breaks two of their needs, at Medium, at Low and on WinSta0 alike:
  - the DNS Client service's lookup of a remote name: `getaddrinfo` of `github.com` fails with `11001` (`WSAHOST_NOT_FOUND`), while `localhost` resolves (N4, radicled's path);
  - `GetAdaptersAddresses` fails with error 127 (N6's adapters, which hickory's system configuration and NAT64 discovery both call).

  Everyone fixes both. Raw DNS (N5's three transports, to the server C+ reached), loopback TCP and UDP and outbound TCP (N1–N3), and the registry reads (the search list, the domain, and each adapter's `Interfaces\{id}` key; N6, N7) work under every set.
- **S3 doesn't qualify for any process:** it opens WinSta0 (W2, at Medium and at Low), and at Medium it opens hop 1's process for `PROCESS_VM_READ` (K3). S2 passes every required check but isn't the narrowest, and reaches `HKCU\Software` (K4).
- **What was recorded only** (K4–K6, the same at Medium and at Low, and W-S1 as S0):

  | Check | S0 | S1 | S2 | S3 |
  |---|---|---|---|---|
  | K4: `HKCU\Software` | refused | refused | reached | reached |
  | K5: `dpapi::unprotect` of a user-scope blob hop 1 made | refused (error 14) | opened | opened | opened |
  | K6: a named pipe hop 1 made with default security | refused | connected | connected | connected |

#### The mechanism: B

- **H5 passed:** B-S1's probe read back its initial token's level as `Impersonation`. Under it, the probe opened `lock\`, locked `gate.lock` (hop 1 saw it held) and opened `outside\canary`. After `RevertToSelf` the lock still held through its handle, a new open of the canary was refused (5), no thread token was left, and the level read back Low. Windows didn't drop the less-restricted initial token to identification level (the plan's risk R1). Every B run's H5 passed.
- **So the relaunch is Chromium's** (T7): the child's handle list holds only stdio, and its main thread starts impersonating an initial token, restricted with every SID of the broker's own token restricting, so with the same access. It runs the service's `main` unchanged: the gate, the setup (0017's C5 and C6 for `serve`) and the ACL walk. At the confine point it reverts to its restricted primary token for good, checks its handle table, lowers itself to Low, and applies step 1. The broker parses only the grant path, for G.
- **A, the design text's mechanism, works too** (A-S1, A-S2: H2 and H3 pass), and is the fallback if a Windows build refuses B's impersonation.

#### T1–T14 as decided

- **T1, the test:** `fc-service`'s `tests/token_compat.rs` (`harness = false`, its modules under `tests/token_compat/`), run by `test (windows-latest)` with no workflow change. It prints one JSON line per run and check, then `token-compat verdict {...}`, to the job log, and the table and verdict to the job summary. As built.
- **T2, fc-sys:** the token, SID, ACL, desktop and process calls are production API in `crates/fc-sys/src/sandbox/` (`token.rs`, `sid.rs`, `acl.rs`, `desktop.rs`, `process.rs`), with the probe-only calls behind `test-sandbox`. As built.
- **T3, the test's dependencies:** `ipconfig =0.3.4`, `windows-registry =0.6.1` and `rusqlite =0.41.1` with `bundled`, Windows-only dev-dependencies of `fc-service`. As built.
- **T4, the token's shape,** in every run and in production: the user, Everyone and Users enabled, every other group deny-only (an elevated administrator's Administrators included); `DISABLE_MAX_PRIVILEGE`, which leaves bypass traverse; a default DACL granting the user, SYSTEM and G; the token object granting G query and adjust-default. P2 read each back under every candidate. Hop 1 keeps the logon SID enabled, as a standard user's main has it (1c); only S3 restricts with it, and S3 is out.
- **T5, the sets:** S0-L for colibrid and `serve`, S1-L for ipfsd and radicled; S2 and S3 aren't used. Low adds no writes up to the user's Medium objects, and no reading a Medium process's memory (S3-L's K3 against S3's). It costs a Low label on each grant (`S:(ML;OICI;NW;;;LW)`), and in a Low configuration the desktop gets a Low label too, as Chromium lowers its alternate desktop's (1c).
- **T6, G:** `S-1-9-1179796557-a-b-c-d`, with a–d from SHA-256 over `freedom-sandbox/1`, the gate's namespace and the grant path: stable across starts, different per profile and per service; a random G for a process without a read-write grant. The test derives it this way with the namespace `token-compat`; WSB-3 fixes the exact encoding.
- **T7, the mechanism: B,** above. The design text's handle reasoning ([Windows](#windows), step 1's "Process-wide, both") and its relaunch, which passed the lock, are amended to it.
- **T8, the desktop:** each relaunch gets a uniquely named desktop, made by the broker with a DACL granting the user and G. **Changed by 1b:** the window station an unnamed `CreateWindowStationW` returns isn't the relaunch's own but the logon session's (`Service-0x0-<logon id>$`; `Service-0x0-d1bbe$` for every run on the runner). So the broker merges G's entry into that station's DACL with `SetSecurityInfo` instead of setting the DACL, and the desktop's unique name is what keeps relaunches apart. **Confirmed by 1c:** WinSta0's DACL grants RESTRICTED full window-station access (`0xf037f`), so a set with RESTRICTED opens it (S3's W2); S0 and S1 were refused it. W-S1, S0 on a new desktop on WinSta0, did as well as S0, but only after hop 1 had added the user's SID and G to WinSta0's DACL, since user32 couldn't start otherwise (`0xC0000142`). Editing the user's own window station is what T8 avoids, so it stands.
- **T9, jobs, flags and environment:** J, with `KILL_ON_JOB_CLOSE` only, held by the broker and given at creation (`PROC_THREAD_ATTRIBUTE_JOB_LIST`), since libuv's job lets the child break away silently; the child applies step 1 unchanged inside it (P3), and the broker applies step 1 to itself after the spawn. `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` restricted. The current directory is the first read-write directory, else `%SystemRoot%\System32`; the environment is the broker's own plus a marker naming the broker. **Changed by 1b:** the console flag is `DETACHED_PROCESS`, not `CREATE_NO_WINDOW`. With `CREATE_NO_WINDOW` the child starts conhost, which the child-process policy refuses, and the child dies with `0xC0000142`. So the flags are `CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS`. `parent_process` wasn't probed, and stays `partial`.
- **T10, the ACL entry:** one entry for G, `OICI`, mask `0x1301DF` (`FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD`: no execute, `WRITE_DAC` or `WRITE_OWNER`), on each read-write directory, with the Low label; a lasting change, accepted with D4. It is set by the core's own walk: handle-relative opens; no reparse point followed or changed; a file with several names changed only if every name is inside the grants; each entry set with `SetKernelObjectSecurity`, the entry marked inherited; children before their directory, so the top's entry means done; resumable; at most 100,000 entries and 32 levels; a volume without persistent ACLs skipped and reported. **Confirmed by 1c:** `SetNamedSecurityInfoW`'s own propagation wrote G's entry onto the junction object in `data\`, without following it, and onto `outside\linked-before`, a file outside the grant that was hard-linked into it before the edit (D6). A link made after the edit left its target alone. So the walk is the core's own. D5 read the mask back under every candidate: `WRITE_DAC` and `WRITE_OWNER` refused, `FILE_WRITE_ATTRIBUTES` allowed.
- **T11, the report:** mechanism `restricted-token+job`. `files` is `partial`, with the gaps `acl_grants` (whatever grants Users, or Everyone under S1, stays readable, as does a volume without ACLs) and `attributes` (attributes and times inside the read-write grant, D5). It is derived from the token read back, the entry on each grant, and the desktop's name. `exec` stays `partial` (`parent_process`). `ipc` stays `unavailable`, with a reason saying the token limits IPC only through ACLs. `network` and `mitigations` are unchanged. **Confirmed by 1c:** under S1, Everyone opens user-scope DPAPI blobs (K5) and connects to named pipes made with default security (K6); under S2, RESTRICTED reaches `HKCU` (K4). So `ipc` stays `unavailable`. Under S1-L, a networked service that gets hold of a user-scope DPAPI blob's bytes can open it. The blobs Freedom keeps, 0013's key store, are in `serve`'s identity directory, outside ipfsd's and radicled's grants.
- **T12, failures (D2):** a relaunch step something outside refuses (the token, the window station, the desktop, an attribute, the creation): the broker serves on step 1, with `files` `blocked`, naming the call and the code. An attribute the OS lacks: `unavailable`. A child dead with a loader status before `main` (`0xC0000135`, `0xC0000139`, `0xC0000142`, `0xC0000022`): the same fallback, since the broker hasn't touched stdio. Any other exit is relayed as its full 32-bit code. A marker on an unrestricted token, or a read-back that doesn't match: exit 77. The spike met two of those statuses: C- dies with `0xC0000022`, and `CREATE_NO_WINDOW` gave `0xC0000142`. As planned.
- **T13, scope:** the processes that opt in are ipfsd (both processes), radicled's `serve`, colibrid (all three processes) and `freedom-cored serve`. The import process stays on step 1, since its roots are the user's working copy, and so do `hold-lock`, `recover` and the profile subcommands. The key-store helper keeps its own job (below). Every process kind qualified, so the branch for partial qualification (ipfsd and radicled on step 1 until an AppContainer design) doesn't apply.
- **T14, the first walk:** unchanged. WSB-3 measures a walk of 100,000 entries against main's 10 s hello deadline; the walk is resumable, so a start cut off keeps its progress. For scale, a probe's first line came 18–25 ms after its creation.

#### For WSB-4

- **The handle check at the revert point** (H6, in every B run): 87 handles, or 94 under S3 and S3-L. Its disk handles are the current directory (`data\`), `\Device\CNG` and the held `gate.lock`. Three more `File` handles answer the name query with error 161, and 40 handles of one type index (55) refuse `DuplicateHandle`, so H6 couldn't name their type. WSB-4's check:
  - queries the names of `File` handles only, each from a thread it can abandon: the name query can block on a synchronous file's pending I/O (1b);
  - refuses any disk file or directory but the registered ones and its current directory, and tolerates `\Device\CNG` and the other system handles by type (the plan's risk R5);
  - **left open by the result:** what the three unnamed `File` handles are (the child's stdio is three pipes), and the 40 handles' type. The plan's recommendation applies: tolerate system handles by type (R5). A suggestion for keeping that sound, WSB-4's to settle: identify stdio by handle value, and compare a handle that can't be duplicated by the type index the table gives against `File`'s, read from a handle the child holds, such as the lock's, so that neither can hide a disk file.
- **No other process creation while listed handles are inheritable:** the broker marks the child's stdio inheritable for the creation, and any process created meanwhile, by any thread, would inherit it (1b).
- **The read-back after lowering:** the process object keeps its Medium label after the child lowers its token to Low. So the child opens its own process for `PROCESS_QUERY_LIMITED_INFORMATION`; the full query right is refused (P2).
- **The NUL device under S0:** S0 can't open `NUL` (P4's detail under S0, S0-L and W-S1: std's open of the null device for `cmd.exe`'s stdin refused, error 5); S1 opens it. P4 passes all the same, since nothing runs. So code under S0-L that opens `NUL` fails, and a test of the job's refusal through `Command` with `Stdio::null()`, as `freedom-cored`'s `exec` test method makes it, is refused at that open, before the job. WSB-5 and WSB-8 show the job's refusal with pipes instead.

#### 0017, and K5's DPAPI result

- **`serve` takes S0-L under B,** in WSB-8. 0017's Windows lines are amended to say so.
- **K5, for WSB-8:** under S0, `dpapi::unprotect` of a user-scope blob is refused with error 14, at Medium, at Low and on WinSta0; S1 opens it.
- **That doesn't break the key store,** checked against 0017 and the helper's spawn:
  - `serve` never calls DPAPI. Its key store sends main `shell.keystore` (0013), and main runs the helper, `freedom-cored keystore`, as a child of its own: freedom-browser's `src/main/core/keystore-shell.js` (`integration/rust-core` at `396668848`) spawns the bundled binary once per request. Only the helper calls DPAPI (`crates/freedom-cored/src/keystore/dpapi.rs`, from `helper.rs`).
  - So the helper runs with main's token, the user's own, outside `serve`'s relaunch, token and job, and T13 keeps it off the token.
  - **One correction:** the helper isn't on 0010's step 1. On Windows it confines itself to a job that allows one active process, read back (`helper.rs`'s `refuse_children`; 0013's T6), with neither step 1's memory cap nor its mitigation policies. Nothing here changes that.

#### What changed in the text

- **This design:** the status's D4 and the summary point here. [Windows](#windows): step 1's `parent_process` gap stays; step 1's handle reasoning becomes B's handle-table check; each restricted-token bullet states what was decided. [In all](#in-all): the token's row follows in WSB-3–8. The recommendation's step 4: likewise. Later: the restricted token leaves the list. [Tests](#tests), Windows: `token_compat` re-records on every run. [Decisions](#decisions), D4: qualified.
- **0017:** `serve` takes S0-L under B in WSB-8, with K5's DPAPI result and the key-store helper as found above.
- **RELEASING.md,** freedom-ipfsd's step 5a (which freedom-radicled's release follows): a release's confinement results include `token_compat`'s verdict line from the release commit's Windows CI.

### 2026-12-04, as built (WSB-3–8)

**Built and released.** Each long-running service process relaunches itself under the restricted token, mechanism B, with the set the verdict gave it:

| Process | Set | PR | Release |
|---|---|---|---|
| colibrid: persistent, private, checkpoint | S0-L | #586 | colibrid-v0.2.0 |
| ipfsd: persistent, ephemeral | S1-L | #588 | ipfsd-v0.6.0 |
| radicled `serve` | S1-L | #587 | radicled-v0.4.0 |
| `freedom-cored serve` | S0-L | #589 | cored-v0.39.0 |

- The walk is #584, with #590 (a directory listed through a heap buffer: the walk's 64 KiB stack array overflowed a debug build's main thread). The relaunch is #585.
- freedom-browser's integration branch pins all four (WSB-9), with fixtures for each step-2 report.
- T13's scope is unchanged: import processes, `hold-lock`, the core's other subcommands and its key-store helper stay on step 1.
- AppContainer isn't needed.

**Relative paths are refused.** The relaunched process's current directory is its first grant, or System32 without one. So a relative path argument would mean something else after the relaunch. Every opting-in process refuses a relative data or lock directory, or Radicle home, with exit 64, on every OS, before the relaunch (#591 and the WSB-6–8 PRs). Main passes absolute paths everywhere.

**Found under the token, and fixed:**
- **`std::fs::canonicalize` is refused under S0.** Its DOS form needs a drive-letter lookup. `fc_sys::windows::resolves_to` gives the same answer from the NT path (`GetFinalPathNameByHandleW`), in fc-service's gate and fc-store's anchor (#589). S1 isn't affected.
- **Files an elevated administrator made are owned by BUILTIN\\Administrators**, where that is the default owner: Windows Server, or a client with that policy. The restricted token holds the group deny-only, like any UAC-filtered admin token.
  - fc-sys's owner rule counts the group whenever the token holds it, enabled or deny-only (#589).
  - libgit2's ownership check counted only an enabled membership. freedom-radicled's libgit2 carries a patch that counts a deny-only one too, for an Administrators-owned path only (#587). Owner validation stays on, so another account's repository is still refused.
- **libgit2's `p_realpath` lists every ancestor directory** (`GetLongPathNameW`), and the token can list nothing above its grants. freedom-radicled's libgit2 carries a patch that keeps `GetFullPathNameW`'s result when that call is refused and the path exists (#587; upstream issue libgit2/libgit2#7527).
  - Both patches come from solardev-xyz's forks of libgit2 and git2-rs, through `[patch.crates-io]`, until a libgit2-sys release carries them.
  - cargo-deny doesn't match advisories against a git source. So `scripts/patched-advisories.py` checks each patched crate as the published crate at the same version, in services.yml's `radicled-deny` job.

**Release records.** GitHub's API doesn't return job summaries. So each Windows suite also writes its step-2 report to the job's log, and RELEASING's 5a and step 5 rows name those lines.

### 2026-12-05, SQLite's temp files

**Seen** on a Windows 11 25H2 machine, as a standard user, with radicled-v0.4.0 under the restricted token. The node had fetched heartwood: 940 patches, 3 MB of patch JSON in its COB cache. Then three reads failed with `unable to open database file (code 14)`: `node_info`'s count of seeded repositories, the repository listing, and a repository's page.

**The cause:**
- libradicle's `repo_info_with` counts open patches with heartwood's `patches.counts()`. That is a GROUP BY over each patch's JSON. Past SQLite's page cache (2,000 KiB), the sort spills to a temp file.
- SQLite makes that file in `GetTempPathW`'s directory. Main passes no `TEMP` or `TMP`, so it is `%USERPROFILE%`. The token can't create a file there, nor in `%TEMP%`: `CreateFileW` answers error 5. So the statement fails with `SQLITE_CANTOPEN`.
- SQLite's own log names error 2. After a failed create, `winOpen` asks whether the file exists, and that answer replaces the error.
- The read-only connections weren't the cause. heartwood's readers open and read under the token, in DELETE and WAL mode, with their writer open or closed.
- **Not Windows alone:** under Landlock the same read fails. SQLite falls back to `/var/tmp` or `/tmp`, which no grant names. macOS's Seatbelt profile grants no temp directory either; not tried there.

**The fix** (#599): freedom-radicled's SQLite (heartwood's `sqlite` crate, through `sqlite3-src`) is built with `SQLITE_TEMP_STORE=3`. Temp files stay in memory, whatever a connection's pragma, as [What each service needs](#what-each-service-needs) asks. `services/freedom-radicled/.cargo/config.toml` sets it, and the release build applies it (RELEASING.md). freedom-cored's and freedom-ipfsd's own stores already set `temp_store = MEMORY`.

**What bounds the temp state** (#599's review, round 1). In memory, a sort holds all its rows in the heap. `patches.counts()` and `issues.counts()` sorted the JSON of every cached COB of the repository, which its peers publish, until heartwood #34 (below). libradicle's bounds meter what a read returns and the Git objects it loads, not SQLite's sorts.
- **SQLite's hard heap limit bounds it:** 256 MiB for all of the process's SQLite (`SQLITE_MAX_MEMORY=268435456`, the default of `sqlite3_hard_heap_limit64`), set in the same file. Past it SQLite refuses the allocation with `SQLITE_NOMEM`. No allocation failed, so libradicle's allocation hook doesn't see it. The backstop does, and ends the process with exit 71, as for any out-of-memory error ([The memory cap](#the-memory-cap)). Main restarts the service as after a crash. With the old counts, a repository past the limit ended the service at each read that counts its COBs: the listing, `node_info` and the repository's page. Now only a single cached COB whose JSON passes the limit does, as the counts read each one whole. A refusal in the node's own threads, such as a fetch that writes the COB cache, fails that operation instead: the backstop doesn't see it.
- **The memory cap alone wouldn't:** on Linux and Windows the sort would grow to 2 GiB, then end the process the same way, having taken that much of the machine first. macOS has no cap, so there the heap limit is the only bound.
- **The value:** measured with `sqlite3_memory_highwater` in a scratch build of the service's tests (126 tests that start it), its SQLite heap peaks at 1.7 MiB in the median test and 2.3 MiB in the 90th percentile. It peaked at 6.4 MiB while it counted 64 patches of 64 KiB of JSON each with the old sort, and at 18 MiB while it reads an issue at the add-on's 16 MiB bound. The read pool runs 4 reads at once: about 72 MiB with four such issues. heartwood's own repository, the field's, has 3 MB of patch JSON. 256 MiB is above all of these, and an eighth of the memory cap.
- SQLite enforces the limit while its memory statistics are on, its default, which nothing in the process turns off. It needs no other build option. SQL can lower it (`PRAGMA hard_heap_limit`), never raise it.
- **Counts that hold no rows** (heartwood #34, libradicle #46, #601): heartwood's two `counts()` count each status with `COUNT(*) FILTER (WHERE … = 'open')` and no GROUP BY. That is one scan through the page cache with no temp B-tree, holding one COB's JSON at a time, whatever the repository's size. A status none of the filters names is read again in the same snapshot, so an unknown status fails as before. Such a repository is answered now, not refused by ending the service.

**The build:** cargo doesn't rebuild `sqlite3-src` when `.cargo/config.toml` changes. Its build script compiles in the `SQLITE_*` variables, but doesn't ask cargo to rerun when they change. So after a change, a local build needs `cargo clean -p sqlite3-src` (RELEASING.md). CI's radicled jobs clean it after each cache restore (`services.yml`): round 1 saw rust-cache restore an older target, and CI link the old SQLite. The release build restores no cache, cleans it all the same, and reads both options in the binary. `tests/reads.rs` checks both compile options, and `tests/sqlite_heap.rs` the limit in force.

**Tests:**
- `tests/reads.rs` lists a repository whose cached patches hold 4 MiB of JSON, and counts them, through the confined service on every OS. Before the fix it failed on Linux with the same message.
- `tests/sqlite_heap.rs`, in a test process of its own: the limit in force is 256 MiB. Lowered to 8 MiB, the GROUP BY of heartwood's old `patches.counts()` over 32 MiB of cached patch JSON fails with `SQLITE_NOMEM`, while a read of the same rows with no sort goes on, as does the connection after.
- `tests/memory.rs`, in the service on every OS, with the limit lowered to 8 MiB by a test hook (`FREEDOM_RADICLED_TEST_SQLITE_HEAP_LIMIT`):
  - `list_repos` over one cached patch of 12 MiB of JSON ends the process with 71 and the backstop's line, unanswered.
  - Since heartwood #34, 32 MiB of cached patch JSON in 64 KiB patches is counted with no sort: `list_repos`, `repo_info` and `node_info` answer, and the service stops cleanly. With the old counts, `list_repos` ended the process with 71 there.
- `token_compat` adds two checks. **D7**, heartwood's readers: a database made read-write in DELETE and in WAL mode, opened again read-only, its writer open and then closed, with a sort past the cache and temp files in memory. Every process kind requires it. **D7.temp**, the same sort with SQLite's default temp store, in main's environment, is recorded only. On the Windows 11 machine every run passed D7; the control passed D7.temp, and every restricted run failed it (`create=refused(5)`, `error(14)`).

### 2026-12-06, the administrator account (#619)

**Seen** on the same Windows 11 25H2 machine, in an administrator account under UAC, not elevated: its filtered token, at Medium, with Administrators and "Local account and member of Administrators group" (S-1-5-114) deny-only. The account is a Microsoft account, signed in at the console. The build pinned cored-v0.39.0, ipfsd-v0.6.1, radicled-v0.4.2 and colibrid-v0.2.0. Every service's walk was refused at each grant's directory, on a fresh profile, after writing nothing: `reading an entry's DACL and label: Win32 error 5`, with `refused` equal to its number of grants (4 for `serve`, 2 for radicled, 1 for ipfsd and for each colibrid). Each served on step 1 (`job`, `files` `blocked`). Every ACL on the way gave the account full control, with no deny entry and no label. The same build in a standard account on the same machine relaunched every service under the token. A private window's ipfsd, which has no read-write grant and so walks nothing, relaunched there too.

**The read** ([as built](#2026-12-04-as-built-wsb-38); `fc-service`'s `confine/acl/walk.rs`): under the initial token, the walk opens each grant's directory by its path with `READ_CONTROL | WRITE_DAC | WRITE_OWNER`, plus `FILE_READ_ATTRIBUTES` and `FILE_LIST_DIRECTORY`, or with `READ_CONTROL` alone where that open is refused. It then reads `DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION` through that handle (`GetSecurityInfo`, `SE_FILE_OBJECT`) and spells them as SDDL (`ConvertSecurityDescriptorToStringSecurityDescriptorW`). Both parts need only `READ_CONTROL`, which every open that succeeded holds. Nothing asks for the SACL, `ACCESS_SYSTEM_SECURITY` or the owner. So the kernel's check on the read can't refuse it, whoever owns the entry: an owner's implicit rights, which a deny-only Administrators membership would lose, aren't needed when the DACL grants the user, and `SeSecurityPrivilege`, which the filtered token lacks, isn't asked for. The refusal came from one of the two user-mode calls, and the release's text didn't say which: both refusals shared one step name.

**What CI shows** (the new `confine-logon` workflow): GitHub's runners run elevated, so the job makes a local administrator and a standard user, logs each on as a desktop logon does (`LogonUserW`, `LOGON32_LOGON_INTERACTIVE`), and starts the confinement test's copy under each token (`CreateProcessWithTokenW`). The administrator's token reads back `Limited`, with Administrators deny-only: UAC's filtered token. Under each account the copy runs the toy service as main starts a service, with directories its own token makes in its own profile, under S0 and S1, and under S0 on a grant that BUILTIN\Administrators own. Every start relaunched under the restricted token, its walk finished with nothing refused, and its checks passed. So the filtered token alone, its deny-only groups, and an Administrators-owned grant don't cause the refusal, on Windows Server 2025.

**What CI can't make:** the initial token restricts with every SID of the broker's own token. CI's logon token already holds CONSOLE LOGON (S-1-2-1), INTERACTIVE and NTLM Authentication (S-1-5-64-10). The machine's held instead a Microsoft account's SIDs (MicrosoftAccount, S-1-11-96-…, and Cloud Account Authentication, S-1-5-64-36) and LOCAL (S-1-2-0). An experiment on the diagnosis branch logged the same local administrator on with those three groups added (`LogonUserExExW`, under SYSTEM's token for `SeTcbPrivilege`): its filtered token held all three, and every case passed again. The same experiment on GitHub's Windows 11 runner (`windows-11-arm`, build 26200, the machine's build on ARM64) passed every case too. So neither the groups nor Windows 11's client build is enough. A real Microsoft account's logon (CloudAP's session and token) is what CI can't make, so CI can't reproduce the quirk; the case stands as the filtered-token and standard-user coverage it is.

**Reproduced in the real account** (2026-12-06, the user, over RDP, from a non-elevated PowerShell): the diagnosis below, the confinement test's copy with a walk that reports each read apart, run as `--logon-copy probe <file> none`. Its token: `Limited`, Administrators and S-1-5-114 deny-only, owned by the user, Medium, with the Microsoft account's SIDs, LOCAL, CONSOLE LOGON and a logon SID. Under S0 and under S1 the toy's walk was refused on a fresh grant in the account's `%LOCALAPPDATA%\Temp`, made and owned by that token, its DACL `(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<user>)`, and each start fell back to step 1. On the refused entry's handle (granted access `0x1e0081`: `READ_CONTROL | WRITE_DAC | WRITE_OWNER | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY`, the walk's change open):
- `GetSecurityInfo(SE_FILE_OBJECT, DACL | LABEL)`, the walk's read: **error 5**;
- `GetSecurityInfo` for the DACL alone, the label alone, the owner, the group, the DACL with the owner: each answered;
- `GetKernelObjectSecurity` for the DACL and the label together, and each alone: each answered, and each spelled as SDDL;
- the thread held no impersonation token after the refused call. The open just before it had used the initial token: under the child's primary token, whose restricting SIDs are G, Users and W, the grant's DACL grants nothing, and that open would be refused. So the refused call also left the thread on its primary token, and every later open of the walk was refused with it.

So the refusal is `GetSecurityInfo`'s own, in user mode, for exactly the DACL and the label asked together in that token, whatever the kernel would answer for the handle.

**The fix** (#621): the walk reads each entry's DACL and label through its handle with `GetKernelObjectSecurity` (`fc_sys::sandbox::acl::SecurityDescriptor::of_kernel_object`), the kernel's own query and the twin of `SetKernelObjectSecurity`, which the walk already writes with. The kernel read returns the descriptor as stored. `GetSecurityInfo` isn't only that: on windows-latest it marked a temporary directory's DACL entries inherited (`ID`) for a DACL read alone, where the stored DACL and both reads of the DACL and the label together had no such mark. So it computes part of what it returns, and its refusal in the real account plausibly comes from that work. The walk compares entries without that mark (`unmarked`), so what it decides is unchanged. `fc-sys`'s test `the_kernel_read_holds_get_security_info_s_entries` checks this on an ordinary directory and a file in it, before and after a Low label and an entry for G: the kernel read of both parts holds `GetSecurityInfo`'s entries, in the same order, without the mark, and each part read alone is that part of the read of both. The walk's own suites pass with the kernel read unchanged (`acl_walk`: 17 tests; the confinement test's 35 relaunch cases; `confine-logon`). One path, not a fallback: a refusal of the kernel read is a refusal.

**Why it is sound** for this design's threat model: the read only decides whether an entry already has G's entry and the label. The grant model is unchanged: the same handle, the same open and its rights, the same SDDL comparison, the same writes, under the same initial token. The kernel read needs `READ_CONTROL` on the handle, as `GetSecurityInfo` did, so it reads nothing the walk couldn't. And the thread keeps its impersonation, so no part of the walk runs on another token than the one design 0010 gives it.

**Also changed:**
- The walk's refusal names its call: `reading an entry's DACL and label (GetKernelObjectSecurity)` or `spelling an entry's DACL and label as SDDL (ConvertSecurityDescriptorToStringSecurityDescriptorW)`. Still never a path.
- `fc-sys` gains two test-only calls behind `test-sandbox`: `token::logon_interactive` (`LogonUserW`) and `process::spawn_with_token` (`CreateProcessWithTokenW`, which leaves the window station and desktop to its caller, so the test grants the account both).
- The `confine-logon` workflow runs on every pull request and push to main that touches confinement's code or tests. RELEASING's Windows 5a rows name its line, and 5b's administrator row asks for each service's report and the walk's refusal text, and for the account's kind.
- Users get the fix with the next release of each service that builds `fc-service`: freedom-cored, freedom-ipfsd, freedom-radicled and freedom-colibrid.
