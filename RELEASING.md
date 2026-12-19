# Releasing freedom-cored

Freedom Browser ships `freedom-cored` inside the app. Each freedom-browser
change that needs a newer core pins a freedom-core release (design 0001,
"Migration in freedom-browser").

0. **Notices.** The archives ship freedom-core's licence and two notice
   files next to the binary.
   - `LICENSE` is the repository's own, MPL-2.0. The Package step checks
     that each archive holds it, byte for byte.
   - `THIRD-PARTY-NOTICES` is generated and committed. It holds the licenses
     and notices of every crate statically linked into `freedom-cored` on any
     release target, plus the toolchain's runtime: the standard library's
     out-of-tree crates and compiler-builtins, and, on Linux, musl and LLVM's
     libunwind and crt objects (texts in `notices/`). It also names the one C
     library a crate builds into the binary: **SQLite 3.54.1**
     (`libsqlite3-sys`'s amalgamation, `bundled`), public domain. Its entry
     (`NATIVE` in the script) is tied to that `libsqlite3-sys` version, so a
     new one fails until it is re-checked.
   - `THIRD-PARTY-NOTICES-rust-std.html` is the Rust project's notice file for
     the standard library, which the release workflow copies from the
     toolchain.

   CI fails when `THIRD-PARTY-NOTICES` is stale. After a dependency change,
   run `cargo fetch --locked && python3 scripts/third-party-notices.py` and
   commit the result. When `rust-toolchain.toml` moves, the script refuses to
   run until the runtime list is re-checked: the musl version Rust bundles,
   the LLVM commit and the std crates. Then update `TOOLCHAIN` in the script.
   Anything that ships the binary, such as Freedom Browser, must ship both
   files with it.
1. **Bump the version** in a PR: `version` under `[workspace.package]` in
   `Cargo.toml`, **and** the lockfile, which records every workspace package's
   version: run `cargo check --workspace` and commit the updated `Cargo.lock`.
   The release builds with `--locked`, so a stale lockfile fails it.
   The repository's other workspaces take workspace crates by path, so
   their lockfiles record those versions too, and CI builds them with
   `--locked`. In each, run `cargo metadata --offline --format-version 1`,
   which rewrites only the path crates' version lines, check that
   `cargo metadata --locked --offline --format-version 1` then passes, and
   commit its `Cargo.lock`; the diff should hold version lines only.
   (`cargo update -p <crate> --offline` also re-resolves unrelated
   dependency selections, so don't use it here.)
   `find . -name Cargo.lock -not -path '*/target/*'` lists them all.
   `core.hello` reports this version as `core_version`.
2. **Tag the merged commit on `main`** once the bump PR records step 5's
   Windows results, CI is green at its head, and the merged commit's tree
   equals that head's ([below](#when-main-moves-under-a-bump-pr)):
   `git tag cored-vX.Y.Z <commit> && git push origin cored-vX.Y.Z`. Only a
   tag push publishes, and only if the tag equals `cored-v` + the workspace
   version. The service binaries get their own tags (`ipfsd-v*`,
   `radicled-v*`; designs 0007 and 0008). Releases up to 0.5.0 were tagged
   `vX.Y.Z`.
3. **The Release workflow** builds every target with a read-only token,
   smoke-tests the four native builds (`x86_64-apple-darwin` is
   cross-compiled on Apple Silicon and only built), and hands the archives to
   the publish job. That job runs no repository code:
   - it checks every archive against its checksum and assembles `SHA256SUMS`;
   - it attests build provenance for every archive and for `SHA256SUMS`
     ([below](#build-provenance));
   - it creates a draft release with all assets (`--verify-tag`), and
     publishes it.

   | Asset | Target |
   |---|---|
   | `freedom-cored-vX.Y.Z-darwin-arm64.tar.gz` | `aarch64-apple-darwin` |
   | `freedom-cored-vX.Y.Z-darwin-amd64.tar.gz` | `x86_64-apple-darwin` |
   | `freedom-cored-vX.Y.Z-linux-amd64.tar.gz` | `x86_64-unknown-linux-musl` (static) |
   | `freedom-cored-vX.Y.Z-linux-arm64.tar.gz` | `aarch64-unknown-linux-musl` (static) |
   | `freedom-cored-vX.Y.Z-windows-amd64.zip` | `x86_64-pc-windows-msvc` (static CRT) |

   The bundled SQLite is C (design 0013, "Where SQLite lives"). The musl
   builds compile it with Zig 0.15.2, `release-ipfsd.yml`'s pin
   (`scripts/zig-install.sh`, the PyPI wheel by sha256, with
   `scripts/zig-cc` and `scripts/zig-ar` as the target's `CC` and `AR`); the
   Rust link is unchanged. macOS and Windows use the runner's compiler.
   Every job sets `LIBSQLITE3_SYS_USE_PKG_CONFIG=0`, so the bundled SQLite
   is the one linked, and the build refuses `LIBSQLITE3_FLAGS` and
   `SQLITE_*` variables, which would be compiled in. Each native build also
   runs the `sqlite` module's tests, optimized, for its target.

4. **Pin it in freedom-browser** (`scripts/fetch-freedom-cored.js`): the tag,
   plus the SHA-256 of the release's `SHA256SUMS`, which the publish job
   prints. That digest is the in-repo trust root: a release whose binaries
   and checksums were swapped together no longer matches it. The archive
   names keep `vX.Y.Z` (the table above), so from the first `cored-v*` release
   on, the fetch script derives them from the tag without its `cored-`
   prefix.
5. **Confinement on Windows, before the tag** (design 0017, "Windows: the
   relaunch, as built"; 0010's Amendments, 2026-12-03). From the release
   commit's Windows CI (`test (windows-latest)` at the bump PR's head),
   the bump PR records:
   - `serve`'s step-2 report, which `serve_confined`'s
     `the_hello_reports_the_confinement` writes to that job's log
     (`freedom-cored serve confinement (windows): REPORT {...}`) and its
     summary:
     `restricted-token+job`, `files` `partial` with the gaps `acl_grants`
     and `attributes`, `exec` `partial` with `parent_process`, `ipc`
     `unavailable` with its reason, `network` `unavailable`, each of
     `mitigations` `set`, and `walk` `finished`. A fallback to step 1 on CI
     (`files` `blocked` or `unavailable`) is a finding;
   - the restricted token's verdict: the `token-compat verdict` line that
     fc-service's `token_compat` test prints in the same job. A verdict
     that differs from the amendment's, in the mechanism or in `serve`'s
     configuration (S0-L), is a finding;
   - the relaunch as other accounts (#619): the line `confine: every logon
     case passed`, with its run's id, from a `confine-logon` run at the
     bump PR's head (`confine-logon.yml`, a workflow of its own). A local
     administrator's filtered token and a standard user's each relaunch
     the toy service under S0, S1, and S0 on a grant Administrators own,
     each `restricted-token+job` with its walk finished. The workflow
     starts by itself, on a pull request or a push to `main`, only when
     the change touches its paths: fc-service's confinement code and test
     (`crates/fc-service/src/confine/**`, `src/confine.rs`,
     `tests/confine.rs`, `tests/confine/**`), fc-sys's sandbox and Windows
     calls (`crates/fc-sys/src/sandbox/**`, `src/windows.rs`), both crates'
     `Cargo.toml`, the root `Cargo.lock`, `rust-toolchain.toml` and the
     workflow itself. A cored bump moves the root `Cargo.lock`, so its PR
     starts a run at each head: take that run where it ran at the head
     being tagged. Otherwise, and for every service's bump, whose diff
     touches none of those paths, dispatch it on the bump branch once its
     head is the one to be tagged
     (`gh workflow run confine-logon.yml --ref <branch>`), and check that
     the run's commit is that head. Main's latest run is no substitute: it
     ran at whatever commit last touched those paths.

**If a run fails:** a failed build publishes nothing. If the publish job fails
after creating the draft, check that the release is still a **draft**, delete
it (`gh release delete cored-vX.Y.Z --yes`, keeping the tag), and re-run the
workflow. Never replace assets of a published release; cut a new version.

**Repository settings:** enable immutable releases, so a published release's
assets and tag can't be changed (enabled), and restrict who can push
`cored-v*` tags (and `ipfsd-v*` and `radicled-v*` later) with a tag ruleset.

The binaries are not code-signed here. freedom-browser's packaging signs
them with the app (macOS) like its other bundled helpers.

A manual run of the workflow (`workflow_dispatch`, on any ref) builds and
smoke-tests every target without publishing.

**A job cancelled for want of a runner** (cored-v0.41.0's darwin-amd64 build
on its tag's run, 2026-12-07) proved nothing either way. Re-run only that
run's failed and cancelled jobs (`gh run rerun <run id> --failed`): the jobs
that passed stand, and the run counts, as a dry run or a release, once every
job has passed. The publish job waits for every build, so a tag's run
publishes only then.

The same holds for the bump PR's own CI, Services and Colibri runs: on
2026-12-10 GitHub's macOS arm64 runners were short all day, and jobs on
them ended "The job was not acquired by Runner of type hosted even after
multiple attempts" with no steps. Re-run each such run's failed jobs until
they have run; "green at the bump PR's head" means every job has run and
passed. After a `--failed` re-run, the jobs that passed are copied into the
new attempt under new job ids and the commit's check list briefly drops
them; cite a line from the attempt whose job printed it
(`gh api repos/<repo>/actions/runs/<id>/attempts/<n>/jobs`), and read a
job's log through `gh api repos/<repo>/actions/jobs/<job id>/logs` when
`gh run view --log` comes back empty.

## When main moves under a bump PR

Main can move while a bump PR waits for its rows: another release, or any
other merge. On 2026-12-06 the cored bump merged while the ipfsd and
colibrid bumps were open, and each of those merged main again after it. For
the core and every service alike:
- **Merge main into the bump branch.** Never rebase it: the rows already
  recorded name its commits.
- **Re-sync every lockfile.** The repository's workspaces take workspace
  crates by path (step 1), so one bump's merge moves the path crates'
  version lines in other workspaces' lockfiles: a cored bump moves them in
  the root's, the fuzz workspace's, and ipfsd's, colibrid's and
  radicled's. In each (`find . -name Cargo.lock -not -path '*/target/*'`),
  `cargo metadata --locked --offline --format-version 1` must pass; where
  it doesn't, run step 1's `cargo metadata --offline --format-version 1`
  there and commit the version lines. Grep the lockfiles for the old
  version too: a crate added to main while a cored bump is open carries
  it (#565's `fc-bee`, while 0.37.0's bump was open). The PR's diff
  against main is then the bump's lines alone again, and the body's list
  of what the release carries is redone from `git log`.
- **Redo the CI rows and `confine-logon` at the new head.** Every line
  step 5 (or 5a) copies from CI comes from the head being tagged. A cored
  bump's PR starts `confine-logon` again, since its diff still holds the
  root `Cargo.lock`; a service's bump dispatches it again (step 5).
- **Redo the dry run only if something the service builds changed:** its
  sources, the path crates it links, its lockfile beyond those crates'
  version lines, its release workflow, `rust-toolchain.toml`, the notices
  script or `LICENSE`. Then run the workflow on the branch again and redo
  at least the Linux x86-64 binary's rows and the CI rows. A merge that
  moves only path crates' version lines leaves the dry run standing, but
  the tagged binary's bytes can then differ from the dry run's (the
  crates' versions go into the build), so the next release's "before"
  rows use the published binary, not this dry run's.
- **Merge concurrent bumps one at a time.** Since one bump's merge moves
  the others' lockfiles, each bump still open merges main after it,
  re-syncs, and is green again at its new head before it merges.
- **Tag only when the merge commit's tree equals the green head's tree**
  (`git diff --quiet <head> <merge commit>`). Merge main in again if it
  moved after the head, so the squash merge's tree is the head's. Then
  the head's CI, rows and dry run are the tagged tree's, and the tag
  needn't wait for main's own runs at the merge commit (main's CI queues
  behind its vectors job). If the trees differ, main moved between the
  head and the merge: wait for main's CI at the merge commit, and redo the
  rows the difference touches, before tagging.

## Build provenance

The publish job signs SLSA build provenance for each archive and for
`SHA256SUMS` (`actions/attest`, through Sigstore). It ties each file's digest
to this repository, `release.yml`, the tagged commit and the workflow run. So
a file uploaded by hand, or built anywhere else, fails verification even if
its checksum is right. Check a download with:

```sh
gh attestation verify freedom-cored-vX.Y.Z-linux-amd64.tar.gz \
  --repo solardev-xyz/freedom-core \
  --signer-workflow solardev-xyz/freedom-core/.github/workflows/release.yml \
  --source-ref refs/tags/cored-vX.Y.Z \
  --deny-self-hosted-runners
```

- **Releases up to 0.5.0 have no build provenance.** As immutable releases,
  they carry only GitHub's release attestation
  (`https://in-toto.io/attestation/release/v0.2`). That one is signed by
  GitHub's release service. It binds the assets to the tag and its commit,
  but says nothing about what built them.
- **freedom-browser's CI is to verify the provenance** of every pinned
  asset, as above, besides the pinned digests (design 0001, *Packaging and
  release*). That freedom-browser change is pending. The pins remain what
  a local build checks.

# Releasing freedom-ipfsd

`services/freedom-ipfsd` (design 0007) is released on its own tags,
`ipfsd-vX.Y.Z`, by `.github/workflows/release-ipfsd.yml`. That workflow has
the same shape as freedom-cored's: build jobs with a read-only token, and one
publish job that runs no repository code.

0. **Notices.** `services/freedom-ipfsd/THIRD-PARTY-NOTICES` is generated and
   committed:
   `(cd services/freedom-ipfsd && cargo fetch --locked) && python3 scripts/third-party-notices.py --binary freedom-ipfsd`.
   CI fails when it is stale. Besides the crates and the runtime, it lists
   **SQLite 3.54.1** (`libsqlite3-sys`'s amalgamation, `bundled`), public
   domain, with the dedication its source carries, tied to that exact
   `libsqlite3-sys` version, so a new one fails until its entry (`NATIVE`
   in the script) is re-checked. Every shipped crate that declares `links`
   must be such an entry, or be listed in the script's `LINKS_CHECKED` with
   why its own files cover it. The archives also ship
   `THIRD-PARTY-NOTICES-rust-std.html` from the toolchain that built them,
   and the repository's `LICENSE` (MPL-2.0) beside THIRD-PARTY-NOTICES,
   which the Package step checks each archive holds, byte for byte.
1. **Bump the version** in a PR: `version` in
   `services/freedom-ipfsd/Cargo.toml`, and its own `Cargo.lock`'s line
   for the package, by hand; then `cargo metadata --locked --offline
   --format-version 1` in `services/freedom-ipfsd` must pass. `ipfs.hello` reports it as
   `service_version`, and it is independent of the core's version.
2. **Tag the merged commit on `main`** once the bump PR records a result
   for every item in step 5a and its CI is green, as for the core (its
   step 2, and [When main moves under a bump
   PR](#when-main-moves-under-a-bump-pr)):
   `git tag ipfsd-vX.Y.Z <commit> && git push origin ipfsd-vX.Y.Z`. Only a
   tag equal to `ipfsd-v` + that version publishes.
3. **The workflow** builds every target, smoke-tests the four native builds
   (usage exits 64), and checks that each Linux binary needs glibc 2.17 at
   most, no library but glibc's and `libgcc_s`, and exactly one program
   interpreter, the architecture's standard glibc loader. For every target it
   checks that the binary names no `FREEDOM_IPFSD_TEST_*` variable, which
   only the `testhooks` feature compiles in, and that the release build's
   own command refuses the `testhooks` feature, with and without release
   debug assertions. Then the publish job assembles `SHA256SUMS`, attests
   every archive and `SHA256SUMS`, and publishes.
   - **Linux links glibc 2.17 dynamically** (design 0007, open question 6).
     `cargo-zigbuild` builds with `--target <triple>.2.17`: Zig compiles the
     C code (SQLite, `ring`, BLAKE3) and links against its copy of glibc
     2.17's symbols, adding glibc's startup objects and LLVM's libunwind,
     which THIRD-PARTY-NOTICES lists. The job installs Zig 0.15.2 and
     cargo-zigbuild 0.23.4 from their PyPI wheels, pinned by sha256. When
     the Zig pin moves, re-check what it links statically (`NATIVE` in
     `scripts/third-party-notices.py`).

   | Asset | Target |
   |---|---|
   | `freedom-ipfsd-vX.Y.Z-darwin-arm64.tar.gz` | `aarch64-apple-darwin` |
   | `freedom-ipfsd-vX.Y.Z-darwin-amd64.tar.gz` | `x86_64-apple-darwin` |
   | `freedom-ipfsd-vX.Y.Z-linux-amd64.tar.gz` | `x86_64-unknown-linux-gnu` (glibc ≥ 2.17) |
   | `freedom-ipfsd-vX.Y.Z-linux-arm64.tar.gz` | `aarch64-unknown-linux-gnu` (glibc ≥ 2.17) |
   | `freedom-ipfsd-vX.Y.Z-windows-amd64.zip` | `x86_64-pc-windows-msvc` (static CRT) |

4. **Pin it in freedom-browser**, as for the core: the tag, plus the SHA-256
   of the release's `SHA256SUMS`. The fetch script for the second asset is
   0007's step 6.
5. **Confinement, before shipping** (design 0010, Tests, *Before shipping*).
   CI runs source builds on one recent kernel per architecture. It can't
   show the release binaries, the oldest kernels or the missing-right
   cases. Two lists follow: what must have a result before the tag, and what
   must have one before a signed browser release ships the tag. Note each
   item with its result, "not run" and why, or a finding.

   **5a. Before the tag.** Run these on the release binaries from a manual
   run of `release-ipfsd.yml` on the bump PR's branch, which builds every
   target without publishing. Record the results in the bump PR; step 2
   waits for them. Everything here runs on one Linux x86-64 host and in CI:
   - **The kernel cases,** on the host's kernel and in containers on it. A
     case the host's kernel can't show is simulated by a container's seccomp
     profile, and its result says it is a simulation:
     - without Landlock, simulated by `ENOSYS` for Landlock's calls: `files`
       is `unavailable` and seccomp still holds;
     - before 5.11, simulated by `ENOSYS` for `close_range`, with one
       inherited descriptor: the entry's `fcntl` fallback, and exactly one
       re-exec;
     - in a container whose seccomp filter refuses Landlock's calls
       (`EPERM`): `blocked`, and the service runs;
     - the host's ABI, with its statuses and gaps. From ABI 4, `socks5`
       refuses TCP to any port but the proxy's;
     - ABI 1, 2 and 3: `partial`, with the gaps named, from CI's harness,
       which caps the ABI on a source build.
   - **The release runtime,** in containers: glibc 2.17 (the oldest the
     asset table claims), 2.25 (the oldest the browser runs on), another
     before 2.34, and a current one:
     - each with a first lookup after confinement and none before it, with
       and without `resolve` and `mdns4_minimal` in `nsswitch.conf`;
     - `confinement`'s `resolution` matches what resolves, for every lookup
       through the system's configuration: the gateway's HTTP requests and
       libp2p's `/dns*` dials. DNSLink and Bitswap's expansion of provider
       names ask the DoH endpoint `ipfs.start` configures;
     - on glibc 2.17, a load completes confined. Below 2.25 glibc has no
       `getrandom`, so the getrandom crate reads `/dev/random` and
       `/dev/urandom`, which the policy grants.
   - **The network:**
     - `socks5` through Arti on loopback, with a reconnect: Arti restarts
       under a running process, and loads resume;
     - `socks5` through a SOCKS proxy on the LAN
       (`--network socks5:<a private address>:<port>`);
     - **direct libp2p TCP and QUIC** to a controlled local peer (an offline
       Kubo, or a second `freedom-ipfsd`), announced by a local delegated
       router, one transport at a time, and checked from the peer's side.
       Public providers often answer over HTTPS, which shows neither
       transport.
   - **SQLite:** the persistent process's store under the release policy,
     with its journal and WAL checkpointed. Also a full store, at the
     browser's 256 MiB target, whose eviction scan spills past the page
     cache and completes in memory (`tests/store_confined.rs` shows the
     control).
   - **An inherited descriptor** without close-on-exec: one re-exec at entry
     ("re-executed once at entry"), and the service serves.
   - **Measured,** all confined: cold start to `ipfs.hello`; a load over TCP
     and one over QUIC from the local peer; a `socks5` load through Arti,
     and how long loads take to resume after Arti restarts.
   - **macOS and Windows, in CI at the bump PR's head,** on source builds:
     - macOS's hello report;
     - fc-service's confinement test, which prints the `KERN_PROCARGS2`
       result and the Mach rights held at the confinement point;
     - Windows's report: step 2's, since the service relaunches under the
       restricted token (0010's Amendments, 2026-12-03; WSB-5 to WSB-8), as
       its own Windows suite prints it from the release commit's CI:
       `restricted-token+job`, `files` `partial`
       with the gaps `acl_grants` and `attributes`, `exec` `partial` with
       `parent_process`, `ipc` `unavailable` with its reason, `network` and
       `mitigations` as step 1's, and `walk` `finished`. A fallback to step 1
       (`files` `blocked` or `unavailable`) on CI is a finding;
     - **freedom-ipfsd relaunches both processes** (WSB-6, S1-L), so its
       Windows report is step 2's: the two lines starting `freedom-ipfsd
       step-2 report`, the persistent process's in `direct` mode and the
       ephemeral process's in `socks5` mode, that `tests/confinement.rs`
       writes into the log and the summary of the job `freedom-ipfsd test
       (windows-latest)` at the release commit, copied into the bump PR. The persistent process's `walk` has
       written at least one entry (its new data directory), and neither has
       refused one. The same job's `once_confined_*` tests pass under the
       token: a file only the user is granted refused from the main thread,
       a runtime worker and a blocking-pool thread; `cmd.exe` refused with
       367 (the child-process policy); and the system's DNS configuration
       and NAT64 discovery's OS resolvers read (`GetAdaptersAddresses`, the
       Tcpip keys) and answering over UDP, with `FC_NAT64_TEST_OS_RESOLVERS`
       set;
     - the relaunch itself, from fc-service's confinement test on Windows in
       the release commit's CI: the relaunched toy service's report
       (`confine relaunch-s0-libuv-job: REPORT {...}`) and the line
       `confine: every case passed`, which covers each forced fallback, the
       relayed exit codes, the handle check's refusals and the window
       station's DACL;
     - the relaunch as other accounts (#619): the line `confine: every
       logon case passed`, with its run's id, from `confine-logon` at the
       bump PR's head, as for the core (its step 5). A service's bump
       doesn't start that workflow, so dispatch it on the bump branch
       (`gh workflow run confine-logon.yml --ref <branch>`);
     - fc-service's confinement test on Windows: `cmd.exe` refused, inside a
       job made as libuv makes one and with none;
     - the restricted token's verdict (0010's Amendments, 2026-12-03): the
       `token-compat verdict` line that fc-service's `token_compat` test
       prints in the release commit's Windows CI (`test (windows-latest)` at
       the bump PR's head), copied into the bump PR. A verdict that differs
       from the amendment's, in the mechanism or in a process kind's
       configuration, is a finding.

     The dry run's native macOS and Windows builds pass the workflow's smoke
     test.

   From `ipfsd-v0.6.2`, rows on the dry run's Linux x86-64 release binary:
   **the DNS configuration follows the system's** (design 0010, "Name
   resolution through glibc"; freedom-core #616 and #618, and from
   `ipfsd-v0.6.3` #630, for #629). The release binary reads
   `/etc/resolv.conf` alone (only a `testhooks` build reads a fixture), so
   each run is a container on the host's network, the service spawned as
   main spawns it, whose `/etc/resolv.conf` is a file bind-mounted
   read-only and rewritten in place, keeping its inode: Landlock grants a
   resolv.conf in `/etc` by its inode, and one replaced there by a rename
   isn't read again (0010's known limit). It names the harness's own
   nameservers on loopback: A at the start, then B. Only they answer the
   delegated router's name (a short TTL), and the router closes each
   connection, so each request looks its name up again. Each run's first
   load, through A, is of a block nobody holds, so the process knows no
   peer after it, and every later load reaches the local peer only through
   the router. The previous release's binary, run the same way, is the
   before:
   - **the 30 s read** (a persistent process; A still answering): the
     configuration rewritten to name B, and a load 31 s later. Its lookup
     reads the configuration first and asks B: 200. `ipfs.stats`'
     `network.dns` goes from generation 0 to 1, and the service logs one
     `dns configuration changed` line, with `servers` (a count) and
     `generation`. No address is in it, or anywhere in the log;
   - **a lookup that fails** (`options timeout:2 attempts:1` in both
     texts; an ephemeral process): the configuration rewritten to name B
     and A made silent, then, once the router's name has left the cache, a
     load. Its lookups through A fail inside the routing request's 10 s,
     and it returns 502. The configuration is read as they fail
     (generation 1), and the next load asks B: 200;
   - **the resolver's default timeouts** (no `options` line: 5 s a try,
     then two more tries), once with A silent and once with A's port refusing (a
     refusing port behaves as a silent one: the resolver's unconnected UDP
     socket never sees the refusal): the first load after the switch asks
     A alone and returns 502 when the routing request drops it at 10 s.
     From `ipfsd-v0.6.3` that drop reads the configuration (generation 1),
     and the next load asks B: 200.

   In 0.6.3's run, with the defaults, the next load returned 200 about 16 s
   after the switch, in both runs. On 0.6.2 the change waited for the 30 s
   read, the first 200 at 58.6 s (#627's observation 1), and 0.6.1 never
   read the configuration again (#616).

   From the same release, the release commit's Windows CI
   (`freedom-ipfsd test (windows-latest)` at the bump PR's head), each
   test's `... ok` line: `tests/dns_refresh.rs`'s
   `a_changed_configuration_reaches_the_next_lookup`,
   `a_lookup_that_reaches_no_server_reads_the_configuration_again` and,
   from `ipfsd-v0.6.3`,
   `a_lookup_dropped_after_its_servers_stayed_silent_reads_the_configuration_again`,
   each through the persistent process relaunched under the restricted
   token; and the unit tests
   `dns::tests::direct_follows_the_systems_configuration` (the runner's
   adapters' servers, read and read again) and
   `dns::tests::socks5_reads_no_configuration`.

   From `ipfsd-v0.6.4`, **NAT64 discovery beside a stale resolver**
   (freedom-core #642, for #615), on the release binary with the harness's
   resolvers on loopback, and the previous release's binary as the before:
   - a silent resolver listed beside an answering one: the service logs
     discovery `unknown` once and then nothing more over 100 s (0.6.3
     logged `pending` then `unknown` every round);
   - a resolver that answered, then goes silent: `pending` once;
   - a resolver whose port refuses: `pending` every round, as before.
   On Linux each resolver is its own group, so the adapter grouping itself
   shows only on Windows and macOS: fc-nat64's tests in Windows CI cover it
   (the radicled section lists them), and 5b's real-desktop check covers
   the stale RDNSS resolver after a renumbering.

   **5b. Before a signed browser release ships the tag.** Run these on the
   signed, packaged browser that pins the tag, and record the results in
   that browser release's PR. A failure here blocks that browser release,
   and its fix ships as a new tag:
   - **macOS,** on the signed release build, by hand on every supported
     version CI doesn't run (from macOS 12, the browser's floor, to the
     newest; CI runs only `macos-latest`):
     - `confinement` reports `seatbelt` with `files` and `exec` `enforced`,
       `ipc` `partial` with the gap `process_args` (0010's `KERN_PROCARGS2`
       gap, unless the probe below shows the signed build closes it), and
       `network` `none` in `direct` mode, `enforced` in `socks5`;
     - the contract suite confined: DNS, TLS, the store's file
       operations, NAT64 discovery, and `socks5` through Arti on loopback
       and through a LAN proxy;
     - **direct libp2p QUIC, end to end,** in `direct` mode: a load from a
       controlled peer announced by a local delegated router with its
       `quic-v1` address alone, as in 5a, checked from the peer's side,
       and the same over TCP. CI shows only QUIC's sockets under the
       profile: an unconnected UDP socket's reply, with no peer;
     - `fc-service`'s confinement test (`cargo test -p fc-service --test
       confine`, with stdio alone), which also prints the Mach rights held
       at the confinement point;
     - whether a confined service can read the running app's arguments and
       environment through `KERN_PROCARGS2`, the gap 0010 records: note the
       answer for the signed, hardened build;
     - Seatbelt's calls are private: a version where the profile no longer
       applies exits 77, and that release waits for a fix.
   - **Windows, on a real desktop** (0010's "What CI can't show"): the
     packaged browser installed per user, on each client version at hand
     (10 22H2, 11 24H2, 11 25H2), with Defender's real-time scanning on,
     once as a standard user and once as an administrator under UAC:
     - main's log has each relaunched process's confinement line with
       `restricted-token+job`, `files` `partial`, and `acl_grants` and
       `attributes` among the gaps: freedom-cored `serve`, ipfsd's persistent process,
       radicled's `serve`, and colibrid's process for each chain in use. A
       private window adds ipfsd's ephemeral process and colibrid's private
       one, and Myotis's checkpoint check adds colibrid's `checkpoint`
       process (logged from freedom-browser#1434). A fallback to step 1 is
       a finding;
     - **the administrator account,** not elevated: Freedom started from
       the Start menu in an account that is a member of Administrators,
       with UAC on, so its token is the filtered one (`whoami /groups`
       shows `BUILTIN\Administrators` as "Group used for deny only" and
       `Medium Mandatory Level`; record that output, and whether the
       account is a Microsoft account or a local one). Each of the four
       services, freedom-cored `serve`, ipfsd, radicled and colibrid,
       reports `restricted-token+job` in its confinement line, with `walk`
       `finished` and nothing `refused`, on a fresh profile and on one an
       earlier release used. An ACL walk stopped unfinished with a refusal,
       or a fallback to `job`, is a finding: record the walk's `refusal`
       text, which names the call that refused. In a Microsoft account's
       administrator account `GetSecurityInfo` refused every walk until the
       walk read through `GetKernelObjectSecurity` (#619). CI's `confine-logon`
       job runs the toy service as a local filtered administrator and as a
       standard user, but not the packaged services, a Microsoft account,
       or a desktop session's token;
     - the browser works through each of them: the vault unlocked and a
       message signed, a page through IPFS, a Radicle repository opened, and
       an Ethereum read verified through Colibri;
     - nothing shows on the user's desktop while the services start (no
       window, console or taskbar entry). Defender, Smart App Control and
       WDAC, where on, block or flag nothing; note what each did;
     - the services keep working, or restart once and work, across sleep
       and resume, a network change (another Wi-Fi network, a VPN turned
       on and off), and twenty restarts of the browser;
     - the networks 0010 lists: a home router's DHCP, an IPv6-only
       network with DNS64, and on Windows 11 with DNS over HTTPS on,
       radicled's NAT64 discovery and a Radicle fetch;
     - a profile whose data directory is on FAT or exFAT: the walk skips
       the volume and reports it under `acl_grants`, and the service runs;
     - where at hand: the x64 build on Windows on ARM64, and an EDR product
       besides Defender. Note what each did; a flag on the hidden desktop is
       a finding to answer, not a pass.

     Each case not run is recorded as not run, with its reason. Today's
     Windows build is unsigned (freedom-browser's `release.yml`), so 0010's
     signed per-user install is recorded as not run until it is signed;
     Smart App Control's verdict on the unsigned build is still noted.
   - **The packaged app on each OS,** started each way users start it (the
     desktop entry, a terminal, each Linux package format, macOS's Finder
     and Dock):
     - the services' logs show that the entry's re-exec ("re-executed once
       at entry") seldom happens;
     - on Linux, a descriptor the app inherited without close-on-exec
       reaches the services, and each start re-executes once.
   - **Real kernels,** one per Landlock ABI the report distinguishes, on
     x86-64 and on AArch64 where a machine is at hand. They cover what 5a
     simulated or couldn't reach:
     - without Landlock (before 5.13, or Landlock off at boot through
       `lsm=`): `files` is `unavailable` and seccomp still holds;
     - before 5.11: an inherited descriptor takes the entry's `fcntl`
       fallback, and still exactly one re-exec;
     - ABI 1 (5.13), 2 (5.19) and 3 (6.2): `partial`, with the gaps named;
     - ABI 6 (6.12) and later: `ipc` `enforced`.
   - **The core refuses protocol 1** (design 0009, Streams in the core: the
     handshake). The packaged `freedom-cored` answers a `core.hello` at
     protocol 1 with `protocol_mismatch` (`data: { "core": 2 }`) and exits,
     and the browser speaks protocol 2 with streams. Every tag built since
     protocol 1's removal does so by construction (`freedom-cored`'s
     `only_protocol_2_is_spoken` test pins it); check the pinned binary all
     the same. A tag from before it, 0.10.0 or earlier, still accepts
     protocol 1 and blocks the browser release. To probe `serve` by hand,
     start it as main does: with `--grant-root` (required since 0.28.0)
     and, since 0.39.0, an absolute `--data-dir` and `--lock-dir`, or it
     exits 64 before it reads a hello. A protocol-2 hello must name that
     `--grant-root` as its `grant_root` (and `--user-data-dir`, where given,
     as its `user_data_dir`), or the core refuses it and exits; a protocol-1
     hello is refused before that check.

   `freedom-radicled`'s first release (`radicled-v*`) runs both lists, with
   libgit2's writes in place of SQLite's (a repository created, loose
   objects and packs written, an existing object written again), and
   Radicle's fetch, import and COB writes measured.

   From `radicled-v0.4.0`, `serve` relaunches itself under the restricted
   token on Windows, with S1 and its two grants, the home and its own
   `HOME` (0010's Amendments, 2026-12-03; src/main.rs, `relaunch`), and
   the import process stays on step 1. Its Windows rows, from the release
   commit's CI (`freedom-radicled test (windows-latest)` in `services.yml`,
   at the bump PR's head), each line copied into the bump PR. Where a row
   names tests, the bump PR copies each named test's `... ok` line, since
   the test asserts the row; the other rows are lines their tests print:
   - the step-2 report, as `tests/process.rs` prints it to the job's log
     and summary (`freedom-radicled | rad.hello's report on Windows:
     {...}`): the statuses above, `network` `none` in `direct` mode, and
     `walk` `finished` with nothing `refused`;
   - the probes under the token (`freedom-radicled | the restricted
     token's probes on Windows: {...}`): a file of the user's alone outside
     the grants refused, `localhost` resolved through `getaddrinfo`, and
     NAT64 discovery's resolver list read as the unconfined test reads it;
   - the import's report, still step 1's `job`: `tests/import.rs`'s
     `an_import_after_reconcile_is_signed_and_seeded_and_the_process_exits`
     asserts it on Windows;
   - the fail-stop relayed through the broker as 71: `tests/memory.rs`'s
     `the_backstop_ends_the_process_with_the_heap_exhausted`, which starts
     `serve`. (`a_libgit2_inflate_past_the_cap_exits_71_unanswered` covers
     the import's own 71, on step 1 with no broker.);
   - SQLite's reads under the token (from `radicled-v0.4.1`; 0010's
     Amendments, 2026-12-05), each test's `... ok` line, each through the
     relaunched `serve`: `tests/reads.rs`'s
     `a_repository_whose_patches_pass_the_page_cache_lists` (a COB cache
     past SQLite's page cache, listed and counted), and `tests/memory.rs`'s
     `a_repository_past_sqlites_heap_limit_is_counted_without_a_sort` and
     `a_value_past_sqlites_heap_limit_ends_the_service_with_71`;
   - SQLite's build, in the same job, with no token: `tests/reads.rs`'s
     `sqlite_keeps_temp_files_in_memory_under_a_heap_limit` (both compile
     options, read in the test's own process) and `tests/sqlite_heap.rs`'s
     `a_sort_past_the_heap_limit_fails_with_out_of_memory_instead_of_growing`
     (a process of its own, with a lowered heap limit);
   - the reconcile (from `radicled-v0.4.2`; 0008, Reconciliation), each
     test through the relaunched `serve`: `tests/reconcile.rs`'s
     `a_cob_history_heartwood_leaves_out_is_left_out_not_quarantined`,
     `a_cob_the_store_doesn_t_read_still_quarantines_its_cache`,
     `a_cob_whose_revision_is_missing_still_quarantines_its_cache` and
     `a_clean_home_reconciles_and_is_marked_for_the_run`;
   - the stop in the first gossip window (from `radicled-v0.4.3`; #612,
     #617), through the relaunched `serve`: `tests/gossip_burst.rs`'s
     `a_stop_with_a_gossip_burst_in_hand_is_clean`;
   - a clone bounded by its timeout (from `radicled-v0.4.3`; #614):
     `tests/clone.rs`'s
     `a_clone_past_its_budget_is_failed_and_leaves_the_marker`,
     `a_clone_past_the_clones_cap_is_busy_and_proven` and
     `a_queued_clones_budget_ends_with_its_deadline`; `tests/network.rs`'s
     `a_clone_let_go_of_its_stalled_fetch_leaves_the_peers_counted` (a
     real loopback peer behind a relay that pauses, under the token);
     `tests/writes.rs`'s
     `a_wedged_reactor_answers_each_call_at_its_deadline_and_the_stop_names_them`,
     whose stop names a clone's `seed` with `clone: true`; and the unit
     tests `network::tests::a_timed_out_clone_is_uncertain_and_a_refused_one_is_busy`,
     `network::tests::a_clones_budget_ends_with_its_deadline`,
     `node::tests::a_clones_call_past_its_budget_doesnt_stop_the_look` and
     `node::tests::the_stops_log_says_which_calls_are_a_clones`;
   - `token_compat`'s `D7` and `D7.temp`, from fc-service's `test
     (windows-latest)`: `D7` (a database reopened read-only, its writer
     open and then closed, in DELETE and WAL mode, and a sort past the
     cache with temp files in memory) is required and must pass in every
     run; `D7.temp` (SQLite's
     default temp store, in main's environment) is recorded, not required.
     It fails under the token, which is why the service keeps temp files
     in memory; a pass there under a token is a change to note;
   - fc-nat64's Windows tests, from `freedom-ipfsd test (windows-latest)`
     (fc-nat64 is a member of freedom-ipfsd's workspace; the job sets
     `FC_NAT64_TEST_OS_RESOLVERS=required`): the unit tests' count, with
     `the_loopback_adapter_carries_no_placeholders_route` (Windows only)
     and `the_os_list_reads` each `... ok`, and, from `radicled-v0.4.4`
     and `ipfsd-v0.6.4`, the adapter grouping's tests (freedom-core #642):
     `a_timeout_beside_an_answer_on_its_adapter_doesnt_count`,
     `an_adapter_whose_resolvers_all_time_out_is_unknown`,
     `a_refusal_beside_an_answer_on_its_adapter_still_counts`,
     `a_timeout_waits_for_its_adapters_other_resolvers`,
     `a_resolver_silent_again_publishes_no_pending`,
     `a_resolver_that_answered_then_goes_silent_still_publishes_pending`,
     `a_timeout_excused_last_round_still_ends_a_known_state_at_once` and
     `a_resolver_listed_twice_keeps_every_adapter_that_lists_it`;
   - the `token-compat verdict` line, from fc-service's `test
     (windows-latest)`, as above.

   The dry run's Windows smoke test (`scripts/radicled-hello.py`, on the
   release binary) logs that binary's own report: it must be the step-2
   report too. A fallback to step 1 there, or in CI, is a finding.

   From `radicled-v0.4.4`, a row on the dry run's Linux x86-64 release
   binary: **`rad.connect_seeds` right after a fresh start** (libradicle
   #52 and #53; freedom-core #647). Make 8 runs, each a fresh process on a
   fresh home against the public seeds, and the same 8 on the previous
   release's binary as the before, alternating:
   - start as main does and call `rad.connect_seeds` at once;
   - record each reply's `connected`, its time and its failures list, and
     the node's own count of connected peers at the reply;
   - no failure may read "command channel is not connected", and
     `connected` may never be below the node's own count. Either is a
     finding.
   A dial's subscription is dropped only when a burst of node events
   overflows it during the dial, which the binary can't force:
   libradicle's overflow tests cover the fix, and this row shows it on the
   live network (0.4.3 showed the false failure in 5 of 8 such runs on
   2026-12-10, and 0.4.4 in none of 16 fresh starts).

   From `radicled-v0.4.3`, a row on the dry run's Linux x86-64 release
   binary: **the stop in the first gossip window** (design 0008, *Start,
   stop and reconciliation*; freedom-core #612). Make 8 runs, each a fresh
   process on a fresh home, so the shipped seed book applies, against the
   public seeds:
   - start as main does, call `rad.connect_seeds`, and send `rad.shutdown`
     as soon as it replies;
   - each run must exit 0 and log `the node stopped cleanly; the dirty
     marker is cleared`, with no `node/dirty` left. Record each stop's time
     and `rad.connect_seeds`' `connected`;
   - 8 of 8 must be clean. One that isn't is a finding.

   Only a release build shows the cost of a received announcement's proof
   of work, an scrypt hash of about 70 ms each. A debug build hashes with
   trivial parameters, so CI's `tests/gossip_burst.rs` covers only the
   stop's preemption of the reactor, with each seed slowed at the gate.
   This row is what catches the work on receipt coming back (heartwood
   #36). With radicled 0.4.2, before it, 3 of 8 such stops were clean, at
   1.6–5.0 s. On heartwood #36's pin, 8 of 8 were, in 50–252 ms.

   Also from `radicled-v0.4.3`, on the same binary: **a clone past its
   budget answers and lets go** (libradicle #50; freedom-core #614). Two
   runs, each a fresh process on a fresh home, against the public seeds:
   - start as main does, call `rad.connect_seeds`, then `rad.clone` of a
     repository that takes longer than the budget (heartwood,
     `rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5`) with `timeout_ms` 20,000 and
     progress;
   - the clone answers `failed`, "fetching <rid> timed out", at its
     budget, 20,000 ms. Its outcome is uncertain: the dirty marker names
     the node, and heartwood's fetch may go on (`<rid>.tmp` in storage);
   - then `rad.shutdown`: record the stop's log line and exit. The marker
     must stay, whether the stop is clean or not (it ended at the 5 s
     watchdog, exit 70, in both of 0.4.3's runs). Don't require its
     `waiting_on_node` to list the fetch with `clone: true`: heartwood
     answers a fetch about when the clone's budget ends, so the call leaves
     libradicle's list while heartwood's worker carries on, and the list
     can be empty (`calls: []`). An empty list doesn't show that no fetch
     is still writing. CI's
     `a_wedged_reactor_answers_each_call_at_its_deadline_and_the_stop_names_them`
     shows the flag (above);
   - the next start: `rad.reconcile` gives `was_dirty: true`, repairs the
     clone (`repaired.clones` 1, the `.tmp`) and quarantines nothing, and
     its own stop is clean, the marker cleared.

   With a controlled local peer reached through a relay that pauses
   (#614's test relay), paused once a first clone is fetching:
   - clones of the same repository with a short `timeout_ms` each answer
     `failed` at it, their fetches joined to the stalled one, until 16
     clones' calls wait on the node (`CLONE_WAIT_LIMIT`); the next answers
     `busy` at once ("seed wasn't sent: 16 of the clones' calls are already
     waiting on the node");
   - `rad.stats`' `connected_peers` stays a number, never null, while
     those fetches are listed past their budgets.

   With radicled 0.4.2, before it, heartwood's clone with the same
   `timeout_ms` answered `deadline` at 50 s (`timeout_ms` plus the pool's
   30 s slack), its thread still held.

Failed runs, immutable releases and the tag ruleset work as for the core
(above). Verify a download's provenance with:

```sh
gh attestation verify freedom-ipfsd-vX.Y.Z-linux-amd64.tar.gz \
  --repo solardev-xyz/freedom-core \
  --signer-workflow solardev-xyz/freedom-core/.github/workflows/release-ipfsd.yml \
  --source-ref refs/tags/ipfsd-vX.Y.Z \
  --deny-self-hosted-runners
```

# Releasing freedom-radicled

`services/freedom-radicled` (design 0008) is released on its own tags,
`radicled-vX.Y.Z`, by `.github/workflows/release-radicled.yml`. It has
freedom-ipfsd's shape and targets: build jobs with a read-only token, each
in its own checkout with no cache, and one publish job that runs no
repository code.

0. **Notices.** `services/freedom-radicled/THIRD-PARTY-NOTICES` is generated
   and committed:
   `(cd services/freedom-radicled && cargo fetch --locked) && python3 scripts/third-party-notices.py --binary freedom-radicled`.
   CI (`services.yml`) and the release workflow's first job fail when it is
   stale. Besides the crates and the runtime, it lists the C libraries
   crates bundle and build in, each tied to the exact crate version, so a
   new version fails until its entry (`NATIVE` in the script) is re-checked:
   - **libgit2 1.9.6** (`libgit2-sys`'s `vendored` build), GPL-2.0 with its
     linking exception, with its `COPYING`, which carries the notices of the
     code it bundles. One of them, LibXDiff, is LGPL-2.1-or-later and linked
     statically, so the entry also says where its source is, and where
     freedom-radicled's is, to rebuild it against a modified copy.
     `libgit2-sys` comes from the solardev-xyz/git2-rs fork
     (`[patch.crates-io]` in `Cargo.toml`): the published 0.18.7+1.9.6,
     with its libgit2 submodule on solardev-xyz/libgit2, which is v1.9.6
     plus two changes, both for `serve` under the restricted token on
     Windows:
     - `p_realpath` keeps the full path when a parent directory can't be
       listed. Without it, `serve` can't open, init or clone a repository,
       since the token can't list the user's profile above the home (K2).
       Upstream: the issue libgit2/libgit2#7527.
     - The owner check trusts a path that Administrators owns when the
       token holds Administrators deny-only, as it already does when the
       group is enabled. Without it, `serve` refuses every repository in
       a home an elevated process made where Administrators is the
       default owner (Windows Server's default). Owner validation stays
       on, so any other owner is still refused. Upstream: the issue
       libgit2/libgit2#7529.

     The entry pins the git2-rs commit (`LIBGIT2_SYS_PIN`) and names the
     libgit2 commit (`LIBGIT2_PIN`) as the source. cargo-deny never
     matches an advisory against a crate from git, so `services.yml`'s
     radicled-deny job also checks the published libgit2-sys at the
     fork's version, daily as well (`scripts/patched-advisories.py`). An
     advisory there applies to the fork. When a libgit2-sys release
     carries both fixes, the patch, deny.toml's `allow-git` entry and
     both pins go;
   - **zlib 1.4** (`libz-sys`, built from its own copy on every target:
     `Cargo.toml` asks for `static`);
   - **SQLite 3.49.1** (`sqlite3-src`'s amalgamation), public domain, with
     the dedication its source carries.

   Every shipped crate that declares `links` must be one of these, or be
   listed in the script's `LINKS_CHECKED` with why its own files cover it.
   Texts for crates that ship none are vendored in
   `services/freedom-radicled/notices/` (its README lists them). The
   archives also ship `THIRD-PARTY-NOTICES-rust-std.html`, and the
   repository's `LICENSE` (MPL-2.0) beside THIRD-PARTY-NOTICES.
1. **Bump the version** in a PR: `version` in
   `services/freedom-radicled/Cargo.toml`, and its own `Cargo.lock`'s line
   for the package, by hand; then `cargo metadata --locked --offline
   --format-version 1` in `services/freedom-radicled` must pass.
   `rad.hello` reports it as `service_version`, independent of the core's
   version.
2. **Tag the merged commit on `main`** once the bump PR records a result
   for every item in step 5a of freedom-ipfsd's list (above), as its last
   paragraphs adapt it for this service, and its CI is green, as for the
   core (its step 2, and [When main moves under a bump
   PR](#when-main-moves-under-a-bump-pr)):
   `git tag radicled-vX.Y.Z <commit> && git push origin radicled-vX.Y.Z`.
   Only a tag equal to `radicled-v` + that version publishes.
3. **The workflow.** The first job checks the tag and the notices, and
   takes from the tag what heartwood's build scripts embed (below). Then
   each target's job:
   - builds with `--locked --release`, Linux with `cargo-zigbuild` against
     glibc 2.17 as freedom-ipfsd's does (Zig 0.15.2 and cargo-zigbuild
     0.23.4, pinned by sha256), after refusing any `SQLITE_*` variable from
     the runner and running `cargo clean -p sqlite3-src`;
   - on Linux, checks that the binary needs glibc 2.17 at most, the
     standard loader, and no library but glibc's and `libgcc_s`: libgit2,
     zlib and SQLite are linked in;
   - checks that the binary names no `FREEDOM_RADICLED_TEST_*` variable,
     which only the `testhooks` feature compiles in;
   - checks that the binary was compiled with each SQLite option of
     `services/freedom-radicled/.cargo/config.toml` ("SQLite's options in
     the binary"; "What the tag fixes", below);
   - packages the binary with `LICENSE` and both notice files, then
     unpacks the archive, checks that it holds all four and that its
     `LICENSE` is the repository's, byte for byte, and runs its binary on
     the four native builds: usage exits 64, and one
     `rad.hello` (`scripts/radicled-hello.py`). The handshake spawns `serve`
     as main does, with a cleared environment, and checks the reply against
     `Cargo.lock`: the version, libradicle's version and commit, a 32-byte
     recipient, the network, and a confinement report, which the log
     shows; then stdin's end must exit 0;
   - runs the release build's own command with `--features testhooks`,
     with and without release debug assertions, which `build.rs` must
     refuse.

   `x86_64-apple-darwin` is cross-compiled on Apple silicon, where it would
   run under Rosetta 2. The translator has a thread of its own, so
   confinement's one-thread check refuses it there (exit 77, "2 threads
   before confinement"). So a job on an Intel runner (`macos-15-intel`)
   runs its archive's binary natively: the checksum, usage and `rad.hello`.
   Then the publish job assembles `SHA256SUMS`, attests every archive and
   `SHA256SUMS`, and publishes.

   | Asset | Target |
   |---|---|
   | `freedom-radicled-vX.Y.Z-darwin-arm64.tar.gz` | `aarch64-apple-darwin` |
   | `freedom-radicled-vX.Y.Z-darwin-amd64.tar.gz` | `x86_64-apple-darwin` |
   | `freedom-radicled-vX.Y.Z-linux-amd64.tar.gz` | `x86_64-unknown-linux-gnu` (glibc ≥ 2.17) |
   | `freedom-radicled-vX.Y.Z-linux-arm64.tar.gz` | `aarch64-unknown-linux-gnu` (glibc ≥ 2.17) |
   | `freedom-radicled-vX.Y.Z-windows-amd64.zip` | `x86_64-pc-windows-msvc` (static CRT) |

   **What the tag fixes.** The dependencies are the lockfile's
   (`--locked`; libradicle and heartwood by commit), the toolchain is
   `rust-toolchain.toml`'s, and Zig is pinned. The C libraries are the
   crates' bundled copies, never the runner's: `libz-sys` builds its own
   (`static`, and `LIBZ_SYS_STATIC=1`, which it reads first), vcpkg is off
   (`VCPKGRS_DISABLE`), libgit2 is the fork's vendored copy with its two
   Windows patches (`LIBGIT2_NO_VENDOR=0`: any other value links the
   system's libgit2, without them), and the build refuses
   `SQLITE_*` variables from the runner, which `sqlite3-src` would compile
   in. The ones it compiles in are the service's own
   (`services/freedom-radicled/.cargo/config.toml`: `SQLITE_TEMP_STORE=3`,
   temp files in memory, and `SQLITE_MAX_MEMORY=268435456`, a 256 MiB heap
   limit; design 0010). `sqlite3-src`'s build script doesn't ask cargo to
   rerun when they change, so after a change to that file run
   `cargo clean -p sqlite3-src` before a local build: cargo would otherwise
   keep the SQLite it built before. The build job restores no cache, cleans
   `sqlite3-src` all the same, and checks both options in the binary.
   heartwood's
   build scripts embed `RADICLE_VERSION`, which is the node's announced
   user agent (`/radicle:<version>/`), `GIT_HEAD` and `SOURCE_DATE_EPOCH`.
   Unset, they come from `git` in cargo's checkout of heartwood, so the
   workflow sets them: heartwood's commit in 8 hex digits for the first
   two, and the tagged commit's time. To rebuild a Linux binary from a tag
   (the clean matters in a target that built another tag, whose SQLite
   cargo would otherwise keep):

   ```sh
   cd services/freedom-radicled
   cargo clean --locked -p sqlite3-src --release --target x86_64-unknown-linux-gnu
   heartwood=<heartwood's commit in Cargo.lock, 8 hex digits>
   RADICLE_VERSION=$heartwood GIT_HEAD=$heartwood \
     SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct radicled-vX.Y.Z) \
     LIBZ_SYS_STATIC=1 LIBGIT2_NO_VENDOR=0 VCPKGRS_DISABLE=1 \
     cargo zigbuild --locked --release --target x86_64-unknown-linux-gnu.2.17
   ```

4. **Pin it in freedom-browser**, as for the core: the tag, plus the SHA-256
   of the release's `SHA256SUMS`, which the publish job prints.
5. **Confinement, before shipping:** freedom-ipfsd's step 5 (above), both
   lists, with its last paragraph's substitutions for this service.

Failed runs, immutable releases and the tag ruleset work as for the core
(above). Verify a download's provenance with:

```sh
gh attestation verify freedom-radicled-vX.Y.Z-linux-amd64.tar.gz \
  --repo solardev-xyz/freedom-core \
  --signer-workflow solardev-xyz/freedom-core/.github/workflows/release-radicled.yml \
  --source-ref refs/tags/radicled-vX.Y.Z \
  --deny-self-hosted-runners
```

# Releasing freedom-colibrid

`services/freedom-colibrid` (design 0014) is released on its own tags,
`colibrid-vX.Y.Z`, by `.github/workflows/release-colibrid.yml`. It has
freedom-ipfsd's shape and targets: build jobs with a read-only token, and one
publish job that runs no repository code.

0. **Notices.** `services/freedom-colibrid/THIRD-PARTY-NOTICES` is generated
   and committed:
   `(cd services/freedom-colibrid && cargo fetch --locked) && python3 scripts/third-party-notices.py --binary freedom-colibrid`.
   CI (`colibrid.yml`'s deny job) and the release workflow's first job fail
   when it is stale. Besides the crates and the runtime, it lists the C code
   `colibri-stateless` builds in (3.2.5's code, before its tag), each entry tied to that version and
   to the reviewed commit (`COLIBRI_PIN` in the script), so a new pin, even
   of the same version, fails until its entries (`NATIVE`) are re-checked.
   The license gate holds `notices/c-sources.json` to the same commit (its
   `colibri` entry's `revision`):
   - **Colibri's C core** (MIT), and its `libs/crypto`: trezor-crypto (MIT)
     and Mbed TLS's `ripemd160.c` (Apache-2.0);
   - **blst 0.3.13**, **evmone 0.23.0** (with EVMC) and **intx 0.15.0**, all
     Apache-2.0, which its CMake fetches at pinned commits; their texts are
     vendored in `services/freedom-colibrid/notices/` (its README names the
     commits). None carries a `NOTICE` file.

   On Linux, Zig links its own **libc++ and libc++abi** (Apache-2.0 WITH
   LLVM-exception) for evmone's C++, besides glibc's startup objects and
   libunwind; their texts are in `notices/`. The license gate
   (`scripts/colibri-license-gate.py`) checks, in CI, what each tree
   compiled into the build may carry. The archives also ship
   `THIRD-PARTY-NOTICES-rust-std.html`, and the repository's `LICENSE`
   (MPL-2.0) beside THIRD-PARTY-NOTICES.
1. **Bump the version** in a PR: `version` in
   `services/freedom-colibrid/Cargo.toml`, and its own `Cargo.lock`. The
   C core's version (197125, `colibri.hello`'s `client_version`) is the
   pin's, independent of the service's.
2. **Tag the merged commit on `main`** once the bump PR records a result
   for every item in step 5a (below) and its CI is green, as for the core
   (its step 2, and [When main moves under a bump
   PR](#when-main-moves-under-a-bump-pr)):
   `git tag colibrid-vX.Y.Z <commit> && git push origin colibrid-vX.Y.Z`.
   Only a tag equal to `colibrid-v` + that version publishes.
3. **The workflow.** The first job checks the tag and the notices. Then each
   target's job:
   - builds with `--locked --release`, the C core through
     `colibri-stateless`'s CMake build (the runners have CMake; Windows gets
     a short `PATH` for blst's build command), Linux with `cargo-zigbuild`
     against glibc 2.17 as freedom-ipfsd's does (Zig 0.15.2 and
     cargo-zigbuild 0.23.4, pinned by sha256);
   - on Linux, checks that the binary needs glibc 2.17 at most, the
     standard loader, and no library but glibc's (libc++ is linked in);
   - builds Colibri's C core hardened (design 0014): a stack protector,
     `_FORTIFY_SOURCE=3`, and control-flow protection where the target has
     it: CET on x86_64 Linux, BTI and pointer authentication on arm64
     Linux, Control Flow Guard on Windows (Rust's side too). macOS's arm64
     ABI leaves pointer authentication to arm64e, and it has no CET;
     Windows' `/GS` is MSVC's default, and it has no `_FORTIFY_SOURCE`.
     blst, which its own build script compiles, gets them through
     `COLIBRI_BLST_CFLAGS`. `scripts/colibrid-hardening-check.py` then
     checks each compile: every source CMake compiled (Linux, macOS: its
     compile commands; Windows: its Visual Studio projects, Control Flow
     Guard on and `/GS` not off) and blst (the flags its build recorded);
     and the binary: the stack protector's and `_FORTIFY_SOURCE`'s calls
     (Linux, macOS), or the PE image's Control Flow Guard (Windows);
   - checks that the binary names no `FREEDOM_COLIBRID_TEST_*` variable, and
     that the release build's own command refuses the `testhooks` feature,
     with and without release debug assertions;
   - smoke-tests the four native builds (usage exits 64), packages the
     binary with `LICENSE` and both notice files, and checks that the
     archive's `LICENSE` is the repository's, byte for byte.

   Then the publish job assembles `SHA256SUMS`, attests every archive and
   `SHA256SUMS`, and publishes, as freedom-ipfsd's does.

   | Asset | Target |
   |---|---|
   | `freedom-colibrid-vX.Y.Z-darwin-arm64.tar.gz` | `aarch64-apple-darwin` |
   | `freedom-colibrid-vX.Y.Z-darwin-amd64.tar.gz` | `x86_64-apple-darwin` |
   | `freedom-colibrid-vX.Y.Z-linux-amd64.tar.gz` | `x86_64-unknown-linux-gnu` (glibc ≥ 2.17) |
   | `freedom-colibrid-vX.Y.Z-linux-arm64.tar.gz` | `aarch64-unknown-linux-gnu` (glibc ≥ 2.17) |
   | `freedom-colibrid-vX.Y.Z-windows-amd64.zip` | `x86_64-pc-windows-msvc` (static CRT) |

4. **Pin it in freedom-browser** (COL-5): the tag, plus the SHA-256 of the
   release's `SHA256SUMS`, as for the other services.
5. **Confinement on Windows, before shipping** (design 0010's Amendments,
   2026-12-03). From colibrid-v0.2.0 each of its three processes, the
   persistent, private and checkpoint ones, relaunches under the restricted
   token with S0 (WSB-5).

   **5a. Before the tag.** From CI at the bump PR's head, on source builds,
   copied into the bump PR:
   - **the step-2 report** of each process, as the service's own Windows
     suite prints it: `tests/confinement.rs` in `freedom-colibrid replay
     (windows-latest)` (`colibrid.yml`), one line per start,
     `colibrid confinement <process>: REPORT {...}`, in the job's log and
     its summary. Each reads `restricted-token+job`, `files` `partial` with
     the gaps `acl_grants` and `attributes`, `exec` `partial` with
     `parent_process`, `ipc` `unavailable` with its reason, `network`
     `unavailable` (offline, step 1's), each of `mitigations` `set`,
     `memory_cap` 2 GiB, and `walk` `finished` with nothing refused: entries
     written at the persistent process's first start, none at its second,
     and none for the private and checkpoint processes, which have no
     grant. The suite fails on a fallback to step 1 (`files` `blocked` or
     `unavailable`), and such a fallback is a finding;
   - **the restricted token's verdict:** the `token-compat verdict` line
     that fc-service's `token_compat` test prints in `test (windows-latest)`
     (`ci.yml`) at the same commit. A verdict that differs from the
     amendment's for colibrid (S0-L, mechanism B) is a finding;
   - **the relaunch as other accounts** (#619): the line `confine: every
     logon case passed`, with its run's id, from `confine-logon` at the
     bump PR's head, as for the core (its step 5). A colibrid bump doesn't
     start that workflow, so dispatch it on the bump branch
     (`gh workflow run confine-logon.yml --ref <branch>`).

   **5b. Before a signed browser release ships the tag.** freedom-ipfsd's
   5b rows for Windows on a real desktop (above), on the signed, packaged
   browser that pins the tag, recorded in that browser release's PR. Among
   them, **the administrator account**, not elevated: in an account that
   is a member of Administrators, with UAC on (its `whoami /groups`
   recorded), each colibrid process the browser starts (the persistent
   one for each chain in use, the private one in a private window, and
   `checkpoint` from Myotis's checkpoint check) logs a confinement line
   with `restricted-token+job`, `walk` `finished` and nothing `refused`, on
   a fresh profile and on one an earlier release used. A fallback to `job`,
   or a walk stopped unfinished with a refusal, is a finding: record the
   walk's `refusal` text. A failure blocks that browser release, and its
   fix ships as a new tag.
