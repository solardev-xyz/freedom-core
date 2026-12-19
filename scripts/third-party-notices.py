#!/usr/bin/env python3
"""Generates THIRD-PARTY-NOTICES for a binary this repository releases:
freedom-cored (the default), or a service process in its own workspace
under services/ (design 0007), next to its own Cargo.lock.

The binary statically links third-party code whose licenses (MIT,
Apache-2.0, BSD-3-Clause, ...) require their notices to ship with it:

1. Every crate that ends up in the binary on any release target (normal
   dependencies only: build scripts and proc-macros don't ship), with its
   license expression and the license/notice files from its own source. A
   crate from a git repository that keeps its license files only at the
   repository's root (a workspace member) gets the root's. A crate that
   ships none at all gets the texts its repository carries, vendored in its
   workspace's notices/crates.json with their source and commit.
2. The runtime: the standard library's out-of-tree crates (from the
   toolchain's rust-src), compiler-builtins, and the native code linked
   statically on Linux (texts in notices/, reviewed for TOOLCHAIN). For
   freedom-cored, static musl: musl libc and LLVM's libunwind and crt
   objects. For freedom-ipfsd and freedom-radicled, glibc 2.17 linked
   dynamically through Zig: glibc's startup and libc_nonshared objects and
   LLVM's libunwind, which Zig builds from the sources it bundles. The Rust
   project's own notice file for the standard library ships next to it,
   copied from the toolchain by the release workflow as
   THIRD-PARTY-NOTICES-rust-std.html.
3. C libraries a crate bundles and builds into the binary, whose notices
   aren't the crate's own: for freedom-radicled, libgit2 (with the code it
   bundles), zlib and SQLite; for freedom-ipfsd and freedom-cored, SQLite. Each is tied to
   the exact crate version that bundles it, and its texts are read from
   that crate's source or kept in its workspace's notices/, so a new
   version fails until its entry is re-checked. For every binary (each is
   in LINKS_CHECKED), every crate it ships that declares `links` must be
   one of these, or say why its own files cover what it links.

A new proc-macro or build script can still emit code into the binary; when
one is added, check where its generated code comes from.

    python3 scripts/third-party-notices.py          # rewrite the file
    python3 scripts/third-party-notices.py --check  # CI: fail if stale
    python3 scripts/third-party-notices.py --binary freedom-ipfsd [--check]

Needs the crates' sources (`cargo fetch --locked`) and the toolchain's
rust-src component (rust-toolchain.toml installs it).
"""

import collections
import json
import pathlib
import subprocess
import sys
import textwrap
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "THIRD-PARTY-NOTICES"
NOTICES = ROOT / "notices"
BINARY = "freedom-cored"
# Every binary with notices, and the workspace that builds it. Each
# workspace's THIRD-PARTY-NOTICES sits at its root, next to its Cargo.lock.
WORKSPACES = {
    BINARY: ROOT,
    "freedom-ipfsd": ROOT / "services" / "freedom-ipfsd",
    "freedom-radicled": ROOT / "services" / "freedom-radicled",
    "freedom-colibrid": ROOT / "services" / "freedom-colibrid",
}
# Every target each binary's release workflow builds: release.yml for the
# core, release-ipfsd.yml and release-radicled.yml for the services, whose
# Linux builds link glibc 2.17 dynamically (design 0007, open question 6).
TARGETS = {
    BINARY: [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "x86_64-pc-windows-msvc",
    ],
    "freedom-ipfsd": [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-pc-windows-msvc",
    ],
    "freedom-radicled": [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-pc-windows-msvc",
    ],
    "freedom-colibrid": [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-pc-windows-msvc",
    ],
}
LICENSE_PREFIXES = ("license", "licence", "copying", "notice", "unlicense", "copyright")

# The toolchain the runtime notices below were reviewed for. When
# rust-toolchain.toml moves, re-check them: the musl version Rust bundles,
# the LLVM commit, and the standard library's crates. When release-ipfsd.yml,
# release-radicled.yml or release-colibrid.yml moves to another Zig, re-check
# what it links (zig_glibc_runtime, each binary's startup notice, and
# freedom-colibrid's libc++ and libc++abi).
TOOLCHAIN = "1.99"
# Out-of-tree crates the standard library links on the release targets
# (rust-src library/vendor).
STD_CRATES = [
    "addr2line", "adler2", "cfg-if", "gimli", "hashbrown", "libc", "memchr",
    "miniz_oxide", "object", "rustc-demangle",
]
# Vendored crates whose std libraries never end up in a binary.
STD_NOT_LINKED = {"getopts", "rustc-literal-escaper"}
# Native code each binary statically links on some targets: (label,
# license, text), or (label, license, text, bundled_by, source) for a C
# library a crate bundles. `bundled_by` is that crate, "<name> <version>",
# which the binary must ship at exactly that version, and a `crate:` text is
# read from its source. `source`, if set, tells recipients where the
# library's source is, for a license that asks for it. Windows links
# Microsoft's C runtime statically under Microsoft's redistribution terms;
# macOS links its system libraries dynamically, as the services' Linux
# builds link glibc's.
Native = collections.namedtuple(
    "Native", "label expression text bundled_by source", defaults=(None, None)
)


def zig_glibc_runtime(startup_notice):
    """What Zig 0.15.2 links statically into a glibc 2.17 build, found in
    the binaries' symbols: glibc's startup object and the libc_nonshared
    members the binary needs, which `startup_notice` lists (they differ by
    binary), and LLVM's libunwind in place of libgcc_s. Zig also passes its
    compiler_rt and UBSan runtime to the linker, but nothing of either is
    linked. Zig's libunwind license is LLVM's, the same text as
    rust-src's."""
    return [
        (
            "GNU C Library startup and libc_nonshared objects, built by Zig "
            "0.15.2 for glibc 2.17 (Linux)",
            "LGPL-2.1-or-later, with the GNU C Library's exception for linking",
            startup_notice,
        ),
        (
            "LLVM libunwind, Zig 0.15.2's copy (unwinder; Linux)",
            "Apache-2.0 WITH LLVM-exception",
            "rust-src:src/llvm-project/libunwind/LICENSE.TXT",
        ),
    ]


# The solardev-xyz/colibri-stateless commit freedom-colibrid's notices were
# checked at (services/freedom-colibrid/Cargo.toml's pin).
COLIBRI_PIN = "dcb0a1e06562759a2ba4a9bffc731cf275ec086e"

# The solardev-xyz/git2-rs commit freedom-radicled builds libgit2-sys from
# (services/freedom-radicled/Cargo.toml's [patch.crates-io]), and the
# solardev-xyz/libgit2 commit that commit's libgit2 submodule points at:
# libgit2 v1.9.6 plus two Windows changes, p_realpath's fallback and the
# owner check's deny-only Administrators. The first fixes the second. A new
# pin, even of the same version, fails until both are re-checked.
LIBGIT2_SYS_PIN = "39fe2663a093959ad166f0325409d7d8f921cbfa"
LIBGIT2_PIN = "e519d7a746296041faf9578809993da59085991f"


NATIVE = {
    BINARY: [
        (
            "musl libc 1.2.5 (C library; Linux)",
            "MIT",
            "notices/musl-1.2.5-COPYRIGHT",
        ),
        (
            "LLVM libunwind (unwinder; Linux)",
            "Apache-2.0 WITH LLVM-exception",
            "rust-src:src/llvm-project/libunwind/LICENSE.TXT",
        ),
        (
            "LLVM compiler-rt crtbegin/crtend (startup objects; Linux)",
            "Apache-2.0 WITH LLVM-exception",
            "notices/llvm-compiler-rt-LICENSE.TXT",
        ),
        # libsqlite3-sys's amalgamation (sqlite3/sqlite3.c), with `bundled`,
        # which freedom-cored's rusqlite asks for (design 0013, "Where SQLite
        # lives"), on every target: Zig compiles it for musl, the runner's
        # compiler elsewhere. SQLite is in the public domain: its notice is
        # the dedication its source carries.
        Native(
            "SQLite 3.54.1 (C library), built from libsqlite3-sys 0.39.1's "
            "amalgamation",
            "blessing (public domain)",
            "notices/sqlite-3.54.1-NOTICE",
            "libsqlite3-sys 0.39.1",
        ),
    ],
    "freedom-ipfsd": [
        *zig_glibc_runtime("notices/glibc-2.17-startup-NOTICE"),
        # libsqlite3-sys's amalgamation (sqlite3/sqlite3.c), with `bundled`,
        # which freedom-ipfs's rusqlite asks for. SQLite is in the public
        # domain: its notice is the dedication its source carries.
        Native(
            "SQLite 3.54.1 (C library), built from libsqlite3-sys 0.39.1's "
            "amalgamation",
            "blessing (public domain)",
            "services/freedom-ipfsd/notices/sqlite-3.54.1-NOTICE",
            "libsqlite3-sys 0.39.1",
        ),
    ],
    "freedom-radicled": [
        *zig_glibc_runtime("notices/glibc-2.17-startup-freedom-radicled-NOTICE"),
        # libgit2-sys's `vendored` build, which heartwood's git2 asks for:
        # libgit2's own sources and, of the code it bundles, llhttp, xdiff,
        # PCRE2, SHA-1 collision detection and RFC 6234's SHA-256, on every
        # target (its build.rs). COPYING holds libgit2's license, the GPL 2
        # with its linking exception, and the notices of everything it
        # bundles. xdiff (deps/xdiff, LibXDiff) is LGPL-2.1-or-later, which
        # the linking exception doesn't cover: LGPL 2.1 section 6 asks that
        # recipients of a binary that links it statically can get its source
        # and relink it. libgit2-sys comes from solardev-xyz/git2-rs
        # (LIBGIT2_SYS_PIN), whose libgit2 has two changes, in
        # src/util/win32/posix_w32.c and src/util/fs_path.c: libgit2's own
        # code, under its COPYING, so the source line names the changed
        # libgit2's commit.
        Native(
            "libgit2 1.9.6 with two changes (C library), with the code it "
            "bundles, built from libgit2-sys 0.18.7+1.9.6's copy in "
            "solardev-xyz/git2-rs",
            "GPL-2.0-only WITH LicenseRef-libgit2-linking-exception (libgit2's own linking exception, in its COPYING); "
            "the code it bundles under the licenses in its COPYING, LibXDiff's "
            "LGPL-2.1-or-later among them",
            "crate:libgit2/COPYING",
            f"libgit2-sys 0.18.7+1.9.6 git:{LIBGIT2_SYS_PIN}",
            "libgit2 1.9.6 is in the binary with two changes, both on "
            "Windows: p_realpath keeps the full path when a parent directory "
            "can't be listed (src/util/win32/posix_w32.c), and the owner "
            "check trusts a path Administrators owns when the token holds "
            "that group deny-only (src/util/fs_path.c). The code it bundles, "
            "LibXDiff (deps/xdiff, LGPL-2.1-or-later) among them, is "
            "unmodified. Their source is "
            f"https://github.com/solardev-xyz/libgit2 at commit {LIBGIT2_PIN}, "
            "which libgit2-sys 0.18.7+1.9.6 builds as its libgit2 submodule "
            f"(https://github.com/solardev-xyz/git2-rs at commit {LIBGIT2_SYS_PIN}). "
            "freedom-radicled's complete source, to rebuild it against a "
            "modified copy, is https://github.com/solardev-xyz/freedom-core at "
            "the release's radicled-v* tag (services/freedom-radicled, with "
            "its Cargo.lock; RELEASING.md describes the build).",
        ),
        # libz-sys's own copy, on every target: freedom-radicled's
        # Cargo.toml asks for `static`.
        Native(
            "zlib 1.4 (C library), built from libz-sys 1.1.33's copy",
            "Zlib",
            "crate:src/zlib/LICENSE",
            "libz-sys 1.1.33",
        ),
        # sqlite3-src's amalgamation (source/sqlite3.c), with `bundled`.
        # SQLite is in the public domain: its notice is the dedication its
        # source carries.
        Native(
            "SQLite 3.49.1 (C library), built from sqlite3-src 0.7.0's "
            "amalgamation",
            "blessing (public domain)",
            "services/freedom-radicled/notices/sqlite-3.49.1-NOTICE",
            "sqlite3-src 0.7.0",
        ),
    ],
    "freedom-colibrid": [
        *zig_glibc_runtime("notices/glibc-2.17-startup-freedom-colibrid-NOTICE"),
        # evmone and intx are C++: Zig links its own libc++ and libc++abi
        # statically into the glibc 2.17 builds (no libstdc++ is needed:
        # found in the symbols of unstripped x86_64 and aarch64 builds).
        (
            "LLVM libc++, Zig 0.15.2's copy (C++ standard library; Linux)",
            "Apache-2.0 WITH LLVM-exception",
            "notices/llvm-libcxx-zig-0.15.2-LICENSE.TXT",
        ),
        (
            "LLVM libc++abi, Zig 0.15.2's copy (C++ ABI library; Linux)",
            "Apache-2.0 WITH LLVM-exception",
            "notices/llvm-libcxxabi-zig-0.15.2-LICENSE.TXT",
        ),
        # colibri-stateless builds Colibri's C core with CMake on every
        # target (design 0014, "The verifier-only build"): its own sources,
        # libs/crypto, and what its CMake fetches at pinned commits, blst,
        # evmone (with EVMC) and intx. Its license gate checks each tree's
        # SPDX identifiers against notices/c-sources.json. Each entry names
        # the reviewed pin (COLIBRI_PIN), as c-sources.json does: a new pin,
        # even of the same version, fails until both are re-checked.
        Native(
            "Colibri 3.2.5's C core before its tag (C library), built from "
            "colibri-stateless 3.2.5-dev.717b724's source",
            "MIT",
            "services/freedom-colibrid/notices/colibri-LICENSE",
            f"colibri-stateless 3.2.5-dev.717b724 git:{COLIBRI_PIN}",
        ),
        Native(
            "trezor-crypto and Mbed TLS's RIPEMD-160 (C library), Colibri "
            "3.2.5's libs/crypto",
            "MIT AND Apache-2.0",
            "services/freedom-colibrid/notices/colibri-libs-crypto-NOTICE",
            f"colibri-stateless 3.2.5-dev.717b724 git:{COLIBRI_PIN}",
        ),
        Native(
            "blst 0.3.13 (C library), as colibri-stateless 3.2.5's CMake "
            "fetches it",
            "Apache-2.0",
            "services/freedom-colibrid/notices/blst-0.3.13-LICENSE",
            f"colibri-stateless 3.2.5-dev.717b724 git:{COLIBRI_PIN}",
        ),
        Native(
            "evmone 0.23.0 with EVMC (C++ library), as colibri-stateless "
            "3.2.5's CMake fetches it",
            "Apache-2.0",
            "services/freedom-colibrid/notices/evmone-0.23.0-LICENSE",
            f"colibri-stateless 3.2.5-dev.717b724 git:{COLIBRI_PIN}",
        ),
        Native(
            "intx 0.15.0 (C++ library), as colibri-stateless 3.2.5's CMake "
            "fetches it",
            "Apache-2.0",
            "services/freedom-colibrid/notices/intx-0.15.0-LICENSE",
            f"colibri-stateless 3.2.5-dev.717b724 git:{COLIBRI_PIN}",
        ),
    ],
}
# For each binary, every shipped crate that declares `links` is accounted
# for: it bundles a NATIVE entry's library (its `bundled_by`), or is listed
# here with why its own license files cover what it links. freedom-cored
# ships one, libsqlite3-sys, a NATIVE entry's. A binary missing here would go
# unchecked, so the tests require every binary.
RING = (
    "its C and assembly, its own and BoringSSL's, are covered by its LICENSE, "
    "LICENSE-BoringSSL and LICENSE-other-bits"
)
LINKS_CHECKED = {
    BINARY: {},
    "freedom-ipfsd": {
        "ring": RING,
    },
    "freedom-radicled": {
        "ring": RING,
        "defmt": "no native code: `links` only keeps one copy in a graph",
    },
    "freedom-colibrid": {},
}


# Licenses whose terms, for an executable, also require telling recipients
# where the covered source is (MPL-2.0 section 3.2(a)): a crate under one of
# them, with no permissive alternative in its expression, gets a source line.
SOURCE_LICENSES = ("MPL-2.0",)


def license_tokens(expression):
    """An SPDX license expression's tokens: parentheses, the operators AND,
    OR and WITH, and identifiers. Cargo's legacy `/` is OR."""
    tokens = []
    for word in expression.replace("(", " ( ").replace(")", " ) ").replace("/", " OR ").split():
        tokens.append(word.upper() if word.upper() in ("AND", "OR", "WITH") else word)
    return tokens


def needs_source_offer(expression):
    """Whether a crate's license expression leaves no way around one of
    SOURCE_LICENSES: parsed as SPDX (WITH binds tightest, then AND, then OR,
    parentheses grouping), an identifier needs an offer if it is one of them
    (case-insensitive, `+` meaning that version or later; a WITH exception
    keeps its license's need), an AND needs one if either side does, and an
    OR only if every alternative does. `MIT OR MPL-2.0` doesn't; `MPL-2.0`,
    `MPL-2.0 AND (MIT OR Apache-2.0)` and `mpl-2.0+` do. An expression that
    doesn't parse fails, rather than passing as needing none."""
    if not expression:
        return False
    tokens = license_tokens(expression)
    position = 0

    def fail(why):
        raise NoticeError(f"license expression {expression!r}: {why}")

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        position += 1
        return tokens[position - 1]

    def atom():
        token = peek()
        if token is None:
            fail("ends early")
        if token == "(":
            take()
            needs = either()
            if peek() != ")":
                fail("an unclosed parenthesis")
            take()
            return needs
        if token in ("AND", "OR", "WITH", ")"):
            fail(f"unexpected {token}")
        take()
        needs = token.upper().rstrip("+") in (name.upper() for name in SOURCE_LICENSES)
        if peek() == "WITH":
            take()
            exception = peek()
            if exception is None or exception in ("AND", "OR", "WITH", "(", ")"):
                fail("WITH without an exception")
            take()
        return needs

    def both():
        needs = atom()
        while peek() == "AND":
            take()
            needs = atom() or needs
        return needs

    def either():
        needs = both()
        while peek() == "OR":
            take()
            needs = both() and needs
        return needs

    needs = either()
    if peek() is not None:
        fail(f"unexpected {peek()}")
    return needs


def source_location(package):
    """Where a shipped crate's exact source is: its crates.io archive, or its
    git repository at the commit it was built from."""
    name, version, source = package["name"], package["version"], package.get("source") or ""
    if source.startswith("registry+https://github.com/rust-lang/crates.io-index"):
        where = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    elif source.startswith("git+"):
        url, _, commit = source[len("git+"):].partition("#")
        where = f"{url.split('?')[0]} at commit {commit}"
    else:
        raise NoticeError(f"{name} {version}: no known source location for {source!r}")
    repository = package.get("repository")
    return f"{where} (repository: {repository})" if repository else where


class NoticeError(Exception):
    pass


def output_for(binary):
    return OUTPUT if binary == BINARY else WORKSPACES[binary] / "THIRD-PARTY-NOTICES"


def shipped_packages(target, binary=BINARY):
    meta = json.loads(
        subprocess.check_output(
            [
                "cargo", "metadata", "--locked", "--offline",
                "--format-version", "1", "--filter-platform", target,
            ],
            cwd=WORKSPACES[binary],
        )
    )
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = next(p["id"] for p in meta["packages"] if p["name"] == binary)
    seen, stack = set(), [root]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        for dep in nodes[current]["deps"]:
            # Normal dependencies only: build-dependencies and dev-dependencies
            # don't end up in the binary.
            if not any(kind["kind"] is None for kind in dep["dep_kinds"]):
                continue
            package = packages[dep["pkg"]]
            # Proc-macros run at compile time; their code doesn't ship.
            if any("proc-macro" in t["kind"] for t in package["targets"]):
                continue
            stack.append(dep["pkg"])
    return [packages[i] for i in seen if packages[i]["source"] is not None]


def git_checkout_root(directory):
    """The root of the cargo git checkout holding `directory`: the nearest
    ancestor (or itself) that cargo marked with `.cargo-ok`."""
    for candidate in [directory, *directory.parents]:
        if (candidate / ".cargo-ok").is_file():
            return candidate
    return None


def license_files(label, directory, declared, checkout=None, vendored=None):
    """Every license/notice file at the root of a source, plus the declared
    one; for a crate of a git checkout with none of its own, the checkout
    root's; for a crate with none at all, its vendored texts. Missing
    material is an error, never silently skipped."""
    def found(where):
        return sorted(
            f for f in where.iterdir()
            if f.is_file() and f.name.lower().startswith(LICENSE_PREFIXES)
        )
    files = found(directory)
    if not files and not declared and checkout is not None and checkout != directory:
        files = found(checkout)
    if vendored is not None:
        if files or declared:
            raise NoticeError(f"{label} ships its own license files: drop its vendored texts")
        return vendored
    if declared:
        named = directory / declared
        if not named.is_file():
            raise NoticeError(f"{label}: declared license file {declared} is missing")
        if named not in files:
            files.append(named)
    if not files:
        raise NoticeError(f"{label}: no license or notice file in its source")
    return files


def read_text(label, path):
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as e:
        raise NoticeError(f"{label}: {path.name} is not UTF-8 ({e})") from None
    return text.replace("\r\n", "\n").strip()


def toolchain_sources():
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    if channel != TOOLCHAIN:
        raise NoticeError(
            f"rust-toolchain.toml is on {channel}, but the runtime notices were reviewed "
            f"for {TOOLCHAIN}: re-check musl, LLVM and STD_CRATES, then update TOOLCHAIN"
        )
    version = subprocess.check_output(["rustc", "--version"], cwd=ROOT, text=True)
    if not version.startswith(f"rustc {TOOLCHAIN}."):
        raise NoticeError(f"rustc is {version.strip()}, expected {TOOLCHAIN}")
    sysroot = pathlib.Path(
        subprocess.check_output(["rustc", "--print", "sysroot"], cwd=ROOT, text=True).strip()
    )
    source = sysroot / "lib" / "rustlib" / "src" / "rust"
    if not (source / "library" / "Cargo.lock").is_file():
        raise NoticeError("the toolchain's rust-src component is missing")
    return sysroot, source


def std_crates(sysroot, source):
    """The standard library's out-of-tree crates, checked against the host
    std's own libraries so a toolchain update can't add one unnoticed."""
    vendor = source / "library" / "vendor"
    vendored = {}
    for directory in vendor.iterdir():
        manifest = tomllib.loads((directory / "Cargo.toml").read_text(encoding="utf-8"))
        vendored[manifest["package"]["name"]] = (directory, manifest["package"])
    host = subprocess.check_output(["rustc", "--print", "host-tuple"], cwd=ROOT, text=True).strip()
    linked = {
        f.name[len("lib"):].rsplit("-", 1)[0]
        for f in (sysroot / "lib" / "rustlib" / host / "lib").glob("lib*.rlib")
    }
    for name in vendored:
        if name.replace("-", "_") in linked and name not in STD_CRATES + list(STD_NOT_LINKED):
            raise NoticeError(f"the standard library now links {name}: add it to STD_CRATES")
    crates = []
    for name in STD_CRATES:
        if name not in vendored:
            raise NoticeError(f"{name} is no longer vendored by the standard library")
        directory, package = vendored[name]
        crates.append((name, package["version"], package.get("license"), directory,
                       package.get("license-file")))
    builtins = source / "library" / "compiler-builtins"
    package = tomllib.loads(
        (builtins / "compiler-builtins" / "Cargo.toml").read_text(encoding="utf-8")
    )["package"]
    # Its notice covers the whole compiler-builtins tree, so it sits at the top.
    crates.append(("compiler_builtins", package["version"], package.get("license"), builtins,
                   None))
    return crates


def vendored_notices(binary):
    """`notices/crates.json` in the binary's workspace, if it has one:
    for each crate that ships no license file, as `"<name> <version>"`, its
    vendored texts (`files`, relative to that notices directory), with the
    repository and commit they come from."""
    directory = WORKSPACES[binary] / "notices"
    manifest = directory / "crates.json"
    if not manifest.is_file():
        return {}
    vendored = {}
    for key, entry in json.loads(manifest.read_text(encoding="utf-8")).items():
        if not entry.get("repository") or not entry.get("commit") or not entry.get("files"):
            raise NoticeError(f"notices/crates.json: {key} needs a repository, a commit and files")
        files = [directory / file for file in entry["files"]]
        for file in files:
            if not file.is_file():
                raise NoticeError(f"notices/crates.json: {key}: {file.name} is missing")
        vendored[key] = files
    return vendored


def bundling_crate(entry, crates):
    """The shipped crate a NATIVE entry's library comes from: exactly the
    `bundled_by` version, and for a git dependency exactly its reviewed
    revision (`name version git:<rev>`), so that a new version or a new pin
    of the same version fails until it is re-checked."""
    name, version, *pinned = entry.bundled_by.split(" ")
    package = crates.get((name, version))
    if package is None:
        shipped = ", ".join(sorted(v for (n, v) in crates if n == name))
        found = f"ships {name} {shipped}" if shipped else f"doesn't ship {name}"
        raise NoticeError(
            f"{entry.label}: the binary {found}, not {version}: re-check what "
            "it bundles, then update its NATIVE entry"
        )
    for pin in pinned:
        revision = pin.removeprefix("git:")
        source = package.get("source") or ""
        if not source.startswith("git+") or not source.endswith("#" + revision):
            raise NoticeError(
                f"{entry.label}: the binary builds {name} {version} from "
                f"{source or 'no git source'}, not the reviewed revision {revision}: "
                "re-check what it bundles at its pin, then update its NATIVE entry"
            )
    return package


def native_text(entry, crates, rust_src):
    """Where a NATIVE entry's text is: `crate:` in the source of the crate
    that bundles it, `rust-src:` in the toolchain's, else the repository."""
    text = entry.text
    if text.startswith("crate:"):
        if not entry.bundled_by:
            raise NoticeError(f"{entry.label}: a crate: text needs the crate that bundles it")
        directory = pathlib.Path(bundling_crate(entry, crates)["manifest_path"]).parent
        path = directory / text[len("crate:"):]
    elif text.startswith("rust-src:"):
        path = rust_src / text[len("rust-src:"):]
    else:
        path = ROOT / text
    if not path.is_file():
        raise NoticeError(f"{entry.label}: {text} is missing")
    return path


def check_bundlers(natives, crates):
    """Every NATIVE entry with a `bundled_by` names a crate the binary ships,
    at that version and pin, whatever its text's kind: a vendored text is
    held to the release it was checked at as much as a crate's own."""
    for entry in natives:
        if entry.bundled_by:
            bundling_crate(entry, crates)


def check_links(binary, crates, natives):
    """For a binary in LINKS_CHECKED: every shipped crate that declares
    `links` bundles a NATIVE entry's library, or is listed there; and every
    crate listed there is still shipped."""
    if binary not in LINKS_CHECKED:
        return
    covered = LINKS_CHECKED[binary]
    bundlers = {" ".join(entry.bundled_by.split(" ")[:2]) for entry in natives if entry.bundled_by}
    for (name, version) in sorted(crates):
        links = crates[(name, version)].get("links")
        if links and f"{name} {version}" not in bundlers and name not in covered:
            raise NoticeError(
                f"{name} {version} declares links = {links!r}: add the native code it "
                "builds to NATIVE, or say in LINKS_CHECKED why its own files cover it"
            )
    for name in sorted(covered):
        if not any(shipped == name for (shipped, _) in crates):
            raise NoticeError(f"LINKS_CHECKED lists {name}, which the binary doesn't ship")


def header(binary, bundles_c=False):
    """The file's opening: the core's text, naming `binary`, and the C
    libraries its crates bundle if it has any."""
    if bundles_c:
        what = [
            "crates it depends on, the C libraries some of them bundle, and the",
            "runtime of the Rust toolchain it is built with. Each is listed with",
            "its license expression, followed by the license and notice texts its",
            "source distributes. The Rust standard library's own notices are in",
            "THIRD-PARTY-NOTICES-rust-std.html, which ships next to this file.",
            "Generated by scripts/third-party-notices.py; do not edit.",
        ]
    else:
        what = [
            "crates it depends on, and the runtime of the Rust toolchain it is built",
            "with. Each is listed with its license expression, followed by the",
            "license and notice texts its source distributes. The Rust standard",
            "library's own notices are in THIRD-PARTY-NOTICES-rust-std.html, which",
            "ships next to this file. Generated by scripts/third-party-notices.py;",
            "do not edit.",
        ]
    return [
        f"THIRD-PARTY NOTICES for {binary}",
        "",
        f"{binary} statically links the third-party code listed below: the",
        *what,
    ]


def generate(binary=BINARY):
    crates = {}
    for target in TARGETS[binary]:
        for package in shipped_packages(target, binary):
            crates[(package["name"], package["version"])] = package
    sysroot, source = toolchain_sources()
    vendored = vendored_notices(binary)
    natives = [Native(*entry) for entry in NATIVE[binary]]
    lines = [*header(binary, any(entry.bundled_by for entry in natives)), "", "Crates:"]
    texts = {}  # text -> [labels]

    def add(label, files):
        for file in files:
            texts.setdefault(read_text(label, file), []).append(f"{label} ({file.name})")

    for (name, version) in sorted(crates):
        package = crates[(name, version)]
        label = f"{name} {version}"
        lines.append(f"- {label}: {package.get('license') or 'see the license files below'}")
        directory = pathlib.Path(package["manifest_path"]).parent
        checkout = (
            git_checkout_root(directory)
            if (package.get("source") or "").startswith("git+") else None
        )
        add(label, license_files(label, directory, package.get("license_file"), checkout,
                                 vendored.pop(label, None)))
    if vendored:
        raise NoticeError(
            "notices/crates.json vendors texts for crates the binary doesn't ship: "
            + ", ".join(sorted(vendored))
        )
    check_bundlers(natives, crates)
    check_links(binary, crates, natives)
    offered = [
        crates[key] for key in sorted(crates) if needs_source_offer(crates[key].get("license"))
    ]
    if offered:
        lines += [
            "",
            "Source code: these crates are in the binary unmodified, under the",
            "Mozilla Public License 2.0, whose section 3.2(a) asks that recipients",
            "of an executable be told where the source is. Each one's exact source:",
        ]
        for package in offered:
            lines.append(f"- {package['name']} {package['version']}: {source_location(package)}")
    bundled = [entry for entry in natives if entry.bundled_by]
    if bundled:
        lines += ["", "C libraries that crates above bundle, built into the binary:"]
        for entry in bundled:
            lines.append(f"- {entry.label}: {entry.expression}")
            if entry.source:
                lines += textwrap.wrap(
                    "Source code: " + entry.source, width=72,
                    initial_indent="  ", subsequent_indent="  ",
                    break_long_words=False, break_on_hyphens=False,
                )
            add(entry.label, [native_text(entry, crates, source)])
    lines += ["", f"Rust {TOOLCHAIN} toolchain runtime:"]
    for (name, version, expression, directory, declared) in std_crates(sysroot, source):
        label = f"{name} {version}"
        lines.append(f"- {label} (Rust standard library): {expression}")
        add(label, license_files(label, directory, declared))
    for entry in natives:
        if entry.bundled_by:
            continue
        lines.append(f"- {entry.label}: {entry.expression}")
        add(entry.label, [native_text(entry, crates, source)])
    lines.append("")
    for text, owners in sorted(texts.items(), key=lambda item: item[1][0]):
        lines.append("=" * 72)
        lines.append("Used by: " + ", ".join(owners))
        lines.append("-" * 72)
        lines.append(text)
        lines.append("")
    return ("\n".join(lines).rstrip() + "\n").encode("utf-8")


def parse_args(argv):
    """`[--binary <name>] [--check]`: which binary, and whether to check."""
    binary, check, rest = BINARY, False, list(argv)
    while rest:
        arg = rest.pop(0)
        if arg == "--check":
            check = True
        elif arg == "--binary" and rest:
            binary = rest.pop(0)
        else:
            raise NoticeError(f"unknown argument {arg}")
    if binary not in WORKSPACES:
        raise NoticeError(f"no notices for {binary}: one of {', '.join(WORKSPACES)}")
    return binary, check


def main():
    try:
        binary, check = parse_args(sys.argv[1:])
        content = generate(binary)
    except NoticeError as e:
        print(f"third-party-notices: {e}", file=sys.stderr)
        return 1
    output = output_for(binary)
    if check:
        # Byte for byte: LF line endings on every platform.
        if not output.exists() or output.read_bytes() != content:
            rerun = "" if binary == BINARY else f" --binary {binary}"
            print(f"{output.relative_to(ROOT) if output.is_relative_to(ROOT) else output} "
                  f"is stale: run python3 scripts/third-party-notices.py{rerun}",
                  file=sys.stderr)
            return 1
        return 0
    output.write_bytes(content)
    return 0


if __name__ == "__main__":
    sys.exit(main())
