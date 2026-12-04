#!/usr/bin/env python3
"""RustSec advisories against a service's patched crates.

cargo-deny matches an advisory only against a crate from the advisory's
registry, crates.io unless the advisory names another (cargo-deny 0.20.2,
`Source::matches_rustsec`). A crate that `[patch.crates-io]` takes from git,
such as freedom-radicled's libgit2-sys from the solardev-xyz/git2-rs fork,
is never matched, so `cargo deny check` passes whatever is filed against it.

This checks each such crate as the published crate at the same version,
which the fork builds on: a throwaway package that depends on exactly that
version from crates.io, checked by `cargo deny check advisories` with the
service's own deny.toml (its database, its ignores, its `yanked` policy).
An advisory against the published version applies to the fork, unless the
fork's change is its fix, which the deny.toml would then ignore with a
reason.

    python3 scripts/patched-advisories.py services/freedom-radicled [--config FILE]

`--config` replaces the service's deny.toml, to point at another advisory
database. The probe resolves its lockfile from the crates.io index, so the
check needs the network. It exits non-zero when cargo-deny fails, or when a
crate named under `[patch.crates-io]` has no git-sourced package in the
lockfile.
"""

import argparse
import pathlib
import subprocess
import sys
import tempfile
import tomllib


class PatchError(Exception):
    pass


def patched_packages(manifest: str, lock: str) -> list[tuple[str, str]]:
    """The crates the manifest's `[patch.crates-io]` takes from git, with the
    versions the lockfile has them at, build metadata kept."""
    patches = tomllib.loads(manifest).get("patch", {}).get("crates-io", {})
    packages = tomllib.loads(lock).get("package", [])
    found = []
    for name in sorted(patches):
        versions = sorted(
            {
                package["version"]
                for package in packages
                if package.get("name") == name
                and package.get("source", "").startswith("git+")
            }
        )
        if not versions:
            raise PatchError(f"{name}: patched, but no package from git in the lockfile")
        found.extend((name, version) for version in versions)
    return found


def probe_manifest(packages: list[tuple[str, str]]) -> str:
    """A package that depends on each crate at exactly its version, from
    crates.io, with no default features. A requirement can't carry build
    metadata (`+1.9.6`), which Cargo ignores when it matches, so it goes."""
    lines = [
        "[package]",
        'name = "patched-advisories-probe"',
        'version = "0.0.0"',
        'edition = "2021"',
        "publish = false",
        "",
        "[lib]",
        'path = "lib.rs"',
        "",
        "[workspace]",
        "",
        "[dependencies]",
    ]
    for n, (name, version) in enumerate(packages):
        bare = version.split("+", 1)[0]
        lines.append(
            f'p{n} = {{ package = "{name}", version = "={bare}", default-features = false }}'
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("service", type=pathlib.Path)
    parser.add_argument("--config", type=pathlib.Path)
    args = parser.parse_args()
    service = args.service.resolve()
    config = (args.config or service / "deny.toml").resolve()
    try:
        packages = patched_packages(
            (service / "Cargo.toml").read_text(), (service / "Cargo.lock").read_text()
        )
    except PatchError as e:
        print(f"patched-advisories: {e}", file=sys.stderr)
        return 1
    if not packages:
        print(f"patched-advisories: {service.name} patches no crate from git")
        return 0
    for name, version in packages:
        print(f"patched-advisories: {name} {version}, checked as crates.io's", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        probe = pathlib.Path(tmp)
        (probe / "Cargo.toml").write_text(probe_manifest(packages))
        (probe / "lib.rs").write_text("")
        manifest = str(probe / "Cargo.toml")
        subprocess.run(
            ["cargo", "generate-lockfile", "--manifest-path", manifest], check=True
        )
        checked = subprocess.run(
            [
                "cargo",
                "deny",
                "--manifest-path",
                manifest,
                "--config",
                str(config),
                "--locked",
                "check",
                # The service's ignores name advisories of crates the probe
                # doesn't have.
                "--allow",
                "advisory-not-detected",
                "advisories",
            ]
        )
    return checked.returncode


if __name__ == "__main__":
    sys.exit(main())
