"""patched-advisories.py: which crates it checks, and the probe it builds."""

import importlib.util
import pathlib
import tomllib
import unittest

SPEC = importlib.util.spec_from_file_location(
    "patched", pathlib.Path(__file__).with_name("patched-advisories.py")
)
patched = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(patched)

MANIFEST = """
[package]
name = "service"
version = "0.1.0"

[patch.crates-io]
libgit2-sys = { git = "https://github.com/solardev-xyz/git2-rs", rev = "89a7ed95" }
"""

LOCK = """
version = 4

[[package]]
name = "git2"
version = "0.21.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "libgit2-sys"
version = "0.18.7+1.9.6"
source = "git+https://github.com/solardev-xyz/git2-rs?rev=89a7ed95#89a7ed95"

[[package]]
name = "radicle"
version = "0.20.0"
source = "git+https://github.com/solardev-xyz/heartwood?rev=633bf00f#633bf00f"
"""


class PatchedPackages(unittest.TestCase):
    def test_only_the_patched_crates_from_git(self):
        # heartwood's radicle is from git too, but not a crates.io patch.
        self.assertEqual(
            patched.patched_packages(MANIFEST, LOCK), [("libgit2-sys", "0.18.7+1.9.6")]
        )

    def test_no_patch_is_nothing_to_check(self):
        self.assertEqual(patched.patched_packages('[package]\nname = "s"\n', LOCK), [])

    def test_a_patch_the_lockfile_doesnt_take_from_git_fails(self):
        lock = LOCK.replace(
            'source = "git+https://github.com/solardev-xyz/git2-rs?rev=89a7ed95#89a7ed95"',
            'source = "registry+https://github.com/rust-lang/crates.io-index"',
        )
        with self.assertRaisesRegex(patched.PatchError, "libgit2-sys"):
            patched.patched_packages(MANIFEST, lock)


class ProbeManifest(unittest.TestCase):
    def test_exact_versions_from_crates_io_without_build_metadata(self):
        manifest = tomllib.loads(
            patched.probe_manifest([("libgit2-sys", "0.18.7+1.9.6"), ("zlib-rs", "0.5.0")])
        )
        self.assertEqual(
            manifest["dependencies"],
            {
                "p0": {"package": "libgit2-sys", "version": "=0.18.7", "default-features": False},
                "p1": {"package": "zlib-rs", "version": "=0.5.0", "default-features": False},
            },
        )
        self.assertNotIn("patch", manifest)
        self.assertIn("workspace", manifest)


if __name__ == "__main__":
    unittest.main()
