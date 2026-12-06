"""`exodus pkg install` apt path: Launchpad fallback + pinned-digest check.

When `apt-get download` cannot find a pinned (older) version because Ubuntu has
dropped it from the mirror index, the package manager falls back to Launchpad's
permanent +files archive, then verifies the .deb's sha256 against the pin.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

from exodus.tools.pkg.package_manager import PackageManager

DEB = b"fake-deb-payload"
DIGEST = hashlib.sha256(DEB).hexdigest()


def _manager() -> PackageManager:
    args = argparse.Namespace(
        action="install",
        name=None,
        arch=None,
        version=None,
        force=False,
        all=False,
    )
    return PackageManager(args)


class _Resp(io.BytesIO):
    def __enter__(self) -> "_Resp":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


def _apt_fails_dpkg_ok(cmd, *args, **kwargs):  # type: ignore[no-untyped-def]
    if cmd[:2] == ["apt-get", "download"]:
        return MagicMock(returncode=1, stdout="", stderr="E: not found")
    if cmd and cmd[0] == "dpkg-deb":
        Path(cmd[-1]).mkdir(parents=True, exist_ok=True)  # the payload dir
        return MagicMock(returncode=0, stdout="", stderr="")
    return MagicMock(returncode=0, stdout="", stderr="")


class LaunchpadFallbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._prev = os.environ.get("EXODUS_CACHE")
        os.environ["EXODUS_CACHE"] = self._tmp.name

    def tearDown(self) -> None:
        if self._prev is None:
            os.environ.pop("EXODUS_CACHE", None)
        else:
            os.environ["EXODUS_CACHE"] = self._prev
        self._tmp.cleanup()

    def test_falls_back_to_launchpad_and_verifies_digest(self) -> None:
        def urlopen(url, timeout=0):  # type: ignore[no-untyped-def]
            if url.endswith("_amd64.deb"):
                return _Resp(DEB)
            raise urllib.error.HTTPError(url, 404, "nf", None, None)

        mgr = _manager()
        with (
            patch(
                "exodus.tools.pkg.package_manager.subprocess.run",
                side_effect=_apt_fails_dpkg_ok,
            ),
            patch(
                "exodus.tools.pkg.package_manager.urllib.request.urlopen",
                side_effect=urlopen,
            ),
        ):
            rc, digest, cache_dir = mgr._download_extract_to_cache(
                name="libfoo",
                arch="amd64",
                version="1:2.3-4",
                force=False,
                expected_digest=DIGEST,
            )

        self.assertEqual(rc, 0)
        self.assertEqual(digest, DIGEST)
        assert cache_dir is not None
        # epoch (1:) is stripped from the Launchpad filename
        self.assertTrue(
            (cache_dir / "_download" / "libfoo_2.3-4_amd64.deb").exists()
        )

    def test_digest_mismatch_is_an_error(self) -> None:
        def urlopen(url, timeout=0):  # type: ignore[no-untyped-def]
            if url.endswith("_amd64.deb"):
                return _Resp(DEB)
            raise urllib.error.HTTPError(url, 404, "nf", None, None)

        mgr = _manager()
        with (
            patch(
                "exodus.tools.pkg.package_manager.subprocess.run",
                side_effect=_apt_fails_dpkg_ok,
            ),
            patch(
                "exodus.tools.pkg.package_manager.urllib.request.urlopen",
                side_effect=urlopen,
            ),
        ):
            rc, digest, cache_dir = mgr._download_extract_to_cache(
                name="libfoo",
                arch="amd64",
                version="2.3-4",
                force=False,
                expected_digest="0" * 64,
            )

        self.assertEqual(rc, 1)
        self.assertIsNone(cache_dir)
        # the mismatched download is not left behind in the cache
        self.assertFalse(
            (
                Path(self._tmp.name) / "apt" / "libfoo" / "amd64" / "2.3-4"
            ).exists()
        )

    def test_not_on_mirror_or_launchpad_is_an_error(self) -> None:
        def urlopen(url, timeout=0):  # type: ignore[no-untyped-def]
            raise urllib.error.HTTPError(url, 404, "nf", None, None)

        mgr = _manager()
        with (
            patch(
                "exodus.tools.pkg.package_manager.subprocess.run",
                side_effect=_apt_fails_dpkg_ok,
            ),
            patch(
                "exodus.tools.pkg.package_manager.urllib.request.urlopen",
                side_effect=urlopen,
            ),
        ):
            rc, _digest, cache_dir = mgr._download_extract_to_cache(
                name="libfoo",
                arch="amd64",
                version="2.3-4",
                force=False,
            )

        self.assertEqual(rc, 1)
        self.assertIsNone(cache_dir)

    def test_arch_independent_package_tried_as_all(self) -> None:
        seen: list[str] = []

        def urlopen(url, timeout=0):  # type: ignore[no-untyped-def]
            seen.append(url)
            if url.endswith("_all.deb"):
                return _Resp(DEB)
            raise urllib.error.HTTPError(url, 404, "nf", None, None)

        mgr = _manager()
        with (
            patch(
                "exodus.tools.pkg.package_manager.subprocess.run",
                side_effect=_apt_fails_dpkg_ok,
            ),
            patch(
                "exodus.tools.pkg.package_manager.urllib.request.urlopen",
                side_effect=urlopen,
            ),
        ):
            rc, digest, cache_dir = mgr._download_extract_to_cache(
                name="tzdata",
                arch="amd64",
                version="2024a-0ubuntu1",
                force=False,
                expected_digest=DIGEST,
            )

        self.assertEqual(rc, 0)
        assert cache_dir is not None
        self.assertTrue(any(u.endswith("_amd64.deb") for u in seen))
        self.assertTrue(any(u.endswith("_all.deb") for u in seen))
        self.assertTrue(
            (
                cache_dir / "_download" / "tzdata_2024a-0ubuntu1_all.deb"
            ).exists()
        )


if __name__ == "__main__":
    unittest.main()
