"""What `exodus build --strip` and `exodus build --oci` do with the artifact.

``--strip`` removes the debug information from an executable or shared
library (``strip --strip-debug``): symbols stay, so ``-rdynamic`` lookups,
backtraces with function names and ``dlsym`` keep working, while DWARF, often
two thirds of the file, goes.  Without the flag nothing changes, so builds that
want the debug information (valgrind gates, debuggers) keep it.

``--oci`` turns the artifacts of a build into an OCI image with two layers:

- ``deps``: the shared libraries the artifacts need from the project's own
  ``library_paths`` (the pinned packages in the exodus cache), found by
  following ``DT_NEEDED`` transitively, under ``lib/``.  The libraries of the
  base system (glibc, libstdc++, the GL/Vulkan drivers) stay out, like a
  release bundle leaves them out: they belong to the machine.
- ``<project>``: the artifacts, an executable under ``bin/``, a shared library
  under ``lib/``.

The libraries change rarely, the artifact on every commit.  Two layers with
content-only digests mean a push uploads the libraries once and afterwards only
the artifact (see exodus/tools/oci).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

# The base system: never bundled.  The same list as a release bundle uses
# (aiml tools/ci/package_release.sh).
SYSTEM_LIBS = re.compile(
    r"^(ld-linux|libc\.|libm\.|libmvec\.|libdl\.|libpthread\.|librt\.|libresolv\."
    r"|libgcc_s|libstdc\+\+|libGL\.|libGLX|libEGL|libGLdispatch|libOpenGL"
    r"|libgallium|libdrm|libgbm|libvulkan|libudev|libsystemd)"
)

STRIPPABLE = ("executable", "shared_lib")


def strip_debug(path: Path, strip_tool: Optional[str] = None) -> Tuple[int, int]:
    """Removes the debug information of path in place.  (size before, after).

    The stripped copy only replaces the file when it is smaller, so a second
    run on a stripped file changes nothing (not even its mtime).
    """
    tool = strip_tool or os.environ.get("STRIP", "strip")
    before = path.stat().st_size
    tmp = path.with_name(path.name + ".exodus-strip")
    try:
        subprocess.run(
            [tool, "--strip-debug", "-o", str(tmp), str(path)],
            check=True,
            capture_output=True,
            text=True,
        )
        after = tmp.stat().st_size
        if after < before:
            shutil.copymode(path, tmp)
            os.replace(tmp, path)
            return before, after
        return before, before
    finally:
        if tmp.exists():
            tmp.unlink()


def needed(path: Path) -> List[str]:
    """The DT_NEEDED entries of an ELF file ([] when it has none or is no ELF)."""
    proc = subprocess.run(
        ["readelf", "-d", str(path)], capture_output=True, text=True
    )
    if proc.returncode != 0:
        return []
    return re.findall(r"\(NEEDED\)\s+Shared library: \[(.+?)\]", proc.stdout)


def resolve_deps(
    artifacts: Iterable[Path], lib_dirs: Iterable[str]
) -> Dict[str, Path]:
    """soname -> file, for every library the artifacts need (transitively)
    that one of lib_dirs provides.  The first directory that has it wins,
    like the linker's -L order."""
    dirs = [Path(d) for d in lib_dirs if os.path.isdir(d)]
    found: Dict[str, Path] = {}
    queue = list(artifacts)
    while queue:
        current = queue.pop(0)
        for soname in needed(current):
            if soname in found or SYSTEM_LIBS.match(soname):
                continue
            for d in dirs:
                candidate = d / soname
                if candidate.exists():
                    found[soname] = candidate
                    queue.append(candidate.resolve())
                    break
    return found


def _set_rpath(path: Path, rpath: str, logger) -> None:
    patchelf = shutil.which("patchelf")
    if not patchelf:
        return
    proc = subprocess.run(
        [patchelf, "--set-rpath", rpath, str(path)], capture_output=True, text=True
    )
    if proc.returncode != 0:
        logger.warning("patchelf %s: %s", path.name, proc.stderr.strip())


def stage_layers(
    artifacts: List[Tuple[str, Path]],
    lib_dirs: List[str],
    stage: Path,
    project: str,
    logger,
) -> List[Tuple[str, Path]]:
    """Writes the two layer directories below stage.  [(name, dir), …],
    lowest first; ``deps`` is left out when nothing is bundled.

    artifacts: (output_type, file).  The copies get an rpath that finds the
    bundled libraries next to them ($ORIGIN, $ORIGIN/../lib) when patchelf is
    there; the build's own artifact is never touched.
    """
    deps_dir = stage / "deps"
    app_dir = stage / "app"
    (deps_dir / "lib").mkdir(parents=True, exist_ok=True)
    app_dir.mkdir(parents=True, exist_ok=True)
    have_patchelf = shutil.which("patchelf") is not None
    if not have_patchelf:
        logger.warning(
            "oci: patchelf not found -- the image keeps the rpaths of the build"
            " (they point into the exodus cache)"
        )

    own = {f.name for _, f in artifacts}
    deps = {
        so: src
        for so, src in resolve_deps([f for _, f in artifacts], lib_dirs).items()
        if so not in own
    }
    for soname, src in sorted(deps.items()):
        dest = deps_dir / "lib" / soname
        shutil.copyfile(src, dest)  # follows the symlink: the real bytes
        os.chmod(dest, 0o644)
        _set_rpath(dest, "$ORIGIN", logger)

    for kind, src in artifacts:
        sub = "bin" if kind == "executable" else "lib"
        dest = app_dir / sub / src.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        shutil.copymode(src, dest)
        if kind in STRIPPABLE:
            _set_rpath(dest, "$ORIGIN/../lib" if sub == "bin" else "$ORIGIN", logger)

    logger.info(
        "oci: %d librar%s in deps, %d artifact(s) in %s",
        len(deps),
        "y" if len(deps) == 1 else "ies",
        len(artifacts),
        project,
    )
    layers = []
    if deps:
        layers.append(("deps", deps_dir))
    layers.append((project, app_dir))
    return layers
