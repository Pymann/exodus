"""OCI images from directories, and pushing them to a registry.

The point is that an unchanged layer is never uploaded twice:

- A layer is a reproducible tar: entries sorted by path, owner 0:0 with no
  names, every mtime set to one fixed value (``SOURCE_DATE_EPOCH``, else 0),
  PAX format, gzip without a name or a time.  The same directory content gives
  the same bytes, so the same digest, on every machine and in every run.  Only
  the content and the mode bits count, not when or by whom a file was written.
- Before a blob goes up, the registry is asked with ``HEAD`` whether it already
  has it; only missing blobs are uploaded (OCI distribution spec, "Checking if
  content exists").  kontor keeps all blobs in one content store, so a layer
  pushed under one tag or repository is found under any other.

Targets:

- ``oci:<dir>[:<tag>]`` writes an OCI image layout to ``<dir>`` (blobs that are
  there already are kept), with ``<tag>`` as ``org.opencontainers.image.ref.name``.
- ``https://<host>[:<port>]/<repository>[:<tag>]`` pushes to a registry
  (``http://`` for tests on localhost).  A Bearer token comes from
  ``EXODUS_OCI_TOKEN``; a CA file for the registry's certificate from
  ``EXODUS_OCI_CA``.  The token is never logged.

Only the standard library is used, so the tool works wherever exodus runs.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import ssl
import stat
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from exodus.core.logger import get_logger

LAYER_MEDIA_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"
CONFIG_MEDIA_TYPE = "application/vnd.oci.image.config.v1+json"
MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
TITLE = "org.opencontainers.image.title"
REF_NAME = "org.opencontainers.image.ref.name"
CHUNK = 1 << 20


class OciError(RuntimeError):
    pass


def fixed_mtime() -> int:
    """The one mtime every entry gets: SOURCE_DATE_EPOCH, else 0."""
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if not raw:
        return 0
    try:
        return max(0, int(raw))
    except ValueError as exc:
        raise OciError(f"SOURCE_DATE_EPOCH is not a number: {raw!r}") from exc


@dataclass
class Layer:
    """A directory whose content goes to the root of the image."""

    name: str
    root: Path


@dataclass
class Blob:
    hex: str
    size: int
    path: Path
    media_type: str
    diff_id: str = ""
    annotations: Dict[str, str] = field(default_factory=dict)

    @property
    def digest(self) -> str:
        return f"sha256:{self.hex}"

    def descriptor(self) -> dict:
        desc = {
            "mediaType": self.media_type,
            "digest": self.digest,
            "size": self.size,
        }
        if self.annotations:
            desc["annotations"] = dict(sorted(self.annotations.items()))
        return desc


@dataclass
class Image:
    config: Blob
    layers: List[Blob]
    manifest: Blob


def _sha256_file(path: Path) -> Tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def _entries(root: Path) -> List[Path]:
    """Every path below root (not root itself), sorted by its relative name."""
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        for name in dirnames + filenames:
            found.append(base / name)
    return sorted(found, key=lambda p: p.relative_to(root).as_posix())


def write_tar(root: Path, out, mtime: Optional[int] = None) -> int:
    """Writes the content of root as a reproducible tar to the file object out.

    Returns the number of entries.  Sockets, fifos and device nodes are
    refused: an artifact directory has none, and a layer must not carry a
    surprise.
    """
    if mtime is None:
        mtime = fixed_mtime()
    seen_inodes: Dict[Tuple[int, int], str] = {}
    count = 0
    with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        for path in _entries(root):
            rel = path.relative_to(root).as_posix()
            st = os.lstat(path)
            info = tarfile.TarInfo(rel)
            info.mode = stat.S_IMODE(st.st_mode)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = mtime
            if stat.S_ISDIR(st.st_mode):
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif stat.S_ISLNK(st.st_mode):
                info.type = tarfile.SYMTYPE
                info.linkname = os.readlink(path)
                tar.addfile(info)
            elif stat.S_ISREG(st.st_mode):
                key = (st.st_dev, st.st_ino)
                if st.st_nlink > 1 and key in seen_inodes:
                    info.type = tarfile.LNKTYPE
                    info.linkname = seen_inodes[key]
                    tar.addfile(info)
                else:
                    seen_inodes[key] = rel
                    info.type = tarfile.REGTYPE
                    info.size = st.st_size
                    with open(path, "rb") as f:
                        tar.addfile(info, f)
            else:
                raise OciError(f"{path}: neither file, directory nor symlink")
            count += 1
    return count


def write_layer(
    root: Path, blob_dir: Path, name: str = "", mtime: Optional[int] = None
) -> Blob:
    """root as one gzip'd layer blob in blob_dir (named by its sha256)."""
    root = Path(root)
    if not root.is_dir():
        raise OciError(f"layer {name or root}: {root} is not a directory")
    blob_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=blob_dir) as tmp:
        tar_path = Path(tmp) / "layer.tar"
        with open(tar_path, "wb") as f:
            write_tar(root, f, mtime)
        diff_hex, _ = _sha256_file(tar_path)
        gz_path = Path(tmp) / "layer.tar.gz"
        with open(gz_path, "wb") as raw, open(tar_path, "rb") as src:
            # filename="" and mtime=0: nothing of this run in the gzip header.
            with gzip.GzipFile(
                filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6
            ) as gz:
                shutil.copyfileobj(src, gz, CHUNK)
        hex_, size = _sha256_file(gz_path)
        final = blob_dir / hex_
        if not final.exists():
            os.replace(gz_path, final)
    annotations = {TITLE: name} if name else {}
    return Blob(hex_, size, final, LAYER_MEDIA_TYPE, f"sha256:{diff_hex}", annotations)


def _json_blob(obj: dict, blob_dir: Path, media_type: str) -> Blob:
    data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    hex_ = hashlib.sha256(data).hexdigest()
    path = blob_dir / hex_
    if not path.exists():
        path.write_bytes(data)
    return Blob(hex_, len(data), path, media_type)


def build_image(
    layers: List[Layer],
    blob_dir: Path,
    arch: str = "amd64",
    annotations: Optional[Dict[str, str]] = None,
) -> Image:
    """The layers (lowest first) as an OCI image whose blobs are in blob_dir."""
    if not layers:
        raise OciError("an image needs at least one layer")
    mtime = fixed_mtime()
    blobs = [write_layer(l.root, blob_dir, l.name, mtime) for l in layers]
    config = {
        "architecture": arch,
        "os": "linux",
        "created": "1970-01-01T00:00:00Z",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": [b.diff_id for b in blobs]},
    }
    cfg = _json_blob(config, blob_dir, CONFIG_MEDIA_TYPE)
    manifest = {
        "schemaVersion": 2,
        "mediaType": MANIFEST_MEDIA_TYPE,
        "config": cfg.descriptor(),
        "layers": [b.descriptor() for b in blobs],
    }
    if annotations:
        manifest["annotations"] = dict(sorted(annotations.items()))
    man = _json_blob(manifest, blob_dir, MANIFEST_MEDIA_TYPE)
    return Image(cfg, blobs, man)


@dataclass
class Target:
    kind: str  # "layout" or "registry"
    tag: str
    path: Path = Path()
    base_url: str = ""
    repository: str = ""

    def __str__(self) -> str:
        if self.kind == "layout":
            return f"oci:{self.path}:{self.tag}"
        return f"{self.base_url}/{self.repository}:{self.tag}"


def _split_tag(rest: str) -> Tuple[str, str]:
    slash = rest.rfind("/")
    colon = rest.rfind(":")
    if colon > slash:
        return rest[:colon], rest[colon + 1 :]
    return rest, "latest"


def parse_target(text: str) -> Target:
    if text.startswith("oci:"):
        where, tag = _split_tag(text[4:])
        if not where:
            raise OciError(f"{text}: no directory")
        return Target("layout", tag or "latest", path=Path(where))
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise OciError(
            f"{text}: expected oci:<dir>[:<tag>] or https://<host>/<repository>[:<tag>]"
        )
    repo, tag = _split_tag(parsed.path.strip("/"))
    if not repo:
        raise OciError(f"{text}: no repository")
    return Target(
        "registry",
        tag or "latest",
        base_url=f"{parsed.scheme}://{parsed.netloc}",
        repository=repo,
    )


@dataclass
class PushResult:
    manifest_digest: str
    uploaded: List[str]
    skipped: List[str]
    bytes_uploaded: int


def _layout_push(image: Image, target: Target) -> PushResult:
    root = target.path
    blobs = root / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    uploaded, skipped, moved = [], [], 0
    for blob in [image.config, *image.layers, image.manifest]:
        dest = blobs / blob.hex
        if dest.exists():
            skipped.append(blob.digest)
            continue
        shutil.copyfile(blob.path, dest)
        uploaded.append(blob.digest)
        moved += blob.size
    index_path = root / "index.json"
    index = {"schemaVersion": 2, "manifests": []}
    if index_path.exists():
        index = json.loads(index_path.read_text())
    kept = [
        m
        for m in index.get("manifests", [])
        if m.get("annotations", {}).get(REF_NAME) != target.tag
    ]
    desc = image.manifest.descriptor()
    desc["annotations"] = {REF_NAME: target.tag}
    index["manifests"] = kept + [desc]
    index_path.write_text(json.dumps(index, sort_keys=True, separators=(",", ":")))
    return PushResult(image.manifest.digest, uploaded, skipped, moved)


class Registry:
    """The few calls of the OCI distribution API that a push needs."""

    def __init__(
        self,
        base_url: str,
        token: str = "",
        cafile: str = "",
        timeout: float = 1800.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.context: Optional[ssl.SSLContext] = None
        if base_url.startswith("https://"):
            self.context = ssl.create_default_context(cafile=cafile or None)

    def _request(self, method: str, url: str, body=None, headers=None):
        if not url.startswith("http"):
            url = self.base_url + url
        req = urllib.request.Request(url, data=body, method=method)
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout, context=self.context)
            with resp:
                resp.read()
                return resp.status, resp.headers
        except urllib.error.HTTPError as err:
            text = err.read()[:500].decode("utf-8", "replace")
            return err.code, {"_body": text, **dict(err.headers or {})}
        except urllib.error.URLError as err:
            raise OciError(f"{method} {url.split('?')[0]}: {err.reason}") from err

    def has_blob(self, repo: str, digest: str) -> bool:
        status, headers = self._request("HEAD", f"/v2/{repo}/blobs/{digest}")
        if status == 200:
            return True
        if status == 404:
            return False
        raise OciError(f"HEAD /v2/{repo}/blobs/{digest}: HTTP {status} {headers.get('_body', '')}")

    def put_blob(self, repo: str, blob: Blob) -> None:
        status, headers = self._request("POST", f"/v2/{repo}/blobs/uploads/")
        if status not in (201, 202):
            raise OciError(f"POST /v2/{repo}/blobs/uploads/: HTTP {status} {headers.get('_body', '')}")
        location = headers.get("Location") or headers.get("location") or ""
        if not location:
            raise OciError(f"POST /v2/{repo}/blobs/uploads/: no Location")
        joiner = "&" if "?" in location else "?"
        with open(blob.path, "rb") as body:
            status, headers = self._request(
                "PUT",
                f"{location}{joiner}digest={blob.digest}",
                body=body,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Length": str(blob.size),
                },
            )
        if status not in (201, 204):
            raise OciError(f"PUT blob {blob.digest}: HTTP {status} {headers.get('_body', '')}")

    def put_manifest(self, repo: str, tag: str, blob: Blob) -> str:
        status, headers = self._request(
            "PUT",
            f"/v2/{repo}/manifests/{tag}",
            body=blob.path.read_bytes(),
            headers={"Content-Type": blob.media_type},
        )
        if status not in (200, 201):
            raise OciError(f"PUT manifest {repo}:{tag}: HTTP {status} {headers.get('_body', '')}")
        return headers.get("Docker-Content-Digest") or blob.digest


def push_image(
    image: Image,
    target: Target,
    token: Optional[str] = None,
    cafile: Optional[str] = None,
) -> PushResult:
    """Puts image at target, uploading only the blobs it does not have."""
    if target.kind == "layout":
        return _layout_push(image, target)
    if token is None:
        token = os.environ.get("EXODUS_OCI_TOKEN", "")
    if cafile is None:
        cafile = os.environ.get("EXODUS_OCI_CA", "")
    reg = Registry(target.base_url, token, cafile)
    uploaded, skipped, moved = [], [], 0
    for blob in [image.config, *image.layers]:
        if reg.has_blob(target.repository, blob.digest):
            skipped.append(blob.digest)
            continue
        reg.put_blob(target.repository, blob)
        uploaded.append(blob.digest)
        moved += blob.size
    digest = reg.put_manifest(target.repository, target.tag, image.manifest)
    return PushResult(digest, uploaded, skipped, moved)


def push_layers(
    layers: List[Layer],
    targets: List[str],
    arch: str = "amd64",
    annotations: Optional[Dict[str, str]] = None,
    logger=None,
) -> List[PushResult]:
    """Builds one image from layers and puts it at every target."""
    logger = logger or get_logger(__name__)
    parsed = [parse_target(t) for t in targets]
    results = []
    with tempfile.TemporaryDirectory(prefix="exodus-oci-") as tmp:
        image = build_image(layers, Path(tmp), arch, annotations)
        for blob, layer in zip(image.layers, layers):
            logger.info(
                "oci: layer %s %s (%d bytes)", layer.name or layer.root, blob.digest, blob.size
            )
        for target in parsed:
            res = push_image(image, target)
            logger.info(
                "oci: %s -> %s: %d blob(s) uploaded (%d bytes), %d already there",
                target,
                res.manifest_digest,
                len(res.uploaded),
                res.bytes_uploaded,
                len(res.skipped),
            )
            results.append(res)
    return results


def parse_layer_arg(text: str) -> Layer:
    """NAME=DIR or DIR (the name is then the directory's own)."""
    if "=" in text:
        name, _, where = text.partition("=")
        return Layer(name, Path(where))
    return Layer(Path(text).name, Path(text))


class OciTool:
    """`exodus oci push <target>… --layer [NAME=]DIR …`."""

    def __init__(self, args) -> None:
        self.args = args
        self.logger = get_logger(__name__)

    def run(self) -> int:
        if getattr(self.args, "oci_command", None) != "push":
            self.logger.error("usage: exodus oci push <target>... --layer [NAME=]DIR ...")
            return 2
        if not self.args.layer:
            self.logger.error("exodus oci push: at least one --layer")
            return 2
        try:
            layers = [parse_layer_arg(l) for l in self.args.layer]
            annotations = dict(a.split("=", 1) for a in (self.args.annotation or []))
            results = push_layers(
                layers, self.args.target, self.args.arch, annotations, self.logger
            )
        except (OciError, OSError, ValueError) as exc:
            self.logger.error("exodus oci push: %s", exc)
            return 1
        print(results[-1].manifest_digest)
        return 0
