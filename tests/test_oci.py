"""exodus oci: reproducible layers, and pushes that skip what is there."""

import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from exodus.tools.oci import oci


def _tree(root: Path, payload: str = "same") -> Path:
    (root / "lib").mkdir(parents=True)
    (root / "bin").mkdir()
    (root / "lib" / "libx.so.1").write_text(payload)
    (root / "lib" / "libx.so").symlink_to("libx.so.1")
    tool = root / "bin" / "tool"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    return root


class FakeRegistry:
    """Just enough of the distribution API, with a log of every request."""

    def __init__(self):
        self.blobs = {}
        self.manifests = {}
        self.log = []
        registry = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, headers=None, body=b""):
                self.send_response(code)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_HEAD(self):
                registry.log.append(("HEAD", self.path, self.headers.get("Authorization")))
                digest = self.path.rsplit("/", 1)[1]
                self._send(200 if digest in registry.blobs else 404)

            def do_POST(self):
                registry.log.append(("POST", self.path, None))
                self._send(202, {"Location": "/v2/upload/u1"})

            def do_PUT(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                registry.log.append(("PUT", self.path.split("?")[0], len(body)))
                if "/manifests/" in self.path:
                    registry.manifests[self.path.rsplit("/", 1)[1]] = body
                    digest = "sha256:" + hashlib.sha256(body).hexdigest()
                    self._send(201, {"Docker-Content-Digest": digest})
                    return
                digest = self.path.split("digest=")[1]
                assert digest == "sha256:" + hashlib.sha256(body).hexdigest()
                registry.blobs[digest] = body
                self._send(201)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def uploads(self):
        return [e for e in self.log if e[0] == "PUT" and "/manifests/" not in e[1]]


@pytest.fixture
def registry():
    reg = FakeRegistry()
    yield reg
    reg.server.shutdown()


def test_same_content_same_digest_whatever_the_mtime(tmp_path):
    a = _tree(tmp_path / "a")
    b = _tree(tmp_path / "b")
    os.utime(b / "lib" / "libx.so.1", (1, 1))
    os.utime(b / "bin", (12345, 12345))
    la = oci.write_layer(a, tmp_path / "blobs-a", "deps")
    lb = oci.write_layer(b, tmp_path / "blobs-b", "deps")
    assert la.digest == lb.digest
    assert la.diff_id == lb.diff_id


def test_content_change_changes_the_digest(tmp_path):
    a = oci.write_layer(_tree(tmp_path / "a"), tmp_path / "blobs")
    b = oci.write_layer(_tree(tmp_path / "b", "other"), tmp_path / "blobs")
    assert a.digest != b.digest


def test_layer_tar_is_normalised(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    blob = oci.write_layer(_tree(tmp_path / "a"), tmp_path / "blobs")
    raw = blob.path.read_bytes()
    assert raw[4:8] == b"\0\0\0\0"  # gzip MTIME
    tar = tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw)))
    members = tar.getmembers()
    assert [m.name for m in members] == sorted(m.name for m in members)
    assert {m.mtime for m in members} == {1700000000}
    assert {(m.uid, m.gid, m.uname, m.gname) for m in members} == {(0, 0, "", "")}
    by_name = {m.name: m for m in members}
    assert by_name["lib/libx.so"].issym()
    assert by_name["bin/tool"].mode == 0o755


def test_push_uploads_only_missing_blobs(tmp_path, registry, monkeypatch):
    monkeypatch.setenv("EXODUS_OCI_TOKEN", "t0k")
    deps = _tree(tmp_path / "deps")
    app1 = tmp_path / "app1" / "bin"
    app1.mkdir(parents=True)
    (app1 / "aiml").write_text("build 1")
    first = oci.push_layers(
        [oci.Layer("deps", deps), oci.Layer("aiml", app1.parent)],
        [f"{registry.url}/aiml:sha1"],
    )[0]
    assert len(first.uploaded) == 3  # config, deps, aiml
    assert all(e[2] == "Bearer t0k" for e in registry.log if e[0] == "HEAD")

    registry.log.clear()
    app2 = tmp_path / "app2" / "bin"
    app2.mkdir(parents=True)
    (app2 / "aiml").write_text("build 2")
    second = oci.push_layers(
        [oci.Layer("deps", _tree(tmp_path / "deps-again")), oci.Layer("aiml", app2.parent)],
        [f"{registry.url}/aiml:sha2", f"{registry.url}/aiml:latest"],
    )
    # The libraries are not sent again: only the new artifact layer and config.
    assert len(second[0].uploaded) == 2
    assert len(second[0].skipped) == 1
    assert second[1].uploaded == []
    assert len(registry.uploads()) == 2
    man = json.loads(registry.manifests["latest"])
    assert [l["annotations"][oci.TITLE] for l in man["layers"]] == ["deps", "aiml"]


def test_layout_target_keeps_one_copy(tmp_path):
    deps = _tree(tmp_path / "deps")
    oci.push_layers([oci.Layer("deps", deps)], [f"oci:{tmp_path / 'lay'}:one"])
    res = oci.push_layers([oci.Layer("deps", deps)], [f"oci:{tmp_path / 'lay'}:two"])[0]
    assert res.uploaded == []
    index = json.loads((tmp_path / "lay" / "index.json").read_text())
    names = sorted(m["annotations"][oci.REF_NAME] for m in index["manifests"])
    assert names == ["one", "two"]


def test_parse_target():
    t = oci.parse_target("https://kontor.example.org:8443/aiml/runtime:v1.2")
    assert (t.base_url, t.repository, t.tag) == (
        "https://kontor.example.org:8443",
        "aiml/runtime",
        "v1.2",
    )
    assert oci.parse_target("https://k.example.org/aiml").tag == "latest"
    assert oci.parse_target("oci:/tmp/x:7").path == Path("/tmp/x")
    with pytest.raises(oci.OciError):
        oci.parse_target("ftp://x/y")


needs_gcc = pytest.mark.skipif(
    not (shutil.which("gcc") and shutil.which("strip") and shutil.which("readelf")),
    reason="needs gcc, strip and readelf",
)


@needs_gcc
def test_build_strip_and_oci(tmp_path, monkeypatch):
    """`exodus build --strip --oci`: the artifact loses its debug info, and the
    image carries it plus the library it needs from library_paths."""
    from exodus.tools.build import build as b

    libdir = tmp_path / "deps"
    libdir.mkdir()
    (tmp_path / "dep.c").write_text("int dep(void){return 41;}\n")
    subprocess.run(
        ["gcc", "-shared", "-fPIC", "-Wl,-soname,libdep.so.1", "-o",
         str(libdir / "libdep.so.1"), str(tmp_path / "dep.c")],
        check=True,
    )
    (libdir / "libdep.so").symlink_to("libdep.so.1")
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.c").write_text("int dep(void);\nint main(void){return dep()+1;}\n")
    (tmp_path / "exodus.json").write_text(json.dumps({
        "name": "demo",
        "output_type": "executable",
        "sources": ["src/*.c"],
        "compiler": {"name": "gcc", "flags": ["-g"]},
        "linker": {"name": "gcc", "library_paths": [str(libdir)],
                   "libraries": ["dep"], "rpath": True},
    }))
    monkeypatch.chdir(tmp_path)
    layout = tmp_path / "image"
    args = SimpleNamespace(config="exodus.json", all=False, clean=False, jobs=2,
                           strip=True, oci=[f"oci:{layout}:t"], oci_arch="amd64")
    assert b.BuildTool(args).run() == 0

    out = b.BuildTool._linked_output_file(
        b.Project.load(tmp_path, config_name="exodus.json").config
    )
    sections = subprocess.run(["readelf", "-S", str(out)], capture_output=True,
                              text=True).stdout
    assert ".debug_info" not in sections
    assert subprocess.run([str(out)]).returncode == 42

    index = json.loads((layout / "index.json").read_text())
    man = json.loads((layout / "blobs" / "sha256" /
                      index["manifests"][0]["digest"][7:]).read_text())
    titles = [l["annotations"][oci.TITLE] for l in man["layers"]]
    assert titles == ["deps", "demo"]
    names = []
    for l in man["layers"]:
        data = gzip.decompress((layout / "blobs" / "sha256" / l["digest"][7:]).read_bytes())
        names.append(sorted(m.name for m in tarfile.open(fileobj=io.BytesIO(data))))
    assert "lib/libdep.so.1" in names[0]
    assert "bin/demo" in names[1]

    # A second run on the stripped artifact changes nothing: same image.
    args.oci = [f"oci:{layout}:t2"]
    assert b.BuildTool(args).run() == 0
    index = json.loads((layout / "index.json").read_text())
    assert len({m["digest"] for m in index["manifests"]}) == 1
