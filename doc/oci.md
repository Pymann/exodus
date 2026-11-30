# Stripped artifacts and OCI layers

Two options of `exodus build`, and one command, so that a pipeline does not
upload the same bytes twice.

## `exodus build --strip`

Removes the debug information from the executable or shared library the
config builds (`strip --strip-debug`, `$STRIP` overrides the tool). Symbols
stay: `-rdynamic` lookups, `dlsym` and backtraces with function names keep
working. For aiml this takes `bin/aiml` from 102 MB to 33 MB and
`libaiml.so` from 104 MB to 35 MB.

Without the flag nothing is stripped, so builds that need the debug
information (valgrind, debuggers) keep it. The flag also works on an
artifact that is already up to date: `exodus build --strip` after the tests
strips the existing file without relinking. A file that has no debug
information left is not touched.

## `exodus build --oci <target>`

After the build, the artifact goes into an OCI image with two layers:

| layer | content |
|---|---|
| `deps` | the shared libraries the artifact needs (following `DT_NEEDED` transitively) from the config's own `library_paths`, under `lib/`. The base system (glibc, libstdc++, GL/Vulkan drivers) stays out. |
| `<project name>` | the artifact: an executable under `bin/`, a shared library under `lib/` |

With `patchelf` installed, the copies in the image get `$ORIGIN/../lib`
(executables) or `$ORIGIN` (libraries) as their rpath. The build's own
artifact is never changed. With `--all`, all configs go into one image.

Targets (`--oci` can be given more than once, e.g. a commit tag and `latest`):

- `oci:<dir>[:<tag>]`: an OCI image layout on disk
- `https://<registry>/<repository>[:<tag>]`: a registry such as kontor
  (`/v2/`). The Bearer token comes from `EXODUS_OCI_TOKEN` and a CA file from
  `EXODUS_OCI_CA`. The token never appears in a log line.

## `exodus oci push <target>… --layer [NAME=]DIR …`

The same image building and push for directories you already have, lowest
layer first. aiml's release uses it for its venv bundle: the bundled
libraries in one layer, the compiler, runtime and wasm32 runtime in another.

```
exodus oci push https://kontor.example.org/aiml:<sha> https://kontor.example.org/aiml:latest \
    --layer libs=stage/libs --layer aiml=stage/aiml
```

## Why nothing is uploaded twice

- **Reproducible layers.** Entries sorted by path, owner `0:0` without names,
  each mtime set to `SOURCE_DATE_EPOCH` (otherwise 0), PAX format, gzip without
  a file name or time. The same content gives the same digest on every
  machine. A fresh CI runner that copies the same libraries gets the same
  `deps` blob.
- **Ask first.** Before each blob the registry is asked with
  `HEAD /v2/<repo>/blobs/<digest>`. Only missing blobs are uploaded. kontor
  keeps all blobs in one content store, so a layer pushed under one tag or
  repository is found under any other one.

The log line of each push says how many blobs went up, how many bytes that
was, and how many were already there.
