"""Package the linked APK with all d8 dex files, native lib and assets.

Layout produced by build_apk.sh:
  build/base.apk          - aapt2 link output (manifest + resources)
  build/dex/classes*.dex  - d8 output, classes.dex / classes2.dex / ...
"""

import os
import re
import sys
import zipfile

root, out = sys.argv[1], sys.argv[2]
src = os.path.join(out, "base.apk")
dst = os.path.join(out, "unsigned.apk")
dex_dir = os.path.join(out, "dex")

lib = os.path.join(root, "prebuilt", "arm64", "libmagicroot.so")
launcher = os.path.join(root, "assets", "magicroot")
if not os.path.isfile(lib):
    sys.exit("missing prebuilt native library: " + lib +
             " (run app/native/build_so.sh)")
if not os.path.isfile(launcher):
    sys.exit("missing launcher asset: " + launcher +
             " (run app/native/build_so.sh)")


def die(message):
    sys.exit("pack_apk: " + message)


def dex_index(name):
    """classes.dex -> 1, classes2.dex -> 2, ...; None for anything else."""
    if name == "classes.dex":
        return 1
    match = re.fullmatch(r"classes(\d+)\.dex", name)
    if match:
        index = int(match.group(1))
        # d8 only emits classes2.dex and later for additional dex files;
        # classes1.dex is not a name Android would load.
        if index >= 2:
            return index
    return None


if not os.path.isdir(dex_dir):
    die("missing d8 output directory: " + dex_dir)

dex_entries = []
unexpected = []
for name in os.listdir(dex_dir):
    if name.startswith("classes") and name.endswith(".dex"):
        index = dex_index(name)
        if index is None:
            unexpected.append(name)
        else:
            dex_entries.append((index, name))
if unexpected:
    die("unexpected d8 dex file(s): " + ", ".join(sorted(unexpected)))
if not dex_entries:
    die("missing d8 output classes.dex in " + dex_dir)

dex_entries.sort()
indices = [index for index, _ in dex_entries]
if indices != list(range(1, len(indices) + 1)):
    die("d8 classes dex files are not contiguous: " +
        ", ".join(name for _, name in dex_entries))

arcnames = set()


def add_arcname(name):
    if name in arcnames:
        die("duplicate zip entry: " + name)
    arcnames.add(name)


with zipfile.ZipFile(src, "r") as zin, \
        zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        add_arcname(item.filename)
        zout.writestr(item, zin.read(item.filename))

    # Every d8 output, preserving classes.dex / classes2.dex / ...
    for _, name in dex_entries:
        add_arcname(name)
        zout.write(os.path.join(dex_dir, name), name)

    assets = os.path.join(root, "assets")
    for dirpath, dirnames, filenames in os.walk(assets):
        dirnames.sort()
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, assets).replace(os.sep, "/")
            arcname = "assets/" + rel
            add_arcname(arcname)
            zout.write(path, arcname)

    add_arcname("lib/arm64-v8a/libmagicroot.so")
    zout.write(lib, "lib/arm64-v8a/libmagicroot.so")

print("unsigned", dst)
