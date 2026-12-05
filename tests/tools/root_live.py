#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Root detection -- is an image patched by Magisk, KernelSU or APatch -- judged by what the tools of the three really leave in an image.

The driver builds the images the way the three tools build them (from their own scripts and from what they write, not from abr's code) and puts them in
the containers that hold ramdisks and kernels -- a boot image of header version 0, init_boot (version 4), vendor_boot (version 3 and 4, the root in the
second ramdisk) -- and checks what `abr unpack` and `abr info` say:

  * Magisk: the ramdisk of every layout that magiskboot has left (init.magisk.rc, overlay/init.magisk.rc, .backup/.magisk, overlay.d/sbin/*.xz with and
    without init-ld, the saved init as .backup/init.xz and the list of what the patch added), the settings of .backup/.magisk as they were written; the files
    of the patch without one of the three files that Magisk's own test looks for are "traces only"
  * KernelSU: the module in the ramdisk (an ELF relocatable object with .modinfo, judged by `readelf`: the vermagic abr tells is the one readelf prints),
    the capsule behind a kernel (its SHA-256 is the one of the module; a module that was changed is not confirmed), CONFIG_KSU=y in the configuration of a
    kernel and the strings of KernelSU in it
  * APatch: a kernel with the preset of KernelPatch (version, compile time, the kernel it was made for, extra items), the super key in every form it can
    be stored in -- and never shown, not in the console, not in root_info.txt, not in `info` --, a preset that is not where kptools puts it, a branch that
    is not a branch
  * nothing that is not there: a stock ramdisk, the tools of Magisk in a recovery (system/bin/magiskboot), a TWRP's supersu/su, a kernel that holds the text
    KP1158 and no preset; SuperSU's launch_daemonsu.sh is told, and is not one of the three
  * `unpack` says it on a line (`root: ...`) and writes root_info.txt only when there is something to tell; `info` says the same line and writes nothing;
    `pack` gives the image back byte for byte, whatever happens to root_info.txt (edited, gone, a directory, a FIFO); unpacking again replaces the file
    abr wrote and removes it when nothing is found, and a file of somebody else's with that name is left alone; the number of threads changes nothing;
    damaged images (bytes changed in the ramdisk, the capsule and the preset, cut short) never make an unpack fail and what was unpacked packs again
  * with ABR_REAL_ROOT_TOOLS (a directory with the Magisk-*.apk packages and the kpimg-android files of KernelPatch releases): the ramdisks are built from the
    commands of the boot_patch.sh that is in the package, with the programs that are in the package, and the version that abr tells of KernelPatch is the one
    in the kpimg-android file itself
  * with ABR_REAL_IMAGES: every image of the directory is judged against the files of its own unpacked ramdisk (.backup/.magisk, init.magisk.rc and
    kernelsu.ko there or not there), and the bytes of its kernel (KP1158, KSULKM1)

  root_live.py ABR WORKDIR [REAL_IMAGE_DIRECTORY|-] [ROOT_TOOLS_DIRECTORY|-]

One FAIL line for each check that does not hold; exit status 1 when there is one. `readelf` is a judge; a program that is not installed is a SKIP line.
"""
import glob
import hashlib
import importlib.util
import lzma
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import zipfile

TOOLS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TOOLS)
from livelib import Live, read, same_bytes, write  # noqa: E402
import cpio_gen as cg  # noqa: E402

ABR, WORK = sys.argv[1:3]


def _directory(n):
    v = sys.argv[n] if len(sys.argv) > n else "-"
    return v if v != "-" and os.path.isdir(v) else None


REAL, ROOT_TOOLS = _directory(3), _directory(4)
live = Live(ABR, WORK)
spec = importlib.util.spec_from_file_location("fixtures", os.path.join(TOOLS, "fixtures.py"))
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)

HAVE_READELF = shutil.which("readelf") is not None
WINE = "/winebin/" in ABR.replace("\\", "/")  # abr.exe under wine (tests/run_tests.sh): every run starts a process of its own, and a FIFO is not what Windows has
MUTANTS = int(os.environ.get("ABR_LIVE_MUTANTS") or (2 if WINE else 8))
S_REG, S_DIR = 0o100000, 0o040000
SECRET = b"SECRETKEY123"  # a super key of APatch: it must not be told anywhere


def skip(what, tool):
    print("SKIP: %s (%s is not installed)" % (what, tool))


# ====================================================================================================================== what the tools write ==
def noise(n, seed):
    return random.Random(seed).getrandbits(8 * n).to_bytes(n, "little") if n else b""


def elf(n, seed):
    """A file that is an ELF file for what looks at the first bytes: the magic, 64 bits, little endian, and noise."""
    return b"\x7fELF\x02\x01\x01" + noise(n - 7, seed)


def xz(data):
    return lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)  # (what magiskboot compress=xz writes: a stream with a CRC)


def make_object(section, items, typ=1):
    """A 64-bit little-endian ELF relocatable object of one section of NUL-separated strings: a kernel module's .modinfo (what readelf can read)."""
    data = b"".join(s.encode() + b"\0" for s in items)
    names = b"\0" + section.encode() + b"\0" + b".shstrtab\0"
    o = bytearray(64)
    o[0:4], o[4], o[5], o[6] = b"\x7fELF", 2, 1, 1
    struct.pack_into("<HHI", o, 16, typ, 183, 1)  # e_type, e_machine (EM_AARCH64), e_version
    data_at = len(o)
    o += data
    names_at = len(o)
    o += names
    while len(o) % 8:
        o.append(0)
    table = len(o)
    o += bytes(3 * 64)  # the section headers: the null one, the section, the table of names
    struct.pack_into("<Q", o, 0x28, table)  # e_shoff
    struct.pack_into("<H", o, 0x34, 64)  # e_ehsize
    struct.pack_into("<HHH", o, 0x3A, 64, 3, 2)  # e_shentsize, e_shnum, e_shstrndx
    struct.pack_into("<IIQQQQ", o, table + 64, 1, 1, 0, 0, data_at, len(data))  # name, SHT_PROGBITS, flags, addr, offset, size
    struct.pack_into("<IIQQQQ", o, table + 128, 1 + len(section) + 1, 3, 0, 0, names_at, len(names))  # the name of .shstrtab, SHT_STRTAB, ...
    return bytes(o)


VERMAGIC = "6.1.43-android14-11-g0123456789ab SMP preempt mod_unload modversions aarch64"


def make_module(vermagic=VERMAGIC):
    return make_object(".modinfo", ["license=GPL", "author=weishu", "description=Android KernelSU", "name=kernelsu", "vermagic=" + vermagic, "srcversion=0123456789ABCDEF01234567"])


def make_capsule(module, params, version=2):
    """What `ksud boot-patch-v2` puts behind a kernel: KSULKM1, the module, the fix-ups and the parameters; the SHA-256 of the module is in the header."""
    o = bytearray(112)
    o[0:8] = b"KSULKM1\0"
    struct.pack_into("<II", o, 8, version, 112)
    module_off = len(o)
    o += module
    while len(o) % 16:
        o.append(0)
    fixup_off = len(o)
    o += bytes((i * 7) & 255 for i in range(3 * 16))
    args_off = len(o)
    o += params.encode() + b"\0"
    while len(o) % 16:
        o.append(0)
    struct.pack_into("<QQQQQQ", o, 16, len(o), module_off, len(module), fixup_off, 3, 1)
    o[64:96] = hashlib.sha256(module).digest()
    struct.pack_into("<QQ", o, 96, args_off, len(params) + 1)
    return bytes(o)


def extra_item(name, content, *, args=b"", typ=1, event="", priority=0):
    """An item that kptools embeds behind KernelPatch (`kpe`): a KPM module or a script."""
    o = bytearray(128)
    o[0:4] = b"kpe\0"
    struct.pack_into("<IIII", o, 4, priority, len(args), len(content), typ)
    o[20:20 + len(name)] = name.encode()
    o[52:52 + len(event)] = event.encode()
    return bytes(o) + args + content


def make_patched(*, kernel_size=0x2345, version=(0, 13, 9), flags=2, compile_time=b"Jan  1 2024 00:00:00", kernel_version=0x050AD100, key_text=b"", key_hash=b"",
                 backup_at=160, efi=False, redirect=True, branch=True, kpimg=None, extras=(), shift=0, seed=1):
    """A kernel the way `kptools -p` leaves it: the kernel, zeros up to the next 4 KiB border, KernelPatch (its header, the preset, the code), the extra items; the
    first instruction of the kernel is a branch to it, and the first 8 bytes of the kernel as they were are in the preset. -> (the image, where the preset is)."""
    k = bytearray(noise(kernel_size, seed))
    entry = 4 if efi else 0
    if efi:
        k[0:4] = b"MZ\x40\xfa"
    struct.pack_into("<I", k, entry, 0x14000010 if branch else 0xD503201F)  # b +0x40 (or a nop): what the kernel started with
    first8 = bytes(k[0:8])
    c = (kernel_size + 4095) & ~4095
    img = bytearray(k) + bytes(c - kernel_size)
    if kpimg is None:
        kp = bytearray(noise(0x1800, seed + 1))
        kp[0:1416] = bytes(1416)
        kp[0:8] = b"KP1158\0\0"
        struct.pack_into("<I", kp, 8, (version[0] << 24) | (version[1] << 16) | (version[2] << 8))
        struct.pack_into("<Q", kp, 16, flags)
        kp[24:24 + len(compile_time)] = compile_time
    else:
        kp = bytearray(kpimg)  # the real KernelPatch: its header says what it is, and the preset (1352 bytes behind it) is zeros that kptools fills
        assert not any(kp[64:1416])
    setup = 64
    struct.pack_into("<I", kp, setup, kernel_version)
    struct.pack_into("<QQ", kp, setup + 8, kernel_size, len(kp))
    items = b"".join(extra_item(*x[:2], **x[2]) for x in extras)
    struct.pack_into("<Q", kp, setup + 56, len(items))
    kp[setup + backup_at:setup + backup_at + 8] = first8
    kp[setup + backup_at + 8:setup + backup_at + 8 + len(key_text)] = key_text
    if key_hash:
        kp[setup + backup_at + 72:setup + backup_at + 72 + len(key_hash)] = key_hash
    img += bytes(shift) + kp + items
    if redirect:
        off = c + 4096 - entry
        struct.pack_into("<I", img, entry, 0x14000000 | ((off // 4) & 0x03FFFFFF))
    return bytes(img), c + shift


def ikcfg_kernel(config, size=0x4000, seed=11):
    """A kernel with CONFIG_IKCONFIG: IKCFG_ST, the gzip stream of the configuration, IKCFG_ED."""
    k = bytearray(noise(size, seed))
    block = b"IKCFG_ST" + fx.gz(config.encode()) + b"IKCFG_ED"
    k[0x1000:0x1000 + len(block)] = block
    return bytes(k)


def with_strings(strings, size=0x4000, seed=12):
    k = bytearray(noise(size, seed))
    at = 0x800
    for s in strings:
        k[at:at + len(s) + 1] = s.encode() + b"\0"
        at += 0x200
    return bytes(k)


# ================================================================================================================================== ramdisks ==
STOCK = cg.tree()  # (path, mode, data, rdev) in the order mkbootfs writes: init, init.rc, sbin/adbd, lib/modules ...
CONFIG = b"KEEPVERITY=false\nKEEPFORCEENCRYPT=true\nRECOVERYMODE=false\nPREINITDEVICE=sda12\nSHA1=0123456789abcdef0123456789abcdef01234567\n"


def ramdisk(extra=(), replace=None, drop=()):
    """The stock tree of cpio_gen, what a patch adds -- (path, mode, data), the folders that are not given made on the way -- and the files it replaces."""
    items = [(p, m, (replace or {}).get(p, d), r) for p, m, d, r in STOCK if p not in drop]
    seen = {p for p, _, _, _ in items}
    for p, m, d in extra:
        parts = p.split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            if parent not in seen:
                items.append((parent, S_DIR | 0o755, b"", (0, 0)))
                seen.add(parent)
        items = [it for it in items if it[0] != p]
        items.append((p, m, d, (0, 0)))
        seen.add(p)
    items.sort(key=lambda t: tuple(x.encode() for x in t[0].split("/")))
    return cg.mkbootfs(items)


STOCK_INIT = dict((p, d) for p, _, d, _ in STOCK)["init"]
MAGISKINIT = elf(3000, 3)
MAGISK_ELF, INITLD_ELF, STUB_BYTES = elf(4000, 5), elf(1500, 6), b"PK\3\4" + noise(900, 8)
RMLIST = b"overlay.d\0overlay.d/sbin\0overlay.d/sbin/magisk.xz\0overlay.d/sbin/stub.xz\0overlay.d/sbin/init-ld.xz\0"


def magisk_ramdisk(layout="modern"):
    """The ramdisk that `magiskboot cpio` leaves (scripts/boot_patch.sh of Magisk): its init, the saved one, the settings, the programs xz-compressed."""
    base = [("init", S_REG | 0o750, MAGISKINIT)]
    backup = [(".backup", S_DIR | 0o000, b""), (".backup/.magisk", S_REG | 0o000, CONFIG), (".backup/init.xz", S_REG | 0o000, xz(STOCK_INIT)), (".backup/.rmlist", S_REG | 0o000, RMLIST)]
    overlay = [("overlay.d", S_DIR | 0o750, b""), ("overlay.d/sbin", S_DIR | 0o750, b"")]
    if layout == "modern":  # Magisk 26.4 and later: one program, init-ld
        extra = base + backup + overlay + [("overlay.d/sbin/magisk.xz", S_REG | 0o644, xz(MAGISK_ELF)), ("overlay.d/sbin/stub.xz", S_REG | 0o644, xz(STUB_BYTES)),
                                            ("overlay.d/sbin/init-ld.xz", S_REG | 0o644, xz(INITLD_ELF))]
    elif layout == "v27":  # magisk32.xz and magisk64.xz, no init-ld
        extra = base + backup[:2] + backup[3:] + overlay + [("overlay.d/sbin/magisk32.xz", S_REG | 0o644, xz(elf(3500, 15))), ("overlay.d/sbin/magisk64.xz", S_REG | 0o644, xz(MAGISK_ELF)),
                                                              ("overlay.d/sbin/stub.xz", S_REG | 0o644, xz(STUB_BYTES))]
    elif layout == "old_rc":  # before overlay.d: init.magisk.rc in the root of the ramdisk
        extra = [("init.magisk.rc", S_REG | 0o750, b"on post-fs-data\n    start logd\n"), ("sbin/magisk", S_REG | 0o755, elf(2000, 9))]
    elif layout == "overlay_rc":  # init.magisk.rc in overlay/
        extra = [("overlay/init.magisk.rc", S_REG | 0o750, b"on post-fs-data\n    start logd\n")]
    elif layout == "config_only":
        extra = [(".backup", S_DIR | 0o000, b""), (".backup/.magisk", S_REG | 0o000, CONFIG)]
    elif layout == "traces":  # the program of the patch, and none of the three files that Magisk's own test looks for
        extra = overlay + [("overlay.d/sbin/magisk.xz", S_REG | 0o644, xz(MAGISK_ELF))]
    else:
        raise ValueError(layout)
    return ramdisk(extra, replace={"init": MAGISKINIT} if layout in ("modern", "v27") else None)


def ksu_ramdisk(module=None, extra=()):
    return ramdisk([("init.real", S_REG | 0o750, STOCK_INIT), ("kernelsu.ko", S_REG | 0o644, module if module is not None else make_module()),
                    ("ksu_config", S_REG | 0o644, b"allow_shell\n")] + list(extra), replace={"init": elf(2000, 31)})


STOCK_RAMDISK = ramdisk()
STOCK_KERNEL = noise(0x3000, 1)


# ================================================================================================================================== containers ==
def boot0(kernel=STOCK_KERNEL, ram=STOCK_RAMDISK, plain=False):
    return fx.boot_v012(0, kernel, ram if plain else fx.gz(ram), cmdline="console=ttyS0")


def init_boot(ram):
    return fx.boot_v34(4, b"", fx.gz(ram))


def vendor3(ram):
    return fx.vendor_boot(3, [(0, "", b"", fx.gz(ram))], dtb=noise(400, 2))


def vendor4(*rams):
    names = ["platform", "dlkm", "recovery"]
    return fx.vendor_boot(4, [((1, 3, 2)[i], names[i], b"", fx.gz(r)) for i, r in enumerate(rams)], dtb=noise(400, 2), bootconfig=b"androidboot.x=1\n")


# ======================================================================================================================================= judges ==
def unpack(image, out, env=None, expect=0):
    rc, text = live.run("unpack", "-i", image, "-o", out, env=env)
    live.check(rc == expect, "unpack %s ends with status %d" % (os.path.basename(image), expect), "status %d: %s" % (rc, text[-400:]))
    return text


def root_line(text):
    """-> (the result that `unpack` tells on its line `root: `, the file that line names or None)."""
    m = re.search(r"^root: (.*?)(?: -> (.*root_info\.txt))?$", text, re.M)
    return (m.group(1), m.group(2)) if m else (None, None)


def told(result):
    """The solutions that a result names as found: {"Magisk", "KernelSU", "APatch"} ("no Magisk, KernelSU or APatch found" names none of them as found)."""
    if result.startswith("no Magisk, KernelSU or APatch found"):
        return set()
    return set(re.findall(r"(?:^|; )(Magisk|KernelSU|APatch)\b", result))


def info_result(image):
    rc, text = live.run("info", "-i", image)
    live.check(rc == 0, "info %s ends with status 0" % os.path.basename(image), "status %d: %s" % (rc, text[-300:]))
    m = re.search(r"^root:\s+(.*)$", text, re.M)
    return (m.group(1) if m else None), text


def pack_same(folder, original, what):
    """`pack` of the folder is the image it came from, byte for byte."""
    out = live.fresh("packed.img")
    rc, text = live.run("pack", "-i", folder, "-o", out, timeout=60)
    ok = live.check(rc == 0, "%s: pack succeeds" % what, text[-300:])
    if ok:
        ok = live.check(same_bytes(out, original), "%s: pack gives back the image, byte for byte" % what)
    return ok


def paragraph(text, heading):
    """The block of root_info.txt that begins with `heading` (the blocks are separated by a blank line)."""
    for p in text.split("\n\n"):
        if p.startswith(heading):
            return p
    return ""


def how_of(par):
    """The lines under `how:` of a block: the methods."""
    out, on = [], False
    for line in par.split("\n"):
        if line == "  how:":
            on = True
        elif on and line.startswith("    "):
            out.append(line[4:])
        elif on:
            break
    return out


def details_of(par):
    """{name: value} of the lines under `details:` of a block."""
    out, on = {}, False
    for line in par.split("\n"):
        if line == "  details:":
            on = True
        elif on and line.startswith("    ") and ": " in line:
            k, v = line[4:].split(": ", 1)
            out.setdefault(k, v)
        elif on and not line.startswith("    "):
            break
    return out


def case(label, image_bytes, want, *, file=True, has=(), lacks=(), secrets=(), pack=True, env=None):
    """The battery for one image: `unpack` tells `want` (a regular expression for the result) on its line, root_info.txt is there (or not) and has what
    `has` says, `info` tells the same result and writes nothing, nothing in the output is a secret, the manifest has no word of it, and `pack` gives the
    image back. -> (the folder, the text of root_info.txt or None, the result)."""
    image = live.path(label + ".img")
    write(image, image_bytes)
    out = live.fresh(label + "_out")
    text = unpack(image, out, env=env)
    result, named = root_line(text)
    if not live.check(result is not None, "%s: unpack says the result on a line that begins `root: `" % label, text[-300:]):
        return out, None, None
    live.check(re.search(want, result) is not None, "%s: the result is /%s/" % (label, want), result)
    path = os.path.join(out, "root_info.txt")
    live.check(os.path.isfile(path) == file, "%s: root_info.txt is %s" % (label, "written" if file else "not written (nothing to tell)"))
    live.check((named is not None) == file and (not file or os.path.normpath(named) == os.path.normpath(path)), "%s: the line names root_info.txt exactly when it is written" % label, named)
    txt = read(path).decode("utf-8", "replace") if os.path.isfile(path) else None
    if txt is not None:
        first = txt.split("\n")
        live.check(first[0] == "abr root detection -- Magisk, KernelSU, APatch" and ("result: " + result) in first, "%s: root_info.txt begins with its heading and says the result" % label, first[:6])
        for par in txt.split("\n\n"):  # what the file says under `how:` is what the result says in its brackets
            if re.match(r"^(Magisk|KernelSU|APatch)\b.* -- (confirmed|traces only)$", par.split("\n")[0]):
                hows = how_of(par)
                live.check(bool(hows) and all(h in result for h in hows), "%s: the methods of '%s' in root_info.txt are in the result" % (label, par.split("\n")[0]), "%r / %r" % (hows, result))
        for rx in has:
            live.check(re.search(rx, txt, re.M) is not None, "%s: root_info.txt has /%s/" % (label, rx), txt[:400])
        for rx in lacks:
            live.check(re.search(rx, txt, re.M) is None, "%s: root_info.txt does not have /%s/" % (label, rx))
    before = sorted(os.listdir(os.path.dirname(image)))
    shown, itext = info_result(image)
    live.check(shown == result, "%s: info tells the same result as unpack" % label, "%r / %r" % (shown, result))
    live.check(sorted(os.listdir(os.path.dirname(image))) == before, "%s: info writes nothing" % label)
    everything = text + (txt or "") + itext
    for s in secrets:
        live.check(s.decode("latin-1") not in everything, "%s: the secret %r is told nowhere (console, root_info.txt, info)" % (label, s))
    manifest = os.path.join(out, "manifest.txt")
    if os.path.isfile(manifest):
        live.check(b"root_info" not in read(manifest), "%s: the manifest does not mention root_info.txt" % label)
    if pack:
        pack_same(out, image, label)
    return out, txt, result


# ================================================================================================================================ the sections ==
def magisk():
    layouts = [  # (layout, the result that is told, the files that are named as evidence)
        ("modern", r"^Magisk \(patched ramdisk\)$", [r"\.backup/\.magisk", r"overlay\.d/sbin/magisk\.xz", r"overlay\.d/sbin/init-ld\.xz", r"overlay\.d/sbin/stub\.xz", r"\.backup/init\.xz", r"\.backup/\.rmlist"]),
        ("v27", r"^Magisk \(patched ramdisk\)$", [r"\.backup/\.magisk", r"overlay\.d/sbin/magisk32\.xz", r"overlay\.d/sbin/magisk64\.xz"]),
        ("old_rc", r"^Magisk \(patched ramdisk\)$", [r"init\.magisk\.rc"]),
        ("overlay_rc", r"^Magisk \(patched ramdisk\)$", [r"overlay/init\.magisk\.rc"]),
        ("config_only", r"^Magisk \(patched ramdisk\)$", [r"\.backup/\.magisk"]),
        ("traces", r"^Magisk, traces only \(patched ramdisk\)$", [r"overlay\.d/sbin/magisk\.xz"]),
    ]
    for layout, want, files in layouts:
        with live.section("magisk " + layout):
            has = [r"^Magisk -- " + ("traces only" if "traces" in want else "confirmed") + r"$"] + [r"^    ramdisk: " + f + r" -- " for f in files]
            out, txt, result = case("magisk_" + layout, boot0(ram=magisk_ramdisk(layout)), want, has=has)
            if txt is None:
                continue
            settings = details_of(paragraph(txt, "Magisk -- "))
            if layout in ("modern", "v27", "config_only"):
                want_settings = dict(l.split("=", 1) for l in CONFIG.decode().split("\n") if l)
                live.check(settings == want_settings, "magisk %s: the settings are those that .backup/.magisk holds, as KEY: value" % layout, "%r / %r" % (settings, want_settings))
            else:
                live.check(settings == {}, "magisk %s: no settings are made up where there is no .backup/.magisk" % layout, settings)
            if layout == "modern":  # the programs are looked into: the xz streams hold an ELF file of the size that went in
                live.check("xz stream of %d bytes that holds an ELF file of %d bytes" % (len(xz(MAGISK_ELF)), len(MAGISK_ELF)) in txt, "magisk modern: magisk.xz is told to hold the ELF file that went in")
                live.check("xz stream of %d bytes that holds an ELF file of %d bytes" % (len(xz(INITLD_ELF)), len(INITLD_ELF)) in txt, "magisk modern: init-ld.xz is told to hold the ELF file that went in")
                live.check("holds an ELF" not in [l for l in txt.split("\n") if "stub.xz" in l][0], "magisk modern: stub.xz (an APK, not an ELF file) is not called one")

    with live.section("magisk in the other containers"):
        ram = magisk_ramdisk()
        case("magisk_init_boot", init_boot(ram), r"^Magisk \(patched ramdisk\)$", has=[r"^    ramdisk: \.backup/\.magisk -- "])
        case("magisk_vendor3", vendor3(ram), r"^Magisk \(patched ramdisk\)$", has=[r"^    ramdisk\w*: \.backup/\.magisk -- "])
        case("magisk_vendor4_second", vendor4(STOCK_RAMDISK, ram), r"^Magisk \(patched ramdisk\)$", has=[r"^    ramdisk\w*: \.backup/\.magisk -- "])
        case("magisk_vendor4_first_of_three", vendor4(ram, STOCK_RAMDISK, STOCK_RAMDISK), r"^Magisk \(patched ramdisk\)$")
        case("stock_vendor4", vendor4(STOCK_RAMDISK, STOCK_RAMDISK), r"^no Magisk, KernelSU or APatch found", file=False)
        case("magisk_plain_ramdisk", boot0(ram=ram, plain=True), r"^Magisk \(patched ramdisk\)$")  # (a ramdisk that is not compressed)
        # a ramdisk of several cpio archives one after the other (the kernel unpacks all of them): the second one has the patch
        two = STOCK_RAMDISK + ramdisk([(".backup", S_DIR | 0o000, b""), (".backup/.magisk", S_REG | 0o000, CONFIG)])
        case("magisk_two_volumes", boot0(ram=two), r"^Magisk \(patched ramdisk\)$")
    with live.section("magisk, the threads"):
        image = live.path("magisk_threads.img")
        write(image, boot0(ram=magisk_ramdisk()))
        outs = {}
        for n in ("1", "8"):
            outs[n] = live.fresh("magisk_threads_" + n)
            text = unpack(image, outs[n], env={"ABR_THREADS": n})
            outs[n] = (read(os.path.join(outs[n], "root_info.txt")), re.sub(r" -> .*", "", root_line(text)[0] or ""))
        live.check(outs["1"] == outs["8"], "ABR_THREADS=8 tells and writes what ABR_THREADS=1 does", outs)


def kernelsu():
    with live.section("kernelsu module in the ramdisk"):
        out, txt, _ = case("ksu_lkm", boot0(ram=ksu_ramdisk()), r"^KernelSU \(kernel module \(LKM\) in the ramdisk, loaded by init\)$",
                           has=[r"^KernelSU -- confirmed$", r"^    ramdisk: kernelsu\.ko -- ", r"^    ramdisk: init\.real -- ", r"^    ramdisk: ksu_config -- ", r"^    module vermagic: " + re.escape(VERMAGIC) + "$",
                                r"^    KMI: android14-6\.1$", r"^    module name: kernelsu$"])
        module = os.path.join(out, "ramdisk", "kernelsu.ko")
        if os.path.isfile(module) and txt is not None:
            if HAVE_READELF:
                r = subprocess.run(["readelf", "-h", "-p", ".modinfo", module], capture_output=True, text=True)
                live.check("Type:" in r.stdout and "REL (Relocatable file)" in r.stdout and ("vermagic=" + VERMAGIC) in r.stdout,
                           "ksu_lkm: readelf reads the module as a relocatable object whose .modinfo has the vermagic that abr tells", r.stdout[-400:] + r.stderr[-200:])
            else:
                skip("ksu_lkm: the module is judged by readelf", "readelf")
        for what, data in (("not an ELF", noise(500, 4)), ("not relocatable", make_object(".modinfo", ["name=kernelsu"], typ=3)), ("no .modinfo", make_object(".comment", ["GCC"]))):
            case("ksu_lkm_" + what.replace(" ", "_").replace(".", ""), boot0(ram=ksu_ramdisk(data)), r"^KernelSU, traces only \(", has=[r"^KernelSU -- traces only$"])
        case("ksu_lkm_vendor", vendor4(STOCK_RAMDISK, ksu_ramdisk()), r"^KernelSU \(kernel module")
    with live.section("kernelsu capsule in the kernel"):
        module = make_module()
        kernel = noise(0x5000 - 3, 21)
        kernel += bytes(-len(kernel) % 16)
        at = len(kernel)
        kernel = kernel + make_capsule(module, "allow_shell=1")
        kernel += bytes(-len(kernel) % 4096)
        out, txt, _ = case("ksu_capsule", boot0(kernel), r"^KernelSU \(kernel module \(LKM\) in a capsule behind the kernel \(ksud boot-patch-v2\)\)$",
                           has=[r"^KernelSU -- confirmed$", r"^    kernel: KSULKM1 capsule at 0x%x -- .*SHA-256 is the one in the header" % at, r"^    module SHA-256: " + hashlib.sha256(module).hexdigest() + "$",
                                r"^    module parameters: allow_shell=1$", r"^    KMI: android14-6\.1$"])
        # the module was changed behind the header's back: the SHA-256 is not the one in the header, and nothing is confirmed
        broken = bytearray(kernel)
        broken[at + 112 + 100] ^= 0x55
        case("ksu_capsule_changed", boot0(bytes(broken)), r"^(no Magisk, KernelSU or APatch found|KernelSU, traces only)", lacks=[r"-- confirmed$"])
    with live.section("kernelsu built into a kernel"):
        case("ksu_config_y", boot0(ikcfg_kernel("# Automatically generated file\nCONFIG_A=y\nCONFIG_KSU=y\nCONFIG_KSU_SUSFS=y\n")), r"^KernelSU \(built into the kernel",
             has=[r"^KernelSU -- confirmed$", r"CONFIG_KSU=y"])
        case("ksu_config_not_set", boot0(ikcfg_kernel("# Automatically generated file\nCONFIG_A=y\n# CONFIG_KSU is not set\n")), r"^no Magisk, KernelSU or APatch found", file=False)
        case("ksu_two_strings", boot0(with_strings(["/data/adb/ksud", "u:object_r:ksu_file:s0"])), r"^KernelSU \(built into the kernel", has=[r"^KernelSU -- confirmed$"])
        case("ksu_one_string", boot0(with_strings(["/data/adb/ksud"])), r"^KernelSU, traces only \(", has=[r"^KernelSU -- traces only$"])


def apatch():
    with live.section("apatch"):
        image, at = make_patched(key_text=SECRET, extras=[("hello.kpm", b"KPM-NOT-REALLY", dict(args=b"a=b\0"))])
        want = r"^APatch 0\.13\.9 \(KernelPatch \(the engine of APatch\): its preset in the kernel image\)$"
        out, txt, _ = case("apatch", boot0(image), want, secrets=[SECRET],
                           has=[r"^APatch 0\.13\.9 -- confirmed$", r"^    kernel: KP1158 preset at 0x%x -- .*KernelPatch 0\.13\.9" % at, r"^    compile time: Jan  1 2024 00:00:00$", r"^    kernel it was made for: 5\.10\.209$",
                                r"^    super key: stored in the image as text \(not shown\)$", r"^    extra item 1: kpm \"hello\.kpm\", priority 0, 14 bytes$",
                                r"^    kernel: the first instruction of the kernel"])
        for what, kw, line in (("hash", dict(key_hash=hashlib.sha256(SECRET).digest()), r"^    super key: stored in the image as a SHA-256 hash, not as text \(not shown\)$"),
                               ("none", {}, r"^    super key: not stored in the image$"), ("efi", dict(key_text=SECRET, efi=True), r"^    super key: stored in the image as text \(not shown\)$")):
            image2, _ = make_patched(**kw)
            case("apatch_key_" + what, boot0(image2), r"^APatch 0\.13\.9 ", has=[line], secrets=[SECRET, hashlib.sha256(SECRET).hexdigest().encode()])
        # the first bytes of the kernel are at another place in the preset of an older KernelPatch (16 or 8 bytes earlier); there the super key is not looked at
        for version, backup, key in (((0, 10, 4), 144, "not looked at"), ((0, 13, 1), 144, "not looked at"), ((0, 13, 2), 160, "stored in the image as text"),
                                     ((0, 13, 9), 152, "not looked at"), ((1, 2, 3), 160, "stored in the image as text")):
            image3, _ = make_patched(version=version, backup_at=backup, key_text=SECRET)
            case("apatch_%d_%d_%d_at_%d" % (version + (backup,)), boot0(image3), r"^APatch %d\.%d\.%d " % version, secrets=[SECRET], has=[r"^    super key: " + key])
        # what is not a preset: the text where the preset is not, a preset that is not where its own sizes say, a first instruction that is not a branch
        note = r"^  kernel: KP1158 is in the kernel but is not a KernelPatch preset \(0x%x: "
        shifted, at_shifted = make_patched(shift=16)
        case("apatch_shifted", boot0(shifted), r"^no Magisk, KernelSU or APatch found", has=[r"^notes:$", (note % (at_shifted + 0)) + r"it is not at the size of the kernel that it keeps"], lacks=[r"^APatch"])
        stub_branch, at_nop = make_patched(branch=False)
        case("apatch_first_bytes_not_a_branch", boot0(stub_branch), r"^no Magisk, KernelSU or APatch found", has=[r"^notes:$", (note % at_nop) + r"the first bytes of the kernel that it keeps do not start with a branch"], lacks=[r"^APatch"])
        # the branch to KernelPatch is evidence, not a condition: kptools does not test it
        no_redirect, _ = make_patched(redirect=False)
        case("apatch_without_the_redirect", boot0(no_redirect), r"^APatch 0\.13\.9 ", has=[r"^APatch 0\.13\.9 -- confirmed$"], lacks=[r"the first instruction of the kernel"])
        case("apatch_text_only", boot0(with_strings(["KP1158", "KP1158\0\0 is the magic of KernelPatch"])), r"^no Magisk, KernelSU or APatch found", has=[r"^notes:$", r"KP1158 is in the kernel but is not a KernelPatch preset"], lacks=[r"^APatch"])
    with live.section("two of the three in one image"):
        patched, _ = make_patched(key_text=SECRET)
        out, txt, result = case("magisk_and_apatch", boot0(patched, magisk_ramdisk()), r"^Magisk \(patched ramdisk\); APatch 0\.13\.9 \(", secrets=[SECRET],
                                has=[r"^Magisk -- confirmed$", r"^APatch 0\.13\.9 -- confirmed$"])
        case("ksu_and_magisk", boot0(ikcfg_kernel("CONFIG_KSU=y\n"), magisk_ramdisk()), r"^Magisk \(patched ramdisk\); KernelSU \(built into the kernel", has=[r"^Magisk -- confirmed$", r"^KernelSU -- confirmed$"])


def negatives():
    with live.section("nothing that is not there"):
        case("stock", boot0(), r"^no Magisk, KernelSU or APatch found \(looked at: ramdisk, kernel\)$", file=False)
        case("stock_init_boot", init_boot(STOCK_RAMDISK), r"^no Magisk, KernelSU or APatch found", file=False)
        # a recovery that carries the tools: not patched by them
        twrp = ramdisk([("supersu/su", S_REG | 0o755, elf(500, 2)), ("system/bin/magiskboot", S_REG | 0o755, elf(900, 7)), ("system/bin/busybox", S_REG | 0o755, elf(900, 8)), ("sbin/magisk", S_REG | 0o755, b"#!/bin/sh\n")])
        case("twrp_with_tools", boot0(ram=twrp), r"^no Magisk, KernelSU or APatch found", file=False)
        # the names of Magisk's files where Magisk does not put them
        elsewhere = ramdisk([("system/.backup/.magisk", S_REG | 0o644, CONFIG), ("data/init.magisk.rc", S_REG | 0o644, b"x"), ("lib/modules/kernelsu.ko", S_REG | 0o644, make_module())])
        case("magisk_names_elsewhere", boot0(ram=elsewhere), r"^no Magisk, KernelSU or APatch found", file=False)
        # an older su and Xposed are told, and are not one of the three
        for name, files, rx in (("supersu", [("sbin/launch_daemonsu.sh", S_REG | 0o755, b"#!/system/bin/sh\n")], r"sbin/launch_daemonsu\.sh\)"),
                                ("xposed", [("init.xposed.rc", S_REG | 0o644, b"on boot\n")], r"init\.xposed\.rc\)")):
            case("other_" + name, boot0(ram=ramdisk(files)), r"^no Magisk, KernelSU or APatch found, but files of an older su or of Xposed \(" + rx, has=[r"^another su -- traces only$"])


def files_of_root_info():
    with live.section("root_info.txt: replaced, removed, somebody else's"):
        image = live.path("magisk_files.img")
        write(image, boot0(ram=magisk_ramdisk()))
        stock = live.path("stock_files.img")
        write(stock, boot0())
        out = live.fresh("files_out")
        unpack(image, out)
        path = os.path.join(out, "root_info.txt")
        live.check(os.path.isfile(path), "a Magisk image: root_info.txt is written")
        first = read(path)
        write(path, b"abr root detection -- Magisk, KernelSU, APatch\nleft from the last time\n")  # (the first line is what makes the file abr's own)
        unpack(image, out)
        live.check(read(path) == first, "unpack again: root_info.txt is what the first unpack wrote, not what was there before")
        # pack never reads it
        for how in ("garbage", "deleted", "directory", "fifo"):
            if how == "fifo" and (not hasattr(os, "mkfifo") or WINE):
                continue
            keep = read(path)
            if os.path.isdir(path):
                shutil.rmtree(path)
            elif os.path.lexists(path):
                os.unlink(path)
            if how == "garbage":
                write(path, b"\xff\xfe nonsense\n" * 100)
            elif how == "directory":
                os.makedirs(os.path.join(path, "evil"))
            elif how == "fifo":
                os.mkfifo(path)  # a read of it would never end
            pack_same(out, image, "root_info.txt " + how)
            if os.path.isdir(path):
                shutil.rmtree(path)
            elif os.path.lexists(path):
                os.unlink(path)
            write(path, keep)
        # a stock image unpacked over it: nothing is found, and the file that said so is removed
        text = unpack(stock, out)
        live.check(not os.path.exists(path), "unpack of a stock image over an earlier unpack of a Magisk one: root_info.txt of abr's is removed (it would say what is not there)")
        live.check(root_line(text)[0] is not None and root_line(text)[0].startswith("no Magisk"), "... and the line says that nothing is found", text[-300:])
        # a file of somebody else's with that name is not touched, in either case
        for label, data in (("magisk", boot0(ram=magisk_ramdisk())), ("stock", boot0())):
            image2 = live.path("foreign_" + label + ".img")
            write(image2, data)
            out2 = live.fresh("foreign_" + label + "_out")
            os.makedirs(out2)
            mine = b"my notes about this boot image\nroot: ask Pavel\n"
            write(os.path.join(out2, "root_info.txt"), mine)
            text = unpack(image2, out2)
            live.check(read(os.path.join(out2, "root_info.txt")) == mine, "a root_info.txt that abr did not write is not changed (%s)" % label)
            live.check(("not made by abr" in text) == (label == "magisk"), "... and unpack says so when it had something to write (%s)" % label, text[-400:])
        # a directory with that name: nothing is lost, nothing fails
        out3 = live.fresh("dirname_out")
        os.makedirs(os.path.join(out3, "root_info.txt"))
        text = unpack(image, out3)
        live.check(os.path.isdir(os.path.join(out3, "root_info.txt")), "a directory named root_info.txt stays what it is", text[-300:])


def damaged():
    with live.section("damaged images"):
        runs = 0
        rnd = random.Random(20261202)
        ram = magisk_ramdisk()
        live.damaged("magisk image, plain ramdisk", boot0(ram=ram, plain=True), 20261202, head=2048 + len(STOCK_KERNEL) + 6000)
        # the capsule and the preset: bytes changed inside them, and the image cut short inside them
        kernel = noise(0x3000 - 3, 21)
        kernel += bytes(-len(kernel) % 16)
        capsule_at = len(kernel)
        capsule = kernel + make_capsule(make_module(), "allow_shell=1")
        capsule += bytes(-len(capsule) % 4096)
        patched, preset_at = make_patched(kernel_size=0x1100, key_text=SECRET, extras=[("a.kpm", b"x" * 40, {})])
        for name, kern, start, size in (("capsule", capsule, capsule_at, 112 + 600), ("preset", patched, preset_at, 1500)):
            for n in range(MUTANTS):
                b = bytearray(kern)
                for _ in range(rnd.randrange(1, 5)):
                    b[start + rnd.randrange(size)] = rnd.randrange(256)
                image = live.path("dmg.img")
                write(image, boot0(bytes(b)))
                out = live.fresh("dmg_out")
                rc, text = live.run("unpack", "-i", image, "-o", out, timeout=60)
                runs += 1
                if live.check(rc == 0 and "terminate called" not in text, "damaged %s (%d): unpack works" % (name, n), "status %d: %s" % (rc, text[-300:])):
                    pack_same(out, image, "damaged %s (%d)" % (name, n))
                rc, text = live.run("info", "-i", image, timeout=60)
                live.check(rc == 0 and "terminate called" not in text, "damaged %s (%d): info works" % (name, n), "status %d: %s" % (rc, text[-300:]))
            for cut in (start + 1, start + 40, start + 112, start + size // 2):
                image = live.path("dmg.img")
                write(image, boot0(kern[:cut]))
                out = live.fresh("dmg_out")
                rc, text = live.run("unpack", "-i", image, "-o", out, timeout=60)
                runs += 1
                live.check(rc == 0 and "terminate called" not in text, "%s cut short at 0x%x: unpack works" % (name, cut), "status %d: %s" % (rc, text[-300:]))
        print("note: %d runs of damaged kernels" % runs)


# ============================================================================================================== real Magisk, real KernelPatch ==
def magisk_commands(script):
    """The commands of the call `magiskboot cpio ramdisk.cpio` that makes the patch in boot_patch.sh, as written: ["add 0750 $INIT magiskinit", "mkdir 0750 overlay.d", ...]."""
    lines = script.splitlines()
    for i, line in enumerate(lines):
        if re.match(r"^\s*\./magiskboot cpio ramdisk\.cpio\s*\\$", line) and i + 1 < len(lines) and re.match(r'^\s*"add 0750 ', lines[i + 1]):
            out = []
            for j in range(i + 1, len(lines)):
                m = re.match(r'^\s*"([^"]*)"(\s*\\)?\s*$', lines[j])
                if not m:
                    break
                out.append(m.group(1))
                if not m.group(2):
                    break
            return out
    return []


def real_magisk(apk):
    """A ramdisk made the way boot_patch.sh of the package makes it, from the programs of the package; -> (label, ramdisk, the sizes of the ELF files that went in)."""
    z = zipfile.ZipFile(apk)
    names = set(z.namelist())
    commands = magisk_commands(z.read("assets/boot_patch.sh").decode("utf-8", "replace"))
    if not commands:
        return None
    sources = {"magiskinit": "lib/x86_64/libmagiskinit.so", "config": None}
    for n in ("magisk", "magisk32", "magisk64", "init-ld"):
        sources[n + ".xz"] = ("xz", "lib/x86_64/lib%s.so" % n.replace(".xz", ""))
    sources["stub.xz"] = ("xz", "assets/stub.apk")
    extra, elfs = [], {}
    for c in commands:
        words = re.sub(r"^\$\w+\s+", "", c).replace("$INIT", "init").split()
        if not words:
            continue
        if words[0] == "mkdir":
            extra.append((words[2], S_DIR | int(words[1], 8), b""))
        elif words[0] == "add":
            mode, name, src = int(words[1], 8), words[2], words[3]
            if src == "config":
                data = CONFIG
            elif src == "magiskinit":
                member = "lib/x86_64/libmagiskinit.so"
                if member not in names:
                    return None
                data = z.read(member)
            else:
                kind, member = sources[src]
                if member not in names:
                    continue  # (the 32-bit program in a package that has only x86_64 libraries)
                data = xz(z.read(member))
                elfs[name] = len(z.read(member))
            extra.append((name, S_REG | mode, data))
    extra.append((".backup/init.xz", S_REG, xz(STOCK_INIT)))  # (what `backup` does: the init that the patch replaces, xz-compressed, and the list of what it adds)
    extra.append((".backup/.rmlist", S_REG, b"overlay.d\0overlay.d/sbin\0"))
    return os.path.basename(apk), ramdisk(extra), elfs


def real_tools():
    if ROOT_TOOLS is None:
        print("note: no real Magisk or KernelPatch was tried (ABR_REAL_ROOT_TOOLS is not set)")
        return
    packages = images = 0
    for apk in sorted(glob.glob(os.path.join(ROOT_TOOLS, "**", "*.apk"), recursive=True)):
        with live.section("real Magisk " + os.path.basename(apk)):
            made = real_magisk(apk)
            if made is None:
                print("note: %s has no boot_patch.sh that this driver reads" % apk)
                continue
            label, ram, elfs = made
            packages += 1
            tag = re.sub(r"\W", "_", label)
            out, txt, result = case("realmagisk_" + tag, boot0(ram=ram), r"^Magisk \(patched ramdisk\)$", has=[r"^Magisk -- confirmed$", r"^    ramdisk: \.backup/\.magisk -- "])
            if txt is None:
                continue
            for name, size in elfs.items():
                if name.startswith("overlay.d/sbin/") and "stub" not in name:
                    live.check(re.search(r"^    ramdisk: %s -- .* holds an ELF file of %d bytes$" % (re.escape(name), size), txt, re.M) is not None,
                               "%s: %s is told to hold the program of the package (an ELF file of %d bytes)" % (label, name, size), txt[:600])
    for kp in sorted(glob.glob(os.path.join(ROOT_TOOLS, "**", "kpimg-android"), recursive=True)):
        with live.section("real KernelPatch " + kp):
            data = read(kp)
            if data[:6] != b"KP1158":
                continue
            images += 1
            v = struct.unpack_from("<I", data, 8)[0]
            version = "%d.%d.%d" % (v >> 24, (v >> 16) & 255, (v >> 8) & 255)
            compile_time = data[24:48].split(b"\0")[0].decode()
            image, at = make_patched(kpimg=data, key_text=SECRET)
            tag = re.sub(r"\W", "_", os.path.relpath(kp, ROOT_TOOLS))
            case("realkp_" + tag, boot0(image), r"^APatch %s \(" % re.escape(version), secrets=[SECRET], has=[r"^    compile time: %s$" % re.escape(compile_time), r"^    kernel: KP1158 preset at 0x%x -- " % at])
    print("note: %d real Magisk packages and %d real KernelPatch images were tried" % (packages, images))


# ======================================================================================================================== real images ==
def real_images():
    if REAL is None:
        print("note: no real image was judged (ABR_REAL_IMAGES is not set)")
        return
    judged = looked = rooted = 0
    for name in sorted(os.listdir(REAL)):
        image = os.path.join(REAL, name)
        if not os.path.isfile(image):
            continue
        with live.section("real image " + name):
            rc, itext = live.run("info", "-i", image, timeout=240)
            if rc != 0:
                continue
            shown = re.search(r"^root:\s+(.*)$", itext, re.M)
            if shown is None:
                continue  # (a format with neither a kernel nor a ramdisk: `info` says nothing about root)
            out = live.fresh("real_out")
            rc, text = live.run("unpack", "-i", image, "-o", out, timeout=600)
            if rc != 0:
                continue
            result, _ = root_line(text)
            judged += 1
            live.check(result == shown.group(1), "%s: unpack and info tell the same result" % name, "%r / %r" % (result, shown.group(1)))
            # the judge: the files of the ramdisks that were unpacked, and the bytes of the kernels
            trees = [os.path.join(out, d) for d in sorted(os.listdir(out)) if re.match(r"^ramdisk\d*(_\w+)?$", d) and os.path.isdir(os.path.join(out, d))]
            magisk_files = [os.path.join(t, f) for t in trees for f in (".backup/.magisk", "init.magisk.rc", "overlay/init.magisk.rc")]
            has_magisk = any(os.path.lexists(f) for f in magisk_files)
            has_ksu = any(os.path.lexists(os.path.join(t, "kernelsu.ko")) for t in trees)
            kernels = [os.path.join(out, d) for d in sorted(os.listdir(out)) if re.match(r"^kernel\d*$", d) and os.path.isfile(os.path.join(out, d))]
            blob = b"".join(read(k) for k in kernels)
            if trees:
                looked += 1
                live.check(("Magisk" in told(result)) == has_magisk, "%s: Magisk is told exactly when the ramdisk has one of its three files (%s)" % (name, "has" if has_magisk else "has none"), result)
                live.check("KernelSU" in told(result) or not has_ksu, "%s: a kernelsu.ko in the ramdisk is told" % name, result)
            if b"KP1158\0\0" not in blob:
                live.check("APatch" not in told(result), "%s: APatch is not told for a kernel without KP1158" % name, result)
            if b"KSULKM1\0" not in blob and not has_ksu and b"ksu_" not in blob and b"/data/adb/ksud" not in blob:
                live.check("KernelSU" not in told(result), "%s: KernelSU is not told for an image without a trace of it" % name, result)
            # the other way round, judged by the two strings that a kernel with KernelSU built in holds (the path of its daemon, and the SELinux label of its files): a real boot.img
            # of a device with KernelSU (header v3, a 4.19 kernel of 27 MiB that is not compressed) has both, and abr has to name it, with the strings as the evidence
            if b"/data/adb/ksud" in blob and b"u:object_r:ksu_file:s0" in blob:
                rooted += 1
                live.check("KernelSU" in told(result), "%s: KernelSU is told for a kernel that holds /data/adb/ksud and the label ksu_file" % name, result)
                live.check("built into the kernel" in result, "%s: ... as built into the kernel" % name, result)
                root_txt = os.path.join(out, "root_info.txt")
                live.check(os.path.isfile(root_txt) and "/data/adb/ksud at 0x%x" % blob.find(b"/data/adb/ksud") in open(root_txt, encoding="utf-8").read(),
                           "%s: root_info.txt names the string and its place in the kernel" % name)
    print("note: %d real images judged, %d of them with a ramdisk tree, %d of them with KernelSU in the kernel" % (judged, looked, rooted))


def main():
    magisk()
    kernelsu()
    apatch()
    negatives()
    files_of_root_info()
    damaged()
    real_tools()
    real_images()
    return live.finish("root detection")


if __name__ == "__main__":
    sys.exit(main())
