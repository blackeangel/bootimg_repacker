#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs abr on `dtb` images (flattened device trees one behind the other) whose trees are not back to back, and on the ones that carry an AVB hash
footer; the trees are made by `dtc` and the images laid out here, not by abr. Judged by readers written here (the trees of an image by their headers and
the zeros between them, the footer by its fields) and, for the footers, by avbtool.

  gaps    trees at multiples of an alignment (the gap is what is left up to the next multiple, and a bigger tree moves the ones behind it), gaps that follow no
          rule (kept one by one), a gap of bytes that are not zeros (the trees end there, the rest is a trailer), gaps and an alignment a person wrote
  footer  a hash footer without a signature, one signed with a key whose private half is in keys/, one signed with a key that abr does not have (signed with
          its test key, with a warning), a tree that does not fit the partition (refused)
  kernels the trees glued behind the stream of the kernel of a uImage, of a Sony ELF image and of a Rockchip KRNL image (`Image.gz-dtb`, as in a boot
          image): a source for each tree in data_dtb/ or kernel_dtb/, the kernel file without them, an untouched pack that is the image, an edited tree or
          kernel that is in the image, the keys taken out
  fields  the `dt` and the `second` of a boot image that hold a dtb (one tree, several, at an alignment, with gaps and a trailer): a source for each tree in
          dt/ and second/, an untouched pack that is the image, an edited source that is in the image, the manifest a person edits by hand (a tree added,
          a file instead of the trees, keys that contradict one another), a tree that abr cannot read, and the `info` line that counts the trees

  dtb_live.py ABR AVBTOOL WORKDIR      exit status 1 when a check fails
"""
import os
import shutil
import struct
import subprocess
import sys

TOOLS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TOOLS)
from livelib import Live, manifest_get, manifest_set, read, same_bytes, write  # noqa: E402

ABR, AVBTOOL, WORK = sys.argv[1:4]
live = Live(ABR, WORK)
MAGIC = b"\xd0\x0d\xfe\xed"


def dtc(name, body):
    src = os.path.join(WORK, name + ".dts")
    write(src, ('/dts-v1/;\n/ {\n\tmodel = "%s";\n\tcompatible = "test,%s";\n%s};\n' % (name, name, body)).encode())
    out = os.path.join(WORK, name + ".dtb")
    r = subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", out, src], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("dtc failed: " + r.stderr)
    return read(out)


def cells(n, seed):
    return "\tdata = [%s];\n" % " ".join("%02x" % ((i * seed + 3) & 255) for i in range(n))


def compile_source(path):
    """What `dtc` makes of a source: the blob."""
    r = subprocess.run(["dtc", "-q", "-I", "dts", "-O", "dtb", "-o", "-", path], capture_output=True)
    if r.returncode != 0:
        raise SystemExit("dtc cannot compile %s: %s" % (path, r.stderr.decode(errors="replace")))
    return r.stdout


def decompile(blob):
    """What `dtc` makes of a blob: its source."""
    r = subprocess.run(["dtc", "-q", "-I", "dtb", "-O", "dts", "-o", "-"], input=blob, capture_output=True)
    if r.returncode != 0:
        raise SystemExit("dtc cannot read a blob: " + r.stderr.decode(errors="replace"))
    return r.stdout


def tree_file(f, i):
    """The file of tree i of an unpacked folder (a source, NAME.dts, or a blob)."""
    return os.path.join(f, manifest_get(f, "blob%d_file" % i))


def tree_of(f, i):
    """The tree that the file of tree i stands for: the blob that dtc makes of a source."""
    p = tree_file(f, i)
    return compile_source(p) if p.endswith(".dts") else read(p)


def put_tree(f, i, blob):
    """Tree i of the folder is `blob` from now on: its source (what dtc says of it) goes where the old file is."""
    p = tree_file(f, i)
    write(p, decompile(blob) if p.endswith(".dts") else blob)


A = dtc("tree_a", "")
B = dtc("tree_b", cells(16, 3))
C = dtc("tree_c", cells(520, 5))
D = dtc("tree_d", cells(160, 7))
BIG = dtc("tree_big", cells(3000, 11))
trees = [A, B, C, D]


def trees_of(data):
    """The trees at the start of an image, found the way a reader of the format finds them: by the totalsize of each header, the zeros between them
    skipped. -> [(offset, bytes)]; stops at the first nonzero byte that does not start a tree."""
    out, pos = [], 0
    while pos + 40 <= len(data):
        while pos < len(data) and data[pos] == 0 and out:
            pos += 1
        if data[pos:pos + 4] != MAGIC:
            break
        total = struct.unpack_from(">I", data, pos + 4)[0]
        out.append((pos, data[pos:pos + total]))
        pos += total
    return out


def layout(blobs, gaps):
    """The image of `blobs` with `gaps[i]` zero bytes in front of blob i."""
    return b"".join(b"\0" * g + b for g, b in zip(gaps, blobs))


def aligned_gaps(blobs, n):
    at, gaps = 0, []
    for i, b in enumerate(blobs):
        g = (-at) % n if i else 0
        gaps.append(g)
        at += g + len(b)
    return gaps


def roundtrip(label, img_path, expect_exact=True):
    """info, unpack, untouched pack. -> the folder, or None."""
    rc, text = live.run("info", "-i", img_path)
    live.check(rc == 0 and "format: dtb" in text, label + ": info", text[:300])
    out = live.fresh(label + ".u")
    rc, text = live.run("unpack", "-i", img_path, "-o", out)
    if not live.check(rc == 0, label + ": unpack", text[-400:]):
        return None
    live.check(("byte-for-byte" in text) == expect_exact, label + ": unpack says whether the repack is identical", text[-300:])
    new = live.fresh(label + ".new")
    rc, text = live.run("pack", "-i", out, "-o", new)
    live.check(rc == 0 and same_bytes(new, img_path), label + ": an untouched pack is the image, byte for byte", text[-300:])
    return out


# ============================================================================================================================= 1. gaps
with live.section('1. gaps'):
    # trees at multiples of an alignment: whatever alignment abr records explains every gap, and a repack with a bigger tree puts the trees behind it at the
    # next multiples of it
    for n in (8, 64, 512, 4096):
        gaps = aligned_gaps(trees, n)
        img = live.path("aligned%d.dtb" % n)
        write(img, layout(trees, gaps))
        f = roundtrip("aligned%d" % n, img)
        if not f:
            continue
        align = manifest_get(f, "blob_align")
        live.check(align is not None and 1 <= int(align) <= n and n % int(align) == 0, "aligned%d: blob_align is recorded and divides %d" % (n, n), str(align))
        live.check(all(manifest_get(f, "blob%d_pad" % i) is None for i in range(4)), "aligned%d: with an alignment there is no blob<N>_pad" % n)
        live.check([tree_of(f, i) for i in range(4)] == trees and all(tree_file(f, i).endswith(".dts") for i in range(4)),
                   "aligned%d: the files are the sources of the trees (dtc compiles them to the trees)" % n)
        a = int(align or 1)
        # a bigger tree 1: the trees behind it move on to their next multiples of the alignment
        put_tree(f, 1, BIG)
        out = live.fresh("aligned%d.edited" % n)
        rc, text = live.run("pack", "-i", f, "-o", out)
        if live.check(rc == 0, "aligned%d: pack with a bigger tree" % n, text[-300:]):
            got = trees_of(read(out))
            live.check([b for _, b in got] == [A, BIG, C, D], "aligned%d edited: the four trees, the second one the new one" % n, str(len(got)))
            live.check(all(off % a == 0 for off, _ in got), "aligned%d edited: every tree is at a multiple of %d" % (n, a), str([off for off, _ in got]))
            ends = [off + len(b) for off, b in got]
            live.check(all(got[i + 1][0] - ends[i] < a for i in range(len(got) - 1)), "aligned%d edited: the gaps are the least that reach the next multiple" % n)
            live.check(len(read(out)) == got[-1][0] + len(D), "aligned%d edited: nothing behind the last tree" % n)

    # gaps that follow no rule are kept one by one (blob<N>_pad), and an edit keeps the counts
    gaps = [0, 3, 12, 0]
    img = live.path("irregular.dtb")
    write(img, layout(trees, gaps))
    f = roundtrip("irregular", img)
    if f:
        live.check(manifest_get(f, "blob_align") is None, "irregular: no blob_align where the gaps follow no rule")
        live.check([manifest_get(f, "blob%d_pad" % i) for i in range(4)] == [None, "3", "12", None], "irregular: blob<N>_pad are the gaps that are not zero in size")
        put_tree(f, 0, BIG)
        out = live.fresh("irregular.edited")
        rc, text = live.run("pack", "-i", f, "-o", out)
        if live.check(rc == 0, "irregular: pack with a bigger first tree", text[-300:]):
            d = read(out)
            live.check(d == layout([BIG, B, C, D], gaps), "irregular edited: the new tree, and the others with the gaps they had")

    # a gap of bytes that are not zeros: the trees end there, and what follows is the trailer, kept as it is
    img = live.path("junk.dtb")
    write(img, A + b"JUNKJUNK" + B)
    f = roundtrip("junk", img)
    if f:
        live.check(manifest_get(f, "blob_count") == "1" and read(os.path.join(f, "tail.bin")) == b"JUNKJUNK" + B, "junk: one tree, and the rest (junk and the tree behind it) is tail.bin")
    # bytes that are not zeros and a tree after the zeros are a trailer as well; zeros before a tree are a gap
    img = live.path("zeros_then_junk.dtb")
    write(img, A + b"\0" * 5 + B + b"\0" * 3 + b"TRAILER")
    f = roundtrip("zeros_then_junk", img)
    if f:
        live.check(manifest_get(f, "blob_count") == "2" and manifest_get(f, "blob1_pad") == "5" and read(os.path.join(f, "tail.bin")) == b"\0" * 3 + b"TRAILER",
                   "zeros_then_junk: two trees with a gap of 5, and the zeros and the text behind the last tree are the trailer")

    # gaps and an alignment that a person wrote in manifest.txt
    img = live.path("tight.dtb")
    write(img, A + B + C)
    base = roundtrip("tight", img)
    if base:
        f = live.fresh("tight.pad")
        shutil.copytree(base, f)
        manifest_set(f, "blob1_pad", "7")
        manifest_set(f, "blob2_pad", "1")
        out = live.fresh("tight.pad.img")
        rc, text = live.run("pack", "-i", f, "-o", out)
        live.check(rc == 0 and read(out) == layout([A, B, C], [0, 7, 1]), "blob1_pad=7 and blob2_pad=1 put that many zeros in front of the tree", text[-300:])
        f = live.fresh("tight.align")
        shutil.copytree(base, f)
        manifest_set(f, "blob_align", "64")
        out = live.fresh("tight.align.img")
        rc, text = live.run("pack", "-i", f, "-o", out)
        live.check(rc == 0 and read(out) == layout([A, B, C], aligned_gaps([A, B, C], 64)), "blob_align=64 puts the trees at multiples of 64", text[-300:])
        f = live.fresh("tight.both")
        shutil.copytree(base, f)
        manifest_set(f, "blob_align", "64")
        manifest_set(f, "blob2_pad", "2")
        out = live.fresh("tight.both.img")
        rc, text = live.run("pack", "-i", f, "-o", out)
        g = aligned_gaps([A, B, C], 64)
        g[2] = 2
        live.check(rc == 0 and read(out) == layout([A, B, C], g), "blob2_pad wins over blob_align for its tree", text[-300:])
        for label, key, value, want in (("blob0_pad", "blob0_pad", "3", "blob0_pad"), ("blob_align=0", "blob_align", "0", "blob_align"),
                                        ("a gap that is not a number", "blob1_pad", "many", "blob1_pad"), ("blob_align of 2 GiB", "blob1_pad", "3000000000", "blob1_pad")):
            f = live.fresh("tight.bad")
            shutil.copytree(base, f)
            manifest_set(f, key, value)
            out = live.fresh("tight.bad.img")
            rc, text = live.run("pack", "-i", f, "-o", out)
            live.check(rc != 0 and want in text and not os.path.exists(out), "refused: %s (says %r, writes nothing)" % (label, want), "rc=%d %s" % (rc, text[-300:]))

# ========================================================================================================================== 2. footers
with live.section('2. footers'):
    PARTITION = 1 << 20


    def with_footer(name, image, key=None):
        """`image` with an AVB hash footer, made by avbtool: partition `dtb` of 1 MiB."""
        path = live.path(name)
        write(path, image)
        args = [sys.executable, AVBTOOL, "add_hash_footer", "--image", path, "--partition_size", str(PARTITION), "--partition_name", "dtb"]
        if key:
            args += ["--algorithm", "SHA256_RSA2048", "--key", key]
        r = subprocess.run(args, capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit("avbtool failed: " + r.stdout + r.stderr)
        return path


    def avb_verdict(image, key=None):
        """avbtool's verify_image of `image` (it looks for the partition's file next to the image, so the image is copied as dtb.img): (ok, output)."""
        d = live.fresh("avbcheck")
        os.makedirs(d)
        shutil.copy(image, os.path.join(d, "dtb.img"))
        args = [sys.executable, AVBTOOL, "verify_image", "--image", os.path.join(d, "dtb.img")] + (["--key", key] if key else [])
        r = subprocess.run(args, capture_output=True, text=True)
        return r.returncode == 0, r.stdout + r.stderr


    def footer_of(data):
        """The AVB footer at the end of an image, read by its fields: (original_image_size, vbmeta_offset, vbmeta_size) or None."""
        magic, major, minor, original, vbmeta_at, vbmeta_size = struct.unpack_from(">4sIIQQQ", data, len(data) - 64)[:6]
        return (original, vbmeta_at, vbmeta_size) if magic == b"AVBf" else None


    KEY = live.path("avb_key.pem")
    subprocess.run(["openssl", "genrsa", "-out", KEY, "2048"], capture_output=True)
    have_key = os.path.isfile(KEY)
    if not have_key:
        print("SKIP: signed footers (openssl cannot make a key here)")

    content = A + B
    cases = [("unsigned", with_footer("footer_unsigned.img", content))]
    if have_key:
        cases.append(("signed", with_footer("footer_signed.img", content, KEY)))

    for label, img in cases:
        f = roundtrip("footer_" + label, img)
        if not f:
            continue
        rc, text = live.run("info", "-i", img)
        live.check("avb footer:" in text and ("signed" if label == "signed" else "unsigned") in text and "hash check:   OK" in text, "footer_%s: info says there is a footer and that the hash matches" % label, text[:600])
        live.check(manifest_get(f, "has_avb_footer") == "true" and manifest_get(f, "avb_partition_size") == str(PARTITION), "footer_%s: the manifest has the footer and the size of the partition" % label)
        live.check([tree_of(f, i) for i in range(2)] == [A, B], "footer_%s: the files are the trees (not the footer)" % label)

        # a tree replaced by a bigger one; and, for the signed image, the three ways the signature can come out
        variants = [("", {})]
        if label == "signed":
            variants = [(".nokey", {}), (".key", {"keys/avb_key.pem": KEY})]
        for suffix, keys in variants:
            work = live.fresh("footer_%s.edit%s" % (label, suffix))
            shutil.copytree(f, work)
            put_tree(work, 1, C)
            for rel, src in keys.items():
                os.makedirs(os.path.dirname(os.path.join(work, rel)), exist_ok=True)
                shutil.copy(src, os.path.join(work, rel))
            out = live.fresh("footer_%s.edited%s.img" % (label, suffix))
            rc, text = live.run("pack", "-i", work, "-o", out)
            tag = "footer_%s%s edited" % (label, suffix)
            if not live.check(rc == 0, tag + ": pack", text[-400:]):
                continue
            d = read(out)
            live.check(len(d) == PARTITION, tag + ": the image is as long as the partition", str(len(d)))
            got = trees_of(d)
            live.check([b for _, b in got] == [A, C], tag + ": the trees are the new ones")
            end = got[-1][0] + len(C)
            ft = footer_of(d)
            live.check(ft is not None and ft[0] == end, tag + ": the footer protects the size of the new trees (%d)" % end, str(ft))
            live.check(ft is not None and d[end:ft[1]] == b"\0" * (ft[1] - end) and ft[1] % 4096 == 0, tag + ": zeros up to the vbmeta block, which is on a multiple of 4096")
            ok, out_text = avb_verdict(out, KEY if (label == "signed" and keys) else None)
            live.check(ok, tag + ": avbtool verifies the image" + (" against the key" if keys else ""), out_text[-300:])
            if label == "signed" and not keys:
                live.check("abr does not have the private half" in text and "keys/avb_key.pem" in text, tag + ": pack warns that it signed with its test key, and where a key goes", text[:600])
            elif label == "signed":
                live.check("warning" not in text, tag + ": no warning when the key is in keys/", text[:400])
            # unpack again: the repack of what abr wrote is identical
            again = live.fresh("footer_%s.edited%s.u" % (label, suffix))
            rc, t2 = live.run("unpack", "-i", out, "-o", again)
            back = live.fresh("footer_%s.edited%s.back" % (label, suffix))
            rc2, t3 = live.run("pack", "-i", again, "-o", back, env={})
            live.check(rc == 0 and rc2 == 0 and ("byte-for-byte" in t2), tag + ": abr unpacks what it wrote, and says the repack is identical", (t2 + t3)[-300:])

        # the trees do not fit the partition: refused, with the sizes, and nothing is written
        work = live.fresh("footer_%s.huge" % label)
        shutil.copytree(f, work)
        put_tree(work, 1, dtc("tree_huge", cells(PARTITION, 13)))
        out = live.fresh("footer_%s.huge.img" % label)
        rc, text = live.run("pack", "-i", work, "-o", out)
        live.check(rc != 0 and not os.path.exists(out) and "partition" in text and "terminate called" not in text and "std::" not in text,
                   "footer_%s: trees that do not fit the partition are refused, naming the partition" % label, "rc=%d %s" % (rc, text[-300:]))

    # the footer of an image whose trees have gaps: the gaps are kept, and the footer follows the end of the last tree
    gaps = [0, 3, 12]
    img = with_footer("footer_gaps.img", layout([A, B, C], gaps))
    f = roundtrip("footer_gaps", img)
    if f:
        put_tree(f, 0, BIG)
        out = live.fresh("footer_gaps.edited.img")
        rc, text = live.run("pack", "-i", f, "-o", out)
        if live.check(rc == 0, "footer_gaps: pack with a bigger first tree", text[-300:]):
            d = read(out)
            want = layout([BIG, B, C], gaps)
            ft = footer_of(d)
            live.check(d[:len(want)] == want and ft is not None and ft[0] == len(want), "footer_gaps edited: the trees with the gaps they had, and the footer protects them (%d bytes)" % len(want), str(ft))
            live.check(avb_verdict(out)[0], "footer_gaps edited: avbtool verifies the image")

# ========================================================================================================= 3. the dt and the second of a boot image
FIELD_IMAGES = []  # the images of this section, for the damaged-image runs
with live.section('3. the dt and the second of a boot image'):
    import hashlib
    import re

    import fixtures as fx

    PAGE = 2048
    KERNEL = fx.blob(3000)
    RAMDISK = fx.gz(fx.blob(1500))

    def image(second=b"", dt=b"", version=0, dtb=b""):
        """A boot image (header version 0: the Qualcomm layout, whose word 10 is the size of the dt), with the id that the sha1 scheme makes of it."""
        ident = fx.boot_id(hashlib.sha1, version, KERNEL, RAMDISK, second, dt=dt if version == 0 else None, dtb=dtb)
        return fx.boot_v012(version, KERNEL, RAMDISK, second=second, dt=dt, dtb=dtb, page=PAGE, cmdline="console=ttyS0", id_bytes=ident)

    def parts_of(img):
        """The components of a boot image of header version 0 as its header lays them out, page by page: name -> bytes (a reader written here)."""
        w = struct.unpack_from("<10I", img, 8)
        sizes = {"kernel": w[0], "ramdisk": w[2], "second": w[4], "dt": w[8] if w[8] > 2 else 0}
        out, pos = {}, w[7]
        for name in ("kernel", "ramdisk", "second", "dt"):
            out[name] = img[pos:pos + sizes[name]]
            pos += -(-sizes[name] // w[7]) * w[7]
        return out

    def source(f, field, i):
        return os.path.join(f, manifest_get(f, "%s%d_file" % (field, i)))

    def trees_in(f, field):
        """The trees of a field of an unpacked folder: what dtc makes of each source."""
        return [compile_source(source(f, field, i)) for i in range(int(manifest_get(f, field + "_count")))]

    def set_tree(f, field, i, blob):
        write(source(f, field, i), decompile(blob))

    def raw_name(field):
        """The file that a field is kept as when it is not trees."""
        return "dt.img" if field == "dt" else "second"

    def copy_of(f, tag):
        g = live.fresh(tag)
        shutil.copytree(f, g)
        return g

    def pack_of(f, tag):
        """pack of a folder -> (the image or None, the text)."""
        out = live.fresh(tag + ".img")
        rc, text = live.run("pack", "-i", f, "-o", out)
        return (read(out) if rc == 0 and os.path.isfile(out) else None), text

    def unpack_case(label, field, content, want):
        """`content` is in the field `field` of an image, and is the trees `want` and nothing else (or the trees, and a tail the caller looks at): info, unpack,
        an untouched pack. -> the folder, or None."""
        img = live.path(label + ".img")
        write(img, image(**{field: content}))
        FIELD_IMAGES.append((label, img))
        rc, text = live.run("info", "-i", img)
        m = re.search(r"^%s:\s+%d bytes \((\d+) device trees?" % (field, len(content)), text, re.M)
        live.check(rc == 0 and m is not None and int(m.group(1)) == len(want), "%s: info says that the field has %d device tree(s)" % (label, len(want)), text[:700])
        live.check(re.findall(r"^\s+0x[0-9a-f]+\s+\d+\s+device tree (\d+)\s*$", text, re.M) == [str(i) for i in range(len(want))],
                   "%s: the layout of info has a row for each tree" % label, text[-700:])
        f = live.fresh(label + ".u")
        rc, text = live.run("unpack", "-i", img, "-o", f)
        if not live.check(rc == 0, label + ": unpack", text[-400:]):
            return None
        live.check("byte-for-byte" in text, label + ": unpack says that the repack is identical", text[-300:])
        live.check(re.findall(r"device tree (\d+)\s+file %s/entry(\d+)\.dts" % field, text) == [(str(i), str(i)) for i in range(len(want))],
                   "%s: the layout of unpack names the source of each tree" % label, text[-700:])
        live.check(manifest_get(f, field + "_count") == str(len(want)) and manifest_get(f, field + "_file") is None and not os.path.isfile(os.path.join(f, raw_name(field))),
                   "%s: the field is %s_count trees, and not a file" % (label, field))
        live.check(all(source(f, field, i) == os.path.join(f, field, "entry%d.dts" % i) for i in range(len(want))) and trees_in(f, field) == want,
                   "%s: the sources are %s/entry<N>.dts, and dtc compiles each of them to its tree" % (label, field))
        new = live.fresh(label + ".new")
        rc, text = live.run("pack", "-i", f, "-o", new)
        live.check(rc == 0 and same_bytes(new, img), label + ": an untouched pack is the image, byte for byte", text[-300:])
        return f

    for field in ("second", "dt"):
        # one tree, two, four: back to back
        for tag, ts in (("one", [A]), ("two", [A, B]), ("four", trees)):
            f = unpack_case("%s_%s" % (field, tag), field, b"".join(ts), ts)
            if f and tag == "two":
                # a person adds a tree (a copy of the first) and, in another folder, takes the second one out
                g = copy_of(f, "%s_two.more" % field)
                shutil.copy(os.path.join(g, field, "entry0.dts"), os.path.join(g, field, "entry2.dts"))
                manifest_set(g, field + "_count", "3")
                manifest_set(g, field + "2_file", field + "/entry2.dts")
                img, text = pack_of(g, "%s_two.more" % field)
                live.check(img is not None and parts_of(img)[field] == A + B + A, "%s_two: a third tree added to the manifest is in the image" % field, text[-300:])
                g = copy_of(f, "%s_two.fewer" % field)
                manifest_set(g, field + "_count", "1")
                img, text = pack_of(g, "%s_two.fewer" % field)
                live.check(img is not None and parts_of(img)[field] == A, "%s_two: a count of 1 leaves one tree in the image" % field, text[-300:])
                # a person edits a source (the name of the board, which gets longer): it is in the image, and the other tree is as it was
                p = source(f, field, 0)
                text = read(p).decode()
                live.check('model = "tree_a";' in text, "%s_two: the source reads like the tree (the model is in it)" % field, text[:200])
                write(p, text.replace('model = "tree_a";', 'model = "tree_a, a longer name written by a person";').encode())
                img, text = pack_of(f, "%s_two.edited" % field)
                if live.check(img is not None, "%s_two edited: pack" % field, text[-300:]):
                    got = parts_of(img)
                    live.check(got[field] == compile_source(p) + B and compile_source(p) != A, "%s_two edited: the field is the tree compiled from the edited source, and the second tree" % field)
                    live.check(got["kernel"] == KERNEL and got["ramdisk"] == RAMDISK, "%s_two edited: the kernel and the ramdisk are as they were" % field)

        # trees at multiples of an alignment: the one that explains every gap is recorded, and a bigger tree moves the ones behind it
        for n in (16, 512):
            gaps = aligned_gaps(trees, n)
            label = "%s_aligned%d" % (field, n)
            f = unpack_case(label, field, layout(trees, gaps), trees)
            if not f:
                continue
            align = manifest_get(f, field + "_align")
            live.check(align is not None and 1 <= int(align) <= n and n % int(align) == 0, "%s: %s_align is recorded and divides %d" % (label, field, n), str(align))
            live.check(all(manifest_get(f, "%s%d_pad" % (field, i)) is None for i in range(4)), "%s: with an alignment there is no %s<N>_pad" % (label, field))
            a = int(align or 1)
            set_tree(f, field, 1, BIG)
            img, text = pack_of(f, label + ".edited")
            if live.check(img is not None, label + ": pack with a bigger tree", text[-300:]):
                got = parts_of(img)
                t = trees_of(got[field])
                live.check([b for _, b in t] == [A, BIG, C, D], label + " edited: the four trees, the second one the new one", str(len(t)))
                live.check(all(off % a == 0 for off, _ in t), label + " edited: every tree is at a multiple of %d" % a, str([off for off, _ in t]))
                live.check(len(got[field]) == t[-1][0] + len(D) and got["kernel"] == KERNEL, label + " edited: nothing behind the last tree, and the kernel is as it was")

        # gaps that follow no rule are kept one by one
        gaps = [0, 3, 12, 0]
        label = field + "_irregular"
        f = unpack_case(label, field, layout(trees, gaps), trees)
        if f:
            live.check(manifest_get(f, field + "_align") is None and [manifest_get(f, "%s%d_pad" % (field, i)) for i in range(4)] == [None, "3", "12", None],
                       label + ": %s<N>_pad are the gaps, and there is no alignment" % field)
            set_tree(f, field, 0, BIG)
            img, text = pack_of(f, label + ".edited")
            live.check(img is not None and parts_of(img)[field] == layout([BIG, B, C, D], gaps), label + " edited: the new tree, and the others with the gaps they had", text[-300:])

        # what follows the last tree: zeros are a count, anything else a file
        label = field + "_zeros"
        f = unpack_case(label, field, A + B + b"\0" * 100, [A, B])
        if f:
            live.check(manifest_get(f, field + "_tail_zeros") == "100" and manifest_get(f, field + "_tail_file") is None, label + ": %s_tail_zeros=100" % field)
            rc, text = live.run("info", "-i", live.path(label + ".img"))
            live.check(re.search(r"^%s:.*\(2 device trees, 100 bytes follow\)" % field, text, re.M) is not None, label + ": info says that 100 bytes follow the trees", text[:700])
        label = field + "_trailer"
        f = unpack_case(label, field, A + B + b"TRAILER-TEXT", [A, B])
        if f:
            live.check(manifest_get(f, field + "_tail_file") == field + "/tail.bin" and read(os.path.join(f, field, "tail.bin")) == b"TRAILER-TEXT",
                       label + ": %s/tail.bin is what follows the trees" % field)
            rc, text = live.run("info", "-i", live.path(label + ".img"))
            live.check(re.search(r"^%s:.*\(2 device trees, 12 bytes follow\)" % field, text, re.M) is not None, label + ": info says that 12 bytes follow the trees", text[:700])
            set_tree(f, field, 0, BIG)
            img, text = pack_of(f, label + ".edited")
            live.check(img is not None and parts_of(img)[field] == BIG + B + b"TRAILER-TEXT", label + " edited: the new tree, the other, and the trailer", text[-300:])

        # a field that starts with a tree that is cut short is a file, with the reason
        for label, content, reason in ((field + "_cut", A[:len(A) // 2], "totalsize"),):
            img = live.path(label + ".img")
            write(img, image(**{field: content}))
            FIELD_IMAGES.append((label, img))
            f = live.fresh(label + ".u")
            rc, text = live.run("unpack", "-i", img, "-o", f)
            live.check(rc == 0 and ("kept as the file %s" % raw_name(field)) in text and reason in text and "byte-for-byte" in text,
                       label + ": unpack keeps it as the file %s, says why, and the repack is identical" % raw_name(field), text[-500:])
            live.check(manifest_get(f, field + "_count") is None and manifest_get(f, field + "_file") == raw_name(field) and read(os.path.join(f, raw_name(field))) == content,
                       label + ": the manifest has the file, and no trees")
            rc, text = live.run("info", "-i", img)
            live.check(re.search(r"^%s:\s+%d bytes \(kept as a file: " % (field, len(content)), text, re.M) is not None, label + ": info says that it is kept as a file", text[:700])
            back, text = pack_of(f, label + ".back")
            live.check(back is not None and back == read(img), label + ": an untouched pack is the image", text[-300:])

        # a tree that abr cannot read as a tree (its structure block starts with a token that is none) stays a .dtb file of the field
        bad = bytearray(A)
        bad[struct.unpack_from(">I", A, 8)[0] + 3] = 0x0B
        label = field + "_unreadable"
        img = live.path(label + ".img")
        write(img, image(**{field: bytes(bad) + B}))
        FIELD_IMAGES.append((label, img))
        f = live.fresh(label + ".u")
        rc, text = live.run("unpack", "-i", img, "-o", f)
        if live.check(rc == 0 and "byte-for-byte" in text, label + ": unpack, and the repack is identical", text[-400:]):
            live.check(manifest_get(f, field + "_count") == "2" and (manifest_get(f, field + "0_file") or "").endswith(".dtb") and read(source(f, field, 0)) == bytes(bad) and
                       (manifest_get(f, field + "1_file") or "").endswith(".dts"), label + ": the tree that cannot be read is a .dtb, the other a source")
            back, text = pack_of(f, label + ".back")
            live.check(back is not None and back == read(img), label + ": an untouched pack is the image", text[-300:])

        # what a manifest cannot say: both a file and trees, a count that is none, a tree with no file, a source that is gone
        base = unpack_case(field + "_refuse", field, A + B, [A, B])
        if base:
            raw_file_name = "mine.bin"
            cases_bad = []
            g = copy_of(base, field + "_refuse.both")
            write(os.path.join(g, raw_file_name), b"x" * 100)
            manifest_set(g, field + "_file", raw_file_name)
            cases_bad.append(("a file and trees", g, (field + "_file", field + "_count")))
            g = copy_of(base, field + "_refuse.zero")
            manifest_set(g, field + "_count", "0")
            cases_bad.append(("a count of 0", g, (field + "_count",)))
            g = copy_of(base, field + "_refuse.nokey")
            manifest_set(g, field + "1_file", None)
            cases_bad.append(("a tree with no file", g, (field + "1_file",)))
            g = copy_of(base, field + "_refuse.gone")
            os.unlink(os.path.join(g, field, "entry1.dts"))
            cases_bad.append(("a source that is gone", g, ("entry1.dts",)))
            g = copy_of(base, field + "_refuse.format")
            manifest_set(g, field + "_format", "aml" if field == "second" else "qcdt")
            cases_bad.append(("a container format and trees", g, (field + "_count",)))
            for what, g, words in cases_bad:
                img, text = pack_of(g, field + "_refuse")
                live.check(img is None and all(w in text for w in words) and "terminate called" not in text and "std::" not in text,
                           "%s: refused, saying %s (%s)" % (field, " and ".join(words), what), text[-300:])
            # the field is a file from now on: the trees of the manifest are gone, and the file is in the image
            g = copy_of(base, field + "_tofile")
            write(os.path.join(g, raw_file_name), b"MINE" * 50)
            for key in ("_count", "0_file", "0_text_hash", "1_file", "1_text_hash"):
                manifest_set(g, field + key, None)
            manifest_set(g, field + "_file", raw_file_name)
            shutil.rmtree(os.path.join(g, field))
            img, text = pack_of(g, field + "_tofile")
            live.check(img is not None and parts_of(img)[field] == b"MINE" * 50, "%s: a file instead of the trees is in the image" % field, text[-300:])

    # the second and the dt both hold trees: the keys of the two do not meet, and each is edited alone
    label = "both"
    img = live.path(label + ".img")
    write(img, image(second=A + B, dt=C + D))
    FIELD_IMAGES.append((label, img))
    f = live.fresh(label + ".u")
    rc, text = live.run("unpack", "-i", img, "-o", f)
    if live.check(rc == 0 and "byte-for-byte" in text, label + ": unpack, and the repack is identical", text[-400:]):
        live.check(trees_in(f, "second") == [A, B] and trees_in(f, "dt") == [C, D], label + ": the trees of the second and of the dt, each in its own folder")
        set_tree(f, "second", 1, BIG)
        set_tree(f, "dt", 0, BIG)
        out, text = pack_of(f, label + ".edited")
        if live.check(out is not None, label + ": pack after an edit of one tree in each", text[-300:]):
            got = parts_of(out)
            live.check(got["second"] == A + BIG and got["dt"] == BIG + D and got["kernel"] == KERNEL and got["ramdisk"] == RAMDISK,
                       label + " edited: each field has its own trees, the others are as they were")

    # a boot image of header version 2: the second and the dtb section both have trees, and the info line of the dtb counts them
    label = "v2"
    img = live.path(label + ".img")
    write(img, image(version=2, second=A + B, dtb=C + D))
    FIELD_IMAGES.append((label, img))
    rc, text = live.run("info", "-i", img)
    live.check(rc == 0 and re.search(r"^second:\s+%d bytes \(2 device trees" % len(A + B), text, re.M) and re.search(r"^dtb:\s+%d bytes \(2 device trees" % len(C + D), text, re.M),
               label + ": info counts the trees of the second and of the dtb", text[:700])
    f = live.fresh(label + ".u")
    rc, text = live.run("unpack", "-i", img, "-o", f)
    if live.check(rc == 0 and "byte-for-byte" in text, label + ": unpack, and the repack is identical", text[-400:]):
        live.check(manifest_get(f, "second_count") == "2" and manifest_get(f, "dtb_count") == "2" and trees_in(f, "second") == [A, B] and
                   [compile_source(os.path.join(f, manifest_get(f, "dtb%d_file" % i))) for i in range(2)] == [C, D], label + ": the second/ and the dtb/ trees")
        back, text = pack_of(f, label + ".back")
        live.check(back is not None and back == read(img), label + ": an untouched pack is the image", text[-300:])
    # a vendor_boot image: the same line
    vimg = live.path("vendor.img")
    write(vimg, fx.vendor_boot(3, [(0, "", b"", fx.gz(fx.blob(900)))], dtb=C + D))
    rc, text = live.run("info", "-i", vimg)
    live.check(rc == 0 and re.search(r"^dtb:\s+%d bytes \(2 device trees" % len(C + D), text, re.M) is not None, "vendor_boot: info counts the trees of the dtb", text[:700])

# =========================================================================================================== 4. the kernels of other containers
KERNEL_IMAGES = []
with live.section('4. the trees glued behind the kernel of a uImage, a Sony ELF image and a Rockchip KRNL image'):
    import zlib

    import elf_tool
    import krnl_tool

    STREAM_RAW = fx.blob(6000)
    PLAIN_GZ = fx.blob(5000)
    STREAM_GZ = fx.gz(PLAIN_GZ)
    RD_GZ = fx.gz(fx.blob(1500))

    def uimage_field(img):
        """The data of a uImage, by a reader written here: the header's size, and both CRC-32s must hold."""
        magic, hcrc, _stamp, size, _load, _entry, dcrc = struct.unpack_from(">7I", img, 0)
        data = img[64:64 + size]
        header = img[:4] + b"\0\0\0\0" + img[8:64]
        ok = magic == 0x27051956 and len(data) == size and zlib.crc32(data) == dcrc and zlib.crc32(header) == hcrc
        return data if ok else None

    def elf_field(img):
        return [sg["data"] for sg in elf_tool.read(img)[1] if sg["flags"] == 0][0]

    def krnl_field(img):
        size = struct.unpack_from("<I", img, 4)[0]
        data = img[8:8 + size]
        return data if img[:4] == b"KRNL" and struct.unpack_from("<I", img, 8 + size)[0] == krnl_tool.rkcrc32(data) else None

    def krnl_build(field):
        return b"KRNL" + struct.pack("<I", len(field)) + field + struct.pack("<I", krnl_tool.rkcrc32(field))

    def elf_at(img):
        return [sg["offset"] for sg in elf_tool.read(img)[1] if sg["flags"] == 0][0]

    def kernel_case(name, build, field_of, field_at, prefix, kernel_file, stream, plain, gz=False):
        """An image whose kernel field is `stream` (what a boot loader decodes) and the trees A, B, C behind it. `plain` is what the stream decodes to: the file
        `kernel_file` that unpack makes of it."""
        blob_bytes = build(stream + A + B + C)
        img = live.path(name + ".img")
        write(img, blob_bytes)
        KERNEL_IMAGES.append((name, img))
        rc, text = live.run("info", "-i", img)
        rows = [(int(at, 16), int(size), i) for at, size, i in re.findall(r"^\s+0x([0-9a-f]+)\s+(\d+)\s+device tree (\d+)\s*$", text, re.M)]
        first = field_at(blob_bytes) + len(stream)  # (the first tree is behind the stream, in the field that the container has at `field_at`)
        want_rows = [(first, len(A), "0"), (first + len(A), len(B), "1"), (first + len(A) + len(B), len(C), "2")]
        live.check(rc == 0 and rows == want_rows, name + ": the layout of info has a row for each of the three trees, at the offset where it is", text[-900:])
        f = live.fresh(name + ".u")
        rc, text = live.run("unpack", "-i", img, "-o", f)
        if not live.check(rc == 0 and "byte-for-byte" in text, name + ": unpack, and the repack is identical", text[-500:]):
            return
        live.check(re.findall(r"device tree (\d+)\s+file %s_dtb/entry(\d+)\.dts" % prefix, text) == [("0", "0"), ("1", "1"), ("2", "2")],
                   name + ": the layout of unpack names the source of each tree", text[-900:])
        live.check(manifest_get(f, prefix + "_dtb_count") == "3" and read(os.path.join(f, kernel_file)) == plain,
                   name + ": %s_dtb_count=3, and the file %s is the kernel without them" % (prefix, kernel_file))
        live.check([compile_source(os.path.join(f, prefix + "_dtb", "entry%d.dts" % i)) for i in range(3)] == [A, B, C],
                   name + ": dtc compiles each source to the tree that was glued")
        # the summary of kernel_info/ names the folder that holds them (the one of this container, not always kernel_dtb/)
        summary = read(os.path.join(f, "kernel_info", "summary.txt")).decode("utf-8", "replace") if os.path.exists(os.path.join(f, "kernel_info", "summary.txt")) else ""
        live.check(("device trees glued behind it, %d bytes: %s_dtb/" % (len(A + B + C), prefix)) in summary,
                   name + ": kernel_info/summary.txt names the folder %s_dtb/ for the trees" % prefix, summary[:500])
        back, text = pack_of(f, name + ".back")
        live.check(back == blob_bytes, name + ": an untouched pack is the image, byte for byte", text[-300:])
        # an edit of a tree: it is in the image, behind the stream as it was, and the others are as they were
        g = copy_of(f, name + ".tree")
        write(os.path.join(g, prefix + "_dtb", "entry1.dts"), decompile(BIG))
        out, text = pack_of(g, name + ".tree")
        live.check(out is not None and field_of(out) == stream + A + BIG + C, name + ": an edited tree is in the image, the stream and the other trees as they were", text[-300:])
        # an edit of the kernel: the stream is made again, and the trees are behind it
        g = copy_of(f, name + ".kernel")
        edited = bytes([plain[0] ^ 0xFF]) + plain[1:]
        write(os.path.join(g, kernel_file), edited)
        out, text = pack_of(g, name + ".kernel")
        field = field_of(out) if out is not None else None
        if gz:
            d = zlib.decompressobj(31)
            try:
                got = d.decompress(field)
                good = got == edited and d.unused_data == A + B + C
            except Exception:
                good = False
        else:
            good = field == edited + A + B + C
        live.check(good, name + ": an edited kernel is in the image with the three trees behind it", text[-300:])
        # without the keys there are no trees
        g = copy_of(f, name + ".nokeys")
        mpath = os.path.join(g, "manifest.txt")
        write(mpath, b"".join(ln for ln in read(mpath).splitlines(True) if not ln.startswith(prefix.encode() + b"_dtb")))
        out, text = pack_of(g, name + ".nokeys")
        live.check(out is not None and field_of(out) == stream, name + ": without the %s_dtb keys the image has the stream alone" % prefix, text[-300:])

    uimage_at = lambda img: 64  # noqa: E731
    krnl_at = lambda img: 8  # noqa: E731
    kernel_case("uimage_raw", lambda k: fx.uimage(k, "kernel", typ=2, comp=0), uimage_field, uimage_at, "data", "data.bin", STREAM_RAW, STREAM_RAW)
    kernel_case("uimage_gzip", lambda k: fx.uimage(k, "kernel", typ=2, comp=1), uimage_field, uimage_at, "data", "data.bin", STREAM_GZ, PLAIN_GZ, gz=True)
    kernel_case("elf_raw", lambda k: elf_tool.make([("kernel", 0x8000, k), ("ramdisk", 0x2000000, RD_GZ)]), elf_field, elf_at, "kernel", "kernel", STREAM_RAW, STREAM_RAW)
    kernel_case("elf_gzip", lambda k: elf_tool.make([("kernel", 0x8000, k), ("ramdisk", 0x2000000, RD_GZ)]), elf_field, elf_at, "kernel", "kernel", STREAM_GZ, PLAIN_GZ, gz=True)
    kernel_case("krnl_raw", krnl_build, krnl_field, krnl_at, "kernel", "kernel", STREAM_RAW, STREAM_RAW)
    kernel_case("krnl_gzip", krnl_build, krnl_field, krnl_at, "kernel", "kernel", STREAM_GZ, PLAIN_GZ, gz=True)

    # a uImage that is no kernel (a ramdisk image) keeps trees in its data as data: no tree is cut from it
    rd = fx.uimage(STREAM_RAW + A + B + C, "ramdisk", typ=3, comp=0)
    img = live.path("uimage_ramdisk.img")
    write(img, rd)
    f = live.fresh("uimage_ramdisk.u")
    rc, text = live.run("unpack", "-i", img, "-o", f)
    live.check(rc == 0 and manifest_get(f, "data_dtb_count") is None and not os.path.exists(os.path.join(f, "data_dtb")) and
               read(os.path.join(f, "data.bin")) == STREAM_RAW + A + B + C, "uimage_ramdisk: the data of an image that is no kernel is one file", text[-400:])

# ====================================================================================================================== 5. damaged images
with live.section('5. damaged images'):
    runs = 0
    for name, path in (("aligned512", live.path("aligned512.dtb")), ("irregular", live.path("irregular.dtb")), ("junk", live.path("junk.dtb"))):
        runs += live.damaged(name, read(path), seed=20261116)
    for label, img in cases:
        runs += live.damaged("footer_" + label, read(img), seed=20261117, head=0x1400)
    for label, img in FIELD_IMAGES:
        if label in ("second_aligned16", "dt_four", "second_trailer", "both", "v2"):
            runs += live.damaged("field_" + label, read(img), seed=20261203)
    for label, img in KERNEL_IMAGES:
        runs += live.damaged("kernel_" + label, read(img), seed=20261204)
print("damaged-image runs: %d" % runs)
sys.exit(live.finish("dtb"))
