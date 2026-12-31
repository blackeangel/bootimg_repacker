# Android Boot Repacker (`abr`)

**abr** -- *Android Boot Repacker*, in the repository `bootimg_repacker` -- is one static, dependency-free **C++26**
program that takes the images of the Android boot family apart and puts them together again: boot, init_boot,
vendor_boot, recovery, dtbo, dtb, QCDT, vbmeta (AVB), U-Boot uImage and FIT, and the older and vendor formats listed
below -- and the small firmware images of MediaTek and Qualcomm chips: the preloader, `md1img`, the logo and splash pictures,
the secure-boot (MBN) images. It is built for Linux, Windows and Android (arm64-v8a), and it runs nothing else -- no `cpio`, `gzip`, `mkbootimg`,
`avbtool`, `dtc`, no shell: every codec, hash, signature scheme and archive format is inside the one file, and so are the
public test keys it signs with, so a single file is all there is to copy.


## Download

The [releases](https://github.com/blackeangel/bootimg_repacker/releases) have one file for each platform -- `abr-linux-x86_64`,
`abr-android-arm64` and `abr-windows-x86_64.exe` -- with `SHA256SUMS`, `LICENSE` and `THIRD_PARTY_NOTICES.md`. They are the binaries that the CI
built on the tagged commit, published only after all of its jobs had passed the test suite there; `abr version` says the version of the tag
(`1.YYYYMMDD.N`, see *Version* below). Nothing else has to be installed; on Linux and Android `chmod +x` the file first. What is in each release is
in `CHANGELOG.md`.

## Supported formats

One parser per **container format**, since several of the requested
file names are really the same on-disk format with different
build-time contents:

| Format | Files it covers |
|---|---|
| boot (header v0-v4, and Marvell's PXA variant of v0) | `boot.img`, `init_boot.img`, `boot-debug.img`, `boot-test-harness.img`, `recovery.img`, `recovery-two-step.img`, the Samsung Galaxy J1 / Core Prime / Tab 4 boot images |
| vendor_boot (header v3-v4) | `vendor_boot.img`, `vendor_boot-debug.img`, `vendor_kernel_boot.img` |
| dtbo | `dtbo.img` (and the ACPIO variant) |
| dtb | raw or concatenated Flattened Device Tree blobs, with the gaps between them and an AVB hash footer on the partition; also the `dt` and the `second` of a boot image when a dtb is put there; see below |
| QCDT (v1-v3) | Qualcomm's device tree table (`QCDT`, what `dtbTool` makes): `dt.img`, or the table of a boot image; a folder of `.dts` or `.dtb` files is packed into one; see below |
| AML_ (v1, v2) | Amlogic's container of device trees (`AML_`): the `dtb` partition of an Amlogic box, or the `second` of its boot image (the TWRP recoveries for the S905, S912 and the like); see below |
| vbmeta (AVB) | `vbmeta.img`, `vbmeta_system.img`, and AVB footers appended to other partitions |
| uboot | U-Boot's legacy `mkimage`/uImage container |
| U-Boot FIT image | what `mkimage -f` makes (`.itb`, `.fit`): a flattened device tree whose `/images` hold the kernel, ramdisks and device trees, the data in the tree or behind it (`-E`, `-E -B n`, `-E -p n`); see below |
| ELF boot image | Sony/Xperia-style boot images that are an ELF file with the kernel/ramdisk as segments (the `kernel.elf` of an Xperia: kernel, ramdisk, `ipl`, `rpm`, command line); see below |
| Sony SIN (v1-v3) | the `.sin` files of Xperia firmware (`boot.sin`, `kernel.sin`, `FOTAKernel.sin`, ...): the container comes off, what is inside is unpacked as it would be on its own; see below |
| Rockchip KRNL | Rockchip's `kernel.img` and `boot.img` (`"KRNL"`, the size, a kernel or a gzip cpio ramdisk, Rockchip's own CRC) |
| ASUS blob | the `"MSM-RADIO-UPDATE"` blobs of ASUS Tegra tablets (what `blobpack` writes), with or without the `-SIGNED-BY-SIGNBLOB-` signing header |
| Intel OSIP | the boot images that Android Image Kitchen opens with `mboot`: an OSIP header (or none), a signature (or none), the cmdline, a bootstub, the kernel and a gzip ramdisk |
| MediaTek partition image | `md1img.img` (the modem), `logo.bin`, and the other small images that have MediaTek's 512-byte partition header (`lk`, `tee`, `scp`, `sspm`, `spmfw`, ...), the device trees in them as `.dts`; see below |
| MediaTek preloader | `preloader.bin`, the loader of the boot ROM: a chain of GFH headers, the code, a signature; see below |
| Qualcomm MBN | the secure-boot images of Qualcomm (`sbl1`/`xbl`, `tz`, `hyp`, `rpm`, `aboot`, ...), flat (header versions 3, 5, 6, 7 and the SBL header) or an ELF with a hash segment; see below |
| splash and logo pictures | Qualcomm's `SPLASH!!`, the `SPLASH LOGO!` image of OPPO / realme / OnePlus, the `LOGO!!!!` image of Xiaomi, Motorola's `MotoLogo`: every picture comes out as a PNG or BMP file; see below |

Also handled transparently, wherever it appears around those: a
MediaTek (MTK) sub-header on the kernel and/or ramdisk (see *MediaTek: md1img, logo and the other small images*), a DHTB wrapper
(with its SEAndroid footer/padding), an ASUS blob that holds one image
(`has_blob=true` in the manifest; see below), the *amonet* patch of Amazon's
MediaTek Fire tablets (a 1024-byte microloader in front, the boot header
moved behind it: `unpack` keeps it as `microloader.bin` and `has_amonet=true`
in the manifest, reads the boot image under it, and `pack` puts it back;
the same two manifest lines put it on an ordinary v0 image), the *loki*
patch of `loki_tool` on a boot or recovery image (a block of the bootloader's
code behind the ramdisk: `has_loki=true`; see below), a ChromeOS (vboot) kernel
blob around an image (`has_chromeos=true`: the keyblock, the preamble's fields
and the signatures are kept in the manifest; see below), the Barnes &
Noble Nook signing header in front of an image (1 MiB, 256 KiB on the
tablets), LG's Bump and Samsung's SEAndroid footers behind it, an AVB hash
footer on boot / vendor_boot / dtbo, and the vendor data described below.

Compression: gzip, lz4 (frame and the Android/GKI "legacy" block
format), zstd, xz, LZMA (headerless "alone" stream), bzip2, and LZO
(in the lzop file format -- the framing the Linux kernel's own
decompressor expects, and the one `lzop` itself reads -- since raw LZO1X
has no header of its own to detect or frame blocks with; the compressors are
those of LZO 2.10 at the levels of `lzop -1`, `-2` to `-6` and `-7` to `-9`, and the blocks are
the ones that `lzop 1.04` writes). The libraries are built from the newest releases that the
project has tested (see *Building*): zlib 1.4, LZ4 1.11.1, Zstandard 1.5.7, xz 5.8.4, bzip2 1.0.8.

Format is auto-detected from magic bytes; you don't need to tell `abr`
what kind of file it's looking at. Things that are not boot-family
containers (an ext4/F2FS/EROFS/SquashFS/FAT filesystem, a sparse image, a
GPT, a ZIP, a raw cpio) are recognised and rejected with an explanation instead
of a bare "unknown format".

## Usage

```sh
abr unpack -i ./input.img    -o ./output_folder    # take an image apart
abr pack   -i ./input_folder -o ./output_image.img # build the image again
abr info   -i ./input.img                          # everything there is to know about an image, without unpacking it
abr help                                           # this summary
abr version                                        # the version, 1.YYYYMMDD.NumberBuild (1.20261102.5)
```

`-o` is optional. Without it the output is made beside the input and named after it: `abr unpack -i dir/boot.img` makes the
folder `dir/boot`, `abr pack -i dir/boot` makes the image `dir/boot.img` -- or `dir/boot_new.img` when that file is there
already (the image a folder came from is not written over unless `-o` names it), and a folder that `unpack` made is not unpacked
into again unless `-o` names it.

**Nothing has to be said about what the image is.** The format (boot, vendor_boot, vbmeta, FIT, ...), the wrappers around
it (DHTB, ChromeOS, ASUS blob, SIN, LOKI, AMONET, ...), the compression of every part and the signatures are worked out from the
image itself; `pack` finds them again in the folder's `manifest.txt`. A folder of device trees (files that end in `.dts` or `.dtb`) and no
`manifest.txt` is packed into a Qualcomm device tree table; `type=qcdt`, `page_size=` and `table_version=` (1, 2 or 3) in a
`manifest.txt` say how.

`unpack` writes a human-readable, human-editable `manifest.txt` plus
one file per component (kernel, ramdisk, dtb, ...) into the output
directory. Edit whatever you need to, then `pack`. What a component holds is taken out as far as it goes: a ramdisk becomes a folder, the
device trees (those glued behind a kernel too) become `.dts` sources, and what the kernel says about itself -- the symbol table, the build
configuration, the initramfs inside it, the certificates and keys -- is written to `kernel_info/`, which is information only (`pack` never reads
it), see *What the kernel says about itself* below. Whether the image is **rooted** -- patched by Magisk,
KernelSU or APatch -- is looked for in every ramdisk and kernel, told on one line (`root: ...`) and, when there is something to tell, written to
`root_info.txt`; `info` tells it too, see *Is the image rooted?* below.

The environment variable `ABR_THREADS=N` limits the number of threads (the result never depends on it); `NO_COLOR` and
`ABR_PROGRESS=0` turn the colours and the progress bar off, and `ABR_COLUMNS=N` sets the width the lines are made for, see
*Threads, console and progress* below.

`pack` reads what you edited strictly, and says which key and which value it will not take (it writes nothing then).
A number is decimal digits, or `0x` and hexadecimal digits (`010` is ten, not eight): no sign, no unit, no text behind it,
and no more than the field it is for holds (a 32-bit field of a header takes up to 4294967295, not "the first 32 bits of
something bigger"). A flag is `true` or `false` (`yes`, `no`, `1`, `0` in any case do too), hexadecimal digits come
in pairs, a count (ramdisks, descriptors, blobs) is at most 65536 and the size of a partition (`pad_to`) at most 1 GiB. The
files it reads are regular files: a directory, a fifo or a device (`/dev/zero`) in their place is refused at once, and
so is `-o dir/`, which is not the name of a file. A `.abr_raw/` copy that is not the component it is for is refused too (take
it out to have the component compressed again). A page size is a power of two from 512 bytes to 16 MiB (the padding of every
component is worked out from it); a dtb blob is a flattened device tree as long as its header says (that is what finds the next
one), and an OSIP image has the header or the bootstub that tells it, an AMONET patch the word that tells it, a PXA header
the words that tell it -- what `abr` could not tell from any other file when it read it again is not written. That is checked
for every image: what would be written has to be an image of the manifest's type, with the wrappers the manifest says (DHTB, BLOB,
LOKI, AMONET, ChromeOS), and a boot header has to be read again as the same kind of header, with the same page size and the same
sizes of its parts. Text that is not abr's (a name in the directory, a PEM label, the subject of a certificate) comes into a
message with its control characters as escapes.

A compressed component is decompressed to at most 1 GiB (the largest image any boot partition holds): a stream of a few
kilobytes can ask for gigabytes -- a gzip of zeros is a thousandth of what it holds, the header of a zstd frame can declare a
terabyte -- and `unpack` refuses one that would be more, saying which component and which codec ("ramdisk.cpio: gzip stream
cannot be decompressed: it would be more than 1024 MiB decompressed ..."). The name of a component's compression
(`ramdisk_compression=`) is one of `none`, `gzip`, `lz4_legacy`, `lz4`, `zstd`, `xz`, `lzma`, `bzip2`, `lzo`; any other
name is refused, not taken for `none`. A component that goes into the image as it is (`..._compression=none`) and begins like a
stream of one of those codecs is checked once: `unpack` would take it for that stream, so a stream that is damaged (or a bomb)
is refused by `pack`, with the way out (the plain data in the file and the name of the compression in the manifest, or a
whole stream), instead of being written into an image that `unpack` then refuses.
The prefix and the role of a segment of an ELF boot image (`segmentN_prefix`, `segmentN_role`) are names -- letters, digits
and underscores, 1 to 64 of them -- because they start other keys of the manifest; any other text is refused with the key and
the value.

Paths may hold any characters. On Windows `abr.exe` reads the wide command line (the C runtime's `argv` holds a `?` for
every character outside the ANSI code page: Cyrillic on a Western system, Chinese, an emoji) and works in UTF-8 from
there, and a console is switched to UTF-8 while it runs, so a path like `C:\Users\Павел\загрузка.img` comes through
exactly as typed. (The test suite unpacks and repacks images with such names, under wine as well.)

**An unpack/repack round trip is byte-for-byte identical to the
original if you don't touch any of the extracted files** -- and `unpack`
checks this itself (it rebuilds the image in memory and compares), saying
so, or saying where the first difference is. 13 of the 14 real device
dumps tried so far round-trip exactly (the 14th is an ext4 filesystem).
Compressed
components (kernel, ramdisk, vendor ramdisk fragments) are
decompressed on unpack so they're actually editable, but the original
compressed bytes are kept on the side and replayed verbatim if the
extracted file comes back unchanged -- only an actual edit triggers
recompression. See `tests/run_tests.sh` for this being checked against
real images built with AOSP's own `mkbootimg.py`, `dtc`, and `mkimage`.

### Where everything is: offsets and sizes

`unpack`, `pack` and `info` print where the parts of the image lie, in the order they lie in the file: the offset (hexadecimal),
the size, the name of the part, and what is known of it -- the file it was unpacked to, how big the plain data of a compressed part is,
and what it was compressed with. The table is made of the bytes of the image (the one that was read, or the one that was just built),
never of what `abr` meant to write, so the three commands say the same numbers:

```
layout (boot image, header version 0, 15581184 bytes):
  offset          size  part
  0x00000000      4096  header   header version 0, 1632 bytes, page size 4096
  0x00001000  14193400  kernel   gzip (33719296 bytes unpacked, level 9)
  0x00d8b000   1380274  ramdisk  gzip (3325952 bytes unpacked, level 6)
```

(`abr info` of a boot image of a device; `unpack` and `pack` say the same, and name the file each part was unpacked to:
`gzip -> kernel (33719296 bytes, level 9)`.)

`unpack` and `pack` add the same numbers to `manifest.txt` as a block of lines (`layout_kernel_offset=0x00001000`,
`layout_kernel_size=14193400`, `layout_kernel_unpacked_size=33719296`, ...) under a comment that says they are information
only -- `pack` does not read them, and writes the block again for the image it built. The parts of a container lie inside it and are
indented (the fragments of a vendor ramdisk in the ramdisk section, the descriptors in the auxiliary block of a vbmeta, the
images of a FIT in its tree); what lies between the parts is padding. The table covers boot, vendor_boot, dtbo, dtb, QCDT, vbmeta, uImage,
FIT, Sony ELF, Rockchip KRNL, ASUS blob, Intel OSIP and ChromeOS images and the small firmware images of MediaTek and Qualcomm chips,
with whatever lies around them (bytes in front, a tail, the
fill up to the size of the partition, an AVB footer and its vbmeta). The offsets of an image that has a wrapper (DHTB, ChromeOS around
a boot image, ...) are those of the plain image inside it, and the line that heads the table says so.

### Compressed parts, and the level they were compressed with

A part that is compressed in the image -- the kernel (`gzip`, `lz4`, ...), the ramdisk, the fragments of a vendor ramdisk, the
images of a FIT, the payload of a uImage, the segments of an ELF boot image -- is **unpacked from its compression**: the file that
`unpack` writes holds the plain data. The manifest says what became of it, so that `pack` can put it back the same way:

```
kernel_file=kernel
kernel_compression=gzip
kernel_level=9
kernel_level_basis=the gzip header says it is the densest setting
kernel_orig_hash=ec62948845857fd63b7661a5f453254cdb5856817615db953f43f5a0413dd802
ramdisk_file=ramdisk.cpio
ramdisk_compression=gzip
ramdisk_level=6
ramdisk_level_basis=compress() at level 6 makes the same deflate data
```

`<part>_file` is the name of the file, `<part>_compression` the codec (`none`, `gzip`, `lz4_legacy`, `lz4`, `zstd`, `xz`, `lzma`,
`bzip2`, `lzo`), `<part>_level` the level the stream was made with, and `<part>_level_basis` how `abr` knows. It is worked out from
the stream: bzip2 says it in its header; gzip says the densest (9) and the fastest (1) setting in its header, and a gzip without such a
mark is level 6 when the deflate of `abr` makes the very same stream from the plain data; LZ4 legacy and zstd are made again at the
levels that are in use (the first 8 MiB block, or the first 256 KiB of the frame) and the first level that makes the same bytes is the
one; an lzop file (LZO) says the method and the level in its header: 1 is `lzop -1`, 3 stands for `-2` to `-6` (they make the same
blocks), 7, 8 and 9 are `-7` to `-9`. xz, lzma, LZ4 frame, and streams that another program made in another way have no `_level`:
`pack` then uses the usual level of the codec. (LZ4 1.11, the library that `abr` is built with, parses the levels 10 to 12 of
LZ4 HC and the fast level 1 in another way than LZ4 1.9 did: an LZ4 legacy ramdisk that an older `lz4` made at one of those levels --
`lz4 -l -12`, which is what Android's build used -- is not made again by `abr`, so it gets no `_level` and is compressed again at
the usual level 12 when it is edited, to a stream of nearly the same size (+0.006% on the 14 MB ramdisk of a real `vendor_boot`) that
every LZ4 decoder reads. Levels 3 to 9 made the same bytes as `lz4 1.9.4` on the ramdisk that was tried. A part that is not edited keeps its bytes.) When the file is not touched `pack` puts the very bytes of the image back, and the level does not matter; when it is, the
part is compressed again at `<part>_level`, and the image has the same kind of stream as before. You may write another level (or
another `<part>_compression`) in the manifest.

### Keys

Everything `pack` has to sign again -- an AVB 2.0 hash footer or vbmeta, the boot signature of old boot images (AVBv1), a ChromeOS kernel
blob -- is signed with keys that are **built into `abr`**: the public test keys of the projects the formats come from (AVB's
`testkey_rsa2048/4096/8192`, AOSP's verity key, vboot's developer keys). They protect nothing; a device that checks the key it trusts
will not take such an image. `abr` takes, in this order: the key of the folder, else the signature that the image has when it still
covers what is in the image, else the test key that the image was signed with (the new signature is then as good as the old one),
else the test key of the size the image's algorithm needs, and says so. Keys of your own go in the folder `keys/` of the unpacked folder:

| file | what it is for |
|---|---|
| `keys/avb_key.pem` | AVB 2.0: a vbmeta image, the vbmeta of an AVB footer (RSA-2048/4096/8192; PEM or DER; no passphrase) |
| `keys/avb1.pk8` and `keys/avb1.x509.pem` | the boot signature of old boot images (`avb1.x509.der` or one PEM that holds both do too) |
| `keys/chromeos.vbprivk` and `keys/chromeos.keyblock` | a ChromeOS kernel blob: the key must be the data key of the keyblock |

A signature that is untouched is kept as it is. ML-DSA vbmeta images (AVB's post-quantum algorithms) are read and checked, not made.

### Version

`abr version` prints `1.YYYYMMDD.NumberBuild`: the date of the commit it was built from and the number of commits of that day
(`1.20261102.5`).

### The ramdisk as a directory

Like Android Image Kitchen's `ramdisk/`, `unpack` also lays the ramdisk out as
files you can edit: `ramdisk/` next to `ramdisk.cpio` (a vendor_boot has
`ramdisk0/`, `ramdisk1/`, ... one per fragment). Add, change or delete files,
then `pack`: the archive is built again from the directory. Nothing is run
(no `cpio`, no `find`, no shell), so it works the same on Android, Linux and
Windows. An untouched directory is not rebuilt at all -- the image's own
compressed bytes are replayed, which keeps the round trip exact. `pack` takes the
one that changed since the unpack; if both `ramdisk.cpio` and the directory were
edited it builds the image from the directory and says so (`abr` cannot merge the two):
delete the directory to have the file used, or delete `ramdisk.cpio` to have only the
directory.

What a directory cannot hold -- owners, modes, device nodes, the order of the
records, inode numbers, link counts -- is written beside it to `ramdisk.meta`,
one readable line per entry, and **that file, not the file system, is the
authority**. That is what makes the tree cross-platform: Windows has no owners
or modes, so a tree unpacked there (or zipped, or carried through git) would
lose them if they were read from the files.

- A file that is in the metadata keeps the mode and owner the metadata gives it,
  whatever the file system says; to change one, edit its line. A file deleted
  from the directory is deleted from the ramdisk.
- A file that is **new** gets the owner and time of the metadata's `default`
  line and the permissions of its `newmode` line: root, `0644` for a file,
  `0755` for a directory, `0777` for a link, and `0755` for an executable
  file -- one that starts with `#!`, an ELF program (not a `.so` or `.ko`), or,
  where the system has such a bit, one with the owner's executable bit. A line
  of its own in `ramdisk.meta` gives a path any mode and owner. `pack` lists
  the new and the deleted entries, so a mode that is not what you meant shows.
- **Symbolic links** are real links on Linux and Android. Windows cannot make
  them without administrator rights, so there a link is the small file that
  Cygwin and MSYS2 use (`!<symlink>`, the byte-order mark FF FE, the target in
  UTF-16LE, two zero bytes) carrying the System attribute -- no rights needed.
  Every form is read back as a link wherever the directory was carried: a real
  link, such a file, or -- where the metadata says the entry is a link -- a text
  file holding the target.
- A ramdisk that is **several cpio archives one after the other** (what
  Magisk's own `cpio` makes: the ramdisk, then an archive with `.backup/` and
  `overlay.d/`) gets a directory and a metadata file for each: `ramdisk/`,
  `ramdisk.vol2/`, `ramdisk.vol3/`, ..., with `ramdisk.meta`,
  `ramdisk.vol2.meta`, ... Every archive keeps its own magic, digit case and
  padding, and an edit rebuilds only the archive it is in. A directory that is
  deleted leaves its archive out of the image (`pack` says so); a directory
  the unpack did not make is ignored with a warning.
- The digits of a cpio header are upper case in GNU cpio and `gen_init_cpio`
  and lower case in Android's `mkbootfs`, Magisk and libarchive; the metadata
  records which (`hex upper|lower`), so a rebuilt archive is what the tool that
  made the original would write.

Only `newc` and `crc` archives become directories. One that cannot (the old
`odc` and binary kinds, hard links, a name twice, a `..` or an absolute name,
junk between archives, and on Windows a name Windows cannot hold) stays a
`ramdisk.cpio` as before, and `unpack` says why. A directory that `unpack` did
not make is never overwritten. The test suite builds ramdisks with GNU cpio 2.15
itself and with a writer of its own, and compares GNU cpio's listing and
extraction with what `abr` unpacked and rebuilt.

### `abr identify`

Android Image Kitchen decides what it is looking at by running `file` with
its own signature file (`androidbootimg.magic`) and cutting the answer
apart with `awk`. `abr` has the same signatures as code, so the same
question needs no other program: `abr identify boot.img` prints the label
(`AOSP bootimg`, `AOSP-PXA bootimg`, `NOOK signing (green loader)`,
`MTK bootimg, KERNEL, ...`, `AVBv2 signing footer`, ...), `-b` leaves the
file name off. A file that carries the signature of a container but is not a whole
one, or holds what `abr` does not unpack (a SIN around a system partition, a
ChromeOS blob for x86, a bare signature), is named in the refusal, with the reason
and the AIK tool that opens it, instead of "unrecognized format"; a refused `unpack`
leaves no empty directory behind. The test suite compares 98 synthetic samples with the built-in
expectation table and, when `ABR_AIK_MAGIC` points at AIK's magic file and
`file` is installed, with `file(1)` itself (the magic file is not shipped
here). It deliberately differs from `file(1)` in four documented ways; see
the header of `include/abr/identify.hpp`.

### Rockchip KRNL images

The `kernel.img` and `boot.img` of Rockchip devices are `"KRNL"`, the size
of the payload (u32 le), the payload and a CRC (u32 le). The payload is a
kernel or -- in the `boot.img` of the Rockchip Android SDK, and what Android
Image Kitchen takes it for -- a compressed cpio ramdisk. `abr` looks at the
payload once it is decompressed: a cpio archive becomes `ramdisk.cpio` and
the `ramdisk/` directory like any other ramdisk, anything else is `kernel`.
The CRC is Rockchip's own: most significant bit first, start value 0, no
reflection, no final inversion, over the payload only, and with the
polynomial 0x04C10DB7 -- the usual CRC-32 polynomial 0x04C11DB7 with one
digit changed (a slip in the table of Rockchip's tools), so no library CRC-32
gives it. It is made afresh after an edit; a CRC that was not the payload's
in the original (a damaged dump) is said at `unpack`, kept as it was while
the payload is untouched, and made right once the payload is edited. A dump
of a whole partition (zeros after the CRC) is kept at its size. The test
suite makes images with a Python tool of its own and, where `ABR_RKCRC`
names a compiled `rkcrc` (from rkflashtool, BSD; the CI compiles it), checks
that `rkcrc -k` writes the same bytes.

### ASUS blobs

ASUS packs images into blobs (the "ASUS Blob Signature" of Android Image
Kitchen; the format `blobpack` of BlobTools writes): a 60-byte header
(`"MSM-RADIO-UPDATE"`, the version 0x00010000, its own size, the offset of the
table, the number of partitions), a 16-byte entry per partition (a name of four
characters at most, such as `LNX` or `SOS`, the offset counted from the start of
the blob, the size, the version), and the data of the partitions one after the
other. A *signed* blob has 28 bytes in
front of all that -- `"-SIGNED-BY-SIGNBLOB-"`, the length of the blob
(`datalen`) and the length of the signature (`siglen`) -- and the signature
behind the data. Android Image Kitchen unpacks a blob that holds one image
with `blobunpack`, and packs it again as `-SIGNED-BY-SIGNBLOB-` and eight zero
bytes in front of `blobpack`'s output (`datalen` and `siglen` 0).

`abr` does the same without either program. A blob of one partition that holds
an image `abr` reads (a boot image in the partition `LNX`, say) is a wrapper,
like DHTB: `unpack` writes the directory of that image and
`has_blob=true`, `blob_part0_name=LNX` and the other fields of the blob into the
manifest, and `pack` puts the blob back around the repacked image (under the
blob there may be the amonet patch; the three wrappers come off and go on in
order). Any other blob -- several partitions, or one that holds no image -- is
a directory of its own: `type=blob`, a file `part<i>_<NAME>.bin` for every
partition, which can be replaced by a file of another size (the offsets after
it move the way `blobpack` lays them out). `info` lists the partitions and says
which are images.

What the signature is worth after an edit is not something `abr` can know. It
is kept where it was, behind the data (`blob_tail.bin`); `datalen` follows the
blob when it was the length of the blob in the original (a blob made by AIK has
`datalen` 0, and keeps it); and when the blob has changed and a signature is
kept, `pack` says that the signature no longer fits. Only the layout
`blobpack` writes is read (a header of 60 bytes, the table right behind it, the
partitions one after the other with no gap): a blob laid out differently, a cut
one, and a SIGNBLOB header with no blob behind it are refused with the reason,
so that nothing is lost silently. The test suite makes its blobs with a Python
tool of its own, written from the layout of BlobTools, and, where `ABR_BLOBPACK`
and `ABR_BLOBUNPACK` name a compiled `blobpack` and `blobunpack` (AndroidRoot's
BlobTools, Apache-2.0; the CI compiles them), has the real tools make and read
the same blobs.

### Intel OSIP images

Android Image Kitchen opens Intel's boot image for Android devices with
`mboot` (osm0sis', after Jocelyn Falempe's `mboot.py`). The layout,
as `mboot` reads and writes it: an optional 512-byte OSIP header (`"$OS$"`, 0, 0,
1, ...), a signature of 0, 480, 728 or 1024 bytes, 1024 bytes of cmdline, 3072
bytes of image info (the sizes of the kernel and the ramdisk, an 8-byte
"parameter", padding), a bootstub of 4096 (or 8192) bytes, the kernel, the
gzip-compressed ramdisk, and padding up to a whole 512-byte sector.

`unpack` writes `kernel`, `bootstub.bin`, the ramdisk as `ramdisk.cpio` and as
the directory `ramdisk/` (as for a boot image), `osip_header.bin` and
`osip_sig.bin` where the image has them, and the cmdline and the parameter into
`manifest.txt`. `pack` does what `mboot` does when it packs: the size of the
image in sectors (offset 48 of the header), the "unsigned" bit of the image type
(offset 52, set when there is no signature: 0 is a signed boot image, 1 an
unsigned one, 0x0C and 0x0D the same for a recovery) and the checksum of the
header (byte 7: the XOR of its first 56 bytes) are made afresh, and the mark a
signed image has behind the parameter (`BD 02 BD 02 BD 12 BD 12`) goes in or out
with the signature. That happens only when the size of the image changed or the
signature was put in or taken away: an image that was not touched comes back as
it was, whatever its header says (a checksum or a sector count that is not right
is reported by `info` and `unpack`, and kept).

To take the signature off an image, delete the line `osip_signature_file=` from
`manifest.txt`; to put one in, name a file of 480, 728 or 1024 bytes there. The
header is kept as `mboot` keeps it, so where the type should change (a signed
image that was unsigned) put the header of a signed image in `osip_header.bin`;
`pack` says so. A signature that is kept after the image changed describes the
original contents, and `pack` says that too.

`mboot` guesses the layout: four letters or digits where the cmdline starts mark
the end of the signature (so it is 0, 480, 728 or 1024 bytes), and letters
behind the bootstub make it 8192 bytes instead of 4096. `abr` makes the same
guess and keeps it if the sizes in the image info fit the file and the ramdisk
starts like one; where `mboot`'s guess is wrong (a cmdline that starts with a
space, a signature that starts with four letters) it takes the layout that fits.
A cmdline with white space at its ends or a line break is kept exactly
(`osip_cmdline_file`), and an image that is a whole partition (a fill behind it)
keeps its size. An image that is cut short, or whose bootstub, signature,
parameter or image info is not what the layout allows, is refused with the
reason and nothing is left behind -- and so is a header that does not start with
`"$OS$"`, 0, 0, 1, and an image without a header whose bootstub does not start
with `FC FA BC 00` (the two things an OSIP image is told by: `abr` could not
know again what it wrote).

The test suite makes its images with a Python tool of its own, written from
`mboot.c`'s layout, and, where `ABR_MBOOT` names a compiled `mboot` (osm0sis',
GPL-2.0; the CI compiles it), has the real tool pack the same pieces, read what
`abr` unpacked, and take every image `abr` wrote apart and pack it again.

### LOKI images

Android Image Kitchen takes the patch of Dan Rosenberg's `loki_tool` off a boot
or recovery image with `loki_tool unlok`, and puts it on again with
`loki_tool patch`, which needs the `aboot.img` of the phone the image is for.
What the patch makes of a boot image (version 0 header, no second stage): the
header page with `kernel_size` made the padded kernel plus the ramdisk,
`ramdisk_size` 0 (a page for the "LG-type" targets of its table) and
`ramdisk_addr` an address inside the bootloader, and a 148-byte LOKI header at
byte 1024 of it (`"LOKI"`, the type 0 for boot and 1 for recovery, the 128-byte
build the patch was made for, the original kernel and ramdisk sizes, the load
address of the ramdisk); then the padded kernel and ramdisk; a block of 512
bytes (a page for the LG-type targets) of the bootloader's own code with the 64
bytes of the patch laid over its start; and the device tree, not padded.

`abr` reads that without the bootloader. `unpack` writes the directory of the
plain boot image -- the same bytes `loki_tool unlok` writes, except where
`unlok` guesses the size of the block from an address and is wrong (one family
of its targets; `abr` reads the size from the header) -- and `has_loki=true`
with `loki_recovery`, `loki_build`, `loki_patched_ramdisk_addr`,
`loki_patched_ramdisk_size`, `loki_shellcode_offset` and the block as
`loki_block.bin` in the manifest. What follows the image (other data, or a fill
up to the size of the partition) is kept, as for the other wrappers; so are
fields that are not what `loki_tool` writes (another type, a build that is no
text, another load address in the LOKI header). `pack` builds the plain image
and puts the patch back on it. The block is the one that was in the image, so
an image that was not touched comes back as it was, and an edited one is what
`loki_tool patch` makes of the repacked plain image with the `aboot.img` the
image was patched with (the original ramdisk address inside the patch code
follows the plain header). `has_loki=false` leaves the patch out.

What `abr` does not do is patch an image for a bootloader it has no LOKI image
of: finding the signature check in an `aboot.img` and the table of targets are
`loki_tool patch`'s. An image that has the LOKI header but is not what
`loki_tool` makes (a second stage, a header of another version, sizes that do
not add up, no patch code in the first 16 bytes of the block, a cut-short
image) is refused with the reason and nothing is left behind. A command line of
more than 928 characters has no room beside the LOKI header: `pack` says so
and names `has_loki=false`.

The 56 bytes of the patch code are the one thing of loki that is in `abr`
(Copyright (c) 2013 Dan Rosenberg, BSD-2-Clause; the notice is in
`src/legacy/loki.cpp`); the layout was read from its sources.

### ChromeOS kernel blobs

The kernel partition of a Chromebook holds a *vboot* blob: a keyblock (`"CHROMEOS"`, the data key, a checksum or
signature of its own), a preamble (the version of the kernel, the load address of the body, the address and size of the
bootloader, the signature of the body, and its own signature), both padded to 64 KiB, and the body: the kernel
(aligned to 4096), the config (4096 bytes: the command line), the params (4096 bytes: the boot parameters of x86,
zeros on ARM) and the bootloader. Android Image Kitchen opens it with `futility vbutil_kernel --get-vmlinuz` and makes it
again with `futility vbutil_kernel --pack`, always signed with the public developer keys of vboot_reference. `abr` does
both on its own.

`unpack` takes the kernel field out of the body and unpacks that. A boot image (or whatever else `abr` unpacks, DHTB
header and all) in it is a directory of its own and the blob is a wrapper layer around it, like a DHTB header:
`has_chromeos=true` in the manifest. Anything else is a container (`type=chromeos`, the kernel is `chromeos_kernel.bin`).
The keyblock (`chromeos_keyblock.bin`), the version of the preamble (2.0, 2.1, 2.2), the version of the kernel, the flags,
the load address, the address and size of the bootloader, the address of the vmlinuz header, the size of the verification
block, the config (`chromeos_config.txt`), the params and the bootloader (without the zeros that fill their fields), both
signatures and what follows the blob (other data, or the fill up to the size of the partition) are in the manifest and
the files beside it. `info` says which key the keyblock holds (the algorithm: 0 to 17 of vboot, RSA of 1024 to 8192 bits,
the public exponent 65537 or 3, SHA-1, SHA-256 or SHA-512) and whether both signatures are good.

`pack` makes the blob again: the kernel is the image the directory builds, padded with zeros to 4096, and the fields are
what the manifest says. The signatures are **kept** while nothing they cover has changed -- a blob that was not touched
comes back byte for byte, whoever signed it, a bad signature included -- and **made again** when something has. `abr`
has the public developer key of vboot_reference (the one AIK signs with; it protects nothing) and signs with it when the
blob's keyblock holds the developer data key. When the keyblock is somebody else's, `abr` says so and does what AIK does:
it signs with the developer key under the developer keyblock (a Chromebook in developer mode boots that; one that checks the
keyblock against its own keys does not). `keys/chromeos.vbprivk` in the folder signs with a key of your own, which has to be the data
key of the keyblock (`abr` refuses one that is not), and `keys/chromeos.keyblock` puts another keyblock in: `abr`
never signs under a keyblock it has no key for. A plain image whose manifest gets `has_chromeos=true` is made into the blob
that AIK's `futility vbutil_kernel --pack` line makes (version 1, flags 0x1, the developer keys; `futility` makes the
same bytes). `has_chromeos=false` leaves the blob out.

What `abr` does not do: it keeps the keyblock as it is and neither checks nor makes its own signature (a keyblock is signed
by the key of whoever vouches for it: `futility vbutil_keyblock` makes one, and `keys/chromeos.keyblock` takes it); a blob for x86
(its preamble carries a vmlinuz header: a bzImage that no Android tool opens) is refused, and so is a blob that is not laid
out the way `futility` writes it (signatures anywhere but behind the preamble header, data behind them, a bootloader or kernel
that is not a whole number of 4096 bytes, ...), with the reason and nothing left behind. The public developer keyblock and key
are in `src/legacy/chromeos_devkeys.cpp` (BSD-3-Clause, generated by `tools/gen_chromeos_devkeys.py`; see the licence notes).

### Sony SIN containers

The images in the firmware of Xperia phones (`boot.sin`, `kernel.sin`, `FOTAKernel.sin`, ...) come in a Sony SIN container.
Android Image Kitchen opens one with `sony_dump` (munjeni's anyxperia_dumper), which writes the image that is inside, and
forgets that there was a container: `repackimg.sh` writes the plain image. A SIN is Sony's -- header, hash tables and signature
are theirs, and nothing here could make one for an edited image. `abr` does the same without the program: `unpack` takes the
container off, unpacks what is inside as it would unpack that image on its own (the line that says what was unpacked calls it
`sin-wrapped`, and the self-check is about the image inside) and says that the container is not kept; `pack` writes the plain
image. Under the container the other wrappers (a DHTB header, ...) are what they are anywhere else, and are put back.

The three versions Android Image Kitchen's signature file knows are read: v1 and v2 (`01 00 00 00`, `02 00 00 00`, a header of
its own size plus 16 bytes) and v3 (`"\x03SIN"`, with the size of the header and the size of the data). What follows the header is
the image itself, a loader (an ELF; the image is behind it) or an MMCF block: parts that are an LZ4 block (`LZ4A`) or bytes as
they are (`ADDR`), put one behind the other with 0xFF where the image has a gap, as `sony_dump` does; a part that starts before
the end of what there is goes to the end, and the unpack says so. The LZ4 parts of a large container are decoded on as many
threads as there are, and the result is the same for one. `abr info` describes the container.

A container is refused, with the reason and nothing left behind, when it is damaged -- a size that does not fit the file, an entry
shorter than its own fields, a part outside the file, a tag that is not `ADDR` or `LZ4A`, an LZ4 block that does not decode to
the size its entry says (where `sony_dump` goes on with uninitialised memory, or does not stop) -- and when it holds something
`abr` does not unpack: a partition image (a `system.sin` is far beyond the 512 MiB `abr` converts) or any other content, which the
message names. SIN v4 and v5 (newer firmware) are not in Android Image Kitchen's signature file and are not read.

The layout was read from the source of `sony_dump`, which has no licence file: nothing of it is in `abr`, and the test suite
compiles it only to put the same question to it (`ABR_SONY_DUMP`).

### Sony ELF boot images

The boot image of older Xperia phones is an ELF executable whose program headers are the parts of the image: the kernel, the
ramdisk, `ipl`, `rpm`, and the command line (a `PT_NOTE`). Android Image Kitchen opens one with `elftool` (srl3gx's, packaged by
osm0sis). `abr` reads it on its own: the role of a segment is told by its `p_flags` (`0x80000000` the ramdisk, `0x40000000`
`ipl`, `0x01000000` `rpm`, `0x20000000` the command line); one with other flags is the kernel, and, when no flag says which one is
the ramdisk, the next one is, then `extra0`, `extra1`, ... by position. Each is a file of the directory, and the ramdisk is a directory
as in any boot image (see above). The manifest has the class (`is_64bit`), the machine, the flags and address of every segment,
and the `e_entry` when it is not the address of the first one.

`elftool` writes the image one way: the 52-byte ELF header and the 32-byte program headers, zeros up to byte 4096, the data of the
segments one behind the other, `e_entry` the address of the first segment, OS/ABI `0x61`. An image that is laid out so is built
again from the manifest alone. One that is not (another size of the block in front of the data, padding between the segments or
bytes behind the last one, an `e_entry` or OS/ABI byte of its own, `p_align`, a `p_memsz` beyond `p_filesz`, a `p_paddr` that is
not the `p_vaddr`, the data in another order than the program headers, an ELF64 header) is **kept**: the unpack records what is not the
data of a segment (`elf_layout=kept` in the manifest, `.abr_raw/elf_layout.bin`), and a repack puts the segments back into it with
the sizes and offsets of the program headers made for what they now hold -- where `elftool pack` would write the image in its own
layout. A segment without data keeps its place: its `p_offset` moves with the data it was behind. Where the layout cannot be used
(a segment that had no data gets some, the number of segments is another, the file or the manifest lines of the layout are damaged,
an address is too large for an ELF32 header) the repack says so and writes elftool's layout, or, for the address, refuses with the
reason; `abr info` says which layout an image has.

ELF64 headers are read and written, with 56-byte program headers; the layout `abr` writes for one (elftool's, with the larger
headers) is its own generalisation -- `elftool` only does ELF32, and no 64-bit image of a device was at hand to compare with. What
`abr` does not do is what Android Image Kitchen does with an image that has no `rpm` segment: it warns ("ELF format without RPM
detected; will be repacked using AOSP format!") and writes an AOSP boot image. `abr` writes the ELF image it unpacked. An ELF whose
OS/ABI byte is not `0x61` is no boot image to the signature file of Android Image Kitchen (`abr identify` says `ELF (ARM)`, as
`file` does, and AIK stops with "Unrecognized format."); `abr unpack` opens it all the same.

### U-Boot legacy images (uImage)

The `os`, `arch`, `image_type` and `compression` of the 64-byte header are the names that `mkimage -O help`, `-A help`, `-T help` and
`-C help` list for them (`linux`, `arm64`, `kernel`, `gzip`, ...; a name in any case is read, as `mkimage` reads it). A value that no
name stands for is its number (`os=99`), and comes back as it was. A name that is none of the table's, or a number above 255, is
refused by `pack` with the names that are known. The payload is **decompressed** when it is a stream (gzip, bzip2, lzma, lz4, zstd,
...): `data.bin` holds the plain data, `data_compression` and `data_level` in the manifest say what it was, and `pack` makes the
stream again (the plain data is put back as the very bytes it was when nothing changed). `compression` stays the field of the
header, which is what U-Boot reads to unpack the payload: `pack` says when the stream it makes is not the one the header names (the
file was changed and `data_compression` too, but `compression` not). A payload that is no stream stays as it is. The tests make an image with `mkimage` for every name of the four lists (69 images: the types that go into a
legacy header) and compare the repack with it byte for byte.

### U-Boot FIT images

A FIT image (U-Boot's flattened image tree, what `mkimage -f image.its image.itb` makes) is a flattened device tree: `/images` holds the
kernel, the ramdisks and the device trees, `/configurations` says which of them go together, and an image has hash nodes (`crc32`,
`md5`, `sha1`, `sha256`, `sha384`, `sha512`) and perhaps signatures. The data of an image is in the tree (`data`), or behind it:
`mkimage -E` takes it out and writes `data-size` and `data-offset` (counted from the end of the tree, rounded up to 4), `mkimage -E -p N`
writes `data-size` and `data-position` (counted from the start of the file), and `-B n` aligns what goes behind.

`abr unpack` writes `fit.its`, the tree as device tree source, and a file for every image: `data = /incbin/("kernel_1");` in
`fit.its` names the file of `kernel-1`, a `flat_dt` image is the source `fdt_1.dts`, a ramdisk is `ramdisk_1.cpio` and, as in a boot image, a
directory `ramdisk_1/` with `ramdisk_1.meta` (an image that is a compressed stream, a kernel or a ramdisk, is decompressed for
editing, and compressed again with the codec it had; the tests do that with gzip). `abr pack` puts it together again: an untouched directory is the file byte for byte -- the places of the images, how
the end of the tree is padded (to the `-B` it was made with, or by the number of bytes it had), the free space behind the strings, the
strings block as it was, the bytes that mkimage leaves behind the `hashed-nodes` of a signature (they are in `fit.its` as a comment
`/* abr: padding 98 3e b2 */` right behind the property), a trailer or zero fill behind the FIT.

What can be edited: the file of an image (an image that changed size moves the ones behind it: each goes to the next multiple of the
alignment the FIT had, and `data-size` and `data-offset` / `data-position` are written again), the ramdisk as a directory, and `fit.its`
itself -- any property, an image put in (a node with `data = /incbin/("file")`; a `hash-1 { algo = "sha256"; };` in it gets its `value`),
an image taken out. The hash nodes of an image whose data changed are made again; a hash with an algorithm `abr` does not know is left
as it is, and said. The text is the part of the device tree source language that a tree needs: strings, `<cells>`, `[bytes]`, `/bits/`,
`/incbin/`, `/memreserve/`, comments; labels, references (`&node`), expressions, macros, `/include/`, `/delete-node/`, `/delete-property/` and a node or a
property twice are refused, with the line.

`abr` signs no FIT image and checks no signature (`info` says how many there are, and which images and configurations have them). A
signature node (`signature-1` in a configuration or an image) is kept as it is, and when an edit makes it wrong -- an image it covers
changed, or `fit.its` was edited -- the repack says which ones. A FIT that was edited can be signed again with `mkimage -F -k <keys> -r
image.itb` (the tests do that for a FIT with its data in the tree).

A file that has `/images` but that `abr` cannot give back byte for byte as a FIT (a tree that is not laid out the way `dtc` and libfdt
write one, images that overlap, an image with `data` and also `data-offset`, two images of one name, bytes that are not zero between the
images, ...) is unpacked as a plain device tree, and `unpack` and `info` say why. A FIT image in the kernel field of a ChromeOS (vboot)
blob is unpacked as a FIT inside the wrapper.

The tests make FIT images with `mkimage` in six layouts (the data in the tree, `-E`, `-E -B 8`, `-E -B 0x1000`, `-E -p 0x800`,
`-E -p 0x1000 -B 8`), also signed with `-k`, and judge `abr` by `mkimage` (an image with a new kernel, or an image put in, is the file
`mkimage` makes of the same text, but for the time it writes and the signature that was not made again), by `dumpimage` (it extracts the
images of what `abr` wrote) and by `tests/tools/fit_tool.py`, a reader of FIT images of its own that checks every hash with `hashlib`.
No FIT image of a device has been tried.

### Small firmware images of MediaTek and Qualcomm chips

Beside the boot images, `abr` opens the small images that the firmware of MediaTek and Qualcomm chips keeps in partitions of their
own: the loader of the boot ROM, the logo, the modem's image of a MediaTek phone, the secure-boot images of Qualcomm, the splash
pictures. What an image is, is told by its bytes -- `abr info` names it on its first lines (`format: mtk_image`, `mtk_preloader`, `mbn`,
`mbn_elf`, `splash`, `oplus_logo`, `xiaomi_logo`, `moto_logo`, `qcdt`, `aml`) -- and not by the name of the file or of the partition, which
differs from maker to maker, so nothing is said on the command line. The rest is as for every other image: an untouched image comes back
byte for byte, `unpack`, `pack` and `info` print where every part lies, a part that is compressed in the image is unpacked from its
compression and put back at the level it had (see *Compressed parts, and the level they were compressed with*), and the manifest keeps
every field that `abr` has no name for, so that nothing is lost that it does not understand.

| `format:` | what it is | what `unpack` writes |
|---|---|---|
| `mtk_image` | MediaTek's partition image: sections, each a header of 512 bytes (magic `0x58881688`) and its data -- the modem `md1img.img` (`md1rom`, `md1dsp`, ...), `logo.bin`, and the other small images that have this header (`lk`, `tee`, `scp`, `sspm`, `spmfw`, ...) | a file for every section; for a logo a folder of PNG pictures, for a device tree (`lk_main_dtb`, `lk_dtbo`, `spmc_dtb`) a folder of `.dts` sources |
| `mtk_preloader` | the loader that the boot ROM of a MediaTek chip runs (`preloader.bin`, `preloader_<project>.bin`): a chain of GFH headers, the code, a signature | `device.bin`, `headers.bin`, `loader.bin`, `signature.bin` |
| `mbn` | the secure-boot images of Qualcomm (`sbl1`/`xbl`, `tz`, `hyp`, `rpm`, `aboot`/`appsboot`, `devcfg`, `keymaster`, ...) in the flat form: the header (versions 3, 5, 6, 7 and the SBL header), the code, a signature, a certificate chain | `code.bin`, `signature.bin`, `cert_chain.bin`, `metadata*.bin` |
| `mbn_elf` | the same as an ELF file whose hash segment holds the header and the hash of every segment | the data of every segment, `seg<N>.bin` |
| `splash` | Qualcomm's `SPLASH!!` picture image (`splash.img`): one picture or a table of up to 25, as pixels or run-length coded | a PNG for every picture |
| `oplus_logo` | the `SPLASH LOGO!` image of OPPO, realme and OnePlus phones: named pictures, BMP files, gzip usual | a BMP for every picture |
| `xiaomi_logo` | the `LOGO!!!!` image of Xiaomi and Redmi phones (MIUI before 13): a table of pictures in units of 4096 bytes | the BMP or PNG file of every picture |
| `moto_logo` | the `MotoLogo` image of Motorola phones: a table of names, the pictures at multiples of 512 bytes | a PNG for every `MotoRun` picture, the other pictures as they are |
| `qcdt` | Qualcomm's table of device trees (see *Device trees* below) | the trees and the entries of the table |
| `aml` | Amlogic's container of device trees (see *Device trees* below) | the trees and the entries of the container |

A FAT12/16/32 file system image (the modem partition of a Qualcomm phone, `NON-HLOS.bin`, is one) and a GPT are recognised and
explained, not opened: "Filesystems are out of scope for abr; 7-Zip or mtools open it". A split Qualcomm image (the `.mdt` file and its
`.bNN` pieces) is refused with the reason.

**What the sources of these formats are.** The layouts are those of the tools and loaders that make and read the images, all of them
public: MediaTek's `part_hdr_t` and the GFH definitions (U-Boot's `tools/mtk_image.h`), the earlier tools of the same author,
`blackeangel/md1img_repacker` and `blackeangel/mtklogorepacker` (C++20; `abr` has its own implementation of both in C++26 -- the same
format, every field of the headers and the padding between the sections kept, strict reading of the tables, and the sections and
pictures decoded and coded side by side on several threads), coreboot's `mbn_tools.py` and `qtestsign` for MBN,
`logo_gen.py` of Qualcomm's QRD reference design, Magic-Splash-Wand, FolkSplash, `xiaomi-bootlogo-editor` and `moto-bootlogo` for the
picture images. None of their code is in `abr`. *How it is verified* says what the tests build these images from, and what has not been
tried on a real image.

### MediaTek: md1img, logo and the other small images

An image of this kind is a chain of *sections*. A section is a header of 512 bytes -- the header that MediaTek's boot loader keeps
in front of every partition it loads, the same one that sits in front of the kernel and the ramdisk of an MTK boot image: the magic
`0x58881688`, the size of the data, a name of up to 32 characters (`md1rom`, `logo`, `lk`, ...), the load address and, in the newer
headers, an extension (`0x58891689`) with the version, the type, the "last of the list" flag and the alignment of the data --, the data,
and padding up to the next header.

```
abr unpack -i md1img.img -o md1
md1/
  00_md1rom  01_md1dsp  02_md1_file_map     the data of the sections
  .abr_raw/                                 the data as the image held it (used when a file is not changed)
  manifest.txt
```

The manifest has a block of keys for every section: `section<N>_name`, `_load_addr`, `_mode`, every field of the header as it was
(`_ext_magic`, `_hdr_size`, `_hdr_version`, `_img_type`, `_list_end`, `_align`, `_size_high`, `_load_addr_high`), the file and the
compression of the data. A section whose data is a gzip stream (the `md1dsp` of the modem image, in the images the tests build) is
unpacked from it: `section1_compression=gzip` and `section1_level=6` say how it goes back. The padding between two sections is
`section<N>_pad_align` (the alignment) and, when it is not zeros, `_pad_byte` or `_pad_hex`. The sizes in the headers and the places of
the sections are worked out by `pack` from the files, so a section may grow or shrink. If the image ended in fill up to the size of the
partition (`pad_byte=0xff`, `pad_to=12344`), `pad_to` is the size it is filled up to, not a length: a smaller image is filled up again, a
bigger one is not cut.

**A logo** is a section named `logo`: the number of pictures, the size of the whole, the offset of every picture, and the pictures, each
a zlib stream of raw pixels (a picture that nobody compressed is raw pixels). `unpack` writes them as `00_logo/img-000.png`, ... and
the manifest says how they were stored:

```
section0_logo=true
section0_logo_count=3
section0_logo_format=bgra8888                 (or rgb565, ...)
section0_p0_file=00_logo/img-000.png
section0_p0_compression=zlib
section0_p0_level=6
section0_p0_width=240
section0_p0_height=320
section0_p0_alpha=255                          (every pixel has this alpha: the PNG has no alpha channel)
```

The image says neither how wide a picture is nor how its pixels are stored, so `abr` takes the pixel format that explains the sizes of
the pictures best (4 bytes a pixel, 2, or 3) and the resolution from a table of the sizes that the logos of MediaTek phones have; `unpack` and
`info` say which it took (`info`: `bgra8888 (guessed from the sizes)`), and `section0_logo_format` and `_p<N>_width`/`_p<N>_height` are
there to be corrected when it guessed wrong. A picture that is not edited goes back as the very bytes it was; an edited one is compressed again at `_p<N>_level`. A PNG
that has not the size of the picture it replaces is packed with a warning (the loader draws as many pixels as it knows), not refused.
(PNG is read and written by `abr` itself, no library: every colour type and bit depth of the format, interlaced files too, 8-bit RGB or
RGBA written.)

**A section that holds device trees** -- `lk_main_dtb` and `lk_dtbo` of `lk`, `spmc_dtb` of `tee` -- is found by what its first bytes are (a
flattened tree, `d0 0d fe ed`, or a table of Android's dtbo format, `d7 b7 ab 1e`), whatever its name says, and comes out as sources, the
way the trees of a boot image do (see *Device trees*): a folder `NN_<name>/` with an `entry<N>.dts` for every tree.

```
abr unpack -i lk.img -o lk
lk/
  00_lk  01_cert1  03_bl2_ext  06_aee  ...            the data of the sections
  09_lk_main_dtb/entry0.dts                           a tree: its source
  12_lk_dtbo/entry0.dts  entry1.dts ...               a dtbo table: a source for each of its trees
```

The manifest has `section<N>_tree_count` and `section<N>_tree<K>_file` (for a table: `section<N>_tree_format=dtbo`, `_tree_version`,
`_tree_page_size`, `_tree_entry_count` and, for every entry, `_tree_entry<K>_id`, `_rev`, `_extra` -- its four custom words -- and `_file`);
what follows the last tree is `section<N>_tree_tail_zeros`, or the file `tail.bin` of the folder. `pack` compiles the sources and works out
from them the size of the section, the table of a dtbo, the alignment and the headers of the container: a tree may grow. A section that
begins like a tree and is none (a header that lies about the size) stays the file of the section, with a note, and so does one that `abr`
cannot write again byte for byte; an entry of a dtbo table that is no tree stays a `.dtb` file beside the sources. To make a section a file
again, take its `section<N>_tree_*` keys out of the manifest and name the file with `section<N>_file` (a manifest that has both is refused).
The certificates that follow a section of `lk` or `tee` (`cert1`, `cert2`) vouch for the section before them: `abr` keeps them as they
are and cannot sign them, so an edited section is no longer the one they were made for, and a boot loader that checks them will not take it.

**A boot image with an MTK sub-header** on the kernel or the ramdisk keeps the header in the manifest: `<part>_mtk_name` (`KERNEL`,
`ROOTFS`), and, when the header is not the plain one (the magic, the size, the name, `0xFF`), `<part>_mtk_header_file` -- the header as a
file, which `pack` puts back with the size it declares worked out again -- and `<part>_mtk_size_extra`, the bytes the component holds
beyond the size the header declared.

### MediaTek: the preloader

The loader that the boot ROM of a MediaTek chip reads from the boot partition of the flash and runs before anything else. A preloader
file is a chain of GFH headers (`FILE_INFO`, `BL_INFO`, `BROM_CFG`, `ANTI_CLONE`, `BROM_SEC_CFG`, `BL_SEC_KEY`, ...), the code and a
signature, and it begins either with the chain at once or with a device header (`EMMC_BOOT`, `SF_BOOT`, `SDMMC_BOOT`: 0x200 bytes, and a BRLYT
record that puts the chain at 0x800; `UFS_BOOT`: a header of 0x1000 bytes, the BRLYT inside it, and the chain at 0x1000). Of the eight real
preloaders tried, five are of the first kind, two have the header of eMMC and one that of UFS. The size that the BRLYT gives is the size of the
file, or where the headers begin plus the `total_size` of FILE_INFO, or (the preloader of a UFS phone) where they begin plus its `max_size`: `abr`
takes the one that the image has (`brlyt_basis` in the manifest) and keeps it when the loader changes size. `abr info`
reads the headers out in the words of the definitions and says where the code is (the load address plus the jump offset):

```
abr info -i preloader.bin                      (a preloader of the mtkclient collection)
format: mtk_preloader
device header:  EMMC_BOOT, version 1, 512 bytes
BRLYT:          eMMC, version 1, the headers begin at 0x800, size the size of the file, 0x39c00
FILE_INFO:      FILE_INFO, header version 1, file version 1, file type 1, flash type 5 (generic (NOR, SD, eMMC)), processed 0xc2600001
load address:   0x200d00, jump offset 0x300: the code is at 0x201000
sizes:          headers 768, loader 233112, signature 292, total 234172 bytes (max_size 0x40000)
signature:      kind 3, 292 bytes, kept as it is (abr cannot make it again)
```

`unpack` writes `device.bin` (what is in front of the chain), `headers.bin` (every header behind FILE_INFO as bytes, so that a header of a
kind `abr` has no name for loses nothing), `loader.bin` (the code; a compression on it is taken off and put back) and `signature.bin`;
the fields of FILE_INFO are keys of the manifest (`file_ver`, `file_type`, `flash_type`, `sig_type`, `load_addr`, `max_size`, `jump_offset`,
`processed`). `pack` works out `hdr_size`, `total_size`, `sig_size` and the sizes in the BRLYT from the files, and the fill (`pad_byte=0xff`,
up to a multiple of `file_align=0x200`). A signature that is the SHA-256 of the image (`sig_type=1`, the kind that U-Boot's `mkimage`
writes, over the bytes from the first header to the signature; the manifest says `signature=sha256` and there is no `signature.bin`) is
made again, so that it matches the loader you edited. The other kinds of signature (`sig_type` 3 and 5, the kinds that the five real
preloaders carry) are kept as they were: `abr` does not know how they are made, and `pack` warns that the edited image is not the one
they came with and that a boot ROM that checks them will not accept it. `max_size` of FILE_INFO is checked: an image bigger than it is
warned about, not changed.

### MediaTek: the images of a real phone

Thirty files from the firmware of one MediaTek phone (the `lk_main_dtb` of its `lk` says `model = "MT6897"`) were tried: `abr info`, `unpack`,
and `pack` of the folder `unpack` made, the result compared with the file. **Twenty-nine unpack and pack back to the same bytes.** The
thirtieth, `mcf_ota.img`, is an ext4 file system: `abr` names it and does not open it (file systems are out of scope). What each of the others
is, and what `unpack` makes of it:

| image | what it is | what `unpack` writes |
|---|---|---|
| `preloader.img`, `preloader_raw.img`, `preloader_lj9_h972.bin` | the preloader: a GFH chain (`FILE_INFO`, `BL_INFO`, `BROM_CFG`, `ANTI_CLONE`, `BROM_SEC_CFG`), the loader, a signature of kind 5; the first has the `UFS_BOOT` device header, the other two begin with the chain | `loader.bin`, `headers.bin`, `signature.bin` (and `device.bin`) |
| `lk.img` | 15 sections: `lk`, `bl2_ext`, `aee`, `lk_main_dtb` and `lk_dtbo`, each followed by two certificates | a file for each section, the two device trees as `09_lk_main_dtb/entry0.dts` and `12_lk_dtbo/entry0.dts` |
| `tee.img` | `atf`, `tee` and `spmc_dtb` (an FF-A manifest, a device tree), with certificates | files, and `06_spmc_dtb/entry0.dts` |
| `gz.img` | `gz`, `mkp_service` and `unmap2` (ARM64 ELF files), with certificates | files |
| `scp.img`, `vcp.img`, `sspm.img`, `mcupm.img`, `gpueb.img`, `apusys.img` | the firmware of the processors of MediaTek's tinysys (`tinysys-<name>-RV33_A` or `-RV55_A`, with `_dram` and `_xfile` sections), with certificates | files; the data is not readable (every byte value about equally likely: encrypted or compressed, and no key or format is known) and stays bytes |
| `audio_dsp.img` | the six sections of the two HiFi3 DSPs (`hifi3_a_dram`, `_iram`, `_sram`, `hifi3_b_...`), each with two certificates | files |
| `ccu.img`, `dpm.img`, `mvpu_algo.img`, `pi_img.img`, `spmfw.img`, `tkv.img`, `connsys_bt.img`, `connsys_gnss.img`, `connsys_wifi.img` | one to three firmware sections with certificates (`spmfw` begins with the `3MPS` header of the power manager's firmware) | files |
| `modem.img` | 23 sections: `md1rom`, `md1drdi`, `md1dsp`, the filters, the debug databases, `md1_mdmlayout`, `md1_file_map` | files; the LZMA streams of `md1_dbginfo` and `md1_dbginfodsp` and the gzip stream of `md1_mddbmetaodb` (an XML text) are taken off and put back at the level they had |
| `logo.img` | a table of 61 pictures in `bgra8888` | `00_logo/img-NNN.png`; 11 pictures of a size `abr` does not know stay `img-NNN.bin` |
| `vbmeta.img`, `vbmeta_system.img`, `vbmeta_vendor.img` | AVB vbmeta, filled with zeros up to the size of the partition | the header's fields and the descriptors; the fill is kept (`pad_to`) |
| `dtbo.img` | an Android dtbo table of one tree, and an AVB hash footer | `entry0.dts`, the footer's descriptors |
| `init_boot.img` | a boot image of header version 4: a ramdisk (LZ4) and an AVB hash footer | `ramdisk/` with its 24 entries |

What stays bytes is what `abr` has no format for: the firmware of the processors and of the connectivity chips, the encrypted sections of the
tinysys and the DSPs, the `xfile` sections (a 24-byte header, the magic `0x58901690`, the data, and a trailer of `END` and a hash), the
containers of the modem's debug databases (`CATICTNR` in `md1_dbginfo*`, `CATD` in `md1_mddb`). `md1dsp` is itself a GFH image (a `FILE_INFO` header, one
header more, the DSP's code): the file of that section, given to `abr unpack`, is opened as a `mtk_preloader` and packs back to the same bytes.

### Qualcomm: MBN images (secure boot)

An MBN image is one structure -- a header (40 bytes in versions 3 and 5, 48 in 6, 64 in 7, 80 in the SBL header), the metadata of
versions 6 and 7, the code, a signature, a certificate chain -- in one of two containers: **flat** (the file is the structure: `aboot`,
the SBL1 of older chips) or **ELF** (the program headers describe the segments of the firmware, one more of them, the *hash segment*, holds
the structure, and its code is a table with a hash of every program header, SHA-256 or SHA-384, SHA-1 in older images).

```
abr info -i flat_v3.mbn                       (an image that the tests build; the `file:` line and the layout table are left out)
format: mbn
header:         header version 3 (40 bytes), image id 5 (APPSBL)
words:          image_src 0x28, image_dest 0x8f600000
sizes:          code 5000, signature 256, certificate chain 3072, image_size 8328
addresses:      signature 0x8f601388, certificate chain 0x8f601488 (pack works them out from the sizes)
signature:      3328 bytes of signature and certificate chain, kept as they are (abr cannot sign: an image that is edited no longer matches them)
certificates:   3072 bytes, 3 certificates, then 1727 bytes of fill
    [0] C=US, O=QUALCOMM, OU=01 0000000000000003 SW_ID, OU=02 ... CN=QCT Attestation
        SW_ID 0x0000000000000003, HW_ID 0x0000000000000000, DEBUG 0x0000, OEM_ID 0x0000, SW_SIZE 0x00000000, MODEL_ID 0x0000
        issued by C=US, O=QUALCOMM, OU=QCT CA, CN=QCT Attestation CA
    [1] C=US, O=QUALCOMM, OU=QCT CA, CN=QCT Attestation CA
        issued by C=US, O=QUALCOMM, OU=QCT Root, CN=QCT Root CA 1
    [2] C=US, O=QUALCOMM, OU=QCT Root, CN=QCT Root CA 1
code:           5000 bytes, not compressed
```

`info` also shows the addresses of the signature and the chain, the certificates of the chain with the attributes of Qualcomm's secure
boot (SW_ID, HW_ID, DEBUG, OEM_ID, SW_SIZE, MODEL_ID) and, for an ELF, every program header with its flags and what the hash segment is
made of.

`unpack` of a flat image writes `code.bin`, `signature.bin`, `cert_chain.bin` (and `metadata*.bin` in versions 6 and 7); of an ELF
image `seg<N>.bin` for every segment that has data, and what is left of the ELF header and the program headers the manifest says
(`seg<N>_type`, `_flags`, `_offset`, `_vaddr`, `_paddr`, `_memsz`, `_align`; `elf_layout=tidy`, or `skeleton` and a file `skeleton.bin` when
the file is not laid out the way Qualcomm's tools lay it out). The code may be compressed (`code_compression`, `seg<N>_compression`): it
is unpacked and put back. `pack` works out the sizes of the header, `image_size`, the addresses of the signature and the chain
(`ptrs=derived`) and the table of hashes of an ELF (`hash_table=sha256`) from the files, so that a segment may grow. Where `abr` cannot make
exactly the table that is in the image (an algorithm or a layout it does not know; this is checked when the image is read), the table is
kept as it is (`hash_table.bin`).

**`abr` cannot sign.** The signature and the certificate chain are kept as they are, and an image that was edited no longer matches them:
`pack` says so ("the image was changed, and its signature and certificate chain ... are kept as they were: abr cannot sign, and a loader
that checks the signature will not accept an image that is not the one it was made for"). The NAND form of the SBL (a preamble in front
of the header) is told and not opened, and so is the split form (`.mdt` and the `.bNN` pieces).

### Qualcomm and others: splash and logo pictures

The pictures that the boot loader of a phone draws before Android starts lie in a partition of their own (`splash`, `logo`), and there
are four makers' containers of them. Every picture is unpacked to a file that opens anywhere and `pack` builds the container again,
working out the sizes, the blocks and the places of the pictures; a picture that is not edited goes back as the very bytes it was, and a
changed one is coded again.

- **`splash`** -- Qualcomm's `SPLASH!!`, the image that `logo_gen.py` of the QRD reference design makes: a header of 512 bytes and one
  picture, or a table of up to 25 pictures; each is stored as pixels (blue, green, red) or run-length coded (RLE24). `unpack` writes
  `00_picture.png`, ...; the manifest has `form=single` or `several`, and for every picture `picture<N>_file`, `_compression` (`rle24` or
  `none`), `_width`, `_height`, `_blocks`. The PNG you put back may have another size: the header says the size of the picture.
- **`oplus_logo`** -- the `SPLASH LOGO!` image of OPPO, realme and OnePlus phones: 0x4000 bytes (zeros, or the signing header `DDPH`),
  a header with the table of named pictures, the pictures from 0x8000 on, each a BMP file, usually gzip. `unpack` writes
  `00_logo.bmp`, ... with the compression taken off (`entry<N>_compression=gzip`, `entry<N>_level=9`, `entry<N>_plain_size`) and the words of
  the header as they were (`logo_version`, `logo_width`, `logo_height`, `logo_compression`, `description<N>`). To leave a picture out, delete its
  keys, number the later ones again and change `entries=`.
- **`xiaomi_logo`** -- the `LOGO!!!!` image of Xiaomi and Redmi phones (MIUI before 13): 0x4000 bytes in front, a table of 4 KiB with the
  offset and the size of every picture in units of 4096 bytes, and the pictures -- BMP files, in some images PNG. `pack` puts every file in
  whole units, zeros behind it, and works out the table (`pictures=3`, `picture<N>_file`).
- **`moto_logo`** -- the `MotoLogo` image of Motorola phones: a table of 24-byte names with the offset and the size of every picture, the
  pictures at multiples of 512 bytes (`align=512`, filled with `header_fill` and `gap_fill`). A picture is usually a `MotoRun` image,
  run-length coded: `unpack` makes a PNG of it (`entry<N>_compression=motorun`, `_width`, `_height`); any other picture is the file it is. An
  entry with no `entry<N>_file` is an empty slot.

An image whose pictures do not lie the way `pack` would put them -- one behind the other in an OPLUS or Xiaomi image, at multiples of
one alignment in a Motorola image -- is refused by `unpack` with the reason, because `pack` could not give it back. The tests have
no image of a phone of these makers: see *How it is verified*.

### Device trees: dtb and QCDT

**A device tree comes out as source text, and goes in compiled.** Wherever `unpack` finds one -- a dtb file or partition, the `dtb` of a
boot or vendor_boot image, the `dt` or the `second` of a boot image that is a dtb (see below), the trees of a dtbo table (`dtbo.img`, or a boot
image's `recovery_dtbo`), a QCDT table, the `flat_dt` images of a FIT -- it writes a `.dts` file that a person can read and edit (`entry0.dts`,
`dtb/entry0.dts`, `second/entry0.dts`, `recovery_dtbo/entry0.dts`, `dt/dtb0.dts`, `fdt_1.dts`), and `pack` compiles it again. The compiler is `abr`'s own (`abr::dts`): the whole language of `dtc` 1.7 -- `/dts-v1/`,
`/plugin/`, `/include/`, `/delete-node/`, `/delete-property/`, `/omit-if-no-ref/`, `/memreserve/`, labels and references, `&{/path}`, the
expressions of a cell, `/bits/`, `/incbin/`, the line markers of a C preprocessor's output (not the preprocessor: run `cpp` first for a
source that has `#include <...>` or `#define`) -- with errors that name the file and the line, and the same bytes (the tests have `dtc`
itself judge it: the same source gives the same blob, a blob gives the source that compiles back to it); `dtc` is not needed to run
`abr`. It does not make the style warnings of `dtc`. What it prints is its own, plain style. `/include/` and `/incbin/` read only files in the
folder of the source (a relative name without `..`).

An untouched source gives the blob it came from, byte for byte. A blob that no source can reproduce -- a strings block with a string that no
property uses, free space behind the strings (`<slot>_slack`), a version 16 header, `NOP` tokens -- is kept beside the source in
`.abr_raw/<file>.raw`, and the manifest says (`..._text_hash`, `..._raw_hash`) that the source is the one that was written: **the raw copy is
used only while the text is unchanged**. An edited source is compiled the way `dtc` compiles it (and `pack` says when that is not the layout
of the original). A tree that `abr` cannot read as a tree stays a `.dtb` file with the reason said, and a file that is named `.dtb` (not
`.dts`) in a folder is taken as a binary blob, as before.

A **dtb** file (or partition) is flattened device trees one behind another. `unpack` writes `entry<N>.dts` for every tree (the manifest
calls them `blob<N>_file`). The gaps
between them are kept: `blob_align=4096` when every tree begins at a multiple of one alignment (the smallest alignment that explains all
the gaps), `blob<N>_pad` for a gap that follows no rule (zeros only). Bytes that are neither a tree nor zeros end the trees; they are
`tail.bin`, up to the fill at the end of the partition (a run of 64 or more equal bytes), which `pad_byte` and `pad_to` keep (`pad_to` is
a floor, as above). An **AVB hash footer** at the end of a dtb partition (what `avbtool add_hash_footer` writes) is understood like the
one of dtbo and boot: `has_avb_footer=true`, `avb_partition_size`, the fields of the footer and the descriptors as `avb_*` keys and
files; `pack` writes the footer again, hashes the new trees and signs with `keys/avb_key.pem` or, without it, with the public AVB test
key (`testkey_rsa2048`), and says that it did.

**Device trees glued behind a kernel** (`Image.gz-dtb`, `zImage-dtb`, `Image-dtb`): the build of an Android kernel puts device trees behind
the kernel -- a gzip stream, or a kernel that is not compressed -- with no byte between them, and the boot loader picks the one whose ids
(`qcom,msm-id`, `qcom,board-id`, ...) fit the board. `unpack` finds them in the kernel of a boot or recovery image *before* it decodes the
kernel and writes them as `kernel_dtb/entry<N>.dts` (`kernel_dtb_count`, `kernel_dtb<N>_file`); the file `kernel` is the kernel without them.
Zeros between two trees are `kernel_dtb_align` (or `kernel_dtb<N>_pad`), what follows the last tree is `kernel_dtb_tail_zeros` or the file
`kernel_dtb/tail.bin`. `pack` puts them behind the kernel again, whatever its codec, and under the MediaTek header when there is one (it
declares the size of all of it): an edit of the kernel keeps the trees, an edit of a tree is compiled into its place, and a manifest without
the `kernel_dtb_*` keys has no trees. Trees are glued when from the first of them to the end of the kernel field there is nothing but trees
(and the zeros between them) and a tail of 64 KiB at most, or zeros only; a tree inside a kernel, with code and data behind it, is not. Zeros
between the end of the stream and the first tree stay in the copy of the kernel in `.abr_raw/`, so they are gone after an edit of the kernel.
The same is done for the kernel of a **uImage** of type kernel (`data_dtb/entry<N>.dts`, `data_dtb_count`, `data_dtb<N>_file`; the file `data.bin` is the
kernel without them), for the kernel segment of a **Sony ELF** image and for the kernel of a **Rockchip KRNL** image (`kernel_dtb/entry<N>.dts`, as in a boot
image), each under the CRC and the size fields of its container, which `pack` writes again. A uImage that is no kernel (a ramdisk, a script) keeps what is
behind its data as data. FIT images, Intel OSIP images and ChromeOS kernel partitions are not looked at for trees. The layout of `unpack` and `info` lists
the trees as rows of the kernel, at the offset in the image where each one is.

**A dtb in the `dt` or in the `second` of a boot image** (header versions 0 to 2; a vendor that has no `dtb` section puts the tree there, and the
`dt` of a Qualcomm image is a QCDT table or this): a field that starts with a device tree is unpacked as the trees it is made of, as the `dtb` section is --
`dt/entry<N>.dts` or `second/entry<N>.dts` (`dt_count`, `dt<N>_file`; `second_count`, `second<N>_file`), zeros between two trees as `<field>_align` (or
`<field><N>_pad`), what follows the last tree as `<field>_tail_zeros` or the file `<field>/tail.bin` -- and no file `dt.img` or `second` is written. An
untouched `pack` gives the image back byte for byte; an edited source is compiled into its place (what follows it moves with the page); a tree that is added
to the manifest (`second_count=3`, `second2_file=second/entry2.dts`) is in the image. A field that is no tree -- a second stage -- or whose tree is cut short
(its `totalsize` runs past the end of the field) stays the file `second` or `dt.img`, with the reason in a note; a tree that `abr` cannot read as a tree
stays a `.dtb` file at its place. A manifest that has the trees and the file (`second_file` and `second_count`), or the trees and the container of the
field (`second_format=aml`, `dt_format=qcdt`), is refused: to put a file in the field again, take the `<field>_count` and `<field><N>_*` keys out and write
`<field>_file`. The line of the field in `info` counts the trees (`second: 506 bytes (2 device trees)`), and the layout has a row for each.

A **QCDT** table (what `dtbTool` makes, versions 1, 2 and 3) is the table of a Qualcomm boot image's device trees or the file `dt.img`: a
table of entries -- the chipset, the platform, the subtype and the revision (from `qcom,msm-id` and `qcom,board-id`, `qcom,pmic-id`) --
each naming one of the trees that follow, padded to the page size. `unpack` writes the trees as `dtb<N>.dts` (`dtb<N>_file`) and the entries as
`entry<K>_chipset`, `_platform`, `_subtype`, `_revision`, `_dtb`, with `version`, `page_size` and `entry_count`; in a boot image the same
keys begin with `dt_` (`dt_format=qcdt`, `dt_version`, `dt_page_size`, `dt_dtb0_file`). A tree that is not a device tree is refused with the
key and the file that hold it.

`abr pack -i folder` of a folder of `.dts` (or `.dtb`) files and no `manifest.txt` makes a table in `dtbTool`'s manner: the entries come from the ids
of the trees (`qcom,msm-id`, `qcom,board-id`, `qcom,pmic-id`), are sorted by chipset, platform, subtype and revision, every tree is stored
once, and the page is filled up (a whole extra page when the table is exactly one page long). `type=qcdt`, `page_size=` and
`table_version=1|2|3` in a `manifest.txt` choose another page size or another version. The rules were read from the source of `dtbTool` (the
Code Aurora one, as LineageOS has it), and the tests have that `dtbTool` -- built from its source, not part of this repository -- make the
table of the same folder: the two tables are the same bytes (versions 1 to 3, page sizes 512 to 8192, a version that is forced, a tree that
is exactly one page long, and the two trees of a real boot image, which make that image's table again). A table that another tool made in
another way (for instance, a byte that `dtbTool` leaves zero) is refused by `unpack` with the reason -- `abr` takes only a table that it can
write again byte for byte -- and `info` says what is different.

An **`AML_`** container is what the u-boot of an Amlogic board searches for the tree of the board it runs on (`common/aml_dt.c` of the Amlogic
u-boot; the tool that makes it is a `dtbTool` of the family of the Qualcomm one): `AML_`, a version (1 or 2: an id is 4 or 16 bytes long), the
number of entries, the entries -- three ids, the SoC, the platform and the variant (`gxl`, `p212`, `2g` for the board `gxl_p212_2g`, which is
also the `amlogic-dt-id` that the tree itself has), the offset and the size of the tree -- and the trees, each at a multiple of the page size and
padded to the next one. It is a partition of its own (`dtb`) and the `second` of the boot image of an Amlogic TV box (the TWRP recoveries for
the S905 and S912 put it there). `unpack` treats it as the QCDT table: the trees are `dtb<N>.dts` (`second/dtb<N>.dts` in a boot image), the
entries are `entry<K>_soc`, `_platform`, `_variant` and `_dtb` -- the ids are text, `gxl` and not the bytes they are stored as -- with `version`,
`page_size` and `entry_count`; in a boot image the keys begin with `second_` (`second_format=aml`, `second_version`, `second_dtb0_file`) and there
is no file `second`. The page size is not in the container: `abr` takes the one that the offsets and sizes allow (the page size of the boot image
first, then 2048) and writes it into the manifest, where it can be changed. `pack` lays the container out again from the entries and the trees, so
a tree that grows moves the ones behind it on by the pages it needs, and an entry that is added or an id that is changed is what u-boot finds. As
with the QCDT table `abr` takes only a container that it can write again byte for byte: one that another tool made in another way (zeros that are
not zeros, a tree that is not where the layout puts it, an id with a space in it, which the reader of u-boot would cut short) is refused by `unpack`
with the reason, and a `second` that is such a container, or that has bytes behind the container, stays the file `second` with a note. The format
was read from the source of u-boot and from the container in the `second` of a real TWRP image for an S905X box; the 124 bytes of its header are
in the unit test, and the tests read what `abr` writes the way u-boot does.

### What the kernel says about itself: `kernel_info/`

`unpack` looks into a kernel as far as it goes. The compression is the first layer (the ramdisk and the kernel are decompressed, the trees glued behind
the kernel are `kernel_dtb/*.dts`); behind it a kernel carries a good deal that a person wants to read, and all of it is written to a folder beside
the file `kernel`: `kernel_info/`. It is **information only**. `pack` never reads it: the folder can be deleted, edited, replaced by a file or by
anything else, and the image comes back the same byte for byte (the tests do all of these); the manifest never mentions it. `abr` replaces only a folder that it made (the first line of `README.txt` says so): a
`kernel_info/` that is somebody else's is not touched, and `unpack` says that it is there already and was not made by `abr`. An image with more than one
kernel (a FIT, ...) has `kernel_info/`, `kernel_info_2/`, ... in the order of its kernels. The kernels of boot and recovery images, uImage, FIT,
Sony ELF, Rockchip KRNL and Intel OSIP images are all looked at; a kernel that has no header `abr` knows is searched as a whole, and `summary.txt` says
"kernel (no header that abr knows)" as its kind.

What a person usually wants first is also on the console, under the `kernel_info:` line of `unpack`, and in `info` for every image with a kernel:

```
kernel_info: Linux 5.10.101-android12-9-00005-g1234567 (arm64 Image) -> boot/kernel_info/
  linux:    5.10.101-android12-9-00005-g1234567
  arch:     64-bit ARM64 (arm64 Image)
  compiler: Android (7284624, based on r416183b) clang version 12.0.5, LLD 12.0.5
  built:    #1 SMP PREEMPT Mon Jan 2 10:00:00 UTC 2023 (by build-user@build-host)
```

The architecture and the bitness come from the header of the image (arm64 `Image`, ARM `zImage`, the `xloadflags` of an x86 `bzImage`, ELF), and where that does
not tell, from the ELF inside a bzImage, the configuration, the vermagic, the compiler of the banner or the names of the sources that are left in the kernel.
A line that cannot be known is left out.

What is in it:

| file | what |
|---|---|
| `summary.txt` | everything in one text. The **kind** of kernel and what its header says (arm64 `Image`: `text_offset`, `image_size`, the flags, an EFI stub; ARM `zImage`: start and end; x86 `bzImage`: the boot protocol, `setup_sects`, where the payload is; RISC-V `Image`; ELF `vmlinux`); how the field of the image holds it (the codec and sizes, trees glued behind it); the **version** (release, who built it with which compiler, the build, the `vermagic` that a module has to match), the `Linux version` banner and where it is, the `androidboot.*` parameters that the kernel looks for; a summary of the configuration and of the symbols; the initramfs archives, the certificates and keys, the files inside the kernel, and what lies behind the end of the image (a signature, a tail) |
| `config` | the build configuration: what `CONFIG_IKCONFIG` puts into the kernel (`IKCFG_ST`, a gzip stream, `IKCFG_ED`; it is `/proc/config.gz` of the running kernel) |
| `kallsyms.txt` | the **symbol table**, as `/proc/kallsyms` prints it: address, type, name. The kernel does not mark the table, so it is found by its structure (`scripts/kallsyms.c`): the 256 tokens with the digits in their places and the index that proves them, the markers every 256 names, the names, the number of symbols, and the addresses in order, absolute or as offsets from `kallsyms_relative_base` (or with the per-CPU symbols of x86-64), 4 or 8 bytes, little or big endian, the lengths of Linux 6.x. A kernel with 256 symbols or fewer has no table that can be told from other data |
| `payload.bin` | for a `zImage` or a `bzImage`: the kernel that its compressed stream holds (and the offsets of every other part of the information are those of `payload.bin`, which `summary.txt` says in its second line) |
| `initramfs.cpio`, `initramfs/`, `initramfs.meta` | an archive that is built into the kernel (`CONFIG_INITRAMFS_SOURCE`), plain or compressed; the folder and the metadata are made the way `ramdisk/` and `ramdisk.meta` are; a second archive is `initramfs2.*`, and so on |
| `certs/` | the X.509 certificates (`NN-<name>.der`, or `.pem` where the kernel has the text) and the PEM keys, each with a `NN-<name>.txt` that says where it is in the kernel and its subject, issuer, serial, validity, signature, key and sha256 fingerprint (the ones that a kernel checks signed modules and firmware with) |
| `binaries/` | what else lies inside the kernel: ELF files (the vDSO, firmware), device trees with their `.dts` sources, compressed streams (decompressed: what a stream holds is looked at again), and archives -- tar, zip, ar, cpio -- as the file and as a folder with a `.meta`. A file is `NN_<kind>_<offset in hex>[_from_<codec>...].<extension>`, and the extension is the one that its content says (see below) |
| `README.txt` | what the folder is |

The offsets in `summary.txt` and in the names of the files of `binaries/` and `certs/` are offsets in the file `kernel` (in `payload.bin` for a
`zImage` or `bzImage`), so that `dd` or a hex editor finds a piece where the text says. The threads look through the kernel in parallel and the result never depends on how many there are.

**Files inside the kernel, and what they are called.** A piece is found by what it is made of -- an ELF header whose tables fit inside the kernel, a
device tree whose header holds together, a stream of a codec that decompresses to its end with the checksum it carries, an archive that its own
structure proves -- and is then named by what it **holds**, not by the way it was found. A stream is decompressed and the bytes that come out are looked
at again: `01_tar_1981000_from_xz.tar` is an xz stream at `0x1981000` that holds a tar archive (it was `01_data_1981000_from_xz.bin` before; `.bin` is
now for what is not known). A stream that holds a stream is decompressed too -- the one in the kernel and three more inside it; what is under the
fourth stays a stream (`.gz`, `.lz4`, ..., and `summary.txt` says so) -- and the names of the codecs go from the file outward:
`02_tar_1a2000_from_zstd_from_bzip2_from_gzip_from_xz.tar` is a tar that a zstd stream holds, in a bzip2 stream, in a gzip stream, in the xz stream that
lies in the kernel at `0x1a2000`. A stream counts as an inner one only when it is the whole of the bytes or is followed by zeros alone (the padding of a
field): a stream with something else behind it stays what it is.

What the bytes are is told by their signature, and **a signature is taken only where it is proved**: a tar by a header block whose checksum is right
(the old V7 format, which has no `ustar` in it, too), a zip by an end record whose directory is where it says (zip64 too), an `ar` library by its magic
and a first member that holds together, a cpio by its header, a file system by its superblock at the place where it keeps it (`ext2`, `ext3`, `ext4`,
`erofs`, `squashfs`, `f2fs`, `xfs`, `btrfs`, `cramfs`, `ubifs`, ...), an ELF, PE or DEX file, a picture, a script, a `7z`, `rar` or `cab` archive by
what their headers hold, a text by every one of its bytes being well-formed UTF-8 with no control character but the white space. "PK" and "ustar" are
in a kernel as the strings of the code that reads them, and that is no archive: what is not proved is `data`, with the extension `.bin`. Nothing is guessed.

An archive that `abr` **reads** -- a **tar** (the old format, ustar, GNU and pax: long names and links, extended records, sizes in base 256), a
**zip** (also zip64; stored, deflate, bzip2, LZMA and zstd members), an **ar** library (GNU and BSD long names) or a **cpio** archive (`newc`, `crc`, `odc`)
-- is also written as a **folder**. `binaries/NN_..._from_xz.tar` has `binaries/NN_..._from_xz/` and `binaries/NN_..._from_xz.meta` beside it, made as `ramdisk/` and
`ramdisk.meta` are (the owner, the mode and the time of every entry, in the order of the archive), and `summary.txt` says where they are under the line of
the file (`as a folder: ...`). The file is what came out of the kernel, byte for byte. What a folder cannot hold is not made to: a name that goes up through `..` is not written, an
absolute name is made relative, a hard link of a tar is a copy of the file it links to, and a member that is encrypted, of a method that nobody here reads,
or whose checksum (the CRC-32 of a zip) is not the one of its data is left out. Each of these is a line under the file in `summary.txt`; nothing is repaired and nothing is
guessed. What is more than the limits is read up to there, and the summary says so: 100,000 members, 256 MiB of data, 4,096 bytes of a path and 64 MiB of paths in all. An archive that
is linked into the kernel as it is, not in a stream, is found too -- a tar by `ustar` at byte 257 of its header or, for the old format, by the usual form of the checksum, a zip by its end record,
an `ar` library by `!<arch>` -- and is cut from its start to its end, never to what lies behind it; what lies inside an archive is not reported a second time as a file of its own.

The tests: the unit group `kinfo` (`abr_unit_tests kinfo`: a writer of kallsyms tables in every layout and a matrix of 176 of them -- 3.x to 6.x,
absolute and relative, per-CPU, 4 and 8 bytes, both byte orders, every alignment --, tables that are damaged in one place and must not be found,
headers of every kind, DER certificates made by hand with every field that `describe` reads, cpio archives, ELF files and trees, archives inside streams
of every depth and as they lie, what the writer puts in the folder, thread counts, cuts and flips that must never throw, and noise that must give
nothing), the unit group `archive` (`abr_unit_tests archive`: writers of tar -- the old format, ustar, GNU and pax, with every kind of name, size and
special entry --, of zip -- every method, zip64, comments, a stub in front --, of ar and of cpio archives, which share no code with the readers; the
limits; every kind of damage, and mutated archives that must be read or refused with the reason and nothing else; the table of signatures that says what
a file is) and the live driver `kinfo_live.py`, which builds kernels from what `cpio`, `openssl`, `dtc`, `gcc`, `tar`, `zip`, `ar` and the compressors make and
judges the folders with the same programs, and with `zlib` (see *How it is verified*).

### Is the image rooted? Magisk, KernelSU, APatch

`unpack` and `info` look for the three ways of rooting a phone in the ramdisks and the kernels of an image and say what they found on one line:

```
root: Magisk (patched ramdisk) -> out/root_info.txt
root: APatch 0.13.9 (KernelPatch (the engine of APatch): its preset in the kernel image) -> out/root_info.txt
root: no Magisk, KernelSU or APatch found (looked at: ramdisk, kernel)
```

`info` (boot and vendor_boot images) prints the same line, and under it what each finding rests on; it writes nothing. `unpack` writes `root_info.txt`
beside the manifest when there is something to tell -- a finding, or a note such as "KP1158 is in the kernel but is not a KernelPatch preset (...)" --
and nothing when there is not. There is no switch for it: the look is part of every `unpack` (the ramdisks are looked at on the threads that write
their folders, the kernels on the threads of `kernel_info/`, and the result never depends on how many there are; a zImage or a bzImage is looked at inside, as
`kernel_info/` does it). Like `kernel_info/` it is **information only**: `pack` never reads it, the file can be
edited, deleted or replaced by a directory and the image comes back the same byte for byte (the tests do all of these). `abr` replaces only a file that it
wrote (its first line says so), removes one of its own when a new `unpack` finds nothing -- it would say what is not there --, and leaves a `root_info.txt`
that is somebody else's alone, saying so.

**What counts.** `abr` looks for what the tools themselves test for and leave behind, never for a name that happens to be somewhere; a finding is
**confirmed** when the tool's own check would call the image patched, and is **traces only** when some of what the tool leaves is there and that check
is not met.

| | where | confirmed | traces only |
|---|---|---|---|
| **Magisk** | the ramdisk | one of the three files that `magiskboot cpio ramdisk.cpio test` looks for: `.backup/.magisk` (the settings of the patch), `init.magisk.rc`, `overlay/init.magisk.rc` | `overlay.d/sbin/magisk*.xz`, `init-ld.xz`, `stub.xz` (xz-decompressed to see that a program is what is inside), the saved `.backup/init[.xz]`, `.backup/.rmlist`; in the kernel the renamed strings `proca_magisk` (confirmed: nothing else renames it) and `want_initramfs`, and the 40 bytes that replace Samsung's RKP check |
| **KernelSU** | the ramdisk (`ksud boot-patch`) | `kernelsu.ko`, an ELF relocatable object with `.modinfo` (the vermagic it was built for, and so the KMI such as `android14-6.1`): the file that `ksud` itself tests for; `init.real` (the saved init), `ksu_config`, `stock_image.sha1` and the debug files are told next to it | a `kernelsu.ko` that is not such an object (not an ELF file, not relocatable, no `.modinfo`) |
| | the kernel image (`ksud boot-patch-v2`) | a capsule behind the end of the kernel, `KSULKM1`, whose header holds the SHA-256 of the module -- checked here | a capsule whose module is not the one in the header |
| | built into the kernel | `CONFIG_KSU=y` in the configuration the kernel carries, three or more symbols that only KernelSU has (`ksu_*`, `is_ksu_domain`, `setup_ksu_cred`...), or two of its strings (`/data/adb/ksud`, `u:object_r:ksu_file:s0`, `/data/adb/ksu/.allowlist`); SUSFS is told as a detail | one string, `CONFIG_KSU=m` |
| **APatch** | the kernel (`kptools -p`) | the *preset* of KernelPatch: `KP1158` at the next 4 KiB border behind the kernel as the preset itself says it was (`kimg_size` rounded up to 4096), with the first bytes of the kernel as they were kept in it, which start with an arm64 branch (or `MZ` and a branch) -- the test of `kptools` itself | -- (the preset is proved or it is a note) |

What is told besides the name: the settings of the Magisk patch exactly as `.backup/.magisk` holds them (`KEEPVERITY`, `KEEPFORCEENCRYPT`, `RECOVERYMODE`,
`PREINITDEVICE`, `SHA1`); for KernelSU the KMI, the vermagic, the name, the SHA-256 and the parameters of the module; for APatch the **version of KernelPatch**
(it is a field of the preset: `0.13.9`), the compile time, the version of the kernel it was made for, whether the kernel's first instruction branches to it,
and the extra items (KPM modules and scripts) with their sizes. **The super key of APatch is never shown**, in the console, in `root_info.txt` or in `info`:
only whether the image holds it as text, as a hash, or not at all (and "not looked at" for a preset of the older layout). The versions of Magisk and of
KernelSU are **not** told: the image does not hold them as a value, and a number that is not proved is not shown. Text that comes from the image
(a file name, a symbol, a setting) is printed with its control characters as escapes. SuperSU's `sbin/launch_daemonsu.sh`, a plain `sbin/su` and `init.xposed.rc`
-- what Magisk calls "patched by unsupported programs" -- are told as "another su" and are not counted as one of the three.

What it cannot know: that a patched image is the one that boots, that a device whose images are clean is not rooted another way (a root that a running
system adds, an unlocked bootloader with a patched `vbmeta`, a module in another partition), or the version of Magisk. An image of a kind that has neither
a ramdisk nor a kernel gets no `root:` line. **One image of a real device with a root was at hand: a `boot.img` with KernelSU built into its 4.19 kernel** (header v3, a
kernel of 27 MiB that is not compressed, a gzip ramdisk, an unsigned AVB footer in a partition of 192 MiB; supplied on 5 December 2026). It is told as
`KernelSU (built into the kernel)` with the strings of its kernel as the evidence (`/data/adb/ksud`, the SELinux label `ksu_file`, `/data/adb/ksu/.allowlist`, each at its
offset), unpacks in about a second and is packed again to the same bytes. **No image that was patched by Magisk or APatch on a real phone was at hand**, and none of the
other ten real images was rooted (none was told to be). The other positive cases are built by the tests -- for Magisk from the commands of the `boot_patch.sh` that is inside the
real packages (v27.0, v28.1, v30.0), with the programs of those packages; for KernelPatch around the real `kpimg-android` files of the releases 0.10.7, 0.12.0, 0.13.0
and 0.13.8, whose version and compile time `abr` has to give as the files say; for KernelSU from the layout that `ksud` writes -- and none of those tools was run
(they are read as data).

The tests: the unit group `root` (`abr_unit_tests root`: 79,485 checks -- every layout of the three, the names that must not match, text from the image that
must not reach a terminal as an escape, the super key that must not appear in any output, damaged and cut ramdisks, capsules and presets, and noise that
must say nothing) and the live driver `root_live.py` (see *How it is verified*).

### Threads, console and progress

`abr` runs at least two threads: one **writes to the terminal** and the others do the work. While a command runs, everything
that is written to the standard output and the standard error goes to a thread of its own, the only one that touches the terminal
(or file, or pipe): the threads that work never wait for it, a line is never torn by another one's, and the lines come out in the
order they were written. On a terminal that thread also draws a coloured **progress bar** on the last line -- a gradient, the share
that is done, the stage and the jobs in progress, the time. The bar **stays where it is**: what the command says while the bar is
on the screen (the offsets and sizes, the warnings) is kept and comes out in one piece, after the bar is taken away, when the command
is over -- a bar that is taken away for every line and drawn again below it jumps about the screen. What comes out is what a pipe
would have got, line for line (a command that says more than a mebibyte meanwhile is not made to wait for the end: that comes out at
once, the bar away for it). Where the output is not a terminal there is no bar, only the lines.

The lines fit the screen: a line that is longer than the terminal is broken at its blanks (never in the middle of a word; a path is
broken behind a `/`) and the rest of it is indented under the value of a `key:   value` line, so that a phone's 56 columns show a
column and not a mess. The table of `info` and of `unpack` (offset, size, part) is the wide one where it fits, and a stacked one where
it does not: the numbers in a column of their own, the name beside them or under them, the notes under that. Where the output is not
a terminal nothing is broken and the tables are the wide ones, so that what a script reads is the same everywhere; `abr help` is set
for the width of the terminal as well.

`NO_COLOR=1` turns the colours off (the bar is drawn in plain characters), `ABR_PROGRESS=0` (also `never`, `off`, `no`, `false`) turns
the bar off, `ABR_PROGRESS=always` draws it at once also where the output is no terminal (the tests of the bar do that),
`ABR_COLUMNS=N` (1 to 9999) is the width the output is made for in place of the terminal's -- it breaks the lines of a pipe too --,
and `ABR_UNFILTERED_OUTPUT=1` turns off the filter that writes what a terminal would act on -- a control
character in a name that an image holds -- as an escape (and the breaking of lines with it).

The work uses several cores where that pays: the components of an image (kernel,
ramdisk, each vendor ramdisk fragment, ...) are decoded, hashed and written
side by side; when an edited component has to be compressed again, the
independent 8 MiB blocks of an LZ4 "legacy" ramdisk, the 256 KiB blocks of an LZO file, the workers of an LZ4 frame (LZ4 1.11) and the jobs of a zstd
frame are compressed side by side. The environment variable `ABR_THREADS=N` sets the most threads
the work may use. The default is the number of hardware threads, at most 16; `ABR_THREADS=1` runs the work on the main thread (the
thread that writes to the terminal runs beside it all the same).

**The result never depends on the number of threads.** The work is split by
the data (fixed block sizes, a fixed number of components), never by the
thread count, and results are joined in order; the test suite packs with
one thread and with several threads and demands identical bytes, for every codec.
The same program on a 2-core and on a 32-core machine writes the same image.

What it buys is honest and modest, because most of the time is not
parallel: an unmodified image is never recompressed (the original compressed
bytes are replayed), and hashing -- the bulk of an unpack -- already runs on
the CPU's SHA instructions. Recompression is where threads help: on a 2-core
machine, repacking OrangeFox's `vendor_boot` after editing its 63 MB LZ4
ramdisk takes 10.0 s on one thread and 5.4 s on two. gzip, xz, lzma and bzip2
are written by a single stream each, so they gain nothing from more threads
(the other components of the image still run beside them).

When a component has to be compressed again, `abr` uses the level that `<component>_level=N` in the manifest gives
(`ramdisk_level=9`, `ramdisk1_level=6`, ...), with the codec's own meaning of the number: `unpack` writes it when it could tell what
the stream was made with (see *Compressed parts, and the level they were compressed with*), and you may write another. Without
one it uses the codec's usual setting: gzip 6, zstd 3, xz 6, bzip2 9, lzo 9 (the dense compressor, `lzop -9`, which is what the
kernel's build uses for `Image.lzo`: about a third smaller than the fast one on code and text) and for LZ4 legacy the densest level (HC 12), which is what
Android's build uses (`lz4 -l -12`): a faster setting makes an edited ramdisk
enough larger to overflow a tightly sized `vendor_boot` partition.

**An edit that no longer fits its partition.** A stream whose level `abr` could not tell is written at the usual
setting of its codec (gzip 6, zstd 3, xz 6), and a build that cares about
size may have used a denser one: OrangeFox's `vendor_boot` has its `ramdisk0`
at `zstd -19` (22.6 MB; level 3 makes the same content 28.2 MB), and with one
file added at level 3 the image plus its AVB metadata is 9 KB bigger than the
64 MiB partition. So when the rebuilt image is bigger than the partition it
came out of -- more than the AVB footer's partition size allows, or more than
the fill it was padded to -- and something was compressed again at a setting
that has a denser one, `abr` says so and builds the image once more with
everything it compresses again at the densest setting the decoders still read
(when the level in the manifest is not that already): gzip 9, zstd 19 (an 8 MiB window, what `zstd -19` writes), xz 9, lz4 frame 12,
lz4 legacy 12, lzo 9.
```
note: image plus AVB metadata (67117760 bytes) no longer fits the original partition size (67108864 bytes); compressing what was edited again, as densely as the codecs allow
```
What the first try said is dropped, so every message appears once; the result
does not depend on the number of threads; components that were not edited keep their original
bytes; a level in the manifest that is higher than the densest setting is left as it is. The second
try costs time -- level 19 is slow (24 s against 1 s for `zstd` on that
ramdisk, two threads) -- and only runs when the first one did not fit. If even
the densest setting is too big the error says so ("... -- not even with what
was edited compressed as densely as the codecs allow"). Where nothing has a
denser setting (an LZ4 legacy stream at level 12, lzo at 9 and bzip2 are at their densest, lzma has no
setting) there is no second try: an AVB footer that no longer fits is refused,
a padded image is written bigger with a warning, as it always was.

### What `abr` keeps so a round trip stays exact

Real images carry more than the format documents. `abr` records all of
this in the manifest / as side files and writes it back:

- bytes **before** the image (a vendor wrapper such as a BFBF/SSSS
  header) and **after** it (signature trailers, an AVBv1 `BootSignature`,
  a `SEANDROIDENFORCE` marker), and zero/0xFF **fill up to the original
  partition size**; a legacy U-Boot uImage, and a dtb file (the zeros a dtb partition is filled up with, a trailer behind
  the last blob), keep what lies behind their data the same way (`tail.bin`, `pad_byte`, `pad_to`);
- the boot header `id` and **how it was computed** (AOSP SHA-1, SHA-1
  that also covers a Qualcomm dt blob, SHA-256, or an unrecognised value
  kept verbatim) -- after an edit the id is recomputed the same way;
- Qualcomm/CAF `dt_size` in a v0 header, reserved words, a non-standard
  `header_size` or `recovery_dtbo_offset`, data hidden in the header
  page, dumps whose last page was trimmed;
- vendor_boot v4 images that declare no ramdisk table;
- an AVB footer: laid out the way `avbtool` does, with the digest checked
  at unpack time and **refreshed after you edit the image** (a signed
  footer is signed with `keys/avb_key.pem`, else with the test key
  that fits, and `abr` says which, see *Keys*);
- an AVBv1 boot signature (the `boot_signer` blob after the image):
  checked at unpack time and **re-created after you edit the image**
  (see below);
- where a **long command line** was cut between the header's two fields:
  AOSP's `mkbootimg.py` fills all 512 bytes of the first one, the old C
  `mkbootimg` keeps a NUL at its end and continues after 511 (`cmdline_split`);
- the **bytes behind the NUL** that ends the text of a fixed-size header field: the board name (16 bytes), command line
  (512) and extra command line (1024) of a boot header, the board name, command line and the name of each ramdisk
  fragment of a vendor_boot, the release string of a vbmeta (also in an AVB footer), the name in a uImage header. A text
  that was cut short in place, or a tool that never clears the field, leaves what stood there before: `console=ttyS0`, a
  NUL, then the rest of an older command line. Such a tail goes to `manifest.txt` as `cmdline_tail=`, `board_name_tail=`,
  `extra_cmdline_tail=`, `ramdisk<i>_name_tail=`, `release_string_tail=`, `avb_release_string_tail=`, `name_tail=` --
  as text when every byte is printable ASCII, otherwise as `..._tail_hex=` (hex; it wins if both are there) -- and is
  written back behind the NUL of the text. A clean image has no tail and no such key, so its manifest is what it was.
  If you edit the text, the tail stays where it was relative to the NUL and is cut to what the field has room for. A
  vbmeta header's `reserved` area (80 bytes, `reserved=` in hex, written only when not all zero; `avb_reserved=` for a
  footer) is kept the same way -- a signed vbmeta covers it, so dropping it would make the signature fail. `unpack`
  says so when an image has such bytes, and `info` lists them (`field tails:`, `unmodeled:`, `name tail:`);
- the **bytes in the padding behind a component**. Every component of an image (kernel, ramdisk, second stage, dt,
  recovery dtbo, dtb, boot signature; in a vendor_boot the ramdisk section, the dtb, the ramdisk table and the bootconfig)
  is followed by padding up to the next page boundary, and the format says it is zeros. A tool that does not clear its
  buffer, or that pads with 0xFF, leaves other bytes there. They belong to no component and they are part of the image
  (and of what an AVB footer's digest covers): `abr` keeps them, from the end of the component to the last byte that is
  not zero, in `<component>_padding.bin`, which the manifest names with `<component>_padding_file=`. A component whose
  padding is zeros has neither the file nor the key, so a clean image's directory is what it was. They are written back
  right behind the end of the component, as far as the padding up to the page boundary has room for them: if you edit
  the component, a bigger one leaves less room and cuts them, a smaller one leaves more, and one that ends on a page
  boundary has no padding at all. Take the `*_padding_file` line out of the manifest and that padding is zeros again.
  `unpack` says which components have such bytes and how many (`kernel 720, ramdisk 1402`), and `info` lists them
  (`section padding:`). Dumps whose last padding was trimmed keep working: the bytes the dump holds are kept, and the
  rebuilt image ends where the dump did;
- a **Marvell PXA** header (`pxa=true`, and its `unknown` word);
- of a **FIT image** the layout the images had, the free space and the padding of the tree and the strings block (see
  "U-Boot FIT images");
- the text of `manifest.txt` itself. It is plain text, one `key=value` per line, and a value that would not read
  back as it was -- white space at either end (a command line that ends in a space: there are such images), a line
  break, a quote or a backslash, a control byte -- is written in double quotes with the escapes of C (`\n`, `\t`,
  `\"`, `\\`, `\x1b`), the way `ramdisk.meta` writes a path. Everything else stays as it was, and a manifest written by
  hand or by an earlier `abr` (no quotes, white space around the value, CRLF line ends, `#` comments) reads as before.
  A line break in a command line used to turn what followed it into more keys of the manifest -- among them the names of
  the files `pack` reads. Those names have to lie in the directory of the manifest now: a name with `..`, an
  absolute path, a drive, a backslash or an empty part is refused with the key it came from, and nothing is written;
  `info` and the messages show the text an image has in a name or a command line the same way (also escaping the C1
  controls and bytes that are not UTF-8), and everything abr prints passes a last filter that writes such bytes as `\xNN`:
  a terminal never gets the control bytes of an image, or of a name from the command line.
  (`ABR_UNFILTERED_OUTPUT=1` turns the filter off; the fuzzer below does, to find a message that forgot to escape.)

If you edit an image that sits inside a vendor wrapper or signature
trailer, `abr` warns: the wrapper is kept as it was, so a signature or
checksum in it no longer matches. It cannot re-create vendor signatures
it has no key for. Constant additions are not signatures and do not warn:
zero fill, a `SEANDROIDENFORCE` marker, LG's Bump magic, and the Nook
header in front of the image.

### Re-signing a vbmeta

```sh
abr unpack -i vbmeta.img -o vbmeta
mkdir vbmeta/keys && cp my_signing_key.pem vbmeta/keys/avb_key.pem
abr pack -i vbmeta -o vbmeta_new.img
```

The key may be a PEM file (`BEGIN PRIVATE KEY` or `BEGIN RSA PRIVATE KEY`)
or raw DER such as Android's `.pk8`; RSA-2048/4096/8192, as selected by
the image's `algorithm_type`. A key protected by a passphrase is refused
with the one-line `openssl` command that removes the passphrase. The
signature is computed inside `abr` (see below), the public key stored in
the vbmeta is regenerated from the key you pass, and `abr` says so when
that differs from the key the image had before. The same `keys/avb_key.pem`
signs the vbmeta that an AVB footer on boot, vendor_boot or dtbo carries.

Without a key in `keys/`, a signed vbmeta is packed as it is as long as
nothing that affects its hash changed. If you *do* change something
(a descriptor, flags, rollback index) on a signed vbmeta, `abr` signs
it with a public test key that is built in: the one the image was signed with when it
was one of them (the signature is then as good as the old one), else the test key of the size the
algorithm needs, with a warning that a bootloader which checks the key it trusts will not take
it -- `abr` does not emit a signed blob that fails its own check, but the key is the test
key's. Or set `algorithm_type=0` in the manifest for an unsigned rebuild instead.

### Re-signing a boot image (AVBv1 boot signature)

Boot and recovery images of the Android 4.4-8 era (header v0-v2) often end
with a *boot signature*: the DER blob AOSP's `boot_signer` appends after the
image, which bootloaders such as LK check ("verified boot 1.0"; Android
Image Kitchen calls it AVBv1). `abr` finds it, judges it, and keeps it
exact:

- `abr info` shows the target (`/boot` or `/recovery`), how many bytes it
  covers, who signed it, and whether it **verifies** (RSA keys; an ECDSA
  signature is reported as "not checked" and kept as it is);
- an image you do not touch round-trips byte for byte -- even one whose
  signature is already invalid, which `abr` reports at unpack;
- once you edit something, the old signature cannot match any more, so
  `abr` **re-creates it** over the new image and says so. Without keys of your own
  it signs with AOSP's public test key (the Android Image Kitchen default)
  and **warns** when the original was signed by somebody else, because the
  device will not trust a test-key signature. To sign with your own key, put it
  in the folder before `pack`:

```sh
mkdir boot/keys
cp my.pk8 boot/keys/avb1.pk8
cp my.x509.pem boot/keys/avb1.x509.pem      # the names AIK uses
abr pack -i boot -o boot_new.img
```

The key is an RSA private key (PEM, or DER such as `.pk8`); the certificate
(PEM or DER: `keys/avb1.x509.der` is as good) goes into the signature and must belong to the key, which
`abr` checks. A PEM file holding both works too. An unsigned image stays
unsigned; give it a key in `keys/` (or put `avb1_signature=true` in the manifest)
to add a signature.

The signature is what `boot_signer` would write byte for byte: the same
bytes from the same key and image (PKCS#1 v1.5 is deterministic), which is
how it is tested against the real tool.

## Building

Requires CMake >= 3.20 and a **C++26** compiler: GCC >= 14, Clang >= 17 (the
Android NDK r27+ qualifies) or MSVC. Ubuntu 24.04's default GCC 13 is too old
for the mode -- `apt install g++-14` and pass `-DCMAKE_CXX_COMPILER=g++-14`;
configuring with a compiler that cannot do C++26 stops with exactly that hint.
(Stuck with an older compiler? `-DABR_CXX_STANDARD=23` builds the same
sources; nothing in `abr` needs a C++26-only feature, and the test results
are identical.) Dependencies (zlib, lz4, zstd, xz, bzip2) are fetched and
built from source by default -- no system dev packages needed:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DABR_STATIC_BINARY=ON \
      -DCMAKE_CXX_COMPILER=g++-14
cmake --build build -j
./build/abr
```

**Clang is the reference compiler.** It is the stricter of the two, and a source that it accepts without a warning has not been a problem
for GCC either: the code is written to the syntax and the rules that Clang enforces (`-Wall -Wextra -Wpedantic`, which the build turns on
for the code of `abr`, not for the libraries it fetches), and new code is built with Clang first. `-DABR_WERROR=ON` makes a warning an
error; the CI does so for the Linux builds with both `g++-14` and `clang-20`, so a warning that one of them gives is a red build, not a
note in a log.

`-DABR_STATIC_BINARY=ON` produces a single binary with no shared
library dependencies (verify with `ldd build/abr` -> "not a dynamic
executable"). Omit it for a normal dynamically-linked build during
development, which is faster to iterate on.

**Size of the executable.** A build with no `CMAKE_BUILD_TYPE` is a Release build here (without a type the compiler is given no
optimisation, and the Android NDK adds debug information). The `abr` of a Release or MinSizeRel build is **stripped** when it is linked
(`--strip-all`: no symbol table, no debug sections, for `abr` and for every library in it), and the linker drops every function and datum
that nothing refers to (`--gc-sections`, with `-ffunction-sections -fdata-sections` for abr and the libraries). On Linux x86-64, static,
g++-14, `-O3`: 7.2 MB before, 5.6 MB after. `-DABR_STRIP=OFF` keeps the symbols for a debugger; a Debug or RelWithDebInfo build is not
stripped, nor is one with `-DABR_SANITIZE` (the reports of a sanitizer name the functions through the symbol table).

**The libraries and their versions.** `cmake/dependency_versions.cmake` is the one place that names them: zlib 1.4, LZ4 1.11.1 (built
with its multithreaded frame compressor, `LZ4F_preferences_t.nbWorkers`: the stream it makes does not depend on the number of workers),
Zstandard 1.5.7, xz 5.8.4 and bzip2 1.0.8, each fetched from its repository at that tag, so that a build can be repeated. LZO 2.10 (its
LZO1X family: the three compressors, the optimizer of compressed blocks and the decompressors) is in `third_party/lzo/`, because the
library has no repository, only tarballs. `-DABR_ZLIB_VERSION=1.3.2` (and the same for the others) builds with another version;
`-DABR_DEPS_LATEST=ON` asks each repository for its newest release tag when cmake configures and builds with that. `tools/check_deps.py`
says which of the libraries is behind its newest release (it is what `.github/workflows/deps.yml` runs once a week, and the same
workflow builds `abr` with `-DABR_DEPS_LATEST=ON` and runs the codec tests on it, so that a release that breaks something is known
before the pins are moved). With `-DABR_VENDOR_DEPS=OFF` the libraries of the system are used; an LZ4 older than 1.11 there compresses
a frame on one thread.

### Running the tests

```sh
cmake --build build -j          # also builds build/abr_unit_tests (-DABR_BUILD_TESTS=OFF to skip)
./tests/run_tests.sh build/abr
```

Pass the Windows build instead and the suite runs the real `abr.exe` under
`wine` (it makes small wrapper scripts, nothing else changes):
`./tests/run_tests.sh build-windows/abr.exe`. Any other emulator works through
`ABR_RUNNER`; an arm64 build runs under qemu-user, which exercises the ARMv8
code paths (the SHA1/SHA2 instructions) without a device:
`ABR_RUNNER="qemu-aarch64 -cpu max" ./tests/run_tests.sh build-arm64/abr`.

The suite needs `python3`, `dtc`, `mkimage` and `openssl` on the PATH (`dumpimage`, which comes with `mkimage`, is a judge of
the FIT checks and is not needed to run the rest). When
`gzip`, `lz4`, `zstd`, `xz`, `bzip2` and `lzop` are installed it also feeds
what `abr` compressed to those programs (a missing one skips only that
check). The
cross-check against the real AOSP `boot_signer` is skipped unless `javac`,
`java` and BouncyCastle are present (Debian/Ubuntu: `apt install
default-jdk-headless libbcprov-java`).
The checks of the picture and MBN images compare pixels with Pillow and read what `cryptography` made, where Python has them
(`pip install pillow cryptography`; without them those checks are skipped, with a note).
They are used only as independent reference implementations to compare
`abr` against -- none of them is needed to build or use `abr`.

`ABR_KEEP_WORK=1 ./tests/run_tests.sh build/abr` keeps the directory the suite worked in (every image it made,
every directory it unpacked) and says where it is, to look at a failure or to take the images as the seeds of the
fuzzer below.

`ABR_REAL_ROOT_TOOLS=<directory>` names a folder that holds the Magisk `Magisk-*.apk` packages and the `kpimg-android` files of KernelPatch releases
(anywhere below it): the root detection tests then build their images from the commands and the programs of the packages and around the real KernelPatch
images. They are only read, never run. Without it the same tests run with stand-ins and say so (`note: no real Magisk or KernelPatch was tried`).

#### Sanitizers and fuzzing

```sh
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++-14 \
      -DABR_SANITIZE=address,undefined
cmake --build build-asan
```

builds abr's own code with AddressSanitizer and UndefinedBehaviorSanitizer (GCC or Clang, a dynamic build: not
with MSVC, for Windows, or together with `ABR_STATIC_BINARY`; the vendored libraries are not instrumented). The suite
runs on it as it is. A test that expects an error would take a sanitizer's exit status for the error it wanted, so let
the sanitizers write their reports to files and look at the directory afterwards:

```sh
mkdir -p asan-logs
ASAN_OPTIONS=log_path=$PWD/asan-logs/asan:detect_leaks=1:strict_string_checks=1:detect_stack_use_after_return=1 \
UBSAN_OPTIONS=log_path=$PWD/asan-logs/ubsan:print_stacktrace=1:halt_on_error=1 \
    ./tests/run_tests.sh build-asan/abr          # (an empty asan-logs/ is a clean run)
```

`tests/tools/fuzz_images.py` damages images the ways images are damaged (a size field that is too big, a cut-off
file, a flipped bit, a block taken out or doubled, a piece of another image spliced in; the fields of a cpio header)
and runs `identify`, `info`, `unpack` and `pack` on every damaged copy. It does not ask what abr says: an image may be
refused or taken, but abr must not crash, hang, run out of memory, stop with an exception nobody meant to reach, print
a control character (a mutator puts escape sequences into the text an image holds), say nothing and then write another
image from what it unpacked, or give the sanitizers something to report:

```sh
ABR_KEEP_WORK=1 ./tests/run_tests.sh build-asan/abr      # (the images of the suite are the seeds; the last note names the directory)
tests/tools/fuzz_images.py --abr build-asan/abr --seeds <that directory> --iterations 20 --rng-seed 1 --jobs 2
```

A run is determined by `--rng-seed`, the seed and the iteration, so a finding is rebuilt by the same command; the
damaged file is kept with the command and abr's output, and `--repro FILE` runs the commands on a file again.

`tests/tools/fuzz_repack.py` does the same for `pack`, which reads something else: the directory `unpack` wrote, and
that can come from someone else (a downloaded directory, a script, an archive). It unpacks every seed once and damages
the directory the ways a hand edit or a hostile archive would: a value of `manifest.txt` (not a number, a number that does
not fit its field, a count of four billion, a flag that is neither `true` nor `false`, a key twice, a name that leaves the
directory), a component file (cut, grown, a directory, a fifo or a link to `/dev/zero` in its place), the ramdisk
directory and `ramdisk.meta`, the raw copies in `.abr_raw`, a stream of one of the eight codecs (whole, damaged, a bomb) in
the place of a component with the name of its compression kept, changed or made up, the key that signs, the `-o` argument. A directory may be
refused or taken, but `pack` must not crash, hang, run out of memory, stop with an exception of the standard library,
print a control character or a byte that is not UTF-8 (the filter that makes output safe is turned off for the run, to see
the messages that forget to escape), say nothing when it refuses, leave something behind, change the directory it reads or
write an image that depends on the number of threads or on the name of the output, that `unpack` cannot read again, or that does not come back byte for byte:

```sh
tests/tools/fuzz_repack.py --abr build-asan/abr --seeds <that directory> --iterations 10 --rng-seed 1 --jobs 2
```

(`--families`, `--mutators` and `--deep` narrow it down; a finding is kept as a tar file with its command, `--repro FILE.tar`
runs it again.)

Beyond those, the suite compares `abr` with the programs Android Image Kitchen runs for the formats `abr` opens by
itself -- `rkcrc`, `blobpack` / `blobunpack`, `mboot`, `loki_tool`, `pxa-mkbootimg` / `pxa-unpackbootimg`, `sony_dump`,
`elftool` -- and with Qualcomm's `dtbTool` for the QCDT tables (and `futility`, GNU `cpio`, and `mkimage` / `dumpimage` for the FIT images). They are not part of this repository (several have no licence file):
`.github/scripts/build_oracles.sh <directory>` fetches them at the commits the tests were written against, compiles
them and prints the variables that tell the suite where they are (`ABR_RKCRC`, `ABR_BLOBPACK`, `ABR_BLOBUNPACK`,
`ABR_MBOOT`, `ABR_LOKI_TOOL`, `PXA_MKBOOTIMG`, `PXA_UNPACKBOOTIMG`, `ABR_SONY_DUMP`, `ABR_ELFTOOL`, `ABR_DTBTOOL`, `ABR_DTC_TESTS`: the test sources of dtc 1.7.0). A judge that is not
there is a note in its section and the comparisons with it are skipped; `ABR_REQUIRE_ORACLES=futility,cpio,rkcrc,blobtools,mboot,loki,pxa,sony_dump,elftool,dtbtool,dtc,dtctests,dumpimage`
(any of those names) makes a missing one a failure instead, which is how the CI runs the suite.

### Cross-compiling

```sh
# Windows x86_64, C++26: clang + the distribution's mingw-w64 runtime
#   sudo apt-get install clang-20 lld-20 mingw-w64 g++-mingw-w64-x86-64-posix
cmake -S . -B build-windows -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/mingw-w64-clang.cmake \
  -DCMAKE_BUILD_TYPE=Release -DABR_STATIC_BINARY=ON
cmake --build build-windows -j
# (cmake/toolchains/mingw-w64.cmake is the plain mingw GCC variant; Ubuntu's is
#  GCC 13, so it builds as C++23)

# Linux aarch64 (glibc, static), to build and *run* the arm64 code under qemu-user
#   sudo apt-get install g++-14-aarch64-linux-gnu qemu-user
cmake -S . -B build-arm64 -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/aarch64-linux-gnu.cmake \
  -DCMAKE_BUILD_TYPE=Release -DABR_STATIC_BINARY=ON
cmake --build build-arm64 -j

# Android arm64-v8a (needs the Android NDK)
cmake -S . -B build-android -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/android-arm64.cmake \
  -DANDROID_NDK_HOME=/path/to/android-ndk \
  -DABR_STATIC_BINARY=ON
cmake --build build-android -j
```

See `.github/workflows/build.yml` for the exact CI recipe (including
where it gets the NDK from) and prebuilt binaries under this repo's
Actions tab / Releases. CI builds Linux with both g++-14 and clang-20, runs
the whole test suite on both, and runs the Windows `abr.exe` through the same
suite under wine. The `.exe` imports only `KERNEL32.dll`, `msvcrt.dll` and `SHELL32.dll` (for the wide command line).

**Note on "static" for Android:** bionic has no static libc, so an
Android executable is never fully static -- that's expected, not a
bug. `ANDROID_STL=c++_static` (set by the toolchain file) plus the
vendored static compression libraries mean the binary needs nothing
beyond what every Android system already provides.

### Cryptography: nothing external

`abr` links no crypto library. MD5, SHA-1/256/384/512 (the hash nodes of a FIT image use all of them, with CRC-32),
big-integer arithmetic,
RSA PKCS#1 v1.5 signing and verification, and the small DER/PEM/X.509
reader that key files need are all part of the binary (`src/bigint.cpp`,
`src/rsa.cpp`, `src/asn1.cpp`, `src/sha.cpp`), so signing with `keys/avb_key.pem` works the
same on Linux, Windows and Android and the binary stays a single file.
PKCS#1 v1.5 is deterministic, so for a given key and image the signature
is bit-for-bit what `openssl dgst -sign` or `avbtool` produce -- which
is exactly how it is tested (next section).

Hashing is where an unpack spends most of its time (every component is
hashed several times: boot id, replay check, AVB digest, signature check), so
SHA-1 and SHA-256 use the CPU's own instructions -- x86-64 SHA-NI, ARMv8
SHA1/SHA2 -- picked at run time, with a portable implementation that gives
identical digests everywhere else; the binary stays one file that runs on any
CPU of its architecture. On the development machine that is 240 -> 1400 MB/s
for SHA-256 and 175 -> 1560 MB/s for SHA-1 (portable code: 275 and 700 MB/s),
and unpacking a 67 MB `vendor_boot` went from 3.4 s to 1.4 s.
`ABR_SHA_IMPL=portable` forces the portable code; `abr_unit_tests sha-impl`
says which one runs. Both implementations are checked against Python's
`hashlib` on every awkward length and chunking by the test suite.

## How it is verified

Everything in the table above has a byte-identical round-trip test
against a real reference tool (AOSP's `mkbootimg.py`, `dtc`, or
`mkimage`); see `tests/run_tests.sh` and `PROGRESS.md` for exactly what
is covered and how. The quirks found on real device dumps are pinned by
synthetic fixtures built from the format specs (`tests/tools/fixtures.py`)
and re-checked by an independent verifier (`tests/tools/verify.py`).

The Marvell PXA header is judged by osm0sis's `pxa-mkbootimg` and
`pxa-unpackbootimg` (compiled from their sources, not vendored, used when
`PXA_MKBOOTIMG` / `PXA_UNPACKBOOTIMG` are set): 240 images made by the real tool
unpack and repack byte-for-byte, and 34 edited ones come out equal to what the
tool builds from the same pieces.

The Rockchip KRNL images are judged by `rkcrc` of rkflashtool (compiled from
its sources, not vendored, used when `ABR_RKCRC` is set): the CRCs it wrote for
four payloads are what a Python tool of the suite and `abr` compute, and every
image `abr` writes -- untouched, with an edited ramdisk, with an edited kernel,
with a ramdisk file added -- is what `rkcrc -k` writes from the same payload.

The amonet patch is judged by the commands Android Image Kitchen itself runs
for it (`dd`, `truncate` and `cat`, copied from its `unpackimg.sh` and
`repackimg.sh`): they make the patched images the tests start from and take
the patch off again, and what `abr` repacks after an edit is what they make of
the plain repack. (No real Amazon image has been tried: none was at hand.)

The ASUS blobs are judged by the real `blobpack` and `blobunpack` of BlobTools
(compiled from its sources, not vendored, used when `ABR_BLOBPACK` and
`ABR_BLOBUNPACK` are set) and by a Python tool of the suite: the signed blob
AIK makes (its 28 bytes, then `blobpack`'s output) is what `abr` writes, a blob
with an edited ramdisk, a new partition size or a signature behind it is read by
both, and `blobunpack` finds in it the partition that was put there. (No real
ASUS blob has been tried: none was at hand.)

The Intel OSIP images are judged by the real `mboot` of osm0sis (compiled from its
sources, not vendored, used when `ABR_MBOOT` is set) and by a Python tool of the
suite: images with a header or without one, unsigned or signed (signatures of 480,
728 and 1024 bytes), with a bootstub of 4096 or 8192 bytes, are packed to the same
bytes by both; `abr` unpacks them into the pieces `mboot -u` writes; an untouched
repack is identical; and an image with an edited ramdisk, with the signature taken
off or one put in, is a fixed point of `mboot` (`mboot -u`, then `mboot` on its
pieces: the same bytes). (No real Intel image has been tried: none was at hand.)

The LOKI images are judged by the real `loki_tool` (Dan Rosenberg's loki,
BSD-2-Clause; compiled from its sources, not vendored, used when `ABR_LOKI_TOOL`
is set) and by a Python tool of the suite (`tests/tools/loki_tool.py`, written
from loki's layout), against synthetic bootloader images: random bytes with the
bytes `loki_tool patch` looks for, at the addresses of six entries of its table
(the patch code 0, 4, 8 and 12 bytes into a block of 512 bytes or of a page).
Both patch the same plain images -- boot and recovery, with and without a device
tree, pages of 2048 and 4096 bytes, sizes that are whole pages, a long cmdline --
to the same bytes; `abr` unpacks them into the plain image's directory (what
`loki_tool unlok` writes); an untouched repack is identical; and what `abr`
repacks after an edit of the ramdisk, the kernel, the device tree or the header
fields is what `loki_tool patch` makes of the plain image the same directory
builds without the patch. (No real LOKI image has been tried: none was at hand.)

The ChromeOS kernel blobs are judged by a Python tool of the suite (`tests/tools/chromeos_tool.py`, written from
vboot_reference's `2struct.h` and `cmd_vbutil_kernel.c`, its RSA is Python's own integers) and, where `futility` is
installed (`ABR_FUTILITY`, or on the `PATH`; the CI installs `vboot-kernel-utils`), by the real `futility vbutil_kernel`.
Nine kinds of blob -- the preambles 2.0, 2.1 and 2.2; RSA keys of 1024, 2048, 3072 and 4096 bits, public exponents 65537
and 3, SHA-1, SHA-256 and SHA-512; kernels that need padding up to 4096 and kernels that do not -- are made by the tool,
verified by `futility`, unpacked and repacked to the same bytes; what `abr` repacks after an edit is the blob the tool makes
of the image the directory builds without the blob (with every field of the manifest changed, too), and, for what it has
options for, the blob `futility --pack` makes; `futility --repack` makes the blob `abr` signs under another keyblock; a plain
image given `has_chromeos=true` becomes the blob of AIK's command line, byte for byte; 21 kinds of layout that `futility`
does not write are refused with the reason; signatures that are bad stay as they were until an edit; a blob around a DHTB
header, a container of random bytes, and (with `ABR_REAL_IMAGES`) every real image wrapped by the tool round-trip. (No real
Chromebook kernel partition has been tried: none was at hand; the blobs hold Android boot images. The 8192-bit algorithms
are in the code and not in the tests.)

The Sony SIN containers are judged by a Python tool of the suite (`tests/tools/sin_tool.py`, written from the layout of
`sony_dump`; it shares no code with `abr`) and, where it is built from its source (`ABR_SONY_DUMP`; not vendored: the source has
no licence file), by the real `sony_dump`. The tool makes containers of versions 1, 2 and 3 -- the image behind the header, a
loader, data in front of the image, MMCF blocks with `ADDR` and `LZ4A` parts, gaps filled with 0xFF, parts put at the end, entries
longer than their fields, 60 parts, 18 MiB on several threads -- and `abr` and `sony_dump` write the same image from each; the
unpack of a container is the unpack of that image, a repack is that image and no container, an edit in the directory lands in the
plain image, and with `ABR_REAL_IMAGES` every real image wrapped as v3 and as v1 (`LZ4A`) comes back as it was. Damaged
containers are refused with the reason: the unit tests (`abr_unit_tests legacy`) feed 40,000 mutated ones and 40,000 mutated ELF
images to the readers, which have to take each or refuse it with the reason, and do nothing else. (No real `.sin` file has been
tried: none was at hand; the containers are made by the tool.)

The Sony ELF boot images are judged by a Python tool of the suite (`tests/tools/elf_tool.py`, written from the layout of `elftool`
and from the ELF format; it shares no code with `abr`), by an independent writer in the unit tests, and, where it is built from its
sources (`ABR_ELFTOOL`; not vendored), by the real `elftool`. Sixteen layouts -- `elftool`'s with three and with five segments, a
kernel alone, an empty ramdisk, segments without flags, ELF64, data from byte 8192, data right behind the program headers, padding
and a tail, an own `e_entry`/OS/ABI/`p_align`/`p_memsz`, the data in another order, a block in front that is not zeros, a `p_paddr`
of its own, program headers that are not behind the ELF header, an empty segment in a layout that is not `elftool`'s, and an ELF64
with all of that -- are unpacked; the segments are what the independent reader finds
in them; GNU cpio agrees with the ramdisk directory; an untouched repack is the image; and an edited kernel, an edited ramdisk
directory and another address in the manifest give the image the independent writer makes of the same layout. For the images in
`elftool`'s layout, `elftool pack` puts the parts of the image together into the same bytes and `elftool unpack` finds them again,
also for what `abr` repacked after an edit. (`elftool` cannot pack a single part nor an ELF64 file, and its `unpack` writes an
`rpm` segment into the file `ramdisk` -- a missing `break` in its source -- so the comparison leaves those out.) A layout that
cannot be used for a repack is said in a warning, with elftool's layout written instead. (No real `kernel.elf` of a device has
been tried: none was at hand.)

Compression is judged by the real tools. For every codec the suite builds a
boot image with `abr`, slices the ramdisk out of it with a separate script
(`tests/tools/verify.py`, not `abr`) and has the real `gzip`, `lz4`, `zstd`,
`xz`, `bzip2` or `lzop` decompress it, on data that mixes text with a
stretch that cannot be compressed and ends off any block boundary. The same
image is built with `-j1` and with several thread counts, and the bytes must be
identical. (This is how the LZO writer's two faults were found: its header was
not a valid lzop header, and it wrote blocks longer than the data they
contained, which the kernel's decompressor rejects as a corrupt file.)

The small firmware images of MediaTek and Qualcomm chips are judged by drivers in `tests/tools/` that build the images from the layouts
in the sources named above -- `mk_mtk.py`, `mk_gfh.py`, `mk_mbn.py`, `mk_splash.py` and `mk_fatboot.py` share no code with `abr` -- and
read what `abr` wrote with readers of their own. `livelib.py` is their harness: it runs `abr`, counts the checks, and damages an image
(cut short, bytes changed) to demand that `abr` refuses it with a message or takes it, and that what it takes comes back.

- `mtk_live.py`: containers (an md1img-like one with a gzip section, an older header, a 512-byte alignment, the fill up to the size of a
  partition, sections that grow and shrink), logos in `bgra8888` and `rgb565` and with a constant alpha (Pillow reads the PNG pictures
  that `unpack` wrote and makes the ones that `pack` is given), sections that hold device trees (one tree, a dtbo table, two trees one
  behind the other, zeros or bytes behind a tree, a tree with free space, a header that lies, a table whose entry is no tree; `dtc` and a
  reader of the dtbo format judge the sources and the edited image), preloaders (an independent reader of the GFH chain and of the SHA-256
  of the image, with the device headers of eMMC, SF and UFS, and the warning for a signature `abr` cannot make), and boot images whose
  kernel and ramdisk carry an MTK sub-header that is plain, odd, cut short or whole.
- `mbn_live.py`: flat images of every header version and ELF32 and ELF64 images with a hash segment (the hashes made by `hashlib`, the
  certificate chains by `cryptography`), padded, paged and gzip-compressed variants, and the files that are not MBN images (a split
  `.mdt`, an ELF that is no hash-segment image).
- `splash_live.py` and `rle_parity.py`: the four picture containers (images made with Pillow and an independent decoder, `mk_splash.py`),
  every picture unpacked, edited (another size, another coding) and packed again; the RLE24 writer against a transcription of `logo_gen.py`;
  names with control bytes in the tables of the images, which must not reach a terminal as they are.
- `qcdt_live.py` and `qcdt_check.py` (a judge of a QCDT table that shares no code with `abr`; the trees are made by `dtc`), and
  `dtb_live.py` (dtb partitions with gaps and with an AVB hash footer, which `avbtool verify_image` judges; and boot images that hold dtbs in the `dt`
  and the `second` -- one tree to four, at an alignment, with gaps and a trailer, edited, added to by hand, unreadable, refused where the manifest
  contradicts itself -- read back by a reader written in the driver, with `dtc` as the judge of every source; and the kernels of a uImage, a Sony ELF
  image and a Rockchip KRNL image with three trees glued behind a raw stream and behind a gzip stream, whose size fields and CRCs are read back by
  readers written in the driver, and the rows of the layout are checked at the offsets where the trees are).
- `aml_live.py`: `AML_` containers of both versions and page sizes from 512 to 4096, written by the driver from the description of the format and
  read back by a reader that does what the u-boot of an Amlogic board does (it shares no code with `abr`; the trees are made by `dtc`),
  unpacked, edited (a tree that grows past a page, an id changed, an entry added, another page size, another version), refused where they
  should be, as the `second` of a boot image, in the real image of a TWRP recovery for an S905X box, and damaged.
- `kinfo_live.py`: the `kernel_info/` folder. The driver builds a kernel that carries what the folder is made of -- a banner, the strings of a
  module's `vermagic` and of the `androidboot` parameters, IKCONFIG, kallsyms tables written from the description in `scripts/kallsyms.c` (12
  layouts), initramfs archives made by `cpio` (plain and gzip), a DER and a PEM certificate and a PEM key made by `openssl` (EC and RSA), device trees
  made by `dtc` (one of them compressed), an ELF file linked by `gcc` -- and puts it into a boot image (header versions 0 and 4, the kernel plain and
  gzip, glued device trees, a `zImage`, a `bzImage`), a uImage, a FIT with two kernels (`mkimage`), a Sony ELF, a Rockchip KRNL and an Intel OSIP image.
  What comes out is judged with the programs that are not `abr`: `cpio -t` lists the archive and the folder holds the archived files, `openssl x509`
  gives the serial, the dates, the key and the fingerprint that `.txt` says, `dtc` compiles each `.dts` to the blob that was in the kernel,
  `readelf` reads each ELF file; the config, the symbols and the offsets are what the driver wrote. It checks that `pack` gives the same image
  with `kernel_info/` there, gone, edited, replaced by a file or by a FIFO, that unpacking again replaces what `abr` wrote and only that, that
  `--no-kernel-info` is refused like any unknown key, that a foreign folder is left alone, that the second kernel is `kernel_info_2/`, that 1, 2 and 8 threads write the
  same folder, and that bytes changed inside every piece of the kernel and a kernel that is cut short never make an unpack fail. The archives have a
  section of their own: a tar (the old format, ustar, GNU, pax), a zip (stored, deflate, bzip2, LZMA, zip64), an `ar` library and a cpio archive, which `tar`,
  `zip`, `7z`, `ar` and `cpio` make of a folder that the driver made -- modes, owners and times of its own, a name of more than a hundred bytes, a UTF-8 name,
  an empty file and an empty directory, links -- go into one kernel as they are, in streams of `xz`, `gzip`, `bzip2`, `zstd`, `lz4` and `lzop`, in a stream in a
  stream, and a tar as `tar -J` compressed it. The name of each file has to be the one that its signature calls for (`NN_tar_<offset>_from_gzip_from_xz.tar`),
  `summary.txt` has to say what it holds with the counts that the file system gives, the folder has to have the names, the bytes and the link targets that went in,
  its `.meta` the modes, the owners and the times, and no file that is called `.bin` may be an archive to Python's `tarfile` and `zipfile` or to the magic of an `ar`
  or a cpio archive. With the real images (`ABR_REAL_IMAGES`) the kernels judge themselves: the address of `linux_proc_banner` in the symbol table minus the
  offset at which `abr` found the banner is where `"%s version %s ("` has to be, `__initramfs_start` is where the initramfs is, `payload.bin` is what `zlib`
  makes of the stream, the config is what `zlib` makes of the IKCONFIG stream, and `openssl`, `cpio`, `readelf`, `dtc`, `tar`, `7z` and `ar` judge what is
  in the folders (the folder of an archive never has a name that `tar -tf`, `7z l` or `ar t` does not list).
- `root_live.py`: root detection. The driver builds the images the way the three tools do and runs the real `abr` on them -- Magisk in six layouts (the
  current one with `init-ld`, the one of v27 with `magisk32.xz` and `magisk64.xz`, `init.magisk.rc`, `overlay/init.magisk.rc`, `.backup/.magisk` alone, and the
  files of the patch without any of the three, which is "traces only"); KernelSU as a module in the ramdisk (`readelf` is the second judge of the vermagic that
  `abr` tells), as a capsule behind a kernel (the SHA-256 is that of the module; a module that was changed is not confirmed), as `CONFIG_KSU=y` and as its strings;
  APatch with the preset in each layout, the version, the super key in each form it can be stored in (never shown anywhere), a preset that is not where `kptools`
  puts it, first bytes that are not a branch, and the bare text `KP1158` -- in a boot image of header version 0, an init_boot image, vendor_boot v3 and v4 (the root
  in the second ramdisk), with plain and gzip ramdisks and several cpio archives one after the other. It checks that nothing that is not there is told (a stock
  ramdisk, a recovery that carries `magiskboot`, a TWRP's `supersu/su`, the names of Magisk's files where Magisk does not put them), that `info` says what
  `unpack` says and writes nothing, that `pack` gives the image back whatever happens to `root_info.txt`, that unpacking again replaces the file `abr` wrote,
  removes it when nothing is found and leaves a foreign file alone, that 1 and 8 threads give the same file, and that bytes changed inside the ramdisk, the
  capsule and the preset, and cut images, never make an unpack fail. With `ABR_REAL_ROOT_TOOLS` the ramdisks are built from the commands of the
  `boot_patch.sh` of each real Magisk package with the programs in it (the ELF sizes `abr` tells are those of the files), and the kernels carry the real
  `kpimg-android` of each KernelPatch release; with `ABR_REAL_IMAGES` each real image is judged against the files of its own unpacked ramdisk and the bytes of its kernel.
- `png_oracle.py`: `abr`'s PNG reader and writer against Pillow and, where it is installed, ImageMagick -- every colour type and bit
  depth, interlaced files.
- The FAT and GPT files of `run_tests.sh`, and the fuzzers below, which take every one of these images as a seed.

A judge that never fails judges nothing, so `tests/tools/sabotage_check.sh <abr> <directory>` runs the seven drivers that run `abr` against the
real one and against two copies of it that change a single byte: one in the image that `pack` writes, one in the biggest file that `unpack`
writes (`tests/tools/abr_sabotage.py`). A driver has to pass the first and fail the other two; all seven do. The driver of `kernel_info/`
(`kinfo_live.py`) is judged by a third copy that changes one byte of one place at a time -- 90 places: the config, the listing of the symbols, the
bytes of each `initramfs*.cpio` and of the files in the folders of an initramfs, every certificate file and every field of the text beside it, every
kind of file in `binaries/` with its source, the archives of `binaries/` (a tar, a zip, an `ar` library and a cpio archive, plain and out of a stream or
two; a file, a long name and a UTF-8 name in their folders; the mode, the owner and the time in their `.meta`), `README.txt`, and each field of
`summary.txt`, the lines of the archives and what is said of a folder that does not have everything -- and has to fail on every one of them; it
does. (Its first runs found places that it did not look at: the bytes of the archives `initramfs.cpio`, the `flags` line, the byte order of the
table of symbols, the line about a tree in a gzip stream and the notes under an archive in `summary.txt`; it reads all of them now.) Pillow and `cryptography` are judges of the suite: where Python does
not have them those checks are skipped with a note, and `ABR_REQUIRE_ORACLES` makes that a failure (the CI does) -- as it does for `openssl`,
`readelf`, `mkimage` and `gcc`, which `kinfo_live.py` needs. The driver of root detection (`root_live.py`) is judged the same way, by a copy that changes one byte
of `root_info.txt` -- 28 places: the heading, the result, `confirmed` and `traces only`, the method and the evidence, the settings of Magisk one by one, the KMI,
the vermagic, the SHA-256 and the parameters of KernelSU, the version, the place of the preset, the compile time, the key line and the extra item of APatch, a
note, the line about another su -- and it has to fail on every one of them; it does.

What has **not** been done for these images:

- No MBN image of a Qualcomm phone was at hand, and none of the OPLUS, Xiaomi and Motorola picture images: the tests build them from the
  layouts of the sources. The small images of a MediaTek phone were at hand for one phone only (the thirty files above, none of them in the
  repository): the `md1img` of other chips, other `logo` tables and other headers may differ. A real image that the layouts do not
  describe is refused with the reason or kept as bytes, not guessed -- and may well exist.
- The real images that were tried are the thirty files of that phone (three of them preloaders) and five more MediaTek preloaders (from
  the loader collection of the public mtkclient project, which is not part of this repository); each unpacks and packs again to the same
  bytes. Two sample `SPLASH!!` images of Qualcomm's own
  (`mm_splash.img` and `lp_splash.img`: raw pixels, the same), one QCDT table (the boot image of a device with lk2nd), and the real device
  dumps mentioned above. The other 833 files of the mtkclient collection are the `MTK_BLOADER_INFO` record on its own, not a loader
  image: `abr` says so and does not unpack them.
- The SHA-256 trailer of a GFH preloader was checked on the images the tests build, not on a real one: the five real preloaders carry the
  signatures of `sig_type` 3 and 5, which `abr` keeps as they are (so do the three of the phone). `abr` cannot sign an MBN image or make any
  signature of a preloader but the SHA-256 one.
- The `SPLASH!!` image that holds several pictures is as the analysis of Magic-Splash-Wand describes it. The RLE24 writer equals a
  transcription of `logo_gen.py`, but for a picture one pixel wide, where it makes other bytes that decode to the same picture. The `DDPH`
  preamble of an OPLUS image is kept as it is, not checked. A Motorola image has to be given PNG files of the size of the pictures
  they replace.
- The sub-header of an MTK boot image follows the loader's `part_hdr_t`; no device image with a header that is not the plain one was at
  hand.
- The real `dtbTool` made the table of twelve folders of trees (the cases named above) and `abr`'s tables are the same bytes. What `dtbTool`
  has no option for (a table of version 1 for trees that need more) and what it does in its own way (trees in subfolders, trees that are
  for no board) is judged by `qcdt_check.py` and by a second computation in the driver, not by `dtbTool`.
  `blob_align` of a dtb file is the smallest alignment that explains its gaps, which may not be the one its maker used.
- A FAT image is told, not unpacked.

AVB signing is judged by implementations that share no code with `abr`:

- the BigInt arithmetic against Python's integers (tens of thousands of
  vectors chosen to hit the rare carry/borrow paths of Knuth's division
  and Montgomery multiplication);
- RSA signatures byte-for-byte against `openssl dgst -sign` (1024/2048/
  4096-bit keys x SHA-1/256/512 x PEM / PKCS#8 / `.pk8` / PKCS#1 DER),
  and signature verification against signatures `openssl` made;
- the AVB public-key blob (`n0inv`, modulus, R^2 mod n) against
  `avbtool extract_public_key`;
- images made by the real `avbtool` (`add_hash_footer`,
  `make_vbmeta_image`, vendored in `tests/reference/avb/`): unpack+repack
  reproduces them exactly, re-signing an unchanged vbmeta with the same key
  reproduces avbtool's bytes, and an image `abr` edited and re-signed
  passes `avbtool verify_image`.

The AVBv1 boot signature is judged the same way, by two implementations
that share no code with `abr`: `tests/tools/avb1.py` (DER assembled in
Python, RSA from `openssl`) and the **real `boot_signer`**, compiled from
AOSP's own Java sources (`tests/reference/boot_signer/`). The same key and
image must give the same bytes from all three; images signed by either
reference read as VALID and round-trip exactly; images `abr` re-signed
(AOSP key and a custom RSA-4096 key, header v0, v0+QCDT, v1, v2) pass
`boot_signer -verify`. Checked once on real device dumps too: three real
AVBv1 images report VALID, and re-signing the unsigned part of a vendor
`boot.img` with the AOSP key reproduced its stored signature exactly.

What has **not** been done: booting an `abr`-signed image on a device
that enforces verified boot.

Two smaller gaps:

- **dtbo.img** has no external-oracle test in this repo (couldn't get
  a working `mkdtboimg.py` mirror reachable during development); the
  implementation was checked field-for-field by reading AOSP's actual
  current source instead. Worth upgrading if a mirror turns up.
- Chained vbmeta partitions are read and kept, but `abr` does not walk a
  chain across several image files.

## Not implemented (yet)

- Hard links in a ramdisk's cpio archive (the ramdisk then stays one
  `ramdisk.cpio`); a directory tree is made for `newc`/`crc` archives only.
- Sony SIN is read, and never written (the container is Sony's); SIN v4 and v5 are not read. See `PROGRESS.md` for the plan.
- The firmware inside the small MediaTek images (tinysys, HiFi3, ccu, pi_img, the connectivity chips), the `xfile` sections and the
  `CATICTNR`/`CATD` containers of the modem's debug databases are kept as bytes: `abr` knows no format for them, and some of them are
  encrypted. `info` lists them with their sizes, and `unpack` writes them as files.
- File systems in the small partitions: a FAT image (the modem partition of a Qualcomm phone, `NON-HLOS.bin`, is one) and a GPT are
  recognised and explained, not opened -- `abr` has no FAT reader (7-Zip or mtools open such an image).
- Qualcomm's split images (the `.mdt` file and its `.bNN` pieces) are refused with the reason, and so is the NAND form of the SBL
  (told, not opened). `abr` cannot sign an MBN image or make a signature of a preloader other than the SHA-256 one: they are kept as
  they were, and `pack` says that an edited image no longer matches them.
- A picture image whose pictures do not lie the way `pack` would put them (OPLUS and Xiaomi images with gaps between the pictures,
  a Motorola image whose pictures are not at multiples of one alignment) is refused by `unpack` with the reason.
- Signatures of a FIT image (checking them, making them): the signature nodes are kept, and the repack says which an edit makes
  wrong.
- Filesystems (ext4, F2FS, EROFS, SquashFS) and sparse images: out of
  scope; see the sibling tools in the same suite.

## License

GPL-3.0-or-later, see `LICENSE`. A binary of `abr` contains code of zlib, LZ4, Zstandard, liblzma and bzip2 (and the
runtime of the toolchain): their notices are in `THIRD_PARTY_NOTICES.md`, which the CI publishes next to the binaries.
A few directories are vendored
third-party code, used only by parts of `abr` (`third_party/lzo`)
or only by the test suite (`tests/reference/mkbootimg`,
`tests/reference/avb`, `tests/reference/boot_signer`), each with its own
README explaining exactly what and why -- see those for details:

- `third_party/lzo/`: the LZO1X family of LZO 2.10 (compressors, optimizer, decompressors), GPL-2.0-or-later
  (compatible with, and combined here under, this project's own
  GPL-3.0-or-later).
- `src/legacy/loki.cpp`: 56 bytes of machine code (the patch of `loki_tool`,
  https://github.com/djrbliss/loki), Copyright (c) 2013 Dan Rosenberg,
  BSD-2-Clause; the full notice is kept in that file, and has to go with a
  binary distribution of `abr` (the notice of the licence, in the documentation
  or other material).
- `src/legacy/chromeos_devkeys.cpp`: the public developer keyblock and signing key of vboot_reference
  (`tests/devkeys`, https://chromium.googlesource.com/chromiumos/platform/vboot_reference), Copyright (c) 2010 The
  Chromium OS Authors, BSD-3-Clause; generated by `tools/gen_chromeos_devkeys.py`. The full notice is kept in that file
  and has to go with a binary distribution of `abr`. The private half has been public for years: the key protects
  nothing, it is there so that a blob can be signed the way Android Image Kitchen signs it.
- Nothing of `sony_dump` (munjeni's anyxperia_dumper, no licence file) and nothing of `elftool` (srl3gx's, as packaged by
  osm0sis; no licence text in its sources) is in `abr` or in this repository: the layouts were read from their sources, and the
  test suite runs the two programs, compiled from those sources by whoever runs it, only to put the same question to them.
- `tests/reference/mkbootimg/`: AOSP's `mkbootimg.py` and friends,
  Apache-2.0, not linked into the `abr` binary at all.
- `tests/reference/avb/`: AOSP's `avbtool.py`, MIT, used only as the
  oracle for the AVB tests.
- `tests/reference/boot_signer/`: AOSP's `boot_signer` (Java sources, with
  its public "verity" test key pair), Apache-2.0, used only as the oracle
  for the AVBv1 tests. `src/legacy/avb1_aosp_key.cpp` embeds the same
  public test key (Apache-2.0, generated by `tools/gen_aosp_verity_key.py`;
  it is the default signer of Android Image Kitchen and protects nothing).
