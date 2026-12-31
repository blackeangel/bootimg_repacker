# Progress log

Read this file first when resuming. Update it after every meaningful
step. Single source of truth for status -- not a changelog nobody reads.

## This project's place in the bigger picture

This repo (`blackeangel/bootimg_repacker`) is one tool in Павел's
wider suite of Android firmware C++ CLI tools (internally tracked on
the Claude side as the "UKA_tools" project): `f2fs_unpacker`,
`tar_repacker`, `md1img_repacker`, `utils`. Match that suite's
established conventions -- see "Conventions inherited from the sibling
tools" below.

## Status

| Piece | Status |
|---|---|
| boot (header v0-v4): boot.img, init_boot.img, boot-debug.img, boot-test-harness.img, recovery.img, recovery-two-step.img | **done + verified** |
| vendor_boot (header v3-v4): vendor_boot.img, vendor_boot-debug.img, vendor_kernel_boot.img | **done + verified** |
| dtbo.img (+ ACPIO variant) | **done + verified** |
| dtb (raw/concatenated FDT): trees at an alignment with zeros between them (`blob_align`, `blob<N>_pad`), `tail.bin`, the fill of the partition, an AVB hash footer; every tree as source text, `entry<N>.dts` | **done + verified** (the first form earlier; the gaps and the footer 12-14 Nov 2026: `avbtool verify_image` judges the footer; the trees as text 17-21 Nov: `dtc` judges them) |
| vbmeta (AVB): vbmeta.img, vbmeta_system.img, footer-on-other-partitions | **done + verified**, incl. RSA signing (images made by the real `avbtool` round-trip exactly; images `abr` re-signed pass `avbtool verify_image`) |
| uboot: U-Boot legacy uImage | **done + verified** |
| U-Boot FIT images (`mkimage -f`: `.itb`, `.fit`; the data in the tree, `-E`, `-E -B n`, `-E -p N`) | **done + verified** (1 Nov 2026) against the real `mkimage` and `dumpimage` (u-boot-tools 2025.10, run as oracles), `dtc` 1.7.0 and an independent Python reader (`tests/tools/fit_tool.py`, hashes with `hashlib`): `fit.its` plus a file for every image (a ramdisk also as a directory), an untouched FIT comes back byte for byte in all six layouts `mkimage` was run with (and signed with `-k`), a new kernel or an image put in is the file `mkimage` makes of the same text, the hash nodes of a changed image are made again (crc32, md5, sha1, sha256, sha384, sha512), signatures are kept and named when an edit makes them wrong; **no FIT image of a device has been tried**, and `abr` neither checks nor makes a signature, see "U-Boot FIT images" |
| flattened device tree as a tree (`abr::fdt`) and as source text (`abr::dts`) | **done + verified** (31 Oct 2026, commit `57e8331`; the bytes behind a value 1 Nov): 51 device trees of real images and the blobs of `dtc` (`-@`, `-p`, `-V 16`) come back byte for byte, the ones that do not (a version 16 blob, NOP tokens, a property behind a subnode, ...) are said not to be canonical; see "U-Boot FIT images"; **abr's own device tree compiler** (`abr::dts`: the whole source language of `dtc` 1.7, same bytes as `dtc`) and the use of it for every device tree of every image (`abr::dtfile`), the trees glued behind a boot image's kernel too, 17-21 Nov 2026: see "Device trees as text"; the `dt` and `second` fields of a boot image that hold a dtb, 3 Dec 2026: see "Plain device trees in the `dt` and the `second`"; the trees glued behind the kernel of a uImage, a Sony ELF image and a Rockchip KRNL image, 3 Dec 2026: see "Glued device trees behind the kernel of a uImage, a Sony ELF image and a Rockchip KRNL image" |
| ELF boot images (Sony/Xperia `kernel.elf`) | **done + verified** against the real `elftool` (compiled, not vendored) and an independent Python tool and C++ writer: kernel / ramdisk (a directory) / `ipl` / `rpm` / command line by `p_flags`, positional roles for unflagged segments, ELF32 and ELF64; an image in elftool's layout is built from the manifest alone, any other layout (padding, another start of the data, own `e_entry`/OS-ABI/`p_align`/`p_memsz`/`p_paddr`, data in another order, empty segments) is kept and written back; 16 layouts in the CLI suite, 60,000+ unit checks; no real `kernel.elf` has been tried, see "Sony ELF boot images" |
| Sony SIN containers v1-v3 (AIK: `sony_dump`) | **done + verified** against the real `sony_dump` (compiled from its source, not vendored: no licence file) and an independent Python tool: the container comes off and is never put back (AIK forgets it too), what is inside is unpacked as it is on its own; MMCF with `ADDR` / `LZ4A` parts (decoded on several threads when large), loader, data in front; damaged containers are refused with the reason; no real `.sin` has been tried, see "Sony SIN containers" |
| Rockchip KRNL images (`kernel.img`, SDK `boot.img`) | **done + verified** against the real `rkcrc -k` (compiled, not vendored) and an independent Python tool: the payload (kernel, or a compressed cpio ramdisk -> `ramdisk.cpio` + `ramdisk/`), Rockchip's own CRC (polynomial 0x04C10DB7), partition fill, wrong stored CRC kept |
| AMONET patch (Amazon Fire, MediaTek): microloader + boot header moved to 1024 | **done + verified** against AIK's own `dd`/`truncate`/`cat` commands (copied into the suite): `microloader.bin`, `has_amonet=true`, refuses what the patch would overwrite; layered under DHTB |
| ASUS blob (`"MSM-RADIO-UPDATE"`, with or without the `-SIGNED-BY-SIGNBLOB-` header): AIK's `blobunpack`/`blobpack` | **done + verified** against the real BlobTools `blobpack`/`blobunpack` (compiled, not vendored) and an independent Python tool: a blob that holds one image is a wrapper layer (`has_blob=true`; AIK's case), any other is `type=blob` with a file per partition; the signature is kept, `datalen` follows an edit; only blobpack's layout is read |
| Intel OSIP boot images (AIK's `mboot`): OSIP header (or none), signature of 0/480/728/1024 bytes, cmdline, image info, bootstub of 4096/8192 bytes, kernel, gzip ramdisk | **done + verified** against the real `mboot` (compiled, not vendored) and an independent Python tool: images with and without a header, unsigned and signed, are packed to the same bytes, `abr` unpacks them into the pieces `mboot -u` writes, an untouched repack is identical, and an edited image (ramdisk, signature taken away or put in) is a fixed point of `mboot`; the header's sector count, "unsigned" bit and checksum follow mboot's rules, but only when the size or the signature changed; the ramdisk is `ramdisk.cpio` + `ramdisk/` |
| LOKI patch of `loki_tool` (AIK: `loki_tool unlok` / `patch`) on boot and recovery images | **done + verified** against the real `loki_tool` (compiled, not vendored) and an independent Python tool, on synthetic bootloader images: a wrapper layer (`has_loki=true`) that needs no `aboot.img` -- the block of the bootloader's code behind the ramdisk is carried, so an untouched image comes back as it was and an edited one is what `loki_tool patch` makes of the plain repack; the patch code at offsets 0/4/8/12, a block of 512 bytes or of a page, boot and recovery, with and without a device tree, tails and partition fill; `loki patch` itself (the search in an `aboot.img`, loki's table of targets) is not done |
| ChromeOS (vboot) kernel blobs (AIK: `futility vbutil_kernel --get-vmlinuz` / `--pack`) | **done + verified** against the real `futility` (package `vboot-kernel-utils`, run as an oracle, not vendored) and an independent Python tool: the blob is a wrapper layer around the image in its kernel field (`has_chromeos=true`) or a container of its own (`type=chromeos`); preambles 2.0 / 2.1 / 2.2, RSA of 1024 to 4096 bits with the exponent 65537 or 3, SHA-1 / 256 / 512; an untouched blob comes back byte for byte whoever signed it, an edited one is signed again (with the public developer key of vboot_reference, which abr carries, or with `--chromeos-key` / `--chromeos-keyblock`) and is what `futility --pack` / `--repack` make; x86 blobs and layouts futility does not write are refused with the reason; no real Chromebook partition has been tried, see "ChromeOS kernel blobs" |
| Marvell PXA boot header (Samsung Galaxy J1 / Core Prime / Tab 4) | **done + verified** against the real `pxa-mkbootimg` / `pxa-unpackbootimg` (compiled, not vendored): 240 images byte-identical, 34 edits equal to the tool's output (commit `0652429`) |
| `abr identify`: AIK's `androidbootimg.magic` as code | **done + verified**: 101 samples; `abr` agrees with the built-in table and (when both are at hand) with `file(1)` + AIK's magic file on all of them but the deliberate deviations listed in `tests/tools/magic_samples.py` (the 64 KiB search window, a vendor_boot behind a boot header, an MTK header only at offset 0, and, since 9 Nov, the machine words of an ELF: AArch64 and Hexagon are named, and a machine without a name gets no bare ")"); unsupported-but-known formats are named in the refusal (commit `803b820`) |
| Nook / Nook-tablet signing header in front, LG Bump footer behind | **done** (synthetic fixtures; no real device dump of either yet): header kept as a constant prefix (`prefix_kind=`), footer kept as tail, neither triggers the stale-signature warning (commit `2a76f87`) |
| MTK sub-header, DHTB wrapper | **done + verified** against real mkmtkhdr/dhtbsign |
| Everything around the container: opaque prefix (BFBF/SSSS-style wrappers), verbatim tail, partition-size fill, boot `id` schemes (sha1 / sha1+dt / sha256 / raw), QCDT `dt_size`, reserved words, odd `header_size`, header-page data, trimmed dumps, vendor_boot v4 with an empty ramdisk table | **done + verified** -- 13 of 14 real device dumps round-trip byte-for-byte (the 14th is an ext4 filesystem, out of scope and rejected with a clear message); see "Round-tripping 14 real device images" at the end |
| AVB footer on boot / vendor_boot / dtbo: layout, digest check, digest refresh after an edit, `--avb-key` required for signed footers | **done + verified** against the real `avbtool` (`add_hash_footer` output round-trips byte-for-byte; edited + re-signed output passes `verify_image`) and the independent Python/openssl checks |
| AVBv1 `BootSignature` (pre-AVB `boot_signer`, DER blob after the image): detect, verify (`info`, unpack warning), re-create after an edit with the AOSP test key or `--avb1-key/--avb1-cert` (AIK `name.pk8`+`name.x509.pem` naming too), add to an unsigned image | **done + verified** against the real AOSP `boot_signer` (compiled from its Java sources) and an independent Python/openssl signer: same bytes from the same key and image; abr-re-signed images pass `boot_signer -verify`; real-device AVBv1 images read VALID |
| compression: gzip, zlib, lz4 frame, lz4-legacy (HC 12, as Android builds it), zstd, xz, lzma(alone), bzip2, lzo (lzop framing, levels 1-9); the level of every unpacked component recorded and used again; libraries at their newest releases (zlib 1.4, LZ4 1.11.1 with worker threads, zstd 1.5.7, xz 5.8.4, bzip2 1.0.8, LZO 2.10) | **done + verified, all algorithms**, each also read back by the real `gzip`/`lz4`/`zstd`/`xz`/`bzip2`/`lzop` (the lzo blocks are `lzop` 1.04's at levels 1, 3, 7, 8, 9); `tools/check_deps.py` and a weekly workflow say which pin is behind (5-14 Nov 2026) |
| multithreading (`-j N`): components of an image, LZ4 legacy blocks, zstd workers | **done + verified**: bytes identical for any thread count (suite, every codec), `abr::par` unit-tested, TSan/ASan-clean; see "Threads, and what the codecs taught us" |
| bundled MD5 and SHA-1/256/384/512 | **done**, self-test passes, catches its own transcription bug once already (see Verification below); MD5 and SHA-384 (the hash nodes of a FIT image) are checked against vectors from Python's `hashlib` |
| self-contained RSA: BigInt (Knuth D, Montgomery), DER/PEM/X.509, PKCS#1 v1.5 sign/verify, PKCS#8/PKCS#1 key parsing, AVB public-key blob -- **no OpenSSL anywhere in the build** | **done + verified** (Python integers, `openssl dgst -sign`, `avbtool extract_public_key`; see "Self-contained crypto" below) |
| the command line: `abr unpack` / `pack` / `info` / `help` / `version` (`-i`, `-o`; names made beside the input; everything found by the content; keys of signatures from the folder or the built-in test keys; version `1.YYYYMMDD.N`) | **done** (3-5 Nov 2026): see "The command line, the console and the tables of offsets" |
| console: one thread writes, the others work; a coloured progress bar that stays where it is while the lines of the command wait for its end; lines and tables that fit the width of the terminal; offsets and sizes of every part on the console and in `manifest.txt` (`layout_*`), for every format | **done + tested** (unit groups `console` and `layout`; the live driver `console_live.py`, 118 checks, with a pseudo terminal of 56 columns): the table is made from the bytes read again, so `unpack`, `pack` and `info` say the same numbers; the changes of 16-17 Nov are in "The console again" |
| MediaTek small images (`md1img`, `lk`, `tee`, `scp`, `sspm`, `logo`, ...): the 512-byte partition header, sections with their compression taken off, the pictures of the logo as PNG; the MTK sub-header of a kernel/ramdisk | **done** (7-14 Nov 2026), judged by independent writers and readers (Python, Pillow) on images built from the layouts of the sources; **no image of a MediaTek phone was at hand** |
| MediaTek preloader (the GFH chain; the SHA-256 trailer made again, other signatures kept) | **done** (8 Nov 2026): the 5 full real preloaders of the public mtkclient collection come back byte for byte (the other 833 files there are the `MTK_BLOADER_INFO` record alone: named and refused); the SHA-256 trailer seen on hand-built images only |
| Qualcomm MBN (flat v3/v5/v6/v7/SBL and ELF with a hash segment; hashes made again, signature and certificates kept) | **done** (9 Nov 2026) on images of an independent Python writer; **no MBN of a phone was at hand; `abr` cannot sign** |
| picture partitions: Qualcomm `SPLASH!!` (RLE24 or raw), OPLUS `SPLASH LOGO!`, Xiaomi `LOGO!!!!`, Motorola `MotoLogo` | **done** (10-12 Nov 2026): two real `SPLASH!!` samples come back byte for byte; the other three from the layouts of the sources |
| QCDT (dtbTool's table) as trees + entries, and made from a folder of trees | **done + verified** (3 and 12-16 Nov 2026) against the real `dtbTool` (built from the Code Aurora source, run as a judge: 12 tables, the same bytes) and the table of one real boot image |
| Amlogic's container of device trees (`AML_`: a `dtb` partition, or the `second` of the boot image of an Amlogic box) as trees + entries | **done + verified** (22 Nov 2026): the `second` of one real image (`TWRP Recovery Amlogic S9xx.img`: 2 trees) comes back byte for byte, judged by an independent Python writer and reader written after u-boot's `common/aml_dt.c`, `dtc`, and 22 + 12 deliberate breakages of the code; only containers that `abr` writes again byte for byte are taken apart; **no container is made from a folder of trees yet**, see "Amlogic's container of device trees" |
| what a kernel says about itself, in a folder that `pack` never reads (`kernel_info/`: the build configuration, the symbol table, the initramfs built into it, the certificates and keys, the files linked into it -- the vDSO, device trees, compressed streams --, the banner, the `vermagic`) | **done + verified** (25 Nov 2026): 8 symbol tables and 3 configurations of real kernels (6 of the tables confirmed by the kernel itself), one real certificate judged by `openssl`, the vDSO of 5 kernels judged by `readelf`; a finder of the symbol table written after `scripts/kallsyms.c` (a matrix of 176 layouts in the unit group, 12 in the live driver); judged by `cpio`, `openssl`, `dtc`, `readelf` and `zlib`; a changed byte in each of 57 places of the folder and 12 deliberate breakages of the code are all noticed; see "`kernel_info/`" |
| is the image rooted: Magisk, KernelSU, APatch (`unpack`: the line `root:` and `root_info.txt`; `info`: the line and what it rests on) | **done** (25 Nov - 3 Dec 2026): the three are looked for in every ramdisk and kernel by what their own tools test for (Magisk's three files, KernelSU's module / capsule / built-in symbols, KernelPatch's preset as `kptools` validates it); confirmed or traces only; the super key of APatch is never shown; **one real image with a root was at hand (5 Dec 2026): a `boot.img` with KernelSU built into its 4.19 kernel**, told as such with its three strings and packed again to the same bytes; **no real Magisk- or APatch-patched image was at hand** -- those positives are built from the real Magisk packages (their `boot_patch.sh` and programs) and the real `kpimg-android` files, none of which was run; the other ten real images are told as not rooted |
| `abr`'s own PNG reader and writer (no libpng) | **done + verified** against Pillow (and ImageMagick where present): every colour type and bit depth, interlaced |
| FAT volumes and GPT files named (not unpacked) | **done** (12 Nov 2026), recognition only |
| what reaches a terminal from the tables of an image (picture names, certificate subjects, ...) | **done** (15 Nov 2026): the cells of the layout table are escaped; unit and live regression tests; sanitizer fuzz after the fix: 30 837 runs, nothing |
| the judges are judged: every live driver fails against an `abr` that changes one byte of what `pack` or `unpack` wrote | **done** (16 Nov 2026): `tests/tools/sabotage_check.sh`; the driver of `kernel_info/` too (25 Nov 2026: a changed byte in each of 57 places of that folder) |
| CMake: FetchContent-vendored static zlib/lz4/zstd/xz/bzip2 | **done + build-verified natively on Linux**, both the dynamic and the `-DABR_STATIC_BINARY=ON` fully-static configurations |
| Test suite (`tests/run_tests.sh`) | **done + verified** (5 Dec 2026): the CI's run 47531556884 (commit `75cbe11`) is green on all six jobs -- 564 passed and 0 failed on x86-64 (g++-14 with every judge required, clang-20, ASan+UBSan with a fuzz run of 5782 runs and no finding), 563 for arm64 under qemu-user (1 skipped: the pseudo-terminal runs), 561 for Windows under wine (2 skipped: names with control characters, the pseudo-terminal runs); android-arm64 builds. The one full local run of the same sources (clang-20, `ABR_REAL_IMAGES` with 12 real files, no third-party root tools) says 553 passed and 0 failed -- see "Verification of this work (5 Dec 2026)" for what the two numbers differ by. CI runs the matrix (g++-14, clang-20, ASan+UBSan with a fuzz run, Windows under wine, arm64 under qemu-user, android-arm64) -- see Verification |
| CMake cross toolchains (mingw-w64, Android NDK) | **done + verified** (mingw reproduced locally; NDK only provable via CI, see below) |
| GitHub Actions static build matrix (linux-x86_64, windows-x86_64, android-arm64) | **done + verified**: run 35313499827, all 3 jobs green, all 3 static binaries produced as artifacts (abr-linux-x86_64, abr-windows-x86_64, abr-android-arm64) |

## Verification (this is the part to trust over any code comment)

`tests/run_tests.sh` builds real reference images and checks that
`abr unpack X && abr repack` reproduces each one **byte-for-byte**
(not just "same decompressed content" -- see how below), then runs it.
98/98 passing as of the last local run. What it actually checks:

- **boot v4**: built with AOSP's own `mkbootimg.py` (vendored in
  `tests/reference/mkbootimg/`, Apache-2.0, unmodified except a stub
  `gki/` module so it imports without that unrelated submodule),
  gzip kernel + lz4 ramdisk. Byte-identical round trip.
- **boot v2**: same, plus a dtb, board name, and `--id` (content-hash
  field) -- `abr` recomputes this hash on repack (see
  `BootImage::recompute_id`, called from `repack_boot` in
  `src/main.cpp`) and it matches mkbootimg.py's own SHA-1(payload‖size)
  scheme exactly.
- **vendor_boot v3** (single ramdisk) and **v4** (two fragments --
  zstd-compressed "platform" + lz4-compressed named "dlkm_frag" with a
  non-zero board_id word, plus dtb and bootconfig): both built with
  `mkbootimg.py`, both byte-identical.
- **dtb**: single blob and two concatenated blobs, both real device
  trees compiled with the system `dtc`.
- **uimage**: built with the real `mkimage` (u-boot-tools), plain and
  gzip-compressed.
- **dtbo**: self-built (no external oracle used here -- see note
  below) with one zlib-compressed (flags=0x02) entry; round-trips and
  the decompressed content matches the source dtb exactly.
- **vbmeta**: unsigned (algorithm=NONE) with a kernel_cmdline
  descriptor; RSA-2048-signed with a locally generated test key,
  where the embedded SHA-256 hash and signature are independently
  recomputed/reparsed in Python and the signature is verified with
  `openssl pkeyutl -verify` -- i.e. a completely independent
  implementation (OpenSSL's) confirms the RSA-PKCS1v1.5 signature
  `abr` produces is valid, not just that `abr` accepts its own output;
  and an AVB footer attached to a synthetic host partition, round-tripped
  whole.
- Along the way, `sha_selftest()`'s SHA-1 known-answer string turned out
  to be missing its last hex digit (a transcription typo when it was
  written, not a bug in the SHA-1 implementation -- the actual digest
  bytes matched the FIPS 180 example exactly before that conclusion was
  reached). Caught immediately because the binary refuses to run at all
  if the self-test fails. Fixed; see git log.

Why dtbo has no external-oracle test: `mkdtboimg.py` (AOSP
system/libufdt) couldn't be fetched from a GitHub mirror in the time
spent looking (googlesource.com isn't reachable from the sandbox's
egress allowlist, and no mirror with the file was found) -- but its
*source was read directly* via `web_fetch` on the googlesource gitiles
URL earlier in this session and matched this project's implementation
field-for-field (magic, struct layout, big-endian, the exact
`>8I` pack format, the wbits=47 auto-detect decompression trick). If
picking this up later and it'd be easy to get a working mirror or a
local AOSP checkout, wiring `mkdtboimg.py` into `run_tests.sh` the same
way as `mkbootimg.py` would upgrade this from "verified by reading the
source" to "verified against a real build," which is the stronger
standard the rest of the suite meets.

### Real-device quirk tests (added after the 14-image round trip)

`tests/tools/fixtures.py` builds one small synthetic image per quirk
that real devices exposed, **from the format specs, not from abr's
code** (AOSP `bootimg.h` / `vendor_boot.h`, avbtool's layout), so the
suite cross-checks abr instead of agreeing with it by construction.
`tests/tools/verify.py` then re-checks abr's *output* independently:
the boot `id` per hash scheme, every AVB HASH descriptor against the
host bytes, and the vbmeta RSA signature through `openssl`.
`tests/tools/roundtrip_dir.py <abr> <dir>` unpacks and repacks every
image in a directory and prints IDENTICAL / DIFF / UNPACK-FAIL per file
-- that is how the real device dumps were checked.

Covered: QCDT `dt_size`, `sha1_dt` / `sha256` / `raw` ids and their
recomputation after a ramdisk edit, reserved words + odd `header_size`,
a non-standard `recovery_dtbo_offset`, vendor data in the header page,
dumps with the last page's padding trimmed, vendor_boot v4 with an empty
ramdisk table at page 2048, SEAndroid tail + zero fill up to the
partition size (and that an edited image is padded back to it), a
BFBF/SSSS-style prefix + signature trailer, an AVB hash footer on a host
that is **not** 4096-aligned with a salted digest (digest refreshed after
an edit, partition size unchanged), a signed footer refusing to be
rebuilt without `--avb-key` and verifying with it, a stale digest being
reported but not silently "fixed", the unpack self-check (positive and
negative), `info`, and an ext4 image being rejected with an explanation.

### Self-contained crypto, judged by three implementations that share no code with abr

`abr` has no crypto library (see "Conventions"), so the arithmetic is
checked against independent implementations -- all of it in
`tests/run_tests.sh`, using `build/abr_unit_tests`:

- **BigInt vs Python integers**: `tests/tools/gen_bigint_vectors.py [seed]`
  emits add/sub/mul/divmod/modexp/shift/byte-round-trip vectors. Limbs are
  drawn from 0, 1, 0x7fffffff, 0x80000000, 0xffffffff so the rare
  "qhat one too large" and "add the divisor back" paths of Knuth's
  algorithm D and the carry chains of Montgomery multiplication really
  run; dividends are built as `q*d + r` with `r` at the edge of the divisor.
  190k+ vectors over several seeds, 0 mismatches (the suite runs the default
  seed, ~24k vectors).
- **RSA vs `openssl dgst -sign`**: 1024/2048/4096-bit keys x SHA-1/256/512
  x PEM PKCS#1 / PEM PKCS#8 / DER PKCS#8 (`.pk8`) / DER PKCS#1 = 36
  signatures compared byte-for-byte (PKCS#1 v1.5 is deterministic).
  Verification: accepts openssl's signature through a bare public key, a
  PEM certificate and a DER certificate; rejects a flipped byte and the
  wrong hash. A passphrase-protected key and an unreadable key file are
  refused with a message that says what to do / what was expected.
  8192-bit signing takes ~1.3 s.
- **AVB public-key blob vs `avbtool extract_public_key`**: identical for
  RSA-2048 and RSA-4096 (`key_num_bits`, `n0inv`, modulus, `R^2 mod n`).
- **Images from the real avbtool** (`tests/reference/avb/avbtool.py`):
  - `add_hash_footer` (SHA256_RSA2048, 4 MiB partition, salted, with a
    property): unpack+repack is byte-identical; `info` reports the footer;
    an edit without `--avb-key` is refused; with the key the result passes
    `avbtool verify_image` (signature, embedded key, hash descriptor); a key of
    the wrong size is refused; a different key replaces the embedded public
    key, `abr` says so, and the image then verifies only with the new key.
  - `make_vbmeta_image` (SHA256_RSA4096, rollback index, property, cmdline,
    `--include_descriptors_from_image`): unpack+repack is byte-identical;
    re-signing the unchanged vbmeta with the same key reproduces avbtool's
    bytes exactly; with edited `flags` it is refused without a key and, with
    the key, passes `verify_image` and shows the new flags in `info_image`.
  Signing also regenerates the vbmeta's embedded public key from the signing
  key (before this, the blob was passed through, so a re-signed image made
  with a different key could never have verified).

Not done: booting an `abr`-signed image on a device that enforces verified boot.

### AVBv1 boot signature, judged by two implementations that share no code with abr

The pre-AVB-2.0 signature of AOSP's `boot_signer` (what Android Image
Kitchen calls AVBv1; layout in `include/abr/legacy/avb1.hpp`). Oracles:

- **the real `boot_signer`**: `BootSignature.java` + `Utils.java` from AOSP
  `system/extras/verity` (LineageOS mirror, commit `51de782c`; vendored in
  `tests/reference/boot_signer/` with the public AOSP "verity" key pair),
  compiled by the suite with `javac` against BouncyCastle (skipped, with a
  message, when Java or `bcprov.jar` is missing);
- **`tests/tools/avb1.py`**: DER assembled in Python, RSA from `openssl dgst
  -sign`; also signs with ECDSA (`--ec`) to make images abr cannot judge.

What `tests/run_tests.sh` checks (all four layouts: header v0, v0 with a
Qualcomm dt blob where header word 10 is the dt size, v1 with a recovery
dtbo, v2 with a dtb -- the signed length differs per layout):

- the AOSP dev key embedded in abr is exactly the vendored `verity.pk8` +
  `verity.x509.pem` (the suite regenerates `src/legacy/avb1_aosp_key.cpp`
  with `tools/gen_aosp_verity_key.py` and compares);
- an image signed by the Python signer or by the real `boot_signer` is
  reported VALID by `info`, and unpack+repack is byte-identical; the two
  signers also give identical bytes;
- one flipped byte in the kernel: reported INVALID at unpack and in `info`,
  and the image still round-trips unchanged;
- after an edit: the image abr builds equals the one the independent signer
  builds from the same edited core, equals what the real `boot_signer`
  signs, passes `boot_signer -verify`, and no stale-signature warning is
  printed;
- a custom RSA-4096 key: `--avb1-key/--avb1-cert`, the AIK `name.pk8 +
  name.x509.pem` form and a single PEM holding key and certificate all give
  the same bytes, equal to the independent signer's and to `boot_signer`'s;
  a certificate that does not belong to the key, and a key without any
  certificate, are refused with an explanation;
- an original signed by another key (+ a vendor trailer after the signature,
  as on the BFBF devices): re-signed with the AOSP key **with a warning**,
  the trailer stays at its offset (the signature changed size), and the
  stale-trailer warning is shown;
- unsigned stays unsigned; `avb1_signature=true` or `--avb1-key` adds a
  signature; `--avb1-key` on a vendor_boot is ignored with a warning;
- ECDSA-signed original: "not checked", exact round trip, replaced by an RSA
  signature (with a warning) after an edit.

Facts established while building this (against the real tool, not assumed):

- The signed range starts at the `ANDROID!` magic, not at the file start
  (matters under a BFBF prefix), covers the page-aligned image, and the
  signed data is `image[0:length] || DER(attributes)`.
- `getSignableImageSize` rejects header v3/v4; v0-v2 only. Its size is the
  header page + page-aligned kernel/ramdisk/second [+ recovery dtbo, v1-v4
  field at 1632] [+ dtb, v2 field at 1648] [+ the Qualcomm dt blob when
  word 10 > 4], rounded up to a page.
- RSA keys are always signed as `sha256WithRSA` with no NULL parameters
  (`30 0b 06 09 2a864886f70d01010b`); the real tool also does ECDSA, which
  abr can neither verify nor create ("not checked", kept verbatim).
- Re-signing the unsigned part of a real vendor `boot.img` with the AOSP
  key reproduced the stored 2540-byte signature byte for byte; the other two
  real AVBv1 images (inside a BFBF wrapper) also read VALID.

### Design point this verification depends on: byte-identical passthrough

`abr` decompresses kernel/ramdisk/vendor-ramdisk-fragment components on
unpack (so there's an editable, plain file) and recompresses on
repack. Recompressing essentially never reproduces a compressor's
*exact original bytes* (different tool/version/level/header fields
even for byte-identical decompressed content) -- so naive
decompress-then-recompress would only give "content-equivalent," not
"byte-identical," round trips. Fixed by keeping the original
still-compressed bytes on the side (`.abr_raw/` under the unpack
directory) plus a SHA-256 of the decompressed content; repack replays
the original raw bytes verbatim when the extracted file's hash still
matches (nothing was touched), and only actually recompresses when it
doesn't (the file was edited). See `save_component`/`load_component`
in `src/main.cpp`. This is what makes the "byte-for-byte" claims above
true even though every compressed component gets decompressed for
editing.

### LZO specifically: why it needed a container format of its own

Raw LZO1X (what `lzo1x_1_compress`/`lzo1x_decompress_safe` produce/
consume) has **no magic bytes or header at all** -- unlike every other
codec here, there's nothing for `detect_codec()` to sniff, and nothing
telling a decoder where one compressed block ends. Checked what a real
LZO-compressed kernel/ramdisk/initramfs on an actual device would
therefore need to look like by reading the Linux kernel's own
`lib/decompress_unlzo.c` directly (not guessing): it expects the
**lzop file format**'s header and per-block framing (magic
`\x89LZO\x00\x0d\x0a\x1a\x0a`, then a fairly involved header, then
repeated `{dst_len BE32, src_len BE32, checksum BE32, block bytes}`
until a `dst_len == 0` terminator). That's what's implemented
(`lzo_compress`/`lzo_decompress` in `src/compression.cpp`), using
miniLZO (`third_party/minilzo/`, vendored directly rather than
FetchContent'd -- see its README for why; since 10 Nov it is LZO 2.10 in
`third_party/lzo/`, see below) for the actual LZO1X
compress/decompress calls. Since 4 Oct the encoder writes what
`lzop -c < file` writes (version 1.04 layout, LZO1X-1, 256 KiB blocks, an
Adler-32 of each block's uncompressed data, incompressible blocks stored as
they are); its first version wrote a minimal header laid out the way the
kernel's parser reads it, which the real `lzop` rejects, and wrote
incompressible blocks longer than their data, which the kernel rejects (see
"Threads, and what the codecs taught us"). The decoder tolerates the
newer/optional fields (filter info, mtime_high, a filename, one or two checksum
words per block) a real lzop file could have, matching the kernel
decompressor's own leniency.

**10 Nov: the whole LZO1X family, with levels.** The review of the compression libraries (zlib 1.4 and LZ4 1.11 had been
released; `lzo` was down to the one fast compressor of miniLZO) showed what that cost: a kernel's `Image.lzo` or an initramfs made
with `lzop -9` -- what the kernel's own build does -- came back from `abr` about 30% bigger, and a size-tight partition overflows.
`third_party/lzo/` is now the LZO1X family of LZO 2.10 (the compressors LZO1X-1, LZO1X-1(15) and LZO1X-999, the optimizer of
compressed blocks, the decompressors; copied unmodified from the nemequ/lzo mirror, commit 0083878 "Release 2.10"; LZO has no
repository of its own, only tarballs). Levels: 1 is `lzop -1` (LZO1X-1(15)), 2 to 6 are `lzop`'s default (LZO1X-1, written as
level 5 in the header, as lzop does), 7 to 9 are LZO1X-999 at that level; the default and the dense level are 9; the 256 KiB blocks
are compressed on parallel threads and joined in order; `detect_level` reads method and level from the lzop header. Checked
against the real `lzop 1.04` (LZO 2.10) on eight inputs -- text, an executable, pieces of two real images, noise, zeros, one
byte, nothing -- at -1, -3, -7, -8 and -9: the blocks are byte for byte the same, and the header but for the time and its own checksum;
`lzop -t` and `lzop -dc` accept what `abr` writes at every level, and `abr` reads what `lzop -1` to `-9` write, with or without a
file name in the header. The first comparison differed at -7 to -9 in blocks of the same size and other bytes: `lzop` runs
`lzo1x_optimize()` on the blocks of the dense compressor (python-lzo's `optimize()` confirms it: its output is lzop's block, the
unoptimized one is not); `src/lzo1x_o.c` came in for that, and the known-answer vectors of `tests/unit/level_test.cpp` (the files
that `lzop -1` and `-9` made of a text) pin it.

**The same day: zlib 1.4, LZ4 1.11.1.** `cmake/dependency_versions.cmake` holds every pin (zlib 1.4 of 4 Nov, LZ4 1.11.1 of 9 Nov,
zstd 1.5.7 and xz 5.8.4, which are the newest, bzip2 1.0.8, the last: CVE-2026-42250 is in `bzip2recover`, which is not built);
`-DABR_DEPS_LATEST=ON` builds with whatever each repository tags newest; `tools/check_deps.py` and `.github/workflows/deps.yml`
(weekly) say when a pin is behind -- its first run found LZ4 1.11.1 (9 Nov, six days after 1.11.0), which fixes a write out of
bounds in `LZ4_resetStreamHC()` at levels 10 and up, on a state that holds garbage, that 1.11.0 has. LZ4 1.11's frame compressor has workers
(`LZ4F_preferences_t.nbWorkers`; built with `LZ4_STATIC_MULTITHREAD`), used through `par::Lease`: the stream is the same for any
number of workers (checked: 1, 2 and 8 threads, levels 1, 3, 9 and 12, 60 MB; `lz4 1.9.4` reads the frames). What 1.11 costs: the
parser of HC levels 10 to 12 and the fast level 1 make other bytes than 1.9's did, so the level of an LZ4 legacy ramdisk made by an
older `lz4 -l -12` is no longer found (levels 3 to 9 came out the same on the real ramdisk that was tried; +0.006% in size at 12).
All 13 real images that `abr` reads still come back byte for byte, and ramdisks edited and packed by the new build (gzip,
lz4 legacy, zstd) are read back correctly by the build with the old libraries.

Verified in both directions independently of `abr`'s own code, using
`python-lzo` (real liblzo2, not miniLZO) -- see the `lzo` section of
`tests/run_tests.sh`:
- **abr encode -> real liblzo2 decode**: `abr`'s lzop-framed output is
  parsed by hand in Python and the LZO1X blocks are decompressed with
  `lzo.decompress()`; matches the original content exactly.
- **real liblzo2 encode -> abr decode**: an lzop stream is hand-built
  in Python around a block compressed with `lzo.compress()` (real
  liblzo2), spliced into a manually-constructed boot.img header (to
  bypass `abr`'s own recompress-on-repack convenience, which would
  otherwise mask this check by re-encoding the payload with `abr`'s
  own encoder before it ever reached the decoder) -- `abr unpack`
  reads it correctly.
(First attempt at this test had a methodology bug -- the boot.img was
built via `abr repack` with the hand-made lzop bytes as the *input*
file, which `abr` correctly treated as plaintext-to-be-compressed and
re-encoded, so the "cross-check" was accidentally only testing abr
against itself. Caught by the ramdisk size in `abr info` output being
implausibly small for the supposedly-already-compressed input; fixed
by constructing the test boot.img's bytes directly instead of going
through `abr repack` for that part.)

## C++26 and the build toolchains (3 Oct 2026)

Decision (the user, 2 Oct): the language is C++26, not C++20; multithreading
where it makes sense. Facts established on the machine, not assumed:

- **GCC 13.3 (Ubuntu 24.04's default) rejects both `-std=c++26` and
  `-std=c++2c`.** GCC 14.2 accepts `c++26`, `c++2c`, `gnu++26`, `gnu++2c`;
  Clang 18.1 and 20.1 accept `-std=c++26`. (An earlier note here said GCC 13
  took `-std=c++2c`; that was wrong.)
- **CMake 3.28 cannot map `CXX_STANDARD 26` to GCC's flag** ("CMake does not
  know the flags" even for GCC 14) but does for Clang. So `CMakeLists.txt`
  probes the flag itself (`ABR_CXX_STANDARD`, default 26: `-std=gnu++26`, then
  `-std=gnu++2c`; MSVC `/std:c++latest`) and fails with an instruction when the
  compiler has none. `-DABR_CXX_STANDARD=23` is the escape hatch.
- Nothing in abr needs a C++26-only language or library feature, and saying so
  is the honest position: the sources compile warning-free and pass 98/98 as
  C++26 with g++-14 and clang-20 and as C++23 with g++-13. What C++26 buys us
  today is the baseline itself (and the freedom to use C++23/26 library
  facilities when a change is easier with them: `std::byteswap`, ...). Not
  usable yet, on purpose: reflection and contracts (GCC 16 only), `#embed`
  (GCC 15 / Clang 19), `std::execution` (no libstdc++ has it; and the C++17
  parallel algorithms need TBB, which a static binary should not).
- Portable library subset, because the NDK's libc++ and mingw's libstdc++ are
  older than the host's: nothing newer than libstdc++ 13 / libc++ 18 (no
  `std::print`, `std::ranges::to`, `std::move_only_function`).

**Windows**: Ubuntu's mingw-w64 is GCC 13, so there is no C++26 there. New
`cmake/toolchains/mingw-w64-clang.cmake`: Clang (20 tested) targeting
`x86_64-w64-mingw32`, over the apt mingw-w64 headers/CRT and the *posix-model*
libstdc++ 13 (`-nostdinc++` plus explicit include dirs, `ld.lld`, winpthread
pulled in whole because a statically linked winpthread otherwise loses its
thread-exit hook). Result: a static PE that imports only `KERNEL32.dll` and
`msvcrt.dll`. `cmake/toolchains/mingw-w64.cmake` (plain GCC, now the `-posix`
compilers: the default win32 thread model has no `std::thread`) is kept and
builds C++23.

**The Windows build had never been executed before.** It was only compiled in
CI. `tests/run_tests.sh` now accepts an `.exe` and runs it under wine 9.0
(wrapper scripts; the checks are unchanged). First run: 13 of 98 failed, all
one cause -- text mode: the manifest was written with CRLF and every line of
output ended in CRLF, so exact-match checks failed. Fixed in the program, not
the tests: the manifest is read and written in binary mode (LF everywhere; the
reader already trimmed CR), and `set_binary_stdio()` puts stdout/stderr in
binary mode on Windows (the console still shows it correctly). Then 98/98 for
both Windows builds (clang C++26 and GCC-posix C++23). wine is not Windows:
what is still unproven is a real Windows machine, and non-ASCII paths (the ANSI
code page applies to `argv`; a UTF-8 application manifest or `wmain` would fix
that -- noted, not done).

**A test-suite bug found on the way**: `cmd | grep -q` under `set -o pipefail`
failed intermittently (grep exits at its first match, the still-writing
`abr` gets SIGPIPE, the pipeline reports failure). It showed up only on some
builds (timing). All such checks now go through `said <pattern> <command...>`.

**Android**: the NDK's Clang (18 in r27d) takes `-std=c++26`; CI now uses NDK
r29. Downloading the NDK is blocked from the development sandbox, so the
Android build is proven only by CI, as before.

## Hashing speed: SHA-NI / ARMv8 (4 Oct 2026)

Why: the profile of an unpack (callgrind, `twrps905x4.img`, before any change)
was 77% `Sha256::process_block`, 12% SHA-1, under 10% decompression. Threads
would have parallelised a minority of the time; the hashing itself was the
lever. (Note for later profiling: valgrind does not emulate the SHA
instructions and hides them from CPUID, so a callgrind profile always shows
the portable code.)

What `src/sha.cpp` does now:

- SHA-1 and SHA-256 compress whole blocks straight from the caller's buffer
  (no per-block copy into an internal buffer) through a function chosen once:
  x86-64 **SHA-NI** (`sha1rnds4`, `sha256rnds2`, message schedule with
  `msg1/msg2`), ARMv8 **SHA1/SHA2** (`vsha1cq` ..., `vsha256hq` ...), else a
  fully unrolled portable version (literal round numbers, 16-word schedule
  window, variables rotated by renaming). The instructions are used through
  per-function `target` attributes, not global `-m` flags, so the binary still
  runs on a CPU without them. Detection: CPUID (SSSE3, SSE4.1, SHA) on x86;
  `getauxval(AT_HWCAP)` on Linux/Android and `IsProcessorFeaturePresent` on
  Windows for arm64. SHA-512 is unchanged (no mainstream CPU has it).
- `ABR_SHA_IMPL=portable` forces the portable code; `abr_unit_tests sha-impl`
  prints what runs; `sha-bench [MiB]` prints MB/s for every implementation.

Measured (this machine, one core, 128 MiB buffer; same on g++-14 and
clang-20, and under wine for the Windows builds):

| | before | portable now | SHA-NI |
|---|---|---|---|
| SHA-256 | 240 MB/s | 275-300 | 1400 |
| SHA-1 | 175 MB/s | 700 | 1560 |
| SHA-512 | 360 MB/s | 360-400 | (unchanged) |

Unpack of real images, warm cache, whole command including the self-check
(previous commit built beside it for an honest A/B): `twrps905x4.img` (33 MB,
gzip kernel + ramdisk) 1.70 s -> 0.85 s; `vendor_boot_ofox.img` (67 MB)
3.36 s -> 1.45 s; `vendor_boot (2).img` (25 MB) 0.92 s -> 0.37 s. What is left
is mostly zlib inflate and memory traffic -- which is where threads can still
help (next section).

How it is verified: 3024 known-answer vectors per implementation, computed
with Python's `hashlib` (`tests/tools/gen_sha_vectors.py`: every length
0..129, the 55/56 and 63/64/65 boundaries, 191..257, 4095..4097, 64 KiB +-1,
1 MiB + 7; each fed in 7 different `update()` chunkings), run for the
hardware-selected implementation **and** for `ABR_SHA_IMPL=portable`, so both
are judged on every machine. Run and passing: x86 SHA-NI and portable (g++-14,
clang-20, g++-13/C++23, both Windows builds under wine); the **ARMv8
implementation under qemu-user** (`-cpu max`), hardware and portable, 3024/3024
each. The whole suite on the arm64 build under qemu-user: 100/100 (5 minutes
emulated). qemu's speeds say nothing about real ARM cores (TCG emulates the
SHA instructions slowly), only that the results are right.

`cmake/toolchains/aarch64-linux-gnu.cmake` (GCC cross compiler, static glibc)
exists for exactly this, and `tests/run_tests.sh` takes `ABR_RUNNER="qemu-aarch64
-cpu max"` to run any non-native build through an emulator; CI has an arm64 job
that does it on every push.

## Threads, and what the codecs taught us (4 Oct 2026)

Decision (the user, 2 Oct): multithreading where it makes sense. So: find out
where the time goes, parallelise only that, and make the output independent of
the thread count.

### Where threads help, and where they cannot

| work | parallel? | notes |
|---|---|---|
| the components of one image (kernel, ramdisk, each vendor fragment, dtb, ...): decode + hash + write on unpack, load + recompress on repack | yes, one job per component, biggest first | `save_components` / `load_components` in `src/main.cpp` |
| LZ4 legacy compression | yes, per 8 MiB block | the format is a run of independent blocks. At HC level 12 a block compresses at 3-20 MB/s depending on the data, so this is the one place where editing a ramdisk takes seconds |
| zstd compression | yes, the library's own workers | `ZSTD_c_nbWorkers`, counted in the same thread budget (`par::Lease`); needs libzstd built with `ZSTD_MULTITHREAD_SUPPORT`, now on |
| gzip / xz / lzma / bzip2 compression | no | one stream each. A block-parallel gzip (pigz style: raw deflate blocks, dictionary priming, sync flush, `crc32_combine`) is possible but writes different bytes than a plain zlib would; not done |
| decompression | no, inside one stream (components overlap) | LZ4 is GB/s anyway; gzip inflate is a serial chain |
| SHA of one buffer | no | a serial chain; the hashes of different components overlap because components are jobs |

**The rule: the result never depends on the number of threads.** Work is split
by the data (fixed 8 MiB LZ4 blocks, one job per component), never by the
thread count; results are joined in index order; zstd is always asked for at
least one worker (`nbWorkers = 0` writes a different, equally valid frame than
`>= 1`, and `-j1` must not be the odd one out); an exception from the lowest
failing index is the one rethrown, as a serial run would meet it first. The
suite repacks every codec with `-j1`, `-j4` (and `-j2`/`-j8` for the two that
use threads) and demands identical bytes. Mutation-checked: making `-j1` ask zstd
for 0 workers makes the suite fail.

### `abr::par` (`include/abr/parallel.hpp`, `src/parallel.cpp`)

One pool for the process: at most `max_threads() - 1` workers, started when
there is something for them to do. `for_each(n, fn)` puts its jobs on a shared
list and works on them itself; **a thread that has to wait for its own jobs
runs jobs of any region that still has an unstarted one** ("help while
waiting"). That is what makes nesting work (the ramdisk job of an image
compressing its own LZ4 blocks borrows every idle thread, never holds one just
by waiting, and can never wait for work nobody is running); the running jobs
never outnumber `max_threads()`. `Lease` is for code that starts threads of its
own (libzstd): it takes places out of the same budget and gives them back.
`-j N` / `--threads N` / `ABR_THREADS`; default = hardware threads, at most 16;
`-j1` runs everything on the main thread.

How it got there (so nobody repeats it): the first design was fork/join with
helper threads per region and a global budget of extra threads. On the real
case that motivated all this -- OrangeFox's `vendor_boot` with two ramdisk
fragments, one of them edited -- `-j2` was *exactly as slow as `-j1`*, three
times over, each time for a different reason: (1) the outer job held its slot
while it waited for the inner region, so the inner one found the budget empty;
(2) the main thread sat idle in the join while the worker ran the heavy job;
(3) an inner region that started with an empty budget never asked again once a
slot was free. Patching those got 10.0 s -> 6.1 s; replacing the budget by one
pool with help-while-waiting got 10.0 s -> 5.4 s with much less machinery and
no special cases. Checked by `abr_unit_tests par` (every index once; the error of
the lowest failing index; nested regions; the cap on running threads; leases;
300 rounds of tiny nested regions; a 120 s watchdog turns a deadlock into a
failure), run for limits 1, 2, 3, 8 and 2 again: 25 repeats without a failure,
pinned to a single core, and clean under ThreadSanitizer and ASan+UBSan.

### Measured (2-core sandbox, warm cache, best of 5, previous commit built beside it)

`unpack` of real device images (the whole command, including the self-check):

| image | previous commit | now `-j1` | now `-j2` |
|---|---|---|---|
| `twrps905x4.img` (33 MB) | 0.85 s | 0.86 s | 0.73 s |
| `vendor_boot_ofox.img` (67 MB) | 1.64 s | 1.60 s | 1.18 s |
| `vendor_boot (2).img` (25 MB) | 0.32 s | 0.31 s | 0.26 s |
| `boot (3).img` (15 MB) | 0.32 s | 0.31 s | 0.30 s |

`-j1` costs nothing against the commit before threads; `-j2` gives 14-28% on
the big images, which is what the serial parts (reading, one stream's inflate)
allow. Recompressing an edited ramdisk is where threads matter:

| edit | `-j1` | `-j2` |
|---|---|---|
| OrangeFox `vendor_boot`, 63 MB LZ4 ramdisk edited | 10.0 s | 5.4 s |
| 63 MB ramdisk -> lz4_legacy (HC 12), 37.4 MB out | 9.2 s | 4.9 s |
| same -> zstd (level 3) | 0.58 s | 0.44 s |
| same -> gzip / bzip2 / lz4 frame / lzo | 2.5 / 5.3 / 0.4 / 0.5 s | no change |

(`-j3` and `-j8` on two cores: the same bytes, no faster.) More cores should
help the LZ4/zstd rows further; this machine has two, so that is not measured.

### What measuring and the real tools turned up

- **LZ4 legacy was written at the fast setting**, not at what Android uses
  (`lz4 -l -12`, the densest HC level). An edited OrangeFox ramdisk came out
  larger than the 64 MiB `vendor_boot` partition allows; at HC 12 it fits
  (67108864 bytes exactly as before). The default is now HC 12, parallel per
  block; `<component>_level=N` in the manifest overrides it for any codec.
- **LZO had two faults, found by feeding its output to the real `lzop`**: the
  header was not a valid lzop header (version fields laid out the way the
  kernel's parser reads them, and the checksum started from 0 instead of 1),
  and incompressible blocks were written *longer* than the data they held
  (`src_len > dst_len`), which the kernel's `unlzo` rejects as a corrupt file --
  2 of 7 blocks in a test ramdisk with a random stretch. The encoder now writes
  what `lzop -c < file` writes (version 1.04 layout, LZO1X-1, 256 KiB blocks, an
  Adler-32 of each block's uncompressed data) and stores incompressible blocks
  as they are; the decoder counts the per-block checksum words from the flags
  instead of assuming one. `lzop -d` and `lzop -t` accept the output, including
  the empty and one-byte inputs.
- `std::call_once` does not link with clang + mingw-w64 (undefined
  `std::__once_callable`); a function-local static does the same job.
- A statically linked glibc older than 2.34 needs libpthread pulled in whole for
  `std::thread` (added to `CMakeLists.txt` when `libpthread.a` exists).
- Not done, on purpose: gzip at its default level (6) where AIK uses 9;
  zlib-ng for deflate/inflate speed (measured, see the Rust section); the gzip
  header's OS byte is zlib's per-platform value (3 on Unix, 10 on Windows), so a
  *recompressed* gzip stream differs between a Linux and a Windows build while an
  untouched image is unaffected -- worth fixing with `deflateSetHeader` if byte
  equality across platforms ever matters.

### Rust 1.99.0 instead of C++26? (asked 2 Oct; answered 5 Oct)

Two readings of the question, both answered with measurements, not opinion.
The sandbox has Rust **1.95.0** (rustup's static.rust-lang.org is not reachable
from here, so 1.99.0 could not be installed; four releases later the
compiler, std and LLVM backend are not different in ways that matter below).
Same inputs (128 MiB buffer; the 63 MB ramdisk of `twrps905x4.img` as gzip),
same idle machine, back to back, best of 5 (2 for the deflate rows): the
real `abr_core` with zlib 1.3.2, the same C++ program linked against
**zlib-ng 2.3.3 in zlib-compatible mode** (a C library, built from the git tag),
and a small Rust program (`sha2` 0.10.9; `flate2` 1.1.10 with the pure-Rust
`zlib-rs`):

| | C++ + zlib 1.3.2 | C++ + zlib-ng 2.3.3 | Rust 1.95 + zlib-rs |
|---|---|---|---|
| SHA-256 (SHA-NI in all three) | 1454 MB/s | 1459 | 1433 |
| gunzip, 63 MB out | 224 MB/s | 358 | 354 |
| gzip -6 | 27 MB/s | 67 | 62 |
| gzip -9 | 6.2 MB/s | 20.8 | 21.7 |
| cold `cargo build --release` of the 2-crate program | | | 19 s wall, 2 cores |

1. **Would a rewrite make abr run faster?** Not by being Rust. Hashing is the
   same CPU instructions in either language (first row). The one real
   difference, deflate/inflate (1.6x to 3.4x), is a difference of
   *libraries*: zlib-ng, a C library, is exactly as fast as zlib-rs, the Rust
   one (second and third columns). C++ gets it by swapping zlib for zlib-ng.
   Everything else is codec libraries that are C either way -- zstd, xz, lz4
   (HC), bzip2, minilzo; I know of no pure-Rust LZ4 HC or LZO that I would
   trust to write what Android's tools write, so a Rust abr would link the
   same C libraries through `-sys` crates.
   Whether to swap zlib for zlib-ng was weighed and **not done**: the gain is
   real but small where a person feels it (inflating a 25 MB gzip ramdisk is
   ~0.1 s of a ~0.85 s unpack; gzip recompression after an edit would drop from
   ~2.3 s to ~1 s for a 63 MB ramdisk at the default level), while the costs
   are not zero: recompressed gzip streams would differ from zlib's (harmless,
   but a change), zlib-ng picks its code at run time by CPU feature, so
   "same bytes on every machine" would have to be shown for its deflate paths
   (not assumed), and it must build for the mingw-clang, NDK and aarch64
   targets (the NDK one provable only in CI). Option for later, if gzip
   speed ever matters.
2. **Would it speed up writing/rewriting code?** I do not expect so. The
   language-neutral test suite (shell + Python + the real tools) is what makes
   any rewrite verifiable at all, and it already exists; it would not get
   shorter. Rust's compile-fix loop (borrow checker) costs iterations for
   every new parser; C++ with sanitizers costs them at test time instead.
   Build time is not an argument either way (19 s for two crates).
3. **What Rust would genuinely give**: memory safety for parsers fed with
   untrusted images (a boot image is attacker-controlled input to anyone who
   unpacks images they did not build), `rayon` instead of `abr::par`
   (well-tested nested fork/join; our 250 lines are tested too, but they are
   ours), and cargo for cross builds. What it would cost: re-deriving ~7.9k
   lines of C++ together with every real-device quirk found so far; losing
   code sharing with the sibling C++ tools (`f2fs_unpacker`, `tar_repacker`,
   `md1img_repacker`, `utils`), or living with two languages in one build; and
   delaying the remaining AIK-parity work (cpio tree, PXA, ...).
4. **A cheaper way to most of the safety**: ASan/UBSan/TSan builds of the
   suite in CI and libFuzzer targets for the parsers. All of it works in C++
   today.

Recommendation: stay on C++26; do not rewrite now. Revisit after the AIK-parity
feature freeze, and then only as a measured port with the existing suite as the
acceptance test (differential runs of the C++ and Rust binaries on every image).
If speed is the goal, the next lever is the deflate library (zlib-ng), not the
language.

## Conventions inherited from the sibling tools (apply here too)

- **License: GPL v3**, not MIT (corrected early this session -- see
  git log). Chosen across the suite to allow LZO inclusion.
- **Dependencies are vendored via CMake FetchContent, built as static
  libraries from source** -- done for zlib/lz4/zstd/xz/bzip2 in
  `cmake/vendor_deps.cmake`. Real (not guessed) option names and
  target names, confirmed by an actual local build:
  - zlib: `ZLIB_BUILD_TESTING`/`ZLIB_BUILD_SHARED`/`ZLIB_INSTALL` ->
    `OFF`; target `zlibstatic`. Needed an explicit
    `target_include_directories(zlibstatic PUBLIC ...SOURCE_DIR...
    ...BINARY_DIR...)` because its own CMakeLists uses directory-scoped
    `include_directories()` for the generated `zconf.h`, which doesn't
    reliably propagate to outside consumers.
  - lz4: CMakeLists lives at `build/cmake` (`SOURCE_SUBDIR`); target
    `lz4_static`; `LZ4_BUILD_CLI`/`LZ4_BUILD_LEGACY_LZ4C` -> `OFF`.
  - zstd: CMakeLists at `build/cmake`; target `libzstd_static`;
    `ZSTD_BUILD_SHARED`/`_PROGRAMS`/`_TESTS`/`_CONTRIB` -> `OFF`.
  - xz (liblzma): top-level CMakeLists (5.4+ ships one); target
    `liblzma`; plain `BUILD_SHARED_LIBS`/`BUILD_TESTING` -> `OFF` work
    since it's a modern, well-behaved CMake build.
  - bzip2: **no CMakeLists.txt upstream at all** (classic Makefile
    project) -- populated source-only via `FetchContent_Populate`
    (not `_MakeAvailable`) and compiled its 7 library `.c` files
    (blocksort/huffman/crctable/randtable/compress/decompress/bzlib)
    directly with our own `add_library(bz2_static STATIC ...)`. This
    sidesteps the whole old-CMakeLists problem for this one entirely.
  - `CMAKE_POLICY_VERSION_MINIMUM 3.5` is set defensively for CMake
    >= 4.0 (the sandbox's CMake is 3.28, which didn't need it, but CI
    or a future local setup might have 4.x).
  - `ABR_VENDOR_DEPS=OFF` is kept as an escape hatch to use system dev
    packages instead, for fast local iteration -- not the shipping
    default.
- **No crypto library at all.** Hashing (boot `id`, AVB digests) uses the
  bundled MD5 and SHA-1/256/384/512 (`src/sha.cpp`); AVB RSA signing/verification, the
  big-integer arithmetic under it and the DER/PEM/X.509 reading of key files
  are `src/bigint.cpp`, `src/rsa.cpp`, `src/asn1.cpp`. OpenSSL was used for
  the first AVB signing and removed once those were verified (it had made
  `--avb-key` unavailable in the Windows and Android builds, which cannot
  `find_package` it). OpenSSL, Python and `avbtool` remain in the *test
  suite* as independent oracles only.
- **Android: bionic cannot be statically linked, and that's correct,
  not a bug.** `file` reporting "dynamically linked" on the Android
  arm64 binary is expected. "Static" for that target means
  `ANDROID_STL=c++_static` plus our own vendored deps statically
  linked in, i.e. nothing beyond what bionic itself always provides.
  Don't chase a fully-static Android executable; it isn't a thing.
- Cross-compilation targets across the whole suite: Linux native,
  Windows (MinGW-w64 or MSVC), Android NDK arm64-v8a, all validated in
  CI.
- Push early, push often, commit every logical patch separately -- a
  *recovered* lesson from the sibling tools (a sandbox reset
  previously destroyed unpushed work there). Every commit in this
  repo's history so far is a self-contained, working step for exactly
  this reason.
- Reference/validation tools the user already relies on: Python
  `avbtool`, `img2sdat`/`sdat2img`, `adb`/`fastboot`. `mkbootimg.py` + `dtc` +
  `mkimage` + `openssl` were used first; real `avbtool.py` is now vendored
  in `tests/reference/avb/` (MIT; provenance in its README) and is the
  oracle for AVB footers, vbmeta images and public-key blobs.
- Repo naming across the suite: `f2fs_unpacker`, `tar_repacker`,
  `md1img_repacker`, `utils`. This repo was renamed mid-session from
  `android-boot-repack` to `bootimg_repacker` to match.

## Key format-level design decisions

- One parser per *container format*, not per file name: `BootImage`
  handles boot.img/init_boot.img/boot-debug.img/boot-test-harness.img/
  recovery.img/recovery-two-step.img identically (init_boot.img is a
  v4 image with kernel_size==0 -- confirmed `--kernel` is optional in
  mkbootimg.py's argparse setup).
- `vendor_kernel_boot.img` uses the *same* vendor_boot header v3/v4
  struct as `vendor_boot.img` (Pixel 7+ split one logical partition
  into two files of the same format) -- confirmed via
  cfig/Android_boot_image_editor's layout.md and AOSP partition docs.
- Endianness verified per format against primary sources, not assumed:
  boot/vendor_boot headers -> little-endian; AVB vbmeta
  header/footer/descriptors, dtbo dt_table_header/dt_table_entry, raw
  dtb (FDT) header, and U-Boot legacy uImage header -> all big-endian.
  Sources are in each file's header comment.
- zstd is this project's own contribution -- confirmed neither AOSP
  mkbootimg nor current Magisk (checked native/src/boot/
  {format,compress}.rs) support it.
- Boot header v4 remains the newest version in AOSP mkbootimg's `main`
  branch (hard-rejects `header_version > 4`); no evidence of a v5 tied
  to "Android 17" specifically. Interpreted the ask as "v4 needs to be
  solid" rather than "implement a format that doesn't exist yet."
- AVB descriptors are stored as opaque (tag, raw content) pairs so an
  unmodified descriptor round-trips byte-for-byte; `describe()` decodes
  well-known tag types (verified: property, hash, hashtree,
  kernel_cmdline, chain_partition) for `info` output only, read-only.
- "uboot" is interpreted as U-Boot's legacy `mkimage`/uImage container
  (magic 0x27051956). FIT (Flattened Image Tree), U-Boot's newer
  format, was not implemented at first; it is since 1 Nov 2026 (see
  "U-Boot FIT images").

## Repo / GitHub

- `blackeangel/bootimg_repacker` (private). The token pasted in chat
  to create/push to it was used only for that -- never committed,
  never written to Claude's memory. User should rotate it.
- No internet access to dl.google.com (Android NDK) or mingw prebuilt
  mirrors from inside the Claude sandbox -- Windows/Android builds are
  expected to happen in GitHub Actions (unrestricted runner network),
  driven/monitored from here via the GitHub API, not built locally.

## AIK format parity: where things stand (6 Oct 2026)

The user wants parity with what Android Image Kitchen (AIK, osm0sis) handles,
explicitly comparing the end goal to Magisk: **one static binary, no
shell-outs to other tools**. AIK's own scripts are the specification
(`unpackimg.sh` / `repackimg.sh` of AIK-Linux v3.8 were read in full), and
its `androidbootimg.magic` -- two files the user supplied -- is the list of
formats; it is **not vendored** (no licence stated), the real tools
(`mkmtkhdr`, `dhtbsign`, `pxa-mkbootimg`, `elftool`, `boot_signer`) are
compiled from source and used only as oracles, never as a dependency.

| AIK does | abr |
|---|---|
| AOSP boot / recovery, header v0-v4; vendor_boot / vendor_kernel_boot | done |
| AOSP-PXA (`pxa-unpackbootimg`) | done, oracle-verified |
| ELF (`unpackelf` / `elftool`) | done, oracle-verified; layouts other than elftool's are kept (see "Sony ELF boot images" below) |
| U-Boot legacy uImage (`dumpimage` / `mkimage`) | done; FIT images (flattened image tree) too, since 1 Nov 2026 (see "U-Boot FIT images" below) |
| MTK 512-byte header on kernel/ramdisk (`mkmtkhdr`) | done, oracle-verified |
| DHTB wrapper (`dhtbsign`) | done, oracle-verified |
| NOOK (1 MiB) / NOOKTAB (256 KiB) header (`master_boot.key`) | done, as a constant prefix; synthetic fixtures only |
| tail footers AVBv1 / AVBv2 / Bump / SEAndroid | AVBv1 and AVBv2 verified and re-created after an edit (`boot_signer` / `avbtool` oracles); Bump and SEAndroid kept verbatim and inert |
| ramdisk codecs gzip / lzop / xz / lzma / bzip2 / lz4 / lz4-legacy | done, all judged by the real tools; plus zstd |
| **ramdisk as a directory tree** (`cpio -i` / `find . | cpio -H newc`) | **done** for newc/crc, including several archives one after the other; owners/modes live in `ramdisk.meta`, links work on Windows; odc/binary/hard links stay a `ramdisk.cpio` (see "The ramdisk as a directory" below) |
| AIK's compression defaults (`xz -1 -Ccrc32`, `lz4 -9`) and `--level` | abr uses each codec's usual setting; `<component>_level=N` overrides |
| `--original` (repack with the stored ramdisk, skip `ramdisk/`), `--origsize` (pad back to the original size), `--forceelf` (repack an ELF as ELF), `--avbkey` | not needed as options: an untouched `ramdisk.cpio` is replayed as it was (compressed bytes included), the recorded partition-size fill (`pad_to`) is always written back, an ELF is always rebuilt as an ELF (AIK's default converts an image without an `rpm` segment to an AOSP image instead; abr cannot do that conversion), and `--avb-key` / `--avb1-key` are the signing keys |
| BLOB (`blobunpack` / `blobpack`, AndroidRoot/BlobTools) | **done**, judged by the real tools: unpack / repack / info; wrapper layer between DHTB and AMONET, or a directory of its own for several partitions; see "BLOB" below |
| ChromeOS kernel blob (`futility vbutil_kernel`) | **done**, judged by the real `futility` and a Python tool: unpack / repack / info as the outermost wrapper layer (ChromeOS -> DHTB -> blob -> LOKI -> AMONET) or as a container; the signatures are kept while what they cover is unchanged and made again after an edit (the developer key of vboot_reference, or `--chromeos-key`); x86 refused; see "ChromeOS kernel blobs" below |
| Sony SIN (`sony_dump`) | **done**, judged by the real `sony_dump`: v1, v2, v3; a wrapper layer that comes off and is not put back (as in AIK); see "Sony SIN containers" below |
| Intel OSIP (`mboot`) | **done**, judged by the real `mboot`: unpack / repack / info, header rules as mboot's, the ramdisk as a directory; see "OSIP" below |
| Rockchip KRNL (`dd skip=8`, `rkcrc -k`) | **done**, oracle-verified (`rkcrc`): unpack / repack / info; a payload that is a cpio gets the ramdisk directory (AIK treats it as a ramdisk the same way); see "Rockchip KRNL" below |
| AMONET (microloader in the first 1024 bytes, `dd`/`truncate`/`cat`) | **done**, judged by AIK's own commands: unpack / repack / info, wrapper layer under DHTB; see "AMONET" below |
| LOKI (`loki_tool unlok` / `patch`, needs the device's `aboot.img`) | **done**, judged by the real `loki_tool`: unpack / repack / info as a wrapper layer (DHTB -> blob -> LOKI -> AMONET); no `aboot.img` is needed to repack, the block that was in the image is put back; patching a plain image for a bootloader that has no LOKI image of its own (`loki patch`) is not done; see "LOKI" below |
| QCDT device-tree table tooling (`dtbTool`) | the blob is carried as `dt_file`; creating one from several dtbs is not done |

`abr identify` names every row above, so none of them is reported as
"unrecognized format" any more.

Do **not** implement any of these by adding a runtime dependency on, or by
shelling out to, the actual `elftool`/`mkmtkhdr`/`loki_tool`/etc. binaries --
the point is one self-contained static binary. Their source is a reference
for the format, not something to link against or invoke.

## The ramdisk as a directory (done)

`unpack` writes `ramdisk.cpio` (decompressed, byte for byte what the image held)
and, when the archive can be one, the directory `ramdisk/` (vendor_boot:
`ramdisk0/`, `ramdisk1/`, ...) with `ramdisk.meta`. Code: `include/abr/cpio.hpp`
+ `src/cpio.cpp` (reader and writer of newc `070701` and crc `070702`),
`include/abr/ramdisk_tree.hpp` + `src/ramdisk_tree.cpp` (extract, rebuild, the
metadata), the wiring in `src/main.cpp` (`save_ramdisk_trees`,
`load_component`). Tests: `tests/unit/cpio_test.cpp` (`abr_unit_tests cpio`:
1686 checks, 150 random ramdisks with random edits among them), the "ramdisk as
a directory" section of `tests/run_tests.sh` (about 85 checks) with
`tests/tools/cpio_gen.py` (a writer and reader of its own) and
`tests/tools/ramdisk_oracle.py` (GNU cpio 2.15 as the judge: its listing and its
extraction against the directory and the metadata). `ABR_REAL_IMAGES=<dir>
tests/run_tests.sh <abr>` runs the same checks on the user's own images.

**Which file counts.** Neither `ramdisk.cpio` nor the directory changed: the
image's own compressed bytes are replayed (that is the exact round trip). Only
the file changed: the file. Only the directory: the archive rebuilt from it.
Both: an error, unless `--ramdisk-from tree|cpio`. "Changed" is a hash:
`ramdisk_orig_hash` for the file, `ramdisk_tree_hash` (SHA-256 of the archive
rebuilt from the untouched directory) for the tree -- never file times.
`--no-tree` writes only the file, `--tree-only` only the directory.

**The directives of 7 Oct, one by one.**

1. *Several cpio archives one after the other (what Magisk's cpio unpacks).*
   Supported: the archives of the stream are split (the zero fill after one
   belongs to it; the next starts at a multiple of 4; at most 64; junk or an
   odc archive between or after them keeps the whole ramdisk a file) and each
   gets `ramdisk/`, `ramdisk.vol2/`, ... with `ramdisk.meta`,
   `ramdisk.vol2.meta`, ...; the manifest says `ramdisk_tree_volumes=N` (only
   when N > 1). Each archive keeps its own magic, digit case, name style and
   fill. A volume whose directory was deleted is left out of the image (a note
   says so); if all are gone `ramdisk.cpio` is used; a directory beyond the
   last one is ignored with a warning (a new archive comes from `ramdisk.cpio`,
   not from a new directory); a foreign non-empty `ramdisk.volN/` refuses the
   whole tree ("is not an empty directory") rather than leave an archive half
   in a directory; a later unpack removes the volumes of an earlier one that
   the new image does not have.
2. *Permissions of files put into the ramdisk, which Windows loses.* They live
   in `ramdisk.meta` and are never read from the file system for an entry the
   metadata knows. A new path gets `default uid= gid= mtime= dev=` and
   `newmode file=0644 exec=0755 dir=0755 link=0777` from the header of the
   metadata (editable), where "exec" means a `#!` script, an ELF program (not
   `.so`, `.ko`, `.so.N`) or the owner-execute bit (not compiled on Windows,
   where it does not exist). A path changing its kind is new. A line of its
   own in the metadata gives any path any mode and owner. `repack` names what
   it found new (12 at most, then "and N more") and what was deleted. The
   leftovers of file managers (`.DS_Store`, `Thumbs.db`, `desktop.ini`) are
   left out, with a note.
3. *Symbolic links without administrator rights.* POSIX: a real link.
   Windows: always the Cygwin/MSYS2 file -- `!<symlink>`, the mark FF FE, the
   target in UTF-16LE (surrogate pairs beyond the first plane), `00 00` -- plus
   the System attribute (`SetFileAttributesW`, `mark_system_file()` in
   `byte_io.cpp`); that is the scheme of the user's ext4 unpacker (`attrib +s`)
   and `tar_repacker`. Read back from a real link, a Cygwin file, the older
   UTF-8 form of it, or -- when the metadata says `l` -- a text file with the
   target (CR/LF stripped). A file whose metadata line says `f` stays a file
   even if it looks like a link file (a note says how to change that). A tree
   unpacked on Linux, carried to Windows (or through git without symlinks) and
   repacked there gives the same ramdisk: the tests turn every link into a
   Cygwin file and into a text file and demand the identical image.

**What GNU cpio taught.** Its header digits are upper case (`gen_init_cpio`
too); Android's `mkbootfs`, Magisk and libarchive write lower case. The first
rebuilt archive differed from GNU's at byte 9 until `hex upper|lower` was
recorded per archive (a mix inside one archive is refused). The GNU cpio 2.15
of the test machine writes the root as `.` and every other name plain, the
archives AIK makes have `./x`: `names plain|dotslash`, the root being an entry
of its own. The fill after the trailer is a multiple of 512 (its I/O block)
counted from the start of the whole stream, which is why `tail align N` is
relative to the ramdisk and not to the archive; the heuristic tries 512 or 256
(the likelier first), 1024, 4096, no fill, else `tail size N`. GNU cpio reads
only the first archive of a stream, so the oracle cuts the stream itself.

**Refused, kept as `ramdisk.cpio` with the reason in the log:** odc and binary
archives, hard links (two names with one device and inode and a link count
above 1), a name twice, `..` or an
absolute name, a file before its directory, a link target with a line break,
mixed magics or digit cases, an archive off its boundary, junk, a cut-short
archive; on Windows also names it cannot hold (`"`, `\`, a control character, a
trailing dot or space, `CON`, `NUL` ...), and on any system a file system that
tells two names of the archive apart less well than the archive does.

**Not done / later:** odc and binary archives (rare), hard links, a helper that
makes Cygwin link files on Windows for a person who adds a link by hand (a text
file with the target works when the metadata says `l`, but a brand-new link
needs the Cygwin file or a line of its own).

**Lessons from the test suite** (they cost time): `diff -r` follows links and
exits 2 on a dangling one -- use `--no-dereference`; `producer | grep -q` or
`| head` can SIGPIPE the producer under `pipefail` -- capture first; a Windows
build printed `\` in paths, so the CLI prints `/` everywhere in these messages.

## An edit that no longer fits its partition (done)

An image made with a denser compressor than abr's usual setting outgrows its
partition as soon as the edited component is compressed again. The real case:
OrangeFox's `vendor_boot` (64 MiB) has `ramdisk0` at `zstd -19` (22,564,936
bytes for 97,479,936; `zstd -3` writes 28,201,208 for the same content). With a
file added at abr's level 3 the image plus its AVB metadata is 67,117,760 bytes,
8,896 more than the partition holds.

`repack` now builds the image the usual way and, when it does not fit, builds it
once more with everything that is compressed again at `dense_level(codec)`
(`include/abr/compression.hpp`): gzip 9, zstd 19 (windowLog 23 = 8 MiB, what
`zstd -19` writes, read by any zstd decoder), xz 9, lz4 frame 12; `-1` where the
usual setting already is the densest (LZ4 legacy HC 12, bzip2 9) or the codec has
no setting (lzma-alone, lzo). The OrangeFox edit then comes out at 67,108,864
bytes -- the partition -- with a valid AVB footer (38 s on two cores, most of it
level 19).

How it is wired (`src/main.cpp`): `DoesNotFit` (a `FormatError`, `byte_io.hpp`)
is thrown by the AVB footer layout (`src/vbmeta.cpp`) and by
`assemble_envelope()` when the image outgrew the fill it was padded to;
`build_image()` catches it, and retries only when `g_denser_would_help` says that
something was compressed at a setting with a denser one (set in
`load_component()`; a `<component>_level=` in the manifest is never overridden).
Otherwise a second try would build the same image: the first try's error (or,
for a padded image, its warning) stands, exactly as before. Messages of the
first try are held back (`Deferral`) and dropped when a second try follows, so
each appears once. If even the dense build is too big the error says
"... -- not even with what was edited compressed as densely as the codecs allow".

Why the result does not depend on `-j`: zstd derives its job size from the level,
not from the worker count, and abr always asks for at least one worker (see
`zstd_compress`); the tests compare `-j1` with `-j4` on the retried images.

Measured: `zstd -19 -T2` on that ramdisk takes 24 s (1 s at level 3), so the
second try is paid for only when the first did not fit. xz preset 9 needs about
674 MiB to compress; if the system refuses, the error names the preset and the
memory and says to put a lower one in `<component>_level=`.

Tests (8 checks in the "too big for its partition" part of `tests/run_tests.sh`,
and OrangeFox itself through `ABR_REAL_IMAGES`): a boot v4 whose ramdisk (an
mkbootfs archive with 2 MB of text) was written at zstd 19, in a partition made
by the real `avbtool add_hash_footer` as small as it allows (its reserve is
69,632 bytes: partition = dense image + 73,728, which the level-3 image does not
fit) -- the file put into `ramdisk/` is in the result, the image is exactly the
partition, `avbtool verify_image` and abr's hash check accept it, the real `zstd`
reads the ramdisk, the note appears once, `-j1` = `-j4`; the same padded with
zeros instead of an AVB footer; the same for vendor_boot v4 fragment 0; 300 KB
of noise added: refused with the "not even" message and no image left behind
(AVB), or written with one warning (padded); the same with an LZ4 legacy ramdisk:
the old refusal / warning, with no word of a second try; an untouched repack
replays the original bytes and says nothing. As a negative control the retry
was switched off once: exactly the retry-dependent checks failed.

Found on the way: the RSA-verify check corrupted a signature byte with a fixed
value (0x55), which left the signature unchanged one run in 256 -- an XOR now;
and the GNU `cpio` oracle needs the package installed in the CI jobs (added to
the `apt-get` lists of the linux, windows/wine and arm64/qemu jobs).

## The last component of a trimmed dump, edited (fixed 14 Oct 2026)

Found while testing LOKI, in the general builder: a boot or vendor_boot image whose file lacks the padding
of its last page (whoever dumped it left the final page off: what `loki_tool unlok` writes, and the dumps
`missing_tail_padding` was made for) came out of a repack **too short** after its last component grew. The
manifest kept `missing_tail_padding=N`, the number of bytes the file lacked, and `build()` cut exactly N bytes
off the end of the rebuilt image; with a bigger last component (a 5000-byte device tree made 8000 bytes) the
padding is smaller than N and the cut went into the data: 952 bytes of the dt were lost, without a word. A
smaller last component, or a different padding after any edit, came back with padding the dump never had.

The cut is now measured from where the content ends (`trim_missing_padding()` in `byte_io.hpp`): `build()` knows
the end of the last component's data, the parser records how much of the final padding the dump holds
(`tail_padding_kept`, usually 0: the file ends where the data ends), and the rebuilt image keeps that much of
its own padding. A dump that ends in the middle of its padding keeps its bytes (untouched repack: identical);
a manifest from an older abr (no `tail_padding_kept`) is cut by `missing_tail_padding` but never into the data.
Both builders have it: `BootImage::build` (v0-v4, PXA) and `VendorBootImage::build`.

Tests: new fixtures (a trimmed boot v0 with a CAF device tree last, a trimmed vendor_boot v4, a boot v2 that
ends 300 bytes into its padding) round-trip exactly, and the last component of each of the three trimmed images
is made 3000 bytes bigger, 400 smaller and 1,000,000 bigger: the rebuilt image ends exactly where the component
ends, and an independent parser (`tests/tools/verify.py boot-part`; vendor_boot: abr's own unpack) reads the
component back whole. The first version of the fix (cut by N, but at most the padding) failed these tests -- it
left padding behind -- which is what made `tail_padding_kept` necessary.

## Rockchip KRNL (done, 11 Oct 2026)

AIK's `unpackimg.sh` takes a `KRNL` file for a ramdisk image (`dd skip=8`, the
payload being what it hands to the ramdisk codecs) and `repackimg.sh` writes it
back with `rkcrc -k`. abr does the same without either tool.

The format: `"KRNL"`, u32 le size of the payload, the payload, u32 le CRC. Code:
`include/abr/legacy/krnl.hpp` + `src/legacy/krnl.cpp` (`KrnlImage::parse/build`,
`rkcrc32`), the wiring in `src/main.cpp` (`Fmt::KRNL`, `unpack_krnl`,
`repack_krnl`, the `info` case), `tests/tools/krnl_tool.py` (an independent
writer/reader), the "Rockchip KRNL" part of `tests/run_tests.sh` (8 checks).

**The CRC is not CRC-32.** It is MSB-first, start value 0, no reflection, no final
XOR, over the payload only -- and the polynomial in rkflashtool's `rkcrc.h` is
**0x04C10DB7**, the usual 0x04C11DB7 with one digit wrong (a slip every Rockchip
tool inherited). No library CRC-32 variant gives it; the first attempt with the
usual polynomial disagreed with the real `rkcrc -k`, which is how it was found.
Values the real `rkcrc` wrote, now pinned in the suite: empty -> `00000000`,
`123456789` -> `889a9615`, 1000 x 0xFF -> `f45d7ebb`, `bytes(range(256)) * 4` ->
`be63b112`.

Behaviour: the payload goes through the same codec detection as any ramdisk; if
what comes out is a cpio archive (`07070...`, or empty) it is `ramdisk_*` +
`ramdisk.cpio` + the `ramdisk/` tree (several volumes, `.meta`, all of that), else
it is `kernel_*` + `kernel`. Repack goes through `load_component`, so the tree
rules, the raw replay of an untouched file, `<prefix>_level` and the fit-aware
retry all apply. A stored CRC that is not the payload's (a damaged dump) is said
at unpack, kept in the manifest (`krnl_crc`, with `krnl_payload_sha256` of the
payload it belonged to) and written back as long as the payload is the same
bytes, so the round trip stays exact; after an edit the CRC is made right. A dump
of a whole partition keeps its fill (`pad_to`, through the usual envelope). A file
whose header declares more than it holds is refused ("cut short").

Also changed for every format: `do_unpack` removes the output directory when
*this run* made it and the unpack then failed (a refused image no longer leaves an
empty directory behind); a directory that was already there is never removed.

Judged by: the real `rkcrc -k` (compiled from rkflashtool, BSD, not vendored;
`ABR_RKCRC=<path>`; the linux CI jobs compile it with `continue-on-error`, so a
failed clone only skips the comparison) -- every image abr writes (untouched,
edited tree, edited `ramdisk.cpio`, edited kernel) equals `rkcrc -k` of the same
payload -- and by the Python tool, which writes its CRC from the C source's table
construction, not from abr's. No real Rockchip dump has been tried (none supplied);
the format is simple and the CRC verified against the real tool, but a real
`boot.img` from a Rockchip SDK build would be the best next test.

Not done for Rockchip: `rkcrc -p` ("PARM" parameter files), RKFW/RKAF update
images, `rkunpack` of the loader -- stage 2/3 of the user's own spec.

## AMONET (done, 11 Oct 2026)

The patch of Amazon's MediaTek Fire tablets: a 1024-byte microloader at offset 0,
the boot image's first 1024 bytes at offset 1024 (so "ANDROID!" is at 1024), the
rest from 2048 on as it was. What the patch loses is the original [1024, 2048):
the zero padding of the first 2048-byte page behind a v0 header (608 bytes). AIK
takes it off with `dd`/`truncate`/`cat` (zeros back in the lost 1024 bytes) and
puts it on with three `dd`s; abr does the same. Before this, an AMONET image was
read as a boot image behind a 1024-byte "vendor wrapper", with every offset 1024
too far -- it never worked.

Code: `include/abr/legacy/amonet.hpp` + `src/legacy/amonet.cpp` (`has_amonet_patch`,
`strip_amonet`, `apply_amonet`; the detection is `identify`'s rule: "ANDROID!" at
1024 and the word "microloader" behind offset 96), and in `src/main.cpp` a
`Wrappers` layer (`peel_wrappers`) shared by `unpack`, `info` and `repack`: DHTB
comes off first, the patch under it; repack puts the patch on first, DHTB over it.
The manifest has `has_amonet=true` and `amonet_microloader_file=microloader.bin`
(1024 bytes); the same two lines on the unpack of an ordinary v0 image make an
AMONET image. `apply_amonet` refuses what the patch would destroy: anything but
zeros in [1024, 2048) of the repacked image (a v1/v2 header is longer than 1024
bytes; a first page that is not 2048) -- AIK silently corrupts there -- with the
way out in the message (`has_amonet=false`), and a microloader that is not 1024
bytes. A patched file shorter than 2048 bytes is refused ("cut short").

Judged by AIK's literal commands, copied from `unpackimg.sh`/`repackimg.sh` into the
suite (`amo_aik_patch`, `amo_aik_unpatch`): they make the patched fixtures, and the
image abr repacks after an edit equals AIK's patching of the same edit repacked
without the patch (7 checks: sanity of the fixtures + identify/info; unpack and
untouched repack, GNU cpio agreeing with the tree, the same manifest and files as the
unpatched image; edit, -j1 = -j4; the patch put on an ordinary image; refusals; a
partition dump with zero fill; under a DHTB wrapper). The negative control (a binary
without the code) fails all 7. No real Amazon image was tried -- none was supplied.

## BLOB (done, 12 Oct 2026)

ASUS's Tegra blobs (AIK: "ASUS Blob Signature", `blobunpack` / `blobpack` of
AndroidRoot/BlobTools). The layout, from BlobTools' sources (`shared/blob.h`,
`blobpack.cpp`, `blobunpack.cpp`): an optional 28-byte secure header
(`"-SIGNED-BY-SIGNBLOB-"`, `datalen`, `siglen`; all u32 le), then the blob proper:
a 60-byte header (`"MSM-RADIO-UPDATE"`, version 0x00010000, header size 60, table
offset 60, the number of partitions, seven zero words), a 16-byte entry per
partition (name[4], offset counted from the start of the blob proper, size,
version 1), the partitions' data one after the other, and -- in a signed blob --
the signature behind. AIK's way: `blobunpack` for a file that has a single
partition (`mv "$file."* "$file"`; the partition name, its first three characters,
is kept as `blobtype`), and on repack `-SIGNED-BY-SIGNBLOB-` + 8 NULs (`datalen`
and `siglen` 0) in front of `blobpack`'s output.

Code: `include/abr/legacy/blob.hpp` + `src/legacy/blob.cpp` (`BlobImage::looks_like`,
`parse`, `blob_size`, `build`), in `src/main.cpp` `Fmt::BLOB` (`unpack_blob`,
`repack_blob`, `pack_blob`, `save_blob_fields`/`load_blob_fields`, the `info` case)
and a third layer in `Wrappers`: DHTB comes off first, then the blob (when it has
exactly one partition and what is in it is an image `detect_format` knows), then
the amonet patch; repack puts them on in the opposite order. Any other blob --
several partitions, or one partition that is no image -- is a directory of its
own, `type=blob`, `part<i>[_NAME].bin` per partition. `src/identify.cpp` names a
blob without the signing header (`MSM-RADIO-UPDATE blob`; AIK's magic file knows
only the signed one: "BLOB signing"). `tests/tools/blob_tool.py` writes and reads
blobs independently (written from BlobTools' layout, shares nothing with abr).

Manifest: `has_blob=true` (wrapper) or `type=blob`; `blob_secure`,
`blob_secure_datalen`, `blob_secure_siglen`, `blob_version`, `blob_unknown` (only if
one of the seven words is not zero), `blob_parts`, `blob_part<i>_name` (a word of
[0-9A-Za-z_.-]) or `blob_part<i>_name_hex` (four raw bytes), `blob_part<i>_version`,
`blob_size`, `blob_data_sha256`, and `blob_tail_file=blob_tail.bin` (the signature).
Decisions worth knowing:
- Only the layout blobpack writes is read: header size 60, table at 60, the
  partitions contiguous right behind the table. Anything else (including a gap) is
  refused with the reason, because rebuilding it in blobpack's layout would lose
  the difference silently. A blob cut short, a count over 4096 and a SIGNBLOB
  header with no blob behind it are refused too; a failed unpack leaves no directory.
- The signature cannot be made again (ASUS's key). It is kept behind the data.
  `datalen` follows the blob when it equalled the original blob's length (AIK's
  blobs have 0 and keep it); when the contents changed and a signature (siglen
  or a non-zero tail) is kept, `repack` warns that it describes the original.
- Names are kept to four bytes (AIK keeps three); `0x`-style hex names make the
  odd ones round-trip.

Judged by the real BlobTools (compiled in the CI, `ABR_BLOBPACK`/`ABR_BLOBUNPACK`;
the tests skip those checks where they are not set) and by the Python tool: the
signed blob AIK makes (28 bytes + blobpack's output) is what the tool writes and
what abr repacks; an edit equals the tool's and blobpack's output for the plain
repack; blobunpack finds the partitions of what abr wrote; signed (siglen 256,
signature kept, datalen follows, the warning); bare; three partitions with a new
size of the first (offsets move); one non-image partition; odd names/versions;
under amonet and DHTB; refusals. 8 test groups; the suites: g++-14 268/268, clang-20
268/268, Windows under wine 267/267. Negative controls: with fake
oracles (`/bin/false`) the four groups that use them fail, a binary without the
code fails all. mawk (Debian/Ubuntu `awk`) drops `\00` in printf: AIK's own
header line is written with it, abr and the tests do not depend on that. No real
ASUS blob was tried -- none was supplied.

## OSIP (done, 13 Oct 2026)

Intel's boot image for Android devices (AIK: "OSIP", opened with osm0sis' `mboot`,
after Jocelyn Falempe's `mboot.py`; the file header of `mboot.c` is GPL-2.0). The
layout, read from `mboot.c`: an optional 512-byte OSIP header (`"$OS$" 00 00 01`,
a 32-byte header proper and one 24-byte OSII entry), a signature of 0, 480, 728 or
1024 bytes, a 1024-byte cmdline, 3072 bytes of image info (u32 kernel size, u32
ramdisk size, 8 bytes "parameter", then padding: zeros, but `BD 02 BD 02 BD 12 BD 12`
right behind the parameter in a signed image), a bootstub of 4096 (8192 on some
devices) bytes, the kernel, the ramdisk (gzip cpio), and `0xFF` padding up to a
multiple of 512. What mboot's pack keeps up to date in the header: the size in
sectors (offset 48: padded size / 512 - 1), the "unsigned" bit (offset 52: 0 boot
signed, 1 boot unsigned, 0x0C / 0x0D recovery; `|= 1` when there is no
signature) and the XOR checksum (byte 7, over the first 56 bytes, itself counted as
zero). What it guesses when it unpacks: the signature size (the first of the
positions 0, 480, 728, 1024 with four letters/digits where the cmdline starts) and
the bootstub size (8192 if one of the two bytes where a 4096 stub ends is a
letter/digit), and it refuses a kernel under 500000 bytes and a ramdisk under 10000
(the suite's fixtures are 600000 and about 80000).

Code: `include/abr/legacy/osip.hpp` + `src/legacy/osip.cpp` (`OsipImage::looks_like`,
`parse`, `build`, `body_size`; `osip_header_checksum`, `osip_header_checksum_ok`,
`osip_header_sectors`, `osip_header_attribute`, `osip_refresh_header`,
`osip_set_header_checksum`), the OSIP section of `src/main.cpp` (`Fmt::OSIP`,
`unpack_osip`, `repack_osip`, `osip_padding`, `osip_cmdline_block`,
`osip_cmdline_shown`, `osip_payload_sha256`, the `info` case; `detect_format` asks
`OsipImage::looks_like` after KRNL and before the vendor-wrapper search) and
`src/identify.cpp` (only a bootstub found where the layout does not put it is still
refused, `Kind::OSIP_HEADERLESS`). `tests/tools/osip_tool.py` is the independent
tool, written from `mboot.c` (`make` = its pack, `list` / `extract` = its unpack,
`check` = its header rules).

Manifest: `type=osip`; `osip_header_file` + `osip_header_checksum_ok`;
`osip_signature_file` + `osip_signature_size`; `cmdline`; `osip_cmdline_file` (only
when the block is more than the text and NULs, or the text has white space at its
ends or a line break, which `manifest.txt` cannot hold); `osip_parameter` (16 hex
digits); `osip_info_file` (the 3056 bytes behind the parameter, trailing zeros
trimmed, absent when all zero); `bootstub_file`; `kernel_file`; the ramdisk as in a
boot image (`ramdisk_file=ramdisk.cpio`, `ramdisk_compression`, `ramdisk_tree`,
`.abr_raw/ramdisk.cpio.raw`); `osip_body_size`; `osip_payload_sha256`;
`osip_sector_pad` (`0xNN` or `none`); and the envelope keys (partition fill).
Decisions worth knowing:
- mboot's header rules are applied only when the size of the image changed or the
  signature was put in or taken away (the checksum is also redone whenever the
  original's was valid). An image that was not touched comes back as it was, with a
  header whose checksum or sector count was wrong too (`info` says
  `checksum WRONG` / `N sectors (the image has M)`, `unpack` notes it).
- The mark of a signed image behind the parameter goes in with a signature and out
  with it, as mboot's pack does; the rest of the image info is carried as it is
  (mboot's pack would zero it).
- A signature cannot be made again (Intel's key). A kept one after an edit is
  said at `repack` ("describes the ORIGINAL contents": the SHA-256 over cmdline,
  parameter, info, bootstub, kernel and ramdisk is what is compared); a signature that
  was not there before is not called stale, but a note says when the header still
  reads "unsigned" (mboot keeps it as it is: the type comes with the `hdr` file, here
  `osip_header.bin`). To take a signature off: delete `osip_signature_file=` from the
  manifest.
- The layout: mboot's guess first; another layout replaces it only if it fits the
  file, has a non-zero kernel and a ramdisk that starts like one (a codec is
  detected, or `07070`). An earlier version took any layout that fitted: a
  truncated image was then "read" as another layout with kernel 0 and ramdisk 0 and
  unpacked without a word. Found with a cut image by hand, now refused ("cut short
  ...", with the sizes the image info declares) and a test. The cases where mboot's
  guess is wrong (a cmdline that starts with a space makes mboot take a signature of
  1024 bytes; a signature that starts with four letters makes it take none) are read
  right and tested.
- A cmdline with a leading/trailing space or a line break is kept exactly:
  `manifest.txt` trims values, so the 1024-byte block becomes `osip_cmdline.bin` and
  is used as long as the text in the manifest is what it was. (Found with the
  leading-space image above; the self-check at the end of `unpack` had said so.)
- Headerless signed images: mboot cannot take them apart (a first byte that is not a
  letter is "an OSIP header" to it), so only the independent tool judges them; abr
  finds the layout from the bootstub magic and the sizes.
- The sector padding (one byte, `0xFF` where mboot wrote it) belongs to the image;
  what is behind it is the partition's fill (the common envelope). An edit that
  outgrows the partition is built and warned about, as for every format.
- An uncompressed ramdisk, one that is no cpio, and an empty one round-trip (checked
  by hand; mboot itself refuses a ramdisk under 10000 bytes).

Judged by the real `mboot` (`ABR_MBOOT`; the CI compiles it from
https://github.com/osm0sis/mboot; the checks that need it are skipped where it is
not set) and by the Python tool. 9 test groups: seven kinds of image (unsigned,
signed 480 / 728 / 1024, bootstub 4096 and 8192, headerless) - the tool packs what
mboot packs, the header is what mboot makes it, identify and info, the pieces are
those `mboot -u` writes, an untouched repack is identical; the same seven edited
(files in `ramdisk/`): sectors, unsigned bit, checksum, a fixed point of mboot,
the stale signature; headerless signed images; the signature taken away / put in
(equal to what mboot packs of the same pieces); a partition with a `0xFF` / `0x00`
fill, and an edit that outgrows it; the cmdline (leading space, line break, edit,
1025 bytes refused); headers with a wrong checksum / sector count; mboot's wrong
guesses; refusals (cut short, a bare header, bootstub / signature / parameter /
info / header that do not fit). The suites: g++-14 277/277, clang-20 277/277,
Windows under wine 276/276 (268 / 268 / 267 before). Negative controls: with an
oracle that always fails (`/bin/false`) or that packs one byte wrong, the four
groups that use mboot fail (and only those); six mutations of the code (sector
count off by one, no unsigned bit, a checksum that counts its own byte, no mark of
a signed image, only mboot's guess, zero padding) each fail the groups they should.
No real Intel image was tried -- none was supplied.

## LOKI (done, 14 Oct 2026)

Dan Rosenberg's `loki` (BSD-2-Clause, https://github.com/djrbliss/loki). `loki_tool patch` turns a plain boot or
recovery image and the `aboot.img` of the phone into an image whose signature the bootloader's check does not
reject; AIK takes the patch off with `loki_tool unlok` and asks for the `aboot.img` again when it repacks. The
layout, read from `loki.h`, `loki_patch.c` and `loki_unlok.c`:

- the header page of the plain image (version 0 header; `loki_tool patch` drops a second stage) with
  `kernel_size` = padded kernel + ramdisk size, `ramdisk_size` = 0 (one page for the targets whose table entry says
  `lg`) and `ramdisk_addr` = `check_sigs & ~0xf` (the bootloader's signature check, rounded down to 16 bytes);
- the LOKI header at byte 0x400, inside the extra command line (148 bytes): `"LOKI"`, u32 type (0 boot, 1
  recovery), `char build[128]` (the target's build), u32 original kernel size, u32 original ramdisk size, u32
  ramdisk address (`kernel_addr` + padded kernel);
- the padded kernel and ramdisk, as they were;
- a block of 0x200 bytes (a page for `lg` targets) of the `aboot.img` from `check_sigs & ~0xf`, with 65 bytes
  written over it at offset `check_sigs & 0xf` (0, 4, 8 or 12 in the table): 56 bytes of Thumb code, u32 an address
  of the bootloader (the target's `hdr`), u32 the ORIGINAL `ramdisk_addr`, a NUL;
- the device tree, `dt_size` bytes, not padded (word 10 of a version 0 header above 8 is the CAF device-tree size).

What `loki_tool unlok` writes is [header page, padded kernel, padded ramdisk, device tree]; the size of the block it
skips it guesses from the address (`ramdisk_addr > 0x88f00000 || < 0xfa00000` = a page, else 0x200), which is wrong
for the table's `0x4010fe18` entry (a page-size block at an address the guess takes for 512 bytes).

Code: `include/abr/legacy/loki.hpp` + `src/legacy/loki.cpp` (`has_loki_header`, `strip_loki`, `apply_loki`, `LokiInfo`),
the LOKI part of `src/main.cpp` (`Wrappers::loki`, `loki_build_text`, `save_loki_fields`, `load_loki_fields`,
`apply_loki_wrapper`, the `info` line, `has_loki` in `build_image_once` / `do_unpack`). The wrapper comes off after
DHTB and the blob and before AMONET, and goes on in the opposite order. Its own tail (data, or fill up to the size
of the partition) is an `Envelope` like the other wrappers'. `tests/tools/loki_tool.py` is the independent tool,
written from the layout: `aboot` makes a synthetic bootloader image (random bytes, one of loki's patterns at the
address of a table entry, the base address at byte 12 -- all that `loki_tool patch` reads), `patch` = its writer,
`unlok` / `list` / `check` = its readers (six synthetic targets: the patch code 0, 4, 8 and 12 bytes into a block of
512 bytes or of a page).

Manifest: `has_loki=true`, `loki_recovery`, `loki_build` (text; `loki_build_hex` for a field that is no text, has a
space at its end or no NUL), `loki_patched_ramdisk_addr`, `loki_patched_ramdisk_size`, `loki_hdr_ramdisk_addr` (only
when it is not `kernel_addr` + padded kernel), `loki_block_file=loki_block.bin`, `loki_shellcode_offset`, the tail
as `loki_tail_file` or `loki_pad_byte` + `loki_pad_to`; the rest of the directory is the plain image's.
Decisions worth knowing:
- **No `aboot.img` on repack.** The block is a copy of the bootloader's code taken from the image; carrying it makes
  an untouched image byte-identical and an edited one what `loki_tool patch` makes of the same plain image with the
  same `aboot.img` (only the original ramdisk address inside the patch code follows the plain header; kernel_size, the
  padded header fields and the LOKI header follow it as well). Verified against the real tool.
- **`loki patch` itself is not in abr** (the pattern search in an `aboot.img` and loki's table of about forty
  targets). Only the 56 bytes of patch code are copied from loki (BSD-2-Clause, notice kept in `src/legacy/loki.cpp`
  and named in the README). Patching an image for a bootloader that no LOKI image was unpacked from would take that
  table; it can be added later as `--loki-aboot`, if wanted.
- The size of the block is read from the header (`ramdisk_size` 0 = 0x200, = page size = a page), not guessed from
  the address like `unlok` does. The suite compares abr with the real `unlok` for every target but the one where it
  guesses wrong (the independent tool and abr agree there).
- The patch code is searched in the first 16 bytes of the block, like `unlok`; any offset 0..15 is read (the tool
  writes only 0, 4, 8, 12).
- Refused, with the reason, leaving no directory: a second stage, a header of version 1+, an implausible page size,
  a kernel size that is not padded kernel + original ramdisk of the LOKI header, a ramdisk size that is neither 0
  nor a page, no patch code in the window, a cut-short image. On repack: a block that cannot hold the patch code
  at `loki_shellcode_offset`, a build of 128 characters or more, a missing field, a command line of 929+ characters
  (the LOKI header overwrites the end of the extra command line), data behind the device tree; each names
  `has_loki=false` as the way out.
- A plain image with non-zero page padding is flagged by the self-check as for every boot image (abr does not keep
  such padding); LOKI does not change that.
- Found while testing: the general builder lost data when the last component of a dump whose final page padding is
  missing grew (what `unlok` writes is such a dump: the device tree is not padded) -- see "The last component of a
  trimmed dump, edited".

Judged by the real `loki_tool` (`ABR_LOKI_TOOL`; the CI compiles it from https://github.com/djrbliss/loki; the checks
that need it are skipped where it is not set) and by the Python tool. 9 test groups: fourteen kinds of image (six
targets, boot and recovery, with and without a device tree, pages of 2048 and 4096, whole-page sizes, a cmdline that
reaches into the extra one) -- both tools make the same bytes, the independent reader finds the image is
`loki_tool`'s patch of the plain one, identify and info, the directory is the plain image's plus the patch, without
the patch it builds what `unlok` writes, an untouched repack is identical; the same fourteen edited (ramdisk files,
or kernel bytes where the ramdisk is no archive): the result is the patch of what the directory builds without it,
the real tool makes the same bytes, the block and the rest stay, a fixed point; header edits (load addresses,
cmdline, name, a bigger kernel); a device tree that grows, shrinks or is whole pages long; tails (data, `0xFF` and
`0x00` fill to 1 MiB, an edit that outgrows the partition); fields that are not loki's (another type, a build that is
no text, another load address, data in the header page, the code at the ends of its window); manifest edits (type,
build of 127 and 128 characters, offsets, a short block, a missing field, a command line that runs into the LOKI
header or ends just before it); the patch under a blob and DHTB; refusals. The suites: g++-14 295/295, clang-20
295/295, Windows under wine 294/294 (286 / 286 / 285 before). Negative controls: with an oracle that lies (copies the
plain image for `patch` and the LOKI image for `unlok`) the five groups that use the real tool fail (and only those);
eighteen mutations of the code (no original ramdisk address in the patch code, kernel_size without the ramdisk, the
load address off by one, a page block read as 512 bytes, a window of 8 bytes, the LOKI header left in the plain
image, a device tree that loses a byte, no check of the LOKI header area, a build with a space kept as text, an odd
load address not kept, the tail dropped, a second stage accepted, the kernel size not checked, the patched ramdisk
address, the type, the shellcode offset, a build without NUL as text, a page block of a fixed 2048) each fail the
groups they should -- all but one: leaving the LOKI header in the plain image changes nothing anyone reads (the
generic parser reads the command line only up to its NUL), so that mutant is equivalent. None of the 14 real images
supplied has a LOKI header: no real LOKI image has been tried.

## ChromeOS kernel blobs (done, 16-17 Oct 2026)

The kernel partition of a Chromebook holds a *vboot* blob; Android Image Kitchen opens it with `futility vbutil_kernel
--get-vmlinuz` and builds it again with `futility vbutil_kernel --pack image-new.img --keyblock kernel.keyblock
--signprivate kernel_data_key.vbprivk --version 1 --vmlinuz unsigned-new.img --bootloader empty --config empty --arch arm
--flags 0x1` (the public developer keys of vboot_reference). The format is vboot_reference's (`2struct.h`,
`cmd_vbutil_kernel.c`; BSD-3-Clause), read from its sources and from the output of the real `futility`:

- the **keyblock**: `"CHROMEOS"`, version 2.x, its size (u64 at byte 16), a signature and a checksum of its own, flags,
  the data key (a descriptor at byte 80: offset, size, algorithm, version; the key packed as u32 `arrsize`, u32 `n0inv`,
  the modulus and `rr`, little endian). abr keeps it as it is;
- the **preamble**: `preamble_size`, the signature descriptor of the preamble (byte 8), the header version (2.0, 2.1,
  2.2), the kernel version, the load address of the body, the address and the size of the bootloader, the signature
  descriptor of the body (byte 72), for 2.1 and 2.2 the vmlinuz header address and size, for 2.2 the flags: 96, 112 or
  116 bytes; behind it the body signature, the preamble signature and zeros up to `preamble_size`;
- the keyblock and the preamble together are the verification block, **64 KiB** unless `--pad` says otherwise;
- the **body**: the kernel (aligned to 4096), the config (4096 bytes: the command line, NUL-terminated), the params
  (4096 bytes: the boot parameters of x86, zeros on ARM) and the bootloader (its size is in the preamble, a multiple
  of 4096).

Both signatures are RSA PKCS#1 v1.5 with the *data key* of the keyblock: the body's over the whole body, the preamble's
over the preamble header and the body signature. The algorithm number is vboot's: `id / 3` is the key size (1024, 2048,
4096, 8192 bits), `id % 3` the hash (SHA-1, SHA-256, SHA-512); 12 to 14 are 2048 bits with the exponent 3, 15 to 17 are
3072 bits with the exponent 3.

Code: `include/abr/legacy/chromeos.hpp` + `src/legacy/chromeos.cpp` (`has_chromeos_header`, `strip_chromeos`,
`apply_chromeos`, `ChromeosInfo`, `ChromeosSigning`, `parse_vbprivk`, `keyblock_data_key`, `chromeos_algorithm`);
`src/legacy/chromeos_devkeys.cpp` (the developer keyblock and `kernel_data_key.vbprivk` of vboot_reference as arrays,
generated by `tools/gen_chromeos_devkeys.py`, BSD-3-Clause notice in the file; the suite checks them byte for byte against
the installed `vboot-kernel-utils`); the ChromeOS part of `src/main.cpp` (`Wrappers::chromeos`, `save_chromeos_fields`,
`load_chromeos_fields`, `apply_chromeos_wrapper`, `unpack_chromeos` / `repack_chromeos`, `chromeos_description`,
`--chromeos-key` / `--chromeos-keyblock`, `has_chromeos` in `build_image_once` / `do_unpack`). The wrapper is the
outermost one: it comes off first (before DHTB, BLOB, LOKI, AMONET) and goes on last. `tests/tools/chromeos_tool.py` is
the independent tool, written from the layout (its RSA is Python's own integers): `make`, `keyblock`, `vbprivk`,
`dump`, `verify`, `kernel`, `field`, `algorithms` and `corrupt` (twenty-seven ways to damage a blob).

What is the plain image and what stays: the **kernel field of the body** is the plain image (what `--get-vmlinuz`
writes, with the zeros up to the 4096 boundary), unpacked as every other image; a boot image (or whatever abr unpacks,
DHTB header and all) in it makes the blob a wrapper layer, `has_chromeos=true`, and the directory is the image's.
Anything else is a container of its own (`type=chromeos`, the kernel is `chromeos_kernel.bin`). The rest is the manifest's:
`chromeos_keyblock_file=chromeos_keyblock.bin`, `chromeos_preamble_version` (2.0 / 2.1 / 2.2),
`chromeos_kernel_version`, `chromeos_flags` (2.2), `chromeos_body_load_address`, `chromeos_bootloader_address` (only
when it is not the load address + kernel + config + params, which is what futility writes), `chromeos_bootloader_size`,
`chromeos_vmlinuz_header_address` (2.1 and 2.2, when not 0), `chromeos_vblock_size`, `chromeos_config_file`
(`chromeos_config.txt`: the command line), `chromeos_params_file`, `chromeos_bootloader_file` (the last two without the
zeros that fill their fields), `chromeos_body_signature_file`, `chromeos_preamble_signature_file`,
`chromeos_signed_sha256`, and what follows the blob as `chromeos_tail_file` or `chromeos_pad_byte` + `chromeos_pad_to`.

Decisions worth knowing:
- **The signatures are kept while nothing they cover has changed, and made again when something has.**
  `chromeos_signed_sha256` is the SHA-256 of what the signatures cover (the keyblock, the preamble header with the
  body signature, the body). At repack the keyblock, the header and the body are built from the manifest and the
  directory; if that hash is the same, the signatures of the original go back in. So a blob that went through an unpack
  and a repack comes back byte for byte whoever signed it (a foreign keyblock, bad signatures, an algorithm abr does not
  know), and an edited one never keeps a signature that no longer fits.
- **Whom the blob is signed by.** abr has one private key: the public developer data key of vboot_reference. When the
  keyblock of the blob holds that key (the keyblock is the developer one, or another that carries the same data key) the
  signatures are made with it. `--chromeos-key <.vbprivk>` signs with a key of one's own, which must be the data key of
  the keyblock (checked: the algorithm and the modulus; the error says how to give the keyblock made for the key).
  `--chromeos-keyblock <.keyblock>` puts another keyblock in (checked: starts with `"CHROMEOS"`, its size word is the
  file's size, its data key can be read); abr **never signs under a keyblock it has no key for** (error, naming
  `--chromeos-key`).
- **A keyblock that is somebody else's** and no key of it given: an edit signs the blob with the developer key under the
  developer keyblock of vboot_reference, with a warning -- this is what AIK does (it replaces the keyblock every
  time). A Chromebook in developer mode boots such a blob; one that checks the keyblock against its own keys does not.
  Untouched blobs keep their keyblock.
- The keyblock is opaque: its own signature (or checksum) is neither checked nor made. `futility vbutil_keyblock` makes
  one; `--chromeos-keyblock` takes it.
- A plain image whose manifest gets `has_chromeos=true` (no keyblock in the directory) becomes the blob AIK's line makes:
  the developer keyblock and key, preamble 2.2 with version 1 and flags 0x1, a config and a bootloader of **one space**
  each. (futility refuses a zero-byte file for either; what AIK's `empty` file holds could not be looked up -- the
  repository was not reachable from here -- so one space is the choice. The suite compares abr with `futility --pack` of the
  same one-space files, byte for byte.) `has_chromeos=false` leaves the blob out: the plain image comes out.
- **x86 is refused**: a preamble with a vmlinuz header (size not 0) holds a bzImage no Android tool opens (`info` says so,
  `unpack` leaves no directory). So is any blob that is not laid out the way futility writes it, with the reason:
  cut short at the keyblock, the preamble or the body, a keyblock of version 3 or a size below its header, a preamble
  of version 3.2 or 2.3, reserved words that are not zero (in the preamble or in a signature descriptor), signatures
  anywhere but where futility puts them, an empty signature, data of its own behind the signatures, a bootloader or kernel
  that is not a multiple of 4096, a body too small for its fields. Nothing is ever read wrongly.
- On repack: a kernel that is empty, a preamble version that abr does not make, flags without a 2.2 preamble or a vmlinuz
  header address without 2.1, a verification block too small for the keyblock and the signatures, a config over 4096
  bytes or params over 4096 are refused with the reason (and `has_chromeos=false` as the way out).
- A uniform-byte tail behind the blob (zeros up to the size of the partition) is a fill, made again at repack
  (`chromeos_pad_byte`, `chromeos_pad_to`; an edit that outgrows the partition is refused as for every image); any
  other tail is the file `chromeos_tail.bin`.
- The chain is ChromeOS -> DHTB -> BLOB -> LOKI -> AMONET (`peel_wrappers`, one layer inside the other, put back in the
  opposite order). The blob is a wrapper only when its kernel field is something abr unpacks; otherwise it is the container.

Judged by the Python tool and, where it is installed (`ABR_FUTILITY`, else `futility` on the `PATH`; the CI installs
`vboot-kernel-utils`, where the suite prints which of the two it used), by the real `futility`. 16 test groups: the
developer keyblock and key abr embeds are the ones the package ships; nine kinds of blob (preambles 2.0 / 2.1 / 2.2,
RSA 1024 to 4096, exponent 65537 and 3, SHA-1 / 256 / 512, a kernel that needs padding and one that does not) made by the
tool -- `futility --verify` accepts them, `abr info` says what they are, unpacked and repacked untouched they are
identical; the same edited (ramdisk files) -- the blob is the tool's of what the directory builds without the blob, the
signatures are good, futility verifies it; every field of the manifest changed, one at a time and together; a partition
dump (the blob, zeros up to the size of the partition); `has_chromeos=false` and `=true` (the blob AIK's `futility --pack`
line makes, and the same under another keyblock); the version of the preamble and the vmlinuz header address; what the
manifest cannot say; a blob under somebody else's keyblock (kept, then signed under the developer keyblock with a warning,
or with the key given); keys that are not the keyblock's, keyblocks without a key, files that are no keys, no keyblocks;
twenty-one layouts that futility does not write, refused; signatures that are bad (kept by an untouched repack, good after
an edit); `futility --pack` and `futility --repack` make the same blobs as abr (the command line, a bootloader, the
version, the flags, the load address and the verification block; the developer and foreign keys; edited images);
a blob around a DHTB header; a blob of a kernel abr does not unpack (a container). With `ABR_REAL_IMAGES` every
real image supplied is wrapped in a blob by the tool and round-trips (13 of 14 unpack; the other is ext4).
The suites: g++-14 311/311, clang-20 311/311, Windows under wine 310/310 (295 / 295 / 294 before).
Negative controls: twenty-six mutations of the code (the hash taken by the wrong index; the modulus of the data key not reversed; signatures never kept; signatures always kept; the default bootloader address without the params; the kernel aligned to 2048; the flags not written; a verification block of the preamble's size only; an x86 blob accepted; data behind the signatures accepted; the reserved words of a signature descriptor ignored; a swap to the developer keyblock that keeps the foreign one; the fields not trimmed; the tail boundary off by one; the preamble signature over the header only; the body signature over the kernel only; the data size of the preamble signature not checked; the bootloader alignment not checked; the keyblock left out of the hash that decides whether signatures are kept; the developer data key never recognised; flags 0 for a fresh blob; a key given that is not checked against the keyblock; a keyblock without its key accepted; the keyblock version not checked; the signatures never verified; the size of a keyblock given not checked) each fail at least one group, ten of them exactly one, the group made for the case; none survives.

Not done, and not claimed: **no real Chromebook partition has been tried** (none at hand; the blobs in the suite hold Android
boot images and random bytes); the 8192-bit algorithms (9 to 11) are in the code and not in the tests; the keyblock's own
signature is not checked; x86 blobs are refused; a FIT image as the kernel field is unpacked as a FIT inside the wrapper since 1 Nov 2026 (see "U-Boot FIT images"; before that it was read as one device-tree blob, `blob0.dtb`, which is still what a FIT that `abr` cannot put back byte for byte is).

## Windows: the command line in UTF-8 (done, 17 Oct 2026)

Looked for what the first Windows user with a Cyrillic folder would hit, and found it. A small program built with the
same toolchain (mingw-w64's libstdc++), run under wine with a UTF-8 locale, showed two things:
- the C runtime's `argv` is lossy: every character outside the ANSI code page (1252 under wine) is a `?` (0x3f) and `ü`
  is a lone 0xfc byte, so `abr.exe unpack загрузка.img` looked for a file named `????????.img`. The wide command line
  (`GetCommandLineW` + `CommandLineToArgvW`) has every character, an emoji as a surrogate pair;
- libstdc++'s `std::filesystem::path` reads a narrow string as UTF-8 and `string()` gives UTF-8 back (`fs::path` of the
  UTF-8 bytes held the right wide characters; the `?`-ridden narrow `argv` threw "Cannot convert character sequence"),
  so none of the two dozen `path.string()` / `dir / name` places needed a change: the entry point was all that was wrong.

What changed: `command_line_utf8(argc, argv)` (`src/byte_io.cpp`) returns the UTF-8 of the wide command line on Windows
(argv as it is elsewhere, and where the number of words does not match), `Utf8Console` switches the output code page of a
console to UTF-8 while abr runs (when stdout or stderr is a console; it is put back at the end; a pipe or a file gets the
bytes as they are), and `main` uses both. The `.exe` imports `SHELL32.dll` for `CommandLineToArgvW` now, besides
`KERNEL32.dll` and `msvcrt.dll` (the CI's check of the imports lists it among the system DLLs it accepts).

Tests: one group, "paths that are not ASCII": Cyrillic, an accent, Chinese and an emoji in the names of the image, of the
directory it is unpacked to, of the file it is packed to and of a file the manifest names; unpack, repack (identical),
info, identify, and no file under a `?` name is left behind. The wine wrapper of the suite sets `LC_ALL=C.UTF-8` now (wine
decodes its Unix command line with the locale; in the C locale the characters arrive as garbage). Negative control: with
`main` reading `argv` as before, exactly this group fails under wine (310 pass, 1 fails). The suites: g++-14 312/312,
clang-20 312/312, Windows under wine 311/311.

Not done: paths over 260 characters (Windows wants `\\?\` or a manifest for them; an unpack directory deep in a tree
could meet that); the console part cannot be exercised under wine (it has no console); a name that is not valid Unicode
(a lone surrogate, which NTFS allows) arrives with the replacement character.

## Sony SIN containers (done, 17-18 Oct 2026)

What Android Image Kitchen does (`unpackimg.sh`): a file whose signature is `SIN*` goes through `sony_dump . "$img"`, the result is
renamed to the image and `rm -f "$file-sigtype"` forgets that there was a container -- `repackimg.sh` then writes the plain image.
abr does the same without the program: the container is the first wrapper layer to come off (`peel_wrappers`: SIN -> ChromeOS ->
DHTB -> blob -> LOKI -> AMONET), it is **never put back** (header, hash tables and signature are Sony's; nothing here could make
them for an edited image), the unpack says so, and the self-check is about the image inside. A container whose content is not a
boot-family image (a `system.sin`, a SIN in a SIN), a content above 512 MiB or a damaged container is not a wrapper: `unpack` refuses
it, and the message says what it is (or what is wrong), with no directory left behind.

Source of the layout: the user's link, `munjeni/anyxperia_dumper`'s `sony_dump.c` (no licence file: nothing of it is in abr or in the
repository, the layout is described in `include/abr/legacy/sin.hpp`; the test suite runs the program, compiled from its source by
whoever runs the suite, as an oracle: `ABR_SONY_DUMP`). It is **v1, v2 and v3**: v1 and v2 (`01 00 00 00`, `02 00 00 00`) differ
only in the first byte, the header is the size at byte 2 plus 16, v3 (`"\x03SIN"`) has the size of the header at byte 4 and the size of the
data at 0x18. Behind the header: an MMCF block (`ADDR` parts as they are, `LZ4A` parts as raw LZ4 blocks, put one behind the other
with 0xFF in the gaps; a part that starts before the end of what there is goes to the end, as `sony_dump` does, and the unpack says
so), a loader (an ELF; the image behind it), or the image itself, possibly with data in front of it (v3). There is no SIN v4 / v5 in AIK's
magic file (and the user found no documentation of the format on the Internet either), so nothing is done for them. Where `sony_dump` reads
uninitialised memory or does not stop (an entry shorter than its own fields, a part outside the file, an LZ4 block that does not decode
to the size its entry says) abr refuses with the reason. What abr leaves out of `sony_dump`: the padding of a partition image to the size of
the ext4 file system it finds (partition images are not in scope; the test payloads have no `53 EF` at byte 1080 so that
`sony_dump` does not take them for one).

`LZ4A` parts are decoded on several threads (`par::for_each`) when there are two or more and the image is 16 MiB or more; the result is
the same for one thread (tested with two parts of 9 MiB each, 1 thread against 4).

Tests: `tests/tools/sin_tool.py` (written from the layout, no code of abr) makes the catalogue (v1/v2/v3, the image behind the header, a
loader, data in front, MMCF with ADDR and LZ4A parts, gaps, a part put at the end, longer entries, 60 parts, 18 MiB, damaged ones of
every kind) and `sony_dump` converts the same files to the same images; the suite also wraps every real image of `ABR_REAL_IMAGES` as
v3 and as v1 (LZ4A) and compares; `abr_unit_tests legacy` (`tests/unit/legacy_test.cpp`) holds the unit checks, the thread
comparison and 40,000 mutated containers. Mutation testing of the reader (79 mutants of `sin.cpp` and `elf_boot.cpp` in the first round)
found two weak checks (an error message that another error also satisfied; a damage test that did not cover a duplicate with every
other kind) and both are fixed; two mutants are equivalent. **No real `.sin` file was at hand**: the containers are made by the tool
from the layout of `sony_dump`, the confirmation of the real world is missing.

## Sony ELF boot images (reworked, 18-19 Oct 2026)

The first version wrote only elftool's layout. An image laid out otherwise was unpacked, and its repack was a different file (the
round-trip check said so). The second version keeps what is around the segments:

- `ElfBootImage` (`include/abr/legacy/elf_boot.hpp`, `src/legacy/elf_boot.cpp`): segments with role, flags, address and data;
  `parse()` records a `layout` (the block in front of the data, the order of the data, the bytes behind each segment) only when
  elftool's layout does not give the file back **and** the kept layout does; `build()` writes elftool's layout, or puts the segments
  into the kept one, patching `p_flags`, `p_vaddr`, `p_paddr` (only if it followed `p_vaddr`), `p_filesz`, `p_memsz` (follows `p_filesz` only
  if it did, else never below it), `p_offset`, `e_machine` and `e_entry` (follows the first address unless the image has its own).
  A segment that was empty keeps its `p_offset` -- moved along with the data it was behind -- and may not gain data (that has no
  place in the layout: the repack says so and writes elftool's layout). ELF32 addresses that do not fit are refused.
- Roles: by `p_flags` (ramdisk `0x80000000`, ipl `0x40000000`, rpm `0x01000000`, cmdline `0x20000000`); unflagged segments by position:
  the first is the kernel, then the ramdisk (unless a flagged one exists: fixed this round, the old code named a second "ramdisk"),
  then `extraN`. The ramdisk is a directory like everywhere. A segment with no data is no file.
- ELF64: read, and written in the layout elftool would have with 56-byte program headers and the ELF64 header (data from byte 4096). That
  is **abr's own generalisation**: elftool does ELF32 only, no real 64-bit image or tool is at hand.
- Manifest: `type=elf_boot`, `is_64bit`, `machine`, `elf_entry` (when not the first address), `segment_count`, `segmentN_role/_flags/_addr/_prefix`,
  `elf_layout=kept` with `elf_layout_order`, `elf_layout_sizes` and `.abr_raw/elf_layout.bin`; a manifest without them is elftool's layout.

Findings about the oracle (the real `elftool`, osm0sis's, compiled from its sources, not vendored): `pack` needs a header file and cannot
make an image of one part or an ELF64 file; `unpack` has no `break` after `case p_flags_rpm` (the rpm segment is written to the file
`ramdisk`, over the ramdisk if that comes first) and reads `p_memsz` bytes. The suite uses it for what it can do (images in elftool's layout
with the parts it handles; `ABR_ELFTOOL`).

Differences from AIK: AIK's magic file calls an ELF a boot image only when its OS/ABI byte is 0x61 (and `unpackimg.sh` says "Unrecognized
format." otherwise); abr opens it all the same, `identify` says "ELF (ARM)" as `file` does. AIK repacks an ELF image that has no `rpm`
segment as an **AOSP** image ("ELF format without RPM detected; will be repacked using AOSP format!"); abr writes the ELF it unpacked.

Tests: `tests/tools/elf_tool.py` (independent writer/reader/oracle driver, 16 layouts: elftool3, elftool5, kernel_only, ramdisk_empty,
unflagged3, elf64, start8k, tight, pads_tail, entry_abi, order, hdr_fill, paddr, phoff, empty_kept, elf64_all), the CLI section of
`tests/run_tests.sh` (unpack, what the independent reader finds, the ramdisk directory and GNU cpio, an untouched repack, an edited
kernel, an edited ramdisk directory and another address against the independent writer, the elftool oracle, addresses beyond 32 bits, damaged layouts that
fall back to elftool's), and `abr_unit_tests legacy` (an independent C++ writer with every layout knob, 9-10 kept layouts x 6 edits, a
segment without data in 13 positions x 5 edits for each class, fallbacks, 40,000 mutated images; also clean under ASAN/UBSAN). Unit-level mutation testing of `elf_boot.cpp`
killed every mutant but the equivalent ones (the 13 mutants of the code that moves an empty segment's offset included). **No real
`kernel.elf` was at hand**: what is judged is the layout elftool writes and what an ELF can be.

## CI: judges built from pinned sources, required; notices (20 Oct 2026)

- `.github/scripts/build_oracles.sh <dir> [name ...]` fetches the programs the suite compares abr with (`rkcrc`, BlobTools'
  `blobpack`/`blobunpack`, `mboot`, `loki_tool`, `pxa-mkbootimg`/`pxa-unpackbootimg`, `sony_dump`, `elftool`) at pinned commits,
  compiles them and prints the `ABR_*` / `PXA_*` variables the suite reads (the workflow appends them to `$GITHUB_ENV`). The
  commits are the ones the tests were written against (rkflashtool `fc2181c`, BlobTools `6186e33`, mboot `39f59a4`, loki
  `784e86f`, pxa-mkbootimg `97d9e1f`, anyxperia_dumper `2171258`, elftool `363653e`). `sony_dump` is linked with the system zlib
  instead of the zlib-1.2.11 its makefile downloads. Nothing of them is in the repository: several have no licence file.
- The three test jobs (linux-x86_64 x2, windows-x86_64 under wine, linux-arm64 under qemu-user) all run the script: the judges
  are programs of the build machine, and `abr.exe` / the arm64 `abr` are compared with the same native programs. Before, only
  the Linux job built four of them and `pxa-*` was in no job at all.
- `ABR_REQUIRE_ORACLES=futility,cpio,rkcrc,blobtools,mboot,loki,pxa,sony_dump,elftool` (workflow-level `env`) makes the suite
  fail when a named judge is missing (and for a name it does not know), where it used to print a note and skip the comparison --
  a skipped comparison passed unseen. The build step has `continue-on-error`, so a judge that cannot be built is reported by the
  test step with the full test results beside it. (Job logs cannot be read from this sandbox: the check is that the jobs are green.)
- `THIRD_PARTY_NOTICES.md`: the licence texts of the libraries a binary contains (zlib, LZ4, Zstandard, liblzma 0BSD, bzip2),
  the other vendored pieces, and which toolchain runtimes are linked statically per platform; the CI copies it and `LICENSE` next
  to every published binary. README's licence section points to it.
- Disk: a run of the suite with `ABR_REAL_IMAGES` needs several GB of scratch space (the real vendor_boot images are unpacked
  into directories of about 1 GB each, several copies at a time); with less than ~5 GB free one check of a real image failed
  ("an edit lands in the image" in a ChromeOS blob) and passed with 19 GB free. Not a defect of abr.

## Hardening: sanitizers, a fuzzer, the text of manifest.txt, what reaches a terminal (20-22 Oct 2026)

A green suite shows that what the tests ask for works. This part is about what they do not ask: damaged images,
hostile ones, and text that goes into a file or onto a terminal. It found real bugs; each is pinned by a test now.

### AddressSanitizer + UndefinedBehaviorSanitizer

- `-DABR_SANITIZE=address,undefined` (CMake option, an interface target `abr_sanitize` that `abr_core` links; abr's own
  code is instrumented, the vendored libraries are not; refused with MSVC, Windows and `ABR_STATIC_BINARY`).
- The whole suite runs on that build with the sanitizers' reports written to files (a test that expects an error would
  take a sanitizer's exit status for the error it wanted): **470 of 470 now, no report** (353 when the build was added). The CI has a job for it
  (`linux-x86_64 (g++-14, ASan+UBSan)`): the suite, the reports of the suite, and a short fuzz run on the images the suite made.
- `ABR_KEEP_WORK=1 tests/run_tests.sh` keeps the directory the suite worked in: every image it made is a seed for the fuzzer.

### `tests/tools/fuzz_images.py`

- Damages images the ways they are damaged (fields of 8-64 bits, little and big endian, with the values that break size
  arithmetic; bit flips; a cut-off file; a block taken out, doubled, zeroed or swapped; a piece of another seed spliced in;
  the 13 fields of a cpio header; a control byte, an escape sequence or a byte that is not UTF-8 put into a piece of text) and runs
  `identify`, `info`, `unpack` (with random `-j`, `--no-tree`, `--tree-only`) and `repack` of what `unpack` wrote. A run is
  determined by `--rng-seed`, the seed and the iteration; a finding keeps the damaged file, the command and the output.
- What counts as a finding: a sanitizer's report, a timeout, a signal, an exit status that is not 0 or 1, an exception of the
  standard library that nobody meant to reach, a control character, a C1 control or a byte that is not UTF-8 in the output
  (class `terminal`), and **`silent-roundtrip`**: `unpack` took the image without a word and the `repack` is not that image.
  Images that come back as something else are counted by format, and abr said so in every one of them (the repack is
  not byte-for-byte when a damaged field is not one abr can model; `unpack` warns).
- Campaigns on the 747 seeds the suite makes (kept corpus): 100 188 runs, then 14 994, 15 048 (filtered output) and 21 071
  (`--mutators text`, unfiltered output) after the fixes: nothing found. Everything the fuzzer found:
  1. **`page_size` of 0xFFFFFFFF** in a boot or vendor_boot header: the check at the end of `unpack` asked for 4 GiB of zeros
     (AddressSanitizer: allocation too big). A page size is a power of two from 512 bytes to 16 MiB now, and a header with
     another is refused with the reason (`is_flash_page_size`, tests: 16 sizes in 2 formats).
  2. **The name of a partition in the error of an ASUS blob** was printed as the bytes the image had (found by the `terminal`
     class on its first run, against a build whose `info` did not escape): the message escapes it.
- Positive controls matter: the `terminal` judge is run against a build whose `info` does not escape and must report
  (24 findings in two minutes), and it has a self-test on made-up outputs.

### manifest.txt: values, and the names of files

- **Bug found while thinking about the fuzzer's `silent-roundtrip`:** a command line that ends in a space (there are such
  images) did not come back, because the manifest's reader trimmed every value; and a line break in a command line made
  what followed it **more lines of the manifest**, among them `kernel_file=` and the other keys that name the files `repack`
  reads: an image could make `repack` read `../../.ssh/id_rsa` into the image it builds.
- `include/abr/textquote.hpp`: a value that would not read back as it was (a blank at either end, a leading `"`, a line
  break, a tab, a backslash, a control byte, DEL) is written in double quotes with `\\ \" \n \t \r \xNN`; everything else as
  it is (UTF-8 stays readable). `ramdisk.meta` uses the same scheme for paths. A manifest by hand, or by an earlier
  version, reads as before (blanks around, CRLF, comments, no quotes); a quoted value that is wrong is an error with the line.
- `Manifest::get_path`: a name that a manifest gives to a file or a directory (`kernel_file=`, `ramdisk_tree=`,
  `blob0_file=`, `blob_part0_file=`, `dtb_file=` ...) lies in the directory of the manifest: no `..`, no absolute path, no
  drive, no backslash, no empty part. Refused with the key and the reason, before anything is written. Six places read such a
  name; the suite takes every `*_file` and `*_tree` key of boot, vendor_boot, vbmeta, dtbo, dtb, ASUS blob, Sony ELF and
  ChromeOS images and puts 2 to 6 bad names into each (80 runs).
- Tests: `abr_unit_tests manifest` (169 104 checks: every byte alone and at the edges of a text, 20 000 random texts, random
  manifests with several keys, a manifest by hand, wrong quotes, names that are fine and names that are not) and two CLI sections (32 command lines in boot v0
  and v4, 80 names). Mutation tests (each mutant one change of the sources, built alone and judged by the new tests): the
  unit tests kill all but equivalent mutants; at the CLI level every `get_path` -> `get` change is killed, and the two places
  that guard one and the same file (`load_component` and the size probe before it) only together, since each covers the
  other.

### What reaches a terminal

- `info` and the messages print text out of images (command lines, names, partitions, releases, configurations) with
  `textquote::quote_shown`: plain text as it is, anything else in double quotes with escapes, and **also** bytes that are
  not UTF-8 and the **C1 controls** (U+0080-U+009F: a terminal in UTF-8 mode takes U+009B for the start of an escape
  sequence, as it takes `ESC [`). Covered: boot, vendor_boot (command line, ramdisk fragment names), uImage name, vbmeta
  (release, property keys, partition and algorithm names, kernel command line), OSIP and ChromeOS command lines, names out of
  cpio archives in messages. One test builds an image of each of those with an escape sequence and a bell in each field.
- **Last line of defence:** every byte abr prints goes through `textquote::TerminalSafeBuf` (stdout and stderr): control
  characters but the line break and the tab, C1 controls and what is not UTF-8 come out as `\xNN`. A message that takes a name
  from the command line (no image involved) is escaped by it. `ABR_UNFILTERED_OUTPUT=1` turns it off: the fuzzer does that, to
  find the messages that forgot to escape (a filter that hides a leak is the wrong tool for finding it). 22 mutants
  of the filter and its wiring: all killed.
- A CLI-level test for the filter uses names with ESC, BEL and U+009B in `info`, `identify`, `unpack` and `repack` (stdout and
  stderr, and the raw bytes without the filter, so that the test is known to see the leak it looks for).

### CI: a test step that could not fail (found 20 Oct 2026)

- GitHub Actions' default shell is `bash -e` **without `pipefail`**, so `./tests/run_tests.sh ... | tee test.log` took tee's
  exit status: a test run with failures was green. The five jobs of commit `25bf6c9` were green, but with that shell a
  failing suite would have been green too, so they do not show that the suite passed there. `defaults: run: shell: bash` (that is `bash -eo pipefail`) fixes it; the "Verify static linking"
  step, which relied on `ldd` succeeding, was rewritten (`ldd` exits 1 for a static binary).
- Each job that runs the suite now has a step with `.github/scripts/test_summary.py`, which turns the suite's last line into an annotation of the
  job (the Actions logs cannot be fetched from where this was developed; annotations can:
  `GET /repos/{owner}/{repo}/check-runs/{job id}/annotations`) and fails when the summary line says otherwise or is missing.

### Ideas not done

- **Header fidelity:** the bytes behind the NUL of a text field and the non-zero bytes in the padding behind a component are
  kept now (the next two sections). What is still not kept, and why, is listed at the end of the second.
- In-process libFuzzer targets for the parsers (the fuzzer above is a command-line fuzzer: slow, but it sees `main`).
- (Done: a fuzz mode that damages the directory of an unpack, the `repack` side -- see "Hardening of `repack`" below.)

## Header fidelity: the bytes behind the NUL of a text field (done, 22-23 Oct 2026)

(The list of what is still not kept, which used to end this section, is at the end of the next one, brought up to date.)

The fuzzer's `--report-roundtrip` table (4482 runs, `--rng-seed 31`, 553 images that did not come back as they were) showed
what a round trip still lost. About 250 of those were one thing: a fixed-size text field (a command line, a board name, a
release string) with **bytes behind the NUL** that ends its text. Such bytes are real: a text cut short in place, or a tool
that never clears the field, leaves what stood there before, and `mkbootimg`-family tools differ in what they do about it.
abr read the text up to the NUL, and wrote it back with zeros behind it -- so the image came back as another one, which
`unpack` said ("does NOT reproduce"), but it was a loss that could be avoided.

### Design

- A **tail** is what lies behind the first NUL of an N-byte field, without the zeros at its end (they are what the field
  would have anyway). `BinaryReader::asciiz(field_size, tail)` returns the text and the tail; `BinaryWriter::asciiz(text,
  field_size, tail)` writes the text, a NUL and the tail, cut to the room the field has left (`field_size - text.size() - 1`;
  a text that fills the field has no NUL and no tail). With that, **write(read(f)) == f for every N-byte field** -- a unit test
  checks it for 20 000 random fields (and for a 16 MiB tail, which must not be copied beyond the field).
- In `manifest.txt` a tail is `<key>=<text>` when every byte is printable ASCII (0x20-0x7E), otherwise `<key>_hex=<hex>`; the
  hex key wins when both are there; **no key at all when there is no tail**, so the manifest of a clean image is what it was
  (the 13 real device dumps that unpack get no new key and no note; the suite looks at every directory it unpacks and
  fails on a `*_tail` key where no such bytes exist).
- The fields: boot `board_name_tail` (v0-v2 and PXA), `cmdline_tail`, `extra_cmdline_tail` (v3/v4 have one command line of
  1536 bytes: `cmdline_tail` only); vendor_boot `board_name_tail`, `cmdline_tail`, `ramdisk<i>_name_tail` (the 32-byte name
  of a fragment); vbmeta `release_string_tail`; the footer of a boot-family image `avb_release_string_tail`; uImage
  `name_tail`.
- **vbmeta's `reserved`** (the 80 bytes after the release string) was not read at all: a signed vbmeta covers them, so a
  vbmeta with something there came back with a hash that no longer matched. `reserved=` (hex) is written when they are not all
  zero (`avb_reserved=` for a footer); shorter or longer than 80 bytes is made to fit like a tail.
- **Edit semantics:** the tail follows the NUL of the new text and is cut to the room that is left (a longer command line
  pushes the tail out, a shorter one lets more of it show); remove the key to drop it.
- `unpack` says so when an image has tails (`bytes behind the NUL that ends the text of a header field (cmdline 37,
  board_name 3) are kept in manifest.txt (*_tail)`; for a vbmeta: the hash and the signature cover them), `info` has a line
  (`field tails:`, `unmodeled:`, `name tail:`). No tail, no word.

### Verified by

- 13 new fixtures (`tests/tools/fixtures.py`: `boot_v2_tails` and its plain / short / long / full variants,
  `boot_v0_longcmd_tails`, `boot_v3_tails`, `boot_v4_tails`, `boot_pxa_tails`, `vendor_boot_v3_tails`,
  `vendor_boot_v4_tails`, `vendor_boot_v4_tails_plain`, `uimage_tails`; vbmeta and footer images are patched from the
  existing ones in the suite). **Synthetic**: made from the format descriptions, no real device image has a tail that
  abr has seen (the 13 real dumps that unpack have none) -- so those are a control that nothing changed for clean images,
  not evidence for this feature. The binary of before the change fails the new round-trip checks.
- A section of the CLI suite ("bytes behind the NUL that ends the text of a field"): every format round-trips byte for byte and says
  so (`unpack` self-check, `info`), a clean image has no key and no word, edits (a shorter text, a longer one, the
  tail removed, the tail as hex) give the images that the rules above say, a signed vbmeta (key from Python+openssl)
  still verifies after an untouched round trip and after an edit that re-signs it.
- Unit tests (`abr_unit_tests manifest`, **272 307 checks** now): the read/write table of the codec, 20 000 random fields,
  16 MiB tail, the manifest in both spellings and the edges of the printable range, a tail that is a line break (must not
  make a second key), both keys present, 3000 random tails through save and load.
- **Mutation tests** (the harness is not in the repository: it is a script that applies one change of the source at a time,
  builds it alone, and runs only the new tests): 90 mutants of the codec, the manifest keys and the wiring in `main.cpp` /
  the four formats; all killed. The first pass left six alive and each pointed at a missing test, now there: an unbounded
  copy of the tail (16 MiB case), the edges of the printable range, `reserved` stored when all zero, `reserved` not padded
  to 80 bytes, `info` printing for an empty tail, and the four notes of `unpack`.

## Header fidelity: non-zero bytes in the padding behind a component (done, 24 Oct 2026)

The biggest group the list above had left out: about 100 of the 553 images of the fuzz table (and a good part of the 330 that
were left after the tails) had **non-zero bytes in the padding** between the end of a component and the next page boundary
-- a tool that does not clear its buffer, a 0xFF fill. abr wrote zeros there, so the repack was another image, and `unpack`
said so ("does NOT reproduce"). It had been left because "each edit that moves a section decides which gap's bytes go where".
That has a small answer: the bytes belong to the component in front of them, and go back behind it.

### Design

- **Padding** is what lies from the end of a component to the next page boundary (or to the end of the image, if that comes
  first: a dump whose last page was cut). `nonzero_padding(image, end, page)` returns the bytes from `end` up to the last one
  that is not zero (zeros in front of them are part of it, the zeros behind the last one are not), and nothing when all of the
  padding is zero.
- The components: boot v0-v2 and the PXA header: kernel, ramdisk, second, dt (v0 and PXA), recovery_dtbo, dtb; v3/v4: kernel,
  ramdisk, boot_signature; vendor_boot v3/v4: the ramdisk section (all fragments), dtb, the ramdisk table (`table`),
  bootconfig. The padding of the header page was kept before (`header_padding.bin`) and is the same idea, kept as it was.
- A side file `<component>_padding.bin`, named in `manifest.txt` by `<component>_padding_file=` (like `header_padding_file`).
  A component whose padding is zeros has neither: the directory of an ordinary image is what it was (the 13 real device
  dumps that unpack get no new key and no note and come back byte for byte; the suite looks at every directory it unpacks and
  fails on a `*_padding_file` key where no such bytes exist).
- **Edit semantics:** `BinaryWriter::align(page, kept)` writes the kept bytes right behind the component as it is now, as far as
  the padding up to the next page boundary has room for them, and zeros for the rest. A bigger component leaves less room and
  cuts them, a smaller one leaves more, one that ends on a page boundary has no padding; the line of the manifest taken out
  gives zeros there. (That is "as far as it fits", chosen because it needs no decision about which gap a moved section's bytes
  belong to.)
- Dumps whose final padding was cut (`missing_tail_padding`, `tail_padding_kept`) work as they did: the bytes the dump holds
  are kept and the rebuilt image ends where the dump did. An AVB footer's digest covers the padding, so an image with such bytes
  verifies (`hash check: OK`), and so does one that was edited and signed again.
- `unpack` says so (`bytes that are not zero in the padding behind a component (kernel 720, ramdisk 1402, dtb 848) are kept
  in *_padding.bin`; "section" for a vendor_boot) and `info` has a line (`section padding: kernel 720, ramdisk 1402 (...)`).
  No such bytes, no word.
- A consequence for the self-check: `boot_v2_dirty_padding.img` was the image `unpack` said it could not reproduce, on
  purpose, and now it comes back. The honest example of "does NOT reproduce" in the suite is now
  `vendor_boot_v4_table_size_lies.img`: a `vendor_ramdisk_table_size` word that disagrees with the entries it describes, a field
  abr derives and does not keep.

### Verified by

- 37 new files of fixtures (`tests/tools/fixtures.py`; the 45 earlier ones are byte for byte what they were): 12 images with
  bytes in the padding (a few bytes, a whole padding, zeros first and bytes after, the very last byte of the page, 0xFF all
  over, text; boot v0 with a QCDT dt and a second stage, v2, v3, v4 with a signature, PXA, vendor_boot v3 and v4 with and
  without a table, a v2 with bytes in the header page too, a v2 inside an AVB footer, two v2 dumps cut inside the padding and
  behind it), 7 images that an edit is expected to give (a smaller kernel, a kernel that leaves 4 bytes of padding, one that
  ends on a page boundary, a line of the manifest taken out, ...), `.gaps.json` files that say what each image holds behind
  each component, and `vendor_boot_v4_table_size_lies.img`. **Synthetic**: made from the format descriptions; no real device
  image that abr has seen has such bytes (the 13 real dumps are a control that nothing changed for clean images).
- `tests/tools/padding_check.py`, a judge that does not read abr's code or abr's idea of the layout: it takes the generator's
  `.gaps.json` and compares it with the `*_padding.bin` files that `unpack` wrote and the keys of the manifest (no file for a
  component that has none, no key without a file).
- A section of the CLI suite ("non-zero bytes in the padding behind a component"): every fixture round-trips byte for byte and
  the judge agrees with what was kept; the edits above give the images the generator made; a name that leaves the directory is
  refused with its key; `info` and `unpack` say the right numbers for boot and vendor_boot; the digest of an AVB footer holds
  before and after an edit. 44 checks more than before (403 -> 447).
- Unit tests (`abr_unit_tests manifest`, **450 454 checks** after this change): the helpers (`nonzero_padding` on hand-made cases, `BinaryWriter::align`
  for every relation of room and bytes, and 20 000 random buffers with page sizes of 16 to 2048 for which the padding that was
  found and put back is what the file held, a dump that ends anywhere included) and a random generator of boot images (seven
  kinds: v0, v0 with a QCDT dt, PXA, v1, v2, v3, v4; page sizes from 512 to 16 KiB; components that end on a page boundary or a
  byte or two short of one; garbage behind some of them; the header page too; dumps cut inside the padding) and of vendor_boot
  images (three kinds), whose parse and build must return the image, keep the bytes under the right component, and write
  them where the rules above say after a change of a component.
- **Mutation tests** (the harness is not in the repository: a script that applies one change of the source at a time, builds it
  alone and runs only the tests that concern it): 117 mutants of `nonzero_padding`, `BinaryWriter::align`, and each
  `keep_padding` / `padding_of` call site of boot and vendor_boot (removed, or given the name of another component), run
  against the unit tests; 116 killed, the survivor is equivalent (`last >= end` for `last > end`: an empty range is an empty
  vector either way). 35 mutants of the wiring in `main.cpp` (the side files and keys, the loader, the text of the notes
  and of `info`, the lists of names of boot and vendor_boot swapped), run against the CLI section: 33 killed, two equivalent (an empty entry in the
  map of padding changes nothing). Unlike the round for the tails, no mutant pointed at a missing test.
- The suites: g++-14 447/447 (all judges required), ASan+UBSan 447/447 with no report, clang-20 438/438, `abr.exe` under wine
  446/446. One failure turned up on the way and was not about padding: `python3 avbtool.py info_image ... | grep -q` under
  `pipefail` lets `grep` close the pipe at its first match while avbtool is still writing (`BrokenPipeError`); it failed once, in a
  run with two suites at a time. That check and two like it (`abr info | grep -q`) read the whole output first now,
  as `said` does.
- The fuzzer (`--rng-seed 31`, the same 747 seeds, 4482 images): the images that unpack and come back from `repack` as another
  image went from 553 (before the tails) to 330 (tails) to **164** (padding), 525 -> 301 -> **140** distinct findings, and
  **none of the 164 is silent** (`unpack` said so for every one): boot 45, elf_boot 110, vendor_boot 5, uimage 2, vbmeta 2.

### What is still not kept (the fuzz table with `--rng-seed 31` told these apart)

The 162 images of the table (164 before the change of the next section), by format: elf_boot 110, boot 45, vendor_boot 5, vbmeta 2.
`unpack` said so for every one.

- **Sony ELF boot images** (110): abr writes the layout it understands; what does not fit its model is said, by design (see
  "Sony ELF boot images").
- **Images inside a SIN** (most of the 45 boot images come from SIN seeds): the container is not kept and a repack writes the
  plain image, as Android Image Kitchen does -- `unpack` says so ("the container is not kept ... the SIN is signed by Sony and
  cannot be made again") and says that the image inside comes back byte for byte.
- **A derived field that disagrees with what it describes**: the five vendor_boot images differ in `vendor_ramdisk_size` (offset
  24), which abr writes from the fragments it holds; the fixture `vendor_boot_v4_table_size_lies.img` does the same with
  `vendor_ramdisk_table_size`.
- **A wrapper or a footer that was damaged**: the size or checksum words of a DHTB or loki header, a ChromeOS or blob
  container, an AVB footer whose descriptor did not match its image (`unpack` says "already modified without re-signing?"), a
  vbmeta with a changed byte. Said, never written as if whole.
- The MTK header's raw 512 bytes (only the fields abr models are kept; unchanged images are replayed byte for byte, edited
  ones get a header made from the fields).

## Bytes behind a uImage (done, 24 Oct 2026)

The last fuzz table still had two uImage images. A legacy uImage is its 64-byte header and as many bytes of data as the header
says; whatever lies behind that -- fill up to the size of a partition (0xFF on flash, zeros elsewhere), a trailer -- was
dropped by the repack, which `unpack` said. The boot family, dtbo and vbmeta had the `Envelope` for such bytes from the
start; uImage did not use it.

- `UImage::parse` sets `consumed` (header and data). `unpack` keeps what lies behind it the way it does for a boot image
  (`tail.bin`; `pad_byte` / `pad_to` for a run of fill; `core_sha256` when there is a tail, so an edit can be told from an
  untouched repack) and says `N bytes after the uImage are kept verbatim (tail.bin)`; `repack` puts it back around the
  rebuilt image (an edit warns that a trailer is the old one -- it may be a signature -- and does not warn about fill);
  `info` lists it (`trailing:`, `padding:`). A uImage with nothing behind it gets no key and no word.
- Checked by: 6 new fixtures (fill, trailer, both, and the two images an edit is expected to give, from the generator), 15
  checks in the CLI suite (a section of its own: every variant round-trips, `tail.bin` is the trailer byte for byte, the
  keys, the note, `info`, the edit with a smaller payload gives the generator's image, the warning for a trailer and none for
  fill, no warning for an untouched repack, no word for a plain uImage; 13 of them fail on a binary from before the change), and
  a unit test (`consumed` for 300 random images with up to 700 bytes behind them).
- **Mutation tests**: 7 mutants of `consumed` against the unit test and 12 of the wiring in `main.cpp` against the CLI section: all
  killed. One (the note printed although nothing is behind the image) survived the first version of the section and has
  its check now.
- Every fixture image of the suite (70), each with a 64-byte trailer appended and with 5000 bytes of 0xFF appended, comes back
  byte for byte from `unpack` and `repack` -- `vendor_boot_v4_table_size_lies.img` apart, which does not by design -- so
  no other format drops what lies behind it.
- The suites: g++-14 462/462 (all judges required), ASan+UBSan 462/462 with no report, clang-20 453/453, `abr.exe` under wine
  461/461 (15 checks more than before: 447 -> 462); the unit tests, 451 954 checks (1 500 more), pass on the g++, ASan+UBSan,
  clang and mingw-under-wine builds.
- The fuzz table (same seeds, 4482 images): 164 -> **162** images, 140 -> **138** distinct findings.

## Hardening of `repack`: the damaged directory of an unpack (25-26 Oct 2026)

`fuzz_images.py` damages images and looks at `unpack`. `repack` reads something else: the directory `unpack` wrote -- a
manifest that a person edits, the component files, the ramdisk directory and its `ramdisk.meta`, the raw copies in
`.abr_raw`, the keys that sign -- and any of it may come from someone else (a directory that was downloaded, a script, an
archive). The user's own spec asks for it: "refuse to repack a contradictory header / out-of-range offsets".

### `tests/tools/fuzz_repack.py`

- Unpacks every seed once (a fifth of them with `--no-tree`, a fifth with `--tree-only`, as `unpack` can be asked), copies the
  directory for every iteration and applies one to a few mutators of six families: **manifest** (a value from a pool of
  numbers, flags, hexadecimal strings, texts and paths; a key deleted, doubled, from another format, a value taken from
  another image's manifest, a line that is no line, raw bytes in a line, the order of the lines), **files** (a component cut,
  grown, flipped, swapped, deleted, renamed; a directory, a fifo, a socket or a link in its place; a stranger next to it; the
  `.abr_raw` copies and the sizes of the layout), **tree** (the ramdisk directory: files, directories, links, device nodes and
  fifos with names that are control characters, a 4 GiB file, a tree 1500 levels deep, 100 000 entries, hard links), **meta**
  (every field of every line of `ramdisk.meta`, every directive, lines that are no lines), **keys** (the keys of `--avb-key`,
  `--avb1-key`, `--avb1-cert`, `--chromeos-key`, `--chromeos-keyblock`: a PEM cut, a label that is another, a DER whose length
  or tag is a lie, a node twice) and **output** (where `-o` points: a directory, a name that ends in a slash, a path whose
  parent is not there, one of the files that are read). A third of the directories are also edited the way a person edits
  (a byte of a component), so that the image is built and not replayed.
- Judged by how abr behaves, not by what it says: a signal, a timeout, a sanitizer report, an exception of the standard
  library that nobody meant to reach, a control character or a byte that is not UTF-8 in the output (the output filter is off
  for the run: a message that forgets to escape is a finding, however the filter would have hidden it), and the oracles of
  `repack`: it said nothing when it refused, it left a file or a directory behind, it changed the directory it reads (a
  snapshot of every stat and every byte before and after), it wrote nothing or too much, the image depends on `-o` or on `-j`,
  `identify` calls it `data`, `unpack` cannot read it again, a second `repack` of that unpack is not the image (silently:
  `unpack` did not say it could not).
- A run is determined by `--rng-seed`, the seed and the iteration; a finding is kept as a tar file with the damaged directory
  and `REPRO_ARGV`, and `--repro FILE.tar` runs it again. The CI's sanitizer job runs it after the image fuzzer.

### What the first campaign found (1589 damaged directories, 4148 runs, 184 s, g++ build): 19 findings in 6 classes

(The table of the run: `std::bad_alloc` x31, `stoull` x16, `stoul` x9, `vector::reserve` x1, timeouts x3, the terminal
class x13, `left-behind` x10, `empty-output` x3, `unreadable-output` x4.)

1. **Numbers read by `stoul` / `stoull`**: `12abc` was 12, `-1` was 4294967295, `0x100000000` in a 32-bit field was cut to 0
   -- the image was written, from a number nobody wrote -- and a word was an exception that said `stoul` and nothing of the
   key.
2. **A directory, a fifo, a device where a file should be**: `read_file` opened them as files (a directory: `std::bad_alloc`);
   a fifo that nobody writes to is waited for for ever (the timeouts).
3. **A size or a count that is asked for** (`pad_to=0xFFFFFFFFFFFFFFFF`: `vector::reserve`; a count of 4294967295 is a loop
   that long and `std::bad_alloc`).
4. **Text of the directory in a message, as it was** (13 runs): a line of `ramdisk.meta` ("unknown setting ..."), the name of a
   new file of the tree, a path in a message -- escape sequences, a bell, bytes that are not UTF-8.
5. **Things left behind or not made** (13 runs): `-o dir/` made an empty directory and then failed; a dtb of `blob_count=0`
   was written as an empty file with exit status 0 (`empty-output`).
6. **A raw copy that is not the component** (4 runs, `unreadable-output`): `.abr_raw/kernel.raw` is what goes into the image
   while `kernel` is unchanged; a copy that was cut short, or was another stream, was built into the image where nobody
   looks, and `unpack` refuses what came out.

### The fixes

- **One strict number parser** (`Manifest::parse_number`, behind `get_u32`, `get_u64`, `get_bounded`, `get_addr32`): decimal
  digits, or `0x` and hexadecimal digits (`010` is ten), nothing else -- no sign, no unit, no white space, no text behind; the
  value must fit the field it is for (the 32-bit address fields use `get_addr32`, the 8-bit ones `get_bounded(.., 8)`). Every
  refusal names the key and the value (escaped). `get_count` (at most 65536), `get_size` (at most 1 GiB, the most that any
  image of the family has), `get_int` (levels -1..22, `_tree_volumes` 1..256), strict `get_bool` (`true`/`false`/`yes`/`no`/
  `1`/`0` in any case; a typo that reads as `false` would turn a feature off silently), `get_hex` (an odd number of digits is
  an error), the lists of the ELF layout. Lookups go through a hash index (a manifest of 200 000 lines was quadratic).
- `read_file` / `Manifest::load` refuse a directory, a fifo, a device or a socket (a link to one is followed and refused) and
  a file above 2 GiB, saying so; `write_file` refuses a name that ends in a slash.
- `check_raw_copy`: a `.abr_raw/<file>.raw` is believed only if it decompresses to the component as it was unpacked
  (`<prefix>_orig_hash`); else it is refused with the file named and "delete it to have the component compressed again".
- `repack_dtb` refuses `blob_count=0`. The tree reader, `ramdisk.meta` and the notes of the tree escape what they print with
  `textquote::quote_shown`; the "unknown escape" message of the quoted-string reader is escaped too.
- Found on the way, in the fuzzer: its DER mutator overflowed on a length above 65535 (so part of the key damage was never
  made); fixed.

### More campaigns (rng seeds 21-32: 2915 damaged directories and about 7000 runs each, ASan+UBSan build)

Each campaign was run on the build that had the fixes of the one before; the findings of one were fixed (or the fuzzer
corrected) before the next. 15 distinct findings in all, in 11 classes -- every one of them a `repack` that said "done" and
wrote what the directory does not say, or what abr itself does not know again, or that died or lied on what it printed. The
campaigns of seeds 27, 29, 31 and 32 found nothing (about 28 000 runs), after the fixes below.

- **A size that is a buffer** (campaign 21, 2 runs): `page_size=2147485696` of a boot image and
  `chromeos_bootloader_size=2147483648` asked for 2 GiB (ASan: `allocation-size-too-big`; without it `std::bad_alloc`). The
  ChromeOS size fields go through `get_size` (at most 1 GiB) now, and a page size must be a flash page size -- a power of two
  from 512 bytes to 16 MiB -- where the manifest is read and again where a header is built (`require_flash_page_size`, in
  `boot_image.cpp` and `vendor_boot.cpp`).
- **A page size that `repack` takes and `unpack` refuses** (campaign 21, 5 runs, `unreadable-output`): `page_size=0777` was
  777. The same rule.
- **Bytes of the directory in a message** (campaign 21, 4 runs; campaign 23, 1 run): the "invalid character" of the base64
  reader, the message of an RSA key that cannot be read, the path of a file that cannot be opened, and the text of a version
  field were printed as they were. All of them are escaped with `textquote::quote_shown` now (`byte_io.cpp`, `asn1.cpp`,
  `main.cpp`).
- **A dtb blob that is not one** (campaign 22, `unknown-output`: `identify` called what `repack` wrote `data`): a bit of a blob
  was flipped where its header says what it is, and the blob was written as it was. `check_fdt_blob` (the magic,
  `totalsize` against the file) runs at repack with the key and the file named; `split_fdt_blobs` at unpack refuses a first
  blob that is cut short and names the offset of a later one whose `totalsize` is a lie. A dtb with something behind its
  last blob (zeros, 0xFF, a trailer) is round-tripped now: it goes through `envelope.hpp` like the other wrappers (the
  fill as `pad_byte`/`pad_to`, the rest verbatim, a warning if a trailer that is not inert follows an edited blob). That
  was a real fidelity bug, found by hand on the way: `unpack` of such a file warned that an untouched repack would not
  give it back -- and it did not.
- **An OSIP image that is not told for one** (campaign 22, `unreadable-output`): without `osip_signature_file` and with the
  header garbled, the image written was the bootstub of an OSIP image without its header, which `unpack` refuses.
  `OsipImage::build` refuses a header that does not start with `"$OS$" 00 00 01` and a header-less image whose bootstub
  does not start with `FC FA BC 00`, and says why.
- **A claim of the manifest that the files do not carry out** (campaign 23, `unknown-output`): `prefix_kind=NOOK` with a
  `prefix.bin` that has a byte in front of the signing header. `check_prefix_kind` asks `identify` of the prefix (the name
  at byte 64, or 48 on a tablet, and the size of the header) before the prefix is written into an image.
- **The generic form of the last four**: `build_image_once` ends with `check_known_again`: what abr would write is peeled
  of its wrappers and detected again, and it must be an image of the type the manifest says; if not, nothing is written
  and the refusal says what it would have been taken for and that a file in front of the image, or a header, does not
  agree with the rest of the directory.
- **A tail of 4 GiB** (campaign 23, ASan): `ramdisk.meta` says `tail size 4294967295`. A tail is at most 1 GiB (the parser),
  and so is the ramdisk that is packed with it.
- **Versions read by `sscanf`** (campaign 23 and by hand): `os_version`, `os_patch_level` and `chromeos_preamble_version`
  accepted a sign, trailing text, an overflow (undefined behaviour) and an unknown value was silently 0. `get_version`
  ("N.N": two decimal numbers of 32 bits) and the strict `OsVersion::parse` ("14.0.0": one to three decimal numbers of at
  most 127; "2024-05": a year from 2000 to 2127 or 0000, a month of at most 15) refuse the rest, and name the key and the
  value (escaped).
- **The output is a file that was read** (campaign 24, `input-changed`): `-o` was `ramdisk.cpio`, which was a link to
  `manifest.txt`: the image was written through the link into the manifest that had just been read. `read_file` records
  every path it read (`Manifest::load` goes through it now: it had an `ifstream` of its own, with no size cap and a path that
  was not escaped), and `find_read_file` asks `fs::equivalent` of the output, so symbolic and hard links count; the refusal
  names both files. (A first version cleared the record before the keys and the manifest were read: it covers the whole
  process now.)
- **A patch that the image does not carry by what tells it** (campaign 26, `unreadable-output`): an AMONET-patched image is told
  by the word "microloader" behind byte 96 (Android Image Kitchen's signature, and abr's); a `microloader.bin` of noise was
  put on, and `unpack` of what came out read a boot image with 1024 bytes in front of it, its first page where the patch
  is ("unexpected end of data while parsing image"). `apply_amonet` refuses a microloader without the word, with the way out
  (`has_amonet=false`). And the generic check grew: `check_known_again` also compares the wrappers -- `has_chromeos`,
  `has_dhtb`, `has_blob`, `has_loki`, `has_amonet` of the manifest must be what `peel_wrappers` takes off the image that
  would be written (the format alone was right here: a boot image).
- **A header that would be read as another layout** (campaign 28, `unreadable-output`): `pxa_unknown=0x1000` on a Marvell PXA
  image; a PXA header is told by the word at byte 36 being no page size (and `tags_addr` above 8, and a page size at byte 44),
  so what was written was read as a plain header ("need 268435712 bytes"). The same family: a CAF device tree of 8 bytes or
  less is a header version. `BootImage::check_reads_back` reads the header that `repack_boot` built before anything is
  written, and it must be the same kind of header, the same version and page size and the same sizes of the parts.
- **Text the fuzzer cannot reach, found by looking for the same fault** (campaign 25 found the first, a PEM label in the
  message "no matching END line", with a control byte in it and as long as the file; it is escaped and cut to 64 bytes):
  the name of the ramdisk directory (the manifest's rule for a path refuses the bytes below 0x20, not a C1 control such as
  U+009B, which a terminal in UTF-8 mode takes for an escape sequence, nor a byte that is not UTF-8) in the messages of the
  archive that is changed twice, of a tail that is too big, of a `ramdisk.meta` that is wrong and of the archives left out;
  the name of a file in "too large for a cpio archive"; and the subject of the certificate and the target of an AVBv1 boot
  signature (text of the image: `info` printed a control byte in it as it was; found by hand, then in the note of the new
  signature and in the warning of a key that is not abr's).
- **Not findings**: twice in 14 000 runs AddressSanitizer's own start-up failed ("setrlimit() failed 1", status 86, nothing
  of abr had run, not again when the command was run again). The runner makes such a run again, up to three times.
- **The fuzzer** (campaign 24): a fifo that a mutator had put in the place of a file was opened by the next mutator that
  wrote to it, and the run hung for ever (a link to `/dev/zero` would have been written through as well); `file_kind` chose
  from a list that its own deletion had emptied. `open_regular` opens regular files and nothing else (a fifo, a device, a
  directory: refused, never waited for; a write does not follow a link).

### Verified by

- 21 new groups in the CLI suite (462 -> 483), all in a section of their own, "repack reads what it is given with care". The
  first 8 came with the first campaign: 55 numbers that are none or do not fit in the fields of boot, vendor_boot, vbmeta and
  dtbo; the edge of a 32-bit field and other spellings (`010`, `0X10008000`, upper case digits: the image of the same address
  is the very image); 17 counts; 31 flags, hexadecimal strings and sizes; 9 files that are not files (a directory or a fifo for
  the kernel or the manifest, a link to `/dev/zero`, `/dev/zero` as the image of `info`, `identify` and `unpack`); `-o dir/`;
  5 raw copies; 7 escape sequences in the manifest, in `ramdisk.meta`, in the name of a file of the tree and in the label of a
  PEM block (with the output filter off). The 13 that the later campaigns added: a dtb with something behind its last blob
  (zero fill, 0xFF fill, a trailer) comes back byte for byte; a dtb blob that is no device tree, or not as long as its header
  says; a dtb that is cut short or whose `totalsize` is a lie; an OSIP image whose header is not one; a Nook prefix that is no
  header and a wrapper that pushes the image out of place; a tail of the ramdisk of more than 1 GiB; an `os_version` or
  `os_patch_level` that is none; a ChromeOS preamble version that is none; an output that is a file that was read (also by a
  link or a hard link); the name of a ramdisk directory with a C1 control and a byte that is not UTF-8 in it (not under wine);
  an AVBv1 signature whose certificate subject and target have a control byte; a boot header that would be read as another
  layout (PXA, CAF). **All 21 fail on the binary of `04d347c`, the last commit with a green CI run (built beside the new one,
  its commands run under a time limit): `stoul`, `bad_alloc`, a fifo that waits for ever, "taken" for what is none, a
  control byte in a message, an image written that `unpack` does not read** -- and pass now.
- Unit tests: 40 000 random numbers over the alphabet of numbers and of what is not, against `std::from_chars` (the rule
  written again with the standard library), a table of 35 cases, flags, counts, sizes, levels, hex, a manifest of 200 000
  lines, and the file helpers (a directory, a link to a directory, a link to `/dev/null`, a name that ends in a slash); the
  text of a PEM label in a message; what a dtb blob is and where a dtb's blobs end; what an OSIP image is told by; the rules of
  `get_version`, `os_version` and `os_patch_level` written again, and every 32-bit word of a header read back as the same word:
  `abr_unit_tests manifest` 451 954 -> 492 063 -> **518 461** checks (g++-14, clang-20 and the ASan+UBSan build).
- Suites: g++-14 483/483 (all judges required), ASan+UBSan 483/483 with no report, clang-20 474/474, `abr.exe` under wine
  481/481; with the 14 real images and AIK's magic file, g++-14 487/487: the 13 real images that are images (the 14th is an
  ext4 filesystem, refused with that said) still come back byte for byte.

## Streams, decoders and names (29-31 Oct 2026)

What the CI run of `ee11ff0` (run 40763274252: five jobs green, the ASan job's `fuzz_repack.py` step red with a `terminal`
finding: the warning of `--ramdisk-from tree` printed the name of a file of the directory as it was) and a hand audit of every
message that prints what a directory or an image says turned up -- one class of faults each, all of them a `repack` that
said "done" and wrote what `unpack` would refuse, or a program that did what a stream or a manifest told it to.

- **A decoder did what the stream asked.** A gzip of 1.1 MB is a gigabyte; a zstd frame of run-length blocks is a
  thirty-thousandth of what it holds and the header of a frame can declare a terabyte. Every decoder stops at 1 GiB
  (`kMaxDecompressedSize`, what the largest image may be): "it would be more than 1024 MiB decompressed", a zstd frame that
  declares more is refused before anything is allocated, the buffers of the decoders that need one grow in steps so that the
  peak is about 1.5 times the limit. Measured on a gzip bomb of 1.1 MB: the old build unpacked it into 1.1 GB in 26.6 s with
  3675 MiB of memory, the new one refuses it in 3.6 s with 1605 MiB. The unpack of a stream that cannot be decompressed says
  which component it is and which codec. gzip and lz4 frames that are cut short still give the part that was there.
- **A damaged stream put in as it is.** `<prefix>_compression=none` with a file that begins like a stream of a codec (a
  gzip header, an lz4 or zstd magic ...) was written into the image as it was, and `unpack` of that image then refused it
  (the new mutator `file_stream` of `fuzz_repack.py` found it on `ee11ff0` within 8 seconds). A component that goes in as it
  is and begins like a stream is decompressed once before it is written (`check_unpacks_as_is`): the repack says which file,
  which codec and what is wrong, and writes nothing.
- **The name of a compression that abr does not know was "none".** `kernel_compression=gzipp` was taken for no compression (`value_or(Codec::NONE)`).
  It is refused with the list of the ones abr knows.
- **A name that a manifest value gives.** `segmentN_prefix` and `segmentN_role` of an ELF boot image start other keys of the
  same manifest and go into messages; any text was taken. They are names now (`Manifest::get_name`: letters, digits,
  underscores, 1 to 64) -- before, `segment0_prefix=a-b` wrote an image whose kernel segment is empty (size=0) without a word. The keys that a
  message names are shown (`key_shown`), whatever they hold.
- **Text of a directory in a message.** The name of a file in the `--ramdisk-from tree` warning and in "is built from the
  directory", in "is too large for a cpio archive" and in the two checksum errors of the cpio reader is quoted with
  `textquote::quote_shown` (a name that is plain is put in single quotes, any other in double quotes with escapes).

### Verified by (narrowly: the full matrix is run once, after the format work)

- `abr_unit_tests compression` (new): **642 checks** -- every decoder with limits on both sides of the size of the data (exactly
  the limit is taken, one more is refused, however the decoder's buffer grew), damaged streams, the empty stream, a zstd frame
  that declares a terabyte, streams that are a thousand times their own size; the test fails on each of 7 mutations of the
  decoders that were made one by one. `abr_unit_tests manifest` 518 513 checks (names, and keys in
  messages, are 52 of them).
- CLI suite: 6 new groups of "streams: what a decoder lets one become, what goes into an image as it is, the name of a
  compression", an extended `rp_odd` group (the "built from the directory" note, an odd file of the ramdisk with
  `--ramdisk-from tree`), and one group of 36 cases for the names of an ELF segment. **Five of the six stream groups, the
  extended group and the names group fail on the binary of `ee11ff0`** (the sixth is the bomb, which is not run under
  wine).
- Full runs before the last edit (the names, `501d515` and the tests of the streams): g++-14 490/490 with all judges
  required, ASan+UBSan 490/490 with no report, `fuzz_images.py --iterations 4` and `fuzz_repack.py --iterations 2` (CI's
  settings) found nothing, and neither did a longer campaign (seed 41, 2950 damaged directories); the next one (seed 42) was
  cut at 2400 of 2950 by a restart of the machine, with nothing found so far.

## U-Boot FIT images (done, 31 Oct - 1 Nov 2026)

A FIT image -- U-Boot's flattened image tree, what `mkimage -f image.its image.itb` makes -- is a flattened device tree whose
`/images` hold the kernel, the ramdisks and the device trees and whose `/configurations` say which of them go together. It
needed a layer for device trees first, three layers in all:

- **`abr::fdt`** (`include/abr/fdt.hpp`, `src/fdt.cpp`; commit `57e8331`): a blob as nodes and properties in blob order, the
  strings block as it was found (a name is looked up the way libfdt looks it up -- the first occurrence, or the tail of a
  longer name --, a new name is appended, nothing is taken out), the memory reservation map, the header words that are not
  sizes and the free space behind the strings. `Layout::canonical` says whether `build()` gives the blob back: it is false for
  NOP tokens, a property after a subnode, bytes that are not zero in the padding of a node name or in the free space, blocks
  out of order, a version other than 17 and a name that is not at the first place its text has -- such a blob parses, and
  is a plain device tree to the layers above. Depth, number of nodes, the length of a name and the size of the strings block
  are limited. *New on 1 Nov:* `Property::pad`, the bytes behind a value up to a multiple of 4, kept when one of them is not
  zero. `mkimage -k <dir> -r` leaves what was in its memory behind the value of `hashed-nodes` (it depends on the content); a
  signed FIT fell back to a plain device tree for that reason until the bytes were kept.
- **`abr::dts`** (`include/abr/dts.hpp`, `src/dts.cpp`; the same commit): a tree as device tree source and back -- strings,
  `<cells>`, `[bytes]`, `/bits/ 8|16|32|64`, `/incbin/("file")`, `/memreserve/`, comments --, with the line in every refusal.
  What a tree of a blob does not need is refused, not skipped: labels and references (`&x`), expressions and macros,
  `/delete-node/` and `/delete-property/`, `/include/`, `/plugin/`, a second root node, a node or a property twice. The bytes
  of `Property::pad` are the one thing that is not the language: they are a comment right behind the property,
  `hashed-nodes = "/"; /* abr: padding 98 3e b2 */`, which `dtc` and `mkimage` read as the comment it is and `abr` reads back
  (a comment that is anywhere else, or does not fit the length of the value, is an error).
- **`abr::fit`** (`include/abr/fit.hpp`, `src/fit.cpp`; 1 Nov): the images and the layout of a FIT.

### What the layout is

The data of an image is in the tree (`data`, `mkimage` without `-E`), or behind it: `mkimage -E` writes `data-size` and
`data-offset` (counted from the end of the tree, which is taken to be a multiple of 4), `mkimage -E -p N` writes `data-size` and
`data-position` (from the start of the file); `-B n` aligns what goes behind. `abr::fit::Layout` is the place (inline, offset,
position), `align` (the biggest power of two that every place of an image is a multiple of), `end_align` (the zeros up to a
multiple of it behind the last image, when there are some), `slack` (zeros behind the strings) and `tree_align`. The last one
was found against `mkimage` itself: `-E` pads the end of the tree to a multiple of its `-B` (`totalsize` is the end of the
strings, aligned), where without `-E` the free space is what `dtc` leaves (mkimage asks it for padding), which depends on how big
the tree was when `dtc` wrote it. `tree_align` is derived -- the smallest power of two `t >= 4` with `align_up(used, t) == totalsize` -- and kept as
`fit_tree_align`; when there is none the tree has `fdt_slack` zeros.

### unpack and repack

- `abr unpack`: `fit.its` (the tree as source, `data = /incbin/("kernel_1");`) and a file for every image: `kernel_1`,
  `fdt_1.dtb`, `ramdisk_1.cpio`, other types `.bin` (the file is named for the node: letters, digits and underscores, never a
  name of the manifest, of the envelope files or of a Windows device). The components go through the same pipeline as those of a
  boot image: the codec of a compressed image is found and kept (`<prefix>_compression`), what was read is replayed when the file
  is untouched, a ramdisk is also a directory with its `.meta` when it can be one, a trailer behind the FIT is `tail.bin` and the
  zero fill of a partition is `pad_to`. The manifest has `type=fit`, `fit_data`, `fit_align`, `fit_end_align`, `fit_tree_align`,
  `fdt_slack`, `fdt_last_comp_version`, `fdt_boot_cpuid_phys`, `fit_strings=kept` with `.abr_raw/fit_strings.bin`, and the hash of
  the text (`fit_its_hash`, to know that it was edited).
- A file that has `/images` and that `abr` cannot give back byte for byte is unpacked as the plain device tree it is, and
  `unpack` and `info` say why: a tree that is not laid out the way `dtc` and libfdt write one, images that overlap, an image with
  `data` and also `data-offset`, two images of one name, bytes that are not zero between the images, images some inline and some
  behind, a number that is not a 32-bit number where one is read, a tree that does not come back from its own text. `open()` finds
  this out by building the file again before it says yes.
- `abr repack`: the text is read again (`dts::parse`), the files go back into `data`, the layout is kept when no image changed
  size (the numbers `data-size`, `data-offset` / `data-position` of the text are used) and made again otherwise (each image at
  the next multiple of `align` behind the one before; the properties are written again, a new one first in its node as `mkimage`
  does). The hash nodes of an image whose data changed (a file that is not the unpacked one, an image put in, a `data = <...>`
  edited in the text) are made again: crc32 (four bytes, big endian), md5, sha1, sha256, sha384, sha512, `value` first in a node
  that has none; an algorithm abr does not know is left as it is and said. A compression property that does not agree with
  the codec the data is stored in is warned of.
- Signatures are never made again. When an image that a signature covers (its own, or one named by a configuration's
  `signature-N`) changed, the repack names the signatures that no longer match; when only the text was edited and there are
  signatures, it says so. `info` says how many there are. (`mkimage -F -k <keys> -r` signs an edited FIT whose data is in the
  tree again; the tests do that, and `-F` is not used on a FIT with data behind the tree: it writes `data` next to
  `data-offset`, and `abr` then reads the result as a plain device tree.)
- A FIT in the kernel field of a ChromeOS (vboot) blob is unpacked as a FIT inside the wrapper (it was one device-tree blob
  before): an untouched directory is the blob, a new kernel gives a blob whose signatures verify with the independent
  `tests/tools/chromeos_tool.py`.
- `abr identify`: "U-Boot FIT image (flattened image tree)". `abr info`: the description, the tree, one line per image (where
  its data is, type, arch, os, compression, load, entry, hash algorithms, signatures), the configurations.

### MD5 and SHA-384 in `src/sha.cpp`

The hash nodes of a FIT image use them, with the ones that were there. MD5 as in RFC 1321; SHA-384 is the SHA-512 core with its
own initial values and the digest cut to 48 bytes. `tests/tools/gen_sha_vectors.py` (Python's `hashlib`) makes 1008 vectors for each
of the five algorithms; `abr_unit_tests sha-check` finds 5040 vectors and no mismatch (the portable implementation: the
sandbox's CPU has no SHA extension, and md5 and sha384 have no hardware path in any case).

### Verified by (narrowly: the full matrix is run once, after the format work)

- Unit groups: `abr_unit_tests fdt` **11622 checks** (random trees, hand-built layouts, damaged blobs, the places of names, the dts
  syntax and its round trip, the bytes behind a value), `abr_unit_tests fit` **25513 checks** (random FITs -- data of every length,
  hash nodes of every algorithm, configurations -- through `open()` and `build()`, the layouts, the end of the tree, refusals, hash
  nodes, signatures, padding, damaged files).
- Files other tools made, `abr_unit_tests fdt-files` (58 files: 51 device trees of the real images, blobs of `dtc` with `-@`,
  `-p` and `-V 16`, FITs of `mkimage`): 56 are canonical and come back byte for byte; the other two are a text file and a version
  16 blob, refused / called not canonical as they should be. `fit-files` (41 files: FITs that `mkimage` made in the six layouts, signed ones among them, and the files that `abr` repacked of
  them; a few are in the list twice): 40 are FITs that come back byte for byte; the one that is not is `resigned_E8.itb`, the file
  `mkimage -F` made of an `-E` FIT, which has `data` and `data-offset` (refused with that reason, and unpacked as a plain device tree).
- CLI, the new group of `tests/run_tests.sh` (ten blocks, **152 checks**, run on their own): FITs made by `mkimage` in six layouts
  (the data in the tree, `-E`, `-E -B 8`, `-E -B 0x1000`, `-E -p 0x800`, `-E -p 0x1000 -B 8`) are unpacked, come back byte for
  byte and are named by `identify` and `info` (18); a kernel of another size in each layout is the file `mkimage` makes of the same
  text but for the clock it writes, with the hashes made again, `fit_tool.py verify` finding every hash right and `dumpimage`
  extracting the new kernel and the device tree behind it (36); a trailer and a zero fill (8); a file put into the ramdisk
  directory, `cpio` listing it and the md5 made again (12); a kernel and a ramdisk that are gzip streams, in two layouts --
  unpacked decompressed with the codec in the manifest, an untouched directory is the image, another kernel and a file in the
  ramdisk go back in as gzip streams whose hashes `fit_tool.py` finds right, `dumpimage` and `cpio` read them (20); edits of `fit.its` -- a load address changes that byte and nothing
  else, a compression that says gzip over data that is not is warned of, an image put in with a hash node that has an algorithm
  and no value gets its data, its place and its sha256 and is what `mkimage` makes of the same text (for the data in the tree the
  trees are compared, not the bytes: the free space is `dtc`'s) (14); signed FITs, two layouts (13); device trees that have
  `/images` and are not FITs (6); 19 refusals of `repack` (`fit.its` gone, a `fit_data` that is none of the three places, an
  alignment that is not a power of two, a syntax error and its line, a file of an image gone or outside the directory, images
  on top of each other, a tree grown into the first image, no `/images`, a value next to `/incbin/`, the strings of the tree gone
  warned of); a FIT as the kernel of a ChromeOS blob (6). **Negative control: on the binary of `ee11ff0`, which has no FIT, the
  group fails in all ten blocks** (PASS=0 FAIL=10). `tests/run_tests.sh` has the group before "paths that are not ASCII"; the
  judges are `mkimage` and `dumpimage` (u-boot-tools 2025.10 here), `dtc` 1.7.0 and `tests/tools/fit_tool.py`, a reader of FIT
  images of its own (the tree as libfdt reads it; the data where `data`, `data-offset` or `data-position` says it is; every hash
  with `hashlib`); `dumpimage` is in `ABR_REQUIRE_ORACLES` of the workflow.
- Not done in this round (the user's order of 31 Oct: all formats first): `tests/tools/fuzz_images.py` and `fuzz_repack.py` do not
  have a FIT as a seed yet; the new unit tests have not been validated by mutation (planned: the padding ignored by `build()`,
  dropped by the parser, never printed, a comment accepted anywhere, padding behind inline `data` taken, `recorded` sizes, hash
  nodes not made again, `tree_align` broken); CI has not run the group (the versions of `mkimage` and `dtc` of its Ubuntu may be
  other than the ones used here, and a different `mkimage` could write a tree in another way).

### Not claimed

- **No FIT image of a device has been tried** (none at hand); the images are those that `mkimage` and `dtc` make of a text of
  the tests, and a FIT that some other build system makes may be laid out in another way; `abr` then says that it is a plain
  device tree, and why.
- `abr` checks no signature (the key of a configuration, `required`, the `hashed-nodes` list) and makes none.
- `fit.its` is the part of the source language a tree needs: nothing that takes `dtc`'s preprocessor, labels or references.

## uImage: the names of the header fields (done, 2 Nov 2026)

`repack` read the four one-byte fields of a legacy U-Boot header -- operating system, architecture, image type, compression --
by name, from a table that had 3 operating systems, 8 architectures and 9 types, and took any name that was not in it for 0 without a
word; `unpack` wrote `unknown` for a value that was not in it. An image with another value did not come back: the CLI group made
for it, run on the binary of `ee11ff0`, finds that 40 of the 69 images that `mkimage` makes (one for every name of its lists)
come back different, and says "an untouched repack does NOT reproduce this image exactly" -- `-O netbsd`, `-A sparc`, `-A powerpc`,
`-T kernel_noload` among them (two more, `-A alpha` and `-O openbsd`, came back by luck: the lookup of the name `unknown` found
the lowest number that had no name).

- **The tables** (`include/abr/uimage.hpp`, `src/uimage.cpp`) are those of `mkimage` (u-boot-tools 2025.10): the names are the
  ones that `mkimage -O help`, `-A help`, `-T help` and `-C help` list (26 operating systems, 25 architectures, 7 compressions,
  11 types), the numbers are what it writes into the header for each of them (read from the files it made). The types are those
  that go into a legacy header; the others (`imximage`, `rkimage`, ...) are headers of their own, and a legacy image that has one of
  their numbers has the number. `invalid` is 0 for all four; `mkimage -T invalid` writes a kernel (2), so the test expects that.
  `x86` (3) was `i386`, and `fdt_legacy` is a name of mkimage for 8 (`flat_dt`): both are read and never written.
- **A value that has no name is its number** (`os=99`), in decimal or `0x` hex up to 255; "unknown" is gone. `repack` takes a name in
  any case (mkimage takes it so) or a number, and refuses anything else with the names that are known (alphabetical, as mkimage
  lists them) -- it was a silent 0.
- `mkimage -T firmware_ivt` writes a header whose size says more than the file has (the room for the CSF that a signing tool puts
  behind it): `abr` refuses such a file as truncated, as it does any, and the test completes that header (the size and the two CRCs)
  and keeps the type that `mkimage` wrote.

Verified by (narrowly): `abr_unit_tests manifest` 521455 checks (the group has the new `test_uimage_names`: every number of the four
fields has a name or is its own number and reads back, the names of the table with their numbers, case, the old names, numbers and what
is none); the CLI, two new blocks in `tests/run_tests.sh` (142 and 34 checks): 69 images that `mkimage` made are unpacked under their
names and packed to the same bytes, an image with values no table has (99, 77, 99, 66) is its numbers and comes back, `info` says them,
a name in any case, a decimal or a hex number is the same value, the old names are read, 17 wrong values are refused with the list.
**Both blocks fail on the binary of `ee11ff0`.** Not done: a real device's uImage with an operating system or a type outside
`mkimage`'s lists has not been seen (the numbers are kept anyway).

## The command line, the console and the tables of offsets (done, 2-5 Nov 2026)

The user's requirements of 2 Nov 2026 (also in the memory of the Claude side): `abr unpack -i <image> [-o <folder>]`, `abr pack -i <folder>
[-o <image>]`, `abr info -i <image>` (everything about an image without unpacking it), `abr help`, `abr version` (numbered
`1.YYYYMMDD.N`); without `-o` the output is made beside the input and named after it; format, signature and so on found by `abr` itself; every
test key inside `abr`, and `abr` one independent file; a compressed file of an image unpacked, with the codec, the level and the output
name recorded, and packed the same way again; at least two threads, one of which writes to the screen (a coloured progress bar); offsets and
sizes on the console and in the manifest.

- **The commands** (`6e3aa55`): as above. Without `-o`: `boot.img` -> `boot/`, `boot/` -> `boot.img`; `boot_new.img` when `boot.img` is
  there (the image a folder came from is not written over unless `-o` names it -- a deliberate deviation from "the name of the folder" so that
  a careless `pack` cannot destroy the original), and an `unpack` does not write into a folder it chose itself when that is not empty. Gone:
  `repack` (it is `pack`), `qcdt` (a folder of `.dtb` files and no `manifest.txt` is a QCDT table; a `manifest.txt` of `type=qcdt` with
  `page_size=` and `table_version=` says how), `-j` (`ABR_THREADS` stays), `--no-tree`, `--tree-only`, `--ramdisk-from` (a ramdisk edited as a
  file and as a folder: the folder wins and `abr` says so), and the key options. `identify` stays, out of the help, for the tests.
- **The version** is made when cmake configures (`cmake/AbrVersion.cmake`): 1, the UTC date of the commit that is built, and the number of
  commits of that day in its history (`ABR_BUILD_DATE` / `ABR_BUILD_NUMBER` override it); the workflow checks out the whole history for that.
  The number counts commits of the day, not builds: two builds of one commit have one version.
- **Keys** (`9b90957`): the keys of the signatures are files of the unpacked folder (`keys/avb_key.pem`; `keys/avb1.pk8` + `avb1.x509.pem`;
  `keys/chromeos.vbprivk` + `chromeos.keyblock`); without them `abr` signs with the AVB project's public test keys that are built in
  (`src/avb_testkeys.cpp`, made by `tools/gen_avb_testkeys.py`, with the SHA-256 of every source file and the MIT notice), chosen in this
  order: the key of the folder; none, when nothing the signature covers changed (the signature stays byte for byte); the test key whose public
  key is the image's own (a note says so); the first test key of the size the algorithm needs, with a warning that the public key in the
  image is then another one. ML-DSA vbmetas (libavb algorithm types 7 and 8) are read, listed and rebuilt when nothing changed; `abr` cannot
  make an ML-DSA signature (checked on hand-made images only: the OpenSSL here has no ML-DSA, so no image from a real signer was compared).
- **The console** (`99e1168`): everything written to `std::cout` and `std::cerr` goes to one thread (`abr::console::Printer`), so the threads
  that work never wait for the terminal and a line is never torn; the filter that writes what a terminal would act on as an escape moved
  there (per stream; `ABR_UNFILTERED_OUTPUT=1` turns it off, which the fuzzers use so that `abr`'s own quoting is what they judge). On a
  terminal a bar is drawn on the last line (gradient, share, stage, jobs, time) and taken away for every line that is written, so a pipe
  gets what is written; `NO_COLOR`, `ABR_PROGRESS=never|always` (`ABR_COLUMNS`), `TERM=dumb`, `COLORTERM`/`TERM`/`LANG` are honoured. The
  progress is real: `compress()` takes a callback (gzip in 1 MiB slices, the same bytes as before -- checked on a 133 MB kernel).
- **Offsets and sizes** (`fd31909`, `c75419c`): `unpack`, `pack` and `info` print one table -- offset in hex, size in decimal, of the header,
  every component, the wrappers (prefix, tail, fill) and the AVB footer with its vbmeta block, descriptors and public key -- and keep it
  as `layout_<part>_offset|_size|_unpacked_size` lines at the end of `manifest.txt` (`pack` ignores them and replaces the block). The table is
  made from the bytes that were taken apart / built / asked about, read again, so the three commands tell the same numbers. Every format has
  one: boot v0-v4 (and PXA), vendor_boot v3/v4 (fragments, table, bootconfig), dtbo, uImage (and the payload of it unpacked from its
  compression), FIT, QCDT, flattened device trees, vbmeta, ELF boot, KRNL, ASUS blob, OSIP, ChromeOS blobs -- and, later, the small images
  below.

Verified by the unit groups `console`, `layout` (every region that names a part: the bytes at `[offset, offset + size)` are that part, on
images made with the builders of `abr`) and the CLI blocks of `tests/run_tests.sh`; the numbers of the single full run are at the end of the
section "Judges, and who judges them".

## Compression: levels, libraries, damaged streams (done, 5-14 Nov 2026)

- **The level of every unpacked component is recorded and used again** (`f1ecebb`): `<part>_compression` and `<part>_level` (with
  `<part>_level_basis` saying how it is known); `pack` compresses a changed component again at that level, an untouched one is replayed
  byte for byte. bzip2 tells it in the header, gzip in the XFL byte and, without a mark, by making the same data again; lz4-legacy and zstd by
  making the first block / the first 256 KiB again at the levels in use; xz, lzma, lz4 frame and lzo have no level in their stream (the usual
  one is used) -- later `dbfb343` reads xz's from the dictionary of its first block and lzma-alone's `lc/lp/pb` and dictionary, and `9a26037`
  lzo's from the lzop header. The second try of a build that did not fit its partition lifts the level to the densest the decoders take, also
  for a component whose level is in the manifest.
- **zlib as a codec** (`dbfb343`): what the logo of a MediaTek phone holds for each picture. It is never found by content (two bytes that any
  data may start with): only a format that knows it is there, or `<part>_compression=zlib`, uses it.
- **The libraries at their newest** (`9a26037`), after the user's remark of 9 Nov that the pinned versions were old (zlib 1.4, LZ4 1.11, "where
  they worked on threads") and that LZO had been lost: `cmake/dependency_versions.cmake` names them -- zlib 1.4, LZ4 1.11.1, zstd 1.5.7,
  xz 5.8.4, bzip2 1.0.8 (the last release; the CVE of 2026 is in `bzip2recover`, which is not built), LZO 2.10 -- `-DABR_<LIB>_VERSION=`
  overrides one, `-DABR_DEPS_LATEST=ON` takes the newest release tag of every repository when cmake configures, `tools/check_deps.py` says
  which pin is behind, and `.github/workflows/deps.yml` runs it every week and builds `abr` with `-DABR_DEPS_LATEST=ON` and runs the codec
  unit tests on that (its first run found LZ4 1.11.1, which fixes an out-of-bounds write in `LZ4_resetStreamHC()` at levels 10 and up that
  1.11.0 has).
  *LZ4*: the frame compressor uses `nbWorkers` (the stream does not depend on the number of workers: the same bytes with 1, 2 and 8 threads at
  levels 1, 3, 9 and 12 on 60 MB, on Linux and under wine). What 1.11 costs: the HC levels 10-12 and level 1 make other bytes than 1.9 did, so
  the level of an LZ4-legacy ramdisk that an older `lz4 -l -12` made (Android's build) is no longer found; an unedited part keeps its bytes, an
  edited one is made again at level 12. *LZO* (lost since the first versions, which had miniLZO only): `third_party/lzo/` is the LZO1X family
  of LZO 2.10, unmodified (nemequ/lzo mirror, "Release 2.10"); levels are lzop's (1, 2-6, 7-9 = LZO1X-999 at that level; the default and the dense
  level are 9, what the kernel's build uses); 256 KiB blocks on parallel threads, joined in order. Judged by the real `lzop` 1.04 on eight
  inputs at `-1`, `-3`, `-7`, `-8` and `-9`: the blocks are the same bytes (the optimizer `lzo1x_optimize()` that lzop runs on levels 7-9
  was what a first version missed).
- **A stream that is cut short is told** (`5f22c7e`): measured on every codec, zstd, xz, lzma, bzip2 and lzo refuse a cut stream; gzip, zlib
  and lz4 frame returned what they had decoded without a word and lz4-legacy returned nothing. `decompress()` has an optional `damage`
  string; `unpack` warns for each component whose stream is not whole and says what `pack` does (an untouched one puts the stored bytes
  back, an edited one is packed as a whole stream of the data in it); `info` marks it in the table. A whole stream with other bytes behind it
  (zeros, a pad of 0xFF, a device tree behind a kernel) is not a damaged one.

Not done, and said: xz is written with CRC32; an LZMA-alone repack writes "size unknown" with an end marker; the lz4-legacy levels below
12 that an older `lz4` made are not recognised (above).

## The small firmware images of MediaTek and Qualcomm chips (done, 7-14 Nov 2026)

The user's request (2 Nov): `abr` should unpack the small firmware images -- preloader, logo, modem, splash and so on -- of MediaTek and
Qualcomm chips. On 7 Nov the user pointed at their own C++20 `mtklogorepacker` and `md1img_repacker` as a base (an own implementation in
C++26, the narrow places fixed) and at a gist about the partitions of MediaTek firmware that might help. The layouts are those of the tools
and loaders that make and read the images, all of them public (README.md, "What the sources of these formats are": MediaTek's `part_hdr_t`
and the GFH definitions of U-Boot's `tools/mtk_image.h`, the user's two tools -- the table of picture sizes of `mtklogorepacker` is in
`src/mtkimg.cpp` -- coreboot's `mbn_tools.py` and `qtestsign`, `logo_gen.py`, Magic-Splash-Wand, ...); they were read from read-only clones
(`git clone --depth 1`) and none of their code is in `abr`. The formats and their limits are in README.md ("Small firmware images of
MediaTek and Qualcomm chips" and the sections after it). Here: the decisions, and what was not seen.

- **`mtk_image`** (`9281edf`, `3cbf2fc`): the 512-byte partition header (`0x58881688`, with the extension `0x58891689`) of `md1img`, `lk`, `tee`,
  `scp`, `sspm`, `logo`, ...: every section a file with its compression taken off, the header fields kept in the manifest
  (`section<i>_*`), the alignment that placed the next header and the padding; an edited section moves the next ones; `pad_to` is a floor (a
  partition that is bigger than the content is kept as it is). A section that is a table of pictures (the logo) is a folder of PNG files: the
  pixel format is guessed from the sizes (`bgra8888`, `rgb565`, `bgr888`), the size of a picture from a table of the resolutions of MediaTek
  logos, a constant alpha is a manifest key, the zlib level is detected, a picture whose pixels did not change goes back as the very stream
  it was (`.abr_raw`), also when an editor re-saved the PNG. `abr::png` (`a5740f7`) is `abr`'s own PNG reader and writer (no libpng), judged
  by Pillow and ImageMagick. Limits of memory: 64 MiB a picture, 512 MiB the table. *No image of a MediaTek phone was at hand.*
- **MTK sub-header on a kernel or ramdisk of a boot image** (`6e660c9`): a header that is not the plain one is kept as a file
  (`kernel.mtk_header`, ...; `<part>_mtk_header_file`, `<part>_mtk_size_extra`); fields as in the loader's `part_hdr_t`. *Not seen on a
  device image.*
- **`mtk_preloader`** (`661df15`): the GFH chain (`FILE_INFO`, `BL_INFO`, `BROM_CFG`, `ANTI_CLONE`, `BROM_SEC_CFG`, `BL_SEC_KEY`, ...) with
  the device header and the BRLYT in front in a partition image; `FILE_INFO` is read as fields (`hdr_size`, `total_size`, `sig_size` are made
  again), the other headers are kept as bytes (`headers.bin`), the SHA-256 trailer (`sig_type` 1) is made again where it was that hash when
  the image was read, other kinds (3 and 5, which the real files carry) are kept with a warning when the image changed. Judged by five real
  preloaders from the public mtkclient loader collection (each comes back byte for byte); the other 833 files of that collection are the
  `MTK_BLOADER_INFO` record alone, which `abr` names and refuses. *The SHA-256 trailer was seen only on hand-built images.*
- **Qualcomm MBN** (`4087f28`, `70675a2`): flat images (headers v3/v5/v6/v7 and the 80-byte SBL header: metadata, code or the table of hashes, the
  signature, the certificate chain, the slack up to `image_size`) and ELF32/ELF64 with a hash segment (the hash table is recognised only where
  `abr` makes exactly that table: SHA-1, SHA-256, SHA-384, one hash per page for a paged segment). Sizes and pointers are made again where they were
  derived and kept where they were not; a layout that is not tidy is kept as a skeleton. `info` shows the header, the parts and the
  certificate chain (subjects, the OU attributes SW_ID, HW_ID, ...). **`abr` cannot sign**: after an edit `pack` says that the old signature no
  longer matches and leaves it. Split firmware (`.mdt`) and the NAND SBL preamble are recognised and explained, not opened. *Built by an
  independent Python writer and verifier (24 images in the first version of the driver); no MBN of a phone was at hand.*
- **Picture partitions** (`8b0be43`, `607e6f1`): Qualcomm `SPLASH!!` (one picture, or a table of up to 25; RLE24 or raw; the RLE24 writer is a
  transcription of `logo_gen.py`'s, equal except for a picture one pixel wide), OPLUS `SPLASH LOGO!` (BMP pictures in gzip streams, the
  `DDPH` preamble kept), Xiaomi `LOGO!!!!` (pictures as they are, whole 4 KiB units), Motorola `MotoLogo` (MotoRun pictures as PNG, others
  as files, empty slots kept). Found with the two real Qualcomm samples (`mm_splash.img`, `lp_splash.img`): their header says 0 blocks; that
  is now read and kept. Non-dense OPLUS / Xiaomi / non-aligned Moto layouts are refused with the reason. *Only the two Qualcomm samples are
  real; the others are the layouts of the sources.*
- **QCDT** (`8fab3fe`, `456abfe`): the Qualcomm device tree table (what `dtbTool` makes; versions 1-3) as a file for every tree and the
  entries in the manifest; made from a folder of `.dtb` files by `dtbTool`'s rules (entries from `qcom,msm-id`, `qcom,board-id`,
  `qcom,pmic-id`, sorted, every tree once, the page filled up, a whole page behind a tree that ends on one). A table that is not what
  `dtbTool` makes is refused by `unpack` with the reason. **Judged by the real `dtbTool`** (the Code Aurora one, LineageOS/
  android_device_qcom_common at a pinned commit, built by `.github/scripts/build_oracles.sh`, not part of this repository): from the first
  day in narrow runs (20 tables of 4 folders, versions, page sizes, forced versions: the same bytes), and since 16 Nov inside the suite
  (`qcdt_live.py`, `ABR_DTBTOOL`, required by the CI): 12 tables, among them the two trees of a real boot image, which make that image's
  table again. The table of that image (`boot_lk2nd.img`, version 2, 9 entries, 2 trees) is the only real one.
- **dtb partitions** (`a6ba735`, `3c48636`): trees at multiples of an alignment with zeros between them are separate trees (`blob_align` is the
  smallest alignment that explains all the gaps, which may not be the one the maker used; `blob<N>_pad` for gaps that follow no rule); what
  follows the trees is `tail.bin`, up to the fill of the partition (`pad_byte`, `pad_to`); an AVB hash footer at the end of the partition is
  understood like the one of dtbo and boot (the hash is made again after an edit; `avbtool verify_image` judges the result).
- **FAT volumes and GPT files** (`14e4d37`): named with their variant and size (a FAT volume by its boot sector and the number of clusters; a GPT
  by `EFI PART` at 512 or 4096), not unpacked: the modem partition (`NON-HLOS.bin`) is usually FAT. *Unpacking FAT is not implemented; it
  would be the next extension.*

## Judges, and who judges them (15-16 Nov 2026)

- **The live drivers** (`tests/tools/`): `mtk_live.py`, `mbn_live.py`, `splash_live.py`, `rle_parity.py`, `qcdt_live.py`, `aml_live.py` (22 Nov), `dtb_live.py`,
  `png_oracle.py`, with their writers (`mk_mtk.py`, `mk_gfh.py`, `mk_mbn.py`, `mk_splash.py`, `mk_fatboot.py`, `qcdt_check.py`) that share no
  code with `abr`, and the harness `livelib.py` (runs `abr`, counts checks, damages an image -- cut short, bytes changed -- and demands that
  `abr` refuses it with a message or takes it and gives back what it took). `run_tests.sh` runs them (`ABR_LIVE_MUTANTS` sets the number of
  damaged images; 6 under wine) and the fuzzers take every one of these images as a seed. Pillow and `cryptography` are judges of the suite
  (`ABR_REQUIRE_ORACLES` in the CI names them; so it names `dtbtool` now).
- **The judges are judged** (16 Nov): `tests/tools/sabotage_check.sh <abr> <directory>` runs the six drivers that run `abr` against the real one
  and against two copies of it (`tests/tools/abr_sabotage.py`) that change ONE byte -- in the image `pack` wrote, or in the biggest file
  `unpack` wrote. Result of the run of 16 Nov (6 drivers x 3, `ABR_LIVE_MUTANTS=2`): every driver passes with the real `abr` and fails with
  both copies; the lines that say so (`pack` / `unpack` copy): splash 94 / 3, rle 8 / 2 (`DIFFERENT`; and the CRC check of `abr`'s own PNG
  reader), mbn 81 / 35, mtk 33 / 46, qcdt 45 / 10 (with the real `dtbTool` at hand), dtb 22 / 26. (The first run of the idea, by a throwaway
  wrapper the day before, gave the same verdicts.) `png_oracle.py` is not among the six: it runs the unit-test binary, not `abr`.
  **22 Nov**: `aml_live.py` is the seventh driver (7 drivers x 3 again, `ABR_LIVE_MUTANTS=2`, the real QCDT and AML_ images at hand): all pass
  with the real `abr` and fail with both copies -- splash 94 / 3, rle 8 / 2, mbn 81 / 35, mtk 33 / 46, qcdt 33 / 10, aml 11 / 22, dtb 22 / 1 (the
  `dtb` driver now stops at the first tree that `dtc` cannot read, which is the one the copy damaged).
- **What reaches a terminal** (15 Nov): the sanitizer fuzz (ASan+UBSan build, `fuzz_images.py`) found, in its first campaign (3853 runs), three
  `terminal` findings: `info` of a MotoLogo image printed the control bytes of a picture name raw in the layout table. The same exposure was
  in the names of vendor ramdisk fragments, FIT images, OSIP command lines, MTK section names, MBN certificate subjects and OPLUS names.
  Fixed at the root: `textquote::escape_for_terminal` (control characters including tab and newline, C1 controls and bytes that are not UTF-8 as `\xNN`)
  is applied to every cell of the layout table, and the name column is cut on a UTF-8 boundary. Regression tests: the unit test
  `test_text_of_images` (hostile names through `layout::render` for Moto, vendor_boot v4 and OPLUS; group `layout` 7006 checks) and
  section 4 of `splash_live.py` (names with control bytes in the three containers: `info`, `unpack` and `pack` print nothing a terminal
  would act on, and the repack is the image; the section fails on the binary without the fix: 45 checks). The campaign after the fix: **8480
  damaged images, 30 837 runs under ASan+UBSan, no finding**; where an unpacked image did not come back from `pack` as the image (dtb 138,
  ELF boot 36, splash 3), `abr` had said so every time (silent: 0).

## The console again: a bar that stays, lines that fit (16-17 Nov 2026)

The user's report of 16 Nov (a phone, 56 columns, `abr unpack -i vendor_boot_ofox.img`): the bar looked good, but while the command
printed its information the bar jumped -- first on top, then below the table -- and the information was a mess, because the lines
were wider than the screen and the terminal broke them in the middle of words. Two ways were offered: print everything at the end, or
find something that looks right; and "the information in a column".

What was wrong: the printer took the bar away for every line and drew it again below, so the bar went down the screen with the
output, and the tables were made for 80 or more columns whatever the terminal was.

What it does now (`include/abr/console.hpp`, `src/console.cpp`, `src/layout.cpp`, `src/main.cpp`):

* **The bar stays and the lines wait.** While the bar is on the screen and the command is in progress (`progress::snapshot().active`), what
  the command writes to that screen is kept (`held`), and comes out in one piece -- the bar taken away first -- when the command is over
  or the printer stops. A pipe gets the same lines in the same order as before (checked byte for byte against the build before, for
  `unpack` and `info`). A flood (more than `kHeldLimit`, one mebibyte) is not made to wait: it comes out at once, the bar away for it and
  drawn again below. The stream that is not on the bar's screen (stdout redirected, stderr a terminal) is not held. `ABR_PROGRESS=always`
  draws the bar at once also where the output is no terminal, so that the tests can see it.
* **Lines that fit.** `console::wrap` (words, the blanks between words kept, the blanks at a break dropped; a path broken behind a `/`,
  else behind `- _ . , ; : = + @`, else where the room ends; UTF-8 characters, never bytes; parentheses kept together for the cells of a
  table) and `console::wrap_message` (a line that fits is left alone; else the continuation lines are indented under the value of a
  `key:   value` line -- the key at most 24 characters, the value starting before the middle of the line -- and by two blanks more than the
  line has otherwise). The printer does this for a terminal (or for `ABR_COLUMNS=N`, which makes a pipe do it too); tabs are
  expanded to 8 first; `ABR_UNFILTERED_OUTPUT=1` turns it off with the escaping.
* **Tables for a narrow screen.** `layout::render(layout, indent, columns)`: the wide table where the widest line fits, else the stacked
  one -- the numbers (`0xOFFSET`, the size right-aligned) in a column of their own, the name beside them when there is room (14 characters
  at least) or under them, the notes wrapped under the name. Nothing of what the wide table says is left out (a test checks that the
  words come in the same order).
* **`abr help`** is set for the terminal too: paragraphs reflowed to the width (at most 100), the table of commands side by side where it
  fits and stacked (the usage line, the description indented under it) where it does not.
* **`console::columns(fd)`**: `ABR_COLUMNS` (1 to 9999) before the terminal's width (ioctl, the console API of Windows), then `COLUMNS`, else 80;
  0 for a pipe or a file, so that what a script reads is the same everywhere. A bad `ABR_COLUMNS` (`abc`, `0`, `-3`, empty, too long) is
  not a width and is ignored.

How it was checked:

* unit group `console`: `test_wrap` (hand-computed examples and 6000 random cases of the properties -- no line wider than the width, the
  characters of the text in order, no blank at the end of a line, valid UTF-8, the indent is the one asked for), `test_hold` (the bar's
  frames have no line break; the held lines come after the erase and nothing after them; a line written when no command is in progress is
  not held; the flood comes out early), `test_printer_wrap` (a pipe is not wrapped; `ABR_COLUMNS=30` wraps; the hang under the value;
  tabs; an ESC counts as the four characters of its escape; unfiltered output is not wrapped; the cases of `columns()`); group `layout`:
  `test_text_narrow` (hostile names and big offsets at the widths 40 to 160).
* `tests/tools/console_live.py` (118 checks, in the suite): `info` and `unpack` at 40/56/80/120 columns on a pipe (no line wider than the
  columns, the words and the numbers of the plain text, the stacked table of a boot image), the real images (`ABR_REAL_IMAGES`) at 40/56/80,
  the help at five widths, and a pseudo terminal of 56 columns with a slow image: the bar is drawn at least twice (else a SKIP note), taken
  away once, no line break while it is there, nothing after the last line but the end of the line, and the text is the plain one.
  Skipped under wine, under an emulator and where there is no pty.
* sabotage: the unit tests fail on a build where the lines are not held (3 checks), where the flood valve is gone (3), where the group
  limit of `wrap` is `width - next` (the real bug found while writing the test; 3); the live driver fails where the narrow table is off
  (4 checks), where the continuation lines have no hang under the value (1 -- it **survived** the first version of the driver, which only
  compared squeezed texts; a check of the indent of the `cmdline` line was added) and where the bar is drawn after the end (8; the first
  mutant of this was an equivalent one, because `render_bar` of an inactive snapshot is empty, and the driver counted a bar that was
  never taken away as a run that was too short: that is a failure now, and `draw_bar` no longer remembers a bar it did not draw).

Not changed on purpose: the `file:`/`format:` labels of `info` stay as they are (tests and scripts read them). Not done: a terminal that
changes its size while the command runs is not followed (the width is read for every write, so the next lines are right,
and what was held is wrapped when it comes out, for the width of that moment).

## Device trees as text (done, 17-21 Nov 2026)

The request of 17 Nov: a dtb is not unpacked as far as `entry0.dts`, neither as a file of its own nor in a vendor_boot; whatever can be
unpacked to something a person reads and edits should be (kernel, ramdisk, dtb, ...). Use `dtc` as the model, but with `abr`'s own
implementation inside `abr`.

* **`abr::dts`** (`include/abr/dts.hpp`, `src/dts.cpp`; commits `973c0ec`, `b0b9eff`): the whole source language of `dtc` 1.7 compiled to
  the bytes `dtc` makes (`/dts-v1/`, `/plugin/`, `/include/`, `/memreserve/`, `/delete-*/`, `/omit-if-no-ref/`, labels, `&label`, `&{/path}`,
  `/bits/`, `/incbin/`, expressions, `-@` symbols, the padding behind the strings, blob versions 16 and 17), and a printer for abr's own
  plain style. Not read: the C preprocessor (`#include <...>`, `#define`: run `cpp` first, `abr` reads its output with the line markers), the
  other formats of `dtc`; not made: the style warnings of `dtc`. The judge is `dtc` 1.7.0 itself (a golden suite and `tests/tools/dtc_live.py`).
* **`abr::dtfile`** (`include/abr/dtfile.hpp`, `src/dtfile.cpp`): what a tree in an image is as a file. The source `entryN.dts` is written
  with the SHA-256 of its text in the manifest (`<slot>_text_hash`). When the text does not compile back to the very blob (an orphan
  string, free space behind the strings, a version 16 header, NOP tokens), the original bytes are kept in `.abr_raw/<file>.raw`
  (`<slot>_raw_hash`), and free space behind the strings is the number `<slot>_slack`. **Unchanged text: the original bytes. Edited text:
  compiled as `dtc` compiles it, with a note when that is not the original layout** (slack and the raw copy belong to the text that was
  written). A raw copy that does not match its hash is refused; a raw copy that is not there is compiled from the text; a tree that cannot
  be read or printed stays a `.dtb` and says why; a file that is not `.dts` is a binary blob and must be one (`check_fdt_blob`).
  `/include/` reads only inside the folder of the source.
* **Where it is used**: a standalone dtb (`entry<N>.dts`, the manifest's slots stay `blob<N>_file`), the dtb of boot v2 and vendor_boot
  v3/v4 (`dtb/entry<N>.dts`, slots `dtb<N>`; a dtbo table inside the section as `dtb/entry<N>.dts` with the slots `dtb_entry<N>`),
  `recovery_dtbo` of a boot image, `dtbo.img` (`entry<N>.dts`), QCDT (`dtb<N>.dts` in a file of its own, `dt/dtb<N>.dts` in a boot image;
  a folder of `.dts` or `.dtb` files with no manifest is made into a table as `dtbTool` makes it), the `flat_dt` images of a FIT
  (`fdt_1.dts`, with the hash of the image made again when the text was edited). The tables of the console have the trees as child rows
  of their section (`layout::tree_section`), and `unpack` has a stage `dts` on the bar.
* **Verified by**: unit groups `fdt` (11639 checks), `dtfile` (1008: each of the cases above, hostile sources, include confinement),
  `layout` (7667), `qcdt` (9996), `fit` (25513); `dtb_live.py` (411 checks) and `qcdt_live.py` (383, also against the real `dtbTool`);
  the dtb and FIT blocks of the suite, with a new block for the device tree of a FIT edited as text (3 layouts: the edit reaches the
  tree that goes in, the sha1 of the image is made again, `fit_tool`, `dumpimage` and `dtc` agree, the edited FIT comes back, a missing `;`
  is refused with the file and the line, the same tree as a `.dtb` is the same image); the 14 real images: 13 byte for byte (the 14th is
  a filesystem), two of them with a tree that a source cannot reproduce (a QCDT with slack: `lk2nd`; a vendor_boot with an orphan
  string: the Orange Fox one), both come back exactly and say why.
* **The trees glued to a kernel** (`Image.gz-dtb`, `zImage-dtb`, `Image-dtb`; `include/abr/kernel.hpp`, `src/kernel.cpp`, 21 Nov): 7 of the 10
  kernels of the real images have one to three trees (370 KB each in one of them) right behind the stream -- gzip's `unused_data` shows a gap
  of 0 -- and an edit of the kernel file dropped them without a word. `kernel::find_appended_trees` finds them (a scan for `d0 0d fe ed`, a
  header that holds together, the trees one behind the other with zeros between two, a tail of 64 KiB at most or zeros only, and the same
  cut as `split_fdt_blobs` makes), `unpack_boot` cuts them off before the kernel is decoded (the raw copy in `.abr_raw/kernel.raw` is the
  stream alone) and writes `kernel_dtb/entry<N>.dts` with the usual manifest keys (`kernel_dtb_count`, `_align`, `_tail_zeros`, `_tail_file`);
  `load_component` appends them before the MediaTek header is made; the layout has them as rows of the kernel. **Verified by**: unit group
  `kernel` (3083 checks: the header's plausibility, 3000 random layouts), five reports of the suite (the 8 codecs, each with three trees of
  different sizes: unpack, the sources judged by `dtc`, untouched repack, an edited tree, an edited kernel read by the real decompressor, the
  keys dropped, the count; five shapes: an uncompressed arm64 kernel, alignment, a signature, a fill, a gap; what is no glued tree; header
  version 2 with a dtb section, the MediaTek header; the refusals), four deliberate breakages of the code each caught by the report that
  should catch it, and the 14 real images (13 byte for byte; an edit of a tree of one of them is repacked in 0.4 s with the kernel and the
  other trees unchanged).
* **Not done**: the kernels of FIT, OSIP and ChromeOS images are not looked at for glued trees (those of a uImage, a Sony ELF image and a Rockchip KRNL image are,
  since 3 Dec: see "Glued device trees behind the kernel of a uImage, a Sony ELF image and a Rockchip KRNL image"); trees
  inside a compressed stream are not found; zeros between the stream and the first tree stay in the raw copy and go when the kernel is edited;
  a last tree that is cut short turns the whole search off (the kernel is left whole, as before). Other things in a boot image that are
  trees in disguise: Amlogic's `AML_` container in `second` is done (see below); plain trees in the `dt` and `second` fields of a boot image: done on 3 Dec (see "Plain device trees in the `dt` and the `second`").

## Amlogic's container of device trees: `AML_` (done, 22 Nov 2026)

Step b of the request of 17 Nov, for what `unpack` left as a file that a person cannot read or edit: the `second` of the boot image of an Amlogic
TV box (the TWRP recoveries for the S905, S912 and the like) is not a ramdisk or a kernel but the device trees of the boards of one family of
SoCs, in one file, and a partition of its own (`dtb`) holds the same on other boxes.

* **The format** (`include/abr/aml.hpp`, `src/aml.cpp`; written after `common/aml_dt.c` of the Amlogic u-boot and checked against the real
  file below): `AML_`, a version (1: ids of 4 bytes, 2: ids of 16 bytes) and the number of entries, three 32-bit little-endian words; an entry
  per board (`3 * id + 8` bytes: the ids of the SoC, the platform and the variant, the offset and the size of the tree); zeros up to a multiple of the
  page size; the trees, each at a multiple of the page size and followed by zeros up to the next one (a whole page of zeros when it ends on one --
  what `dtbTool` does). The offsets count from the start of the container, the size in the table is the padded size, u-boot does not read it, and
  several entries may point at one tree. An id is its text with spaces behind it up to the length of the id, in words of four characters of which each
  is stored reversed (u-boot reads a little-endian word, takes the characters from the top byte down and turns the spaces into NULs, so a space
  *inside* an id cannot be written, and `abr` refuses it). The page size is not in the container: `abr` takes the page size of the boot image first,
  then the usual ones (`abr::pages::candidates`, shared with QCDT, whose own copy of this code went into `include/abr/pages.hpp`), and records
  the one that lays the container out as it is in the manifest.
* **What `unpack` does**: a container is taken apart only when `aml::build` writes it again byte for byte (`parse` builds it and compares, and says
  what differs when it does not): a tree for every distinct blob as `dtb<N>.dts` (the usual `dtfile` source, with the raw copy when the text does
  not compile back to the bytes), and in the manifest `type=aml`, `version`, `page_size`, `entry_count`, `entry<K>_soc|platform|variant|dtb`,
  `dtb_count`, `dtb<N>_file`. In a boot image the same keys have the prefix `second_`, with `second_format=aml` and the trees in `second/dtb<N>.dts`
  (no `second_file`); a `second` with bytes behind the container, or one that `abr` cannot write again, stays the file `second` and says why in a
  note. `pack` builds the container from the manifest (all three ids of every entry are required, an empty one is written `entry<K>_variant=`;
  `second_file` together with `second_format` is refused, as is a `second_format` that is not `aml`). `info` and the layout table show
  `container: version 2, page size 2048, 2 entries, 2 device trees`, a line per board (`[0] gxl_p212_1g -> device tree 0`), and the offset and size of
  every tree in the layout (the boot image's `second:` line says it in one: `Amlogic device tree container, version 2, page size 2048, 2 entries, 2 device trees`).
* **Verified by**: unit group `aml` (22804 checks: the 124-byte header of the real file as a literal, an independent writer, 300 random
  containers, the layout rows, the refusals, and 22 deliberate breakages of `aml.cpp` made one at a time, 21 caught by the group -- the 22nd is an
  equivalent mutant), `layout` (7753, with an AML boot image), `qcdt` (9996, after the shared page code moved); `tests/tools/aml_live.py` (599
  checks, 335 with `ABR_LIVE_MUTANTS=2`; its writer and reader share no code with `abr` and read the file the way u-boot does; five sets of
  containers -- the layout of the real file, version 1, trees shared by entries, trees that end on a page, one tree -- each unpacked, judged by
  `dtc`, repacked untouched, edited, put into a boot image, and 84 damaged containers that `abr` has to refuse with a message or take and give
  back as it took them), 12 deliberate breakages of `src/` each caught by it, and the sabotage check (a changed byte in the image `pack`
  wrote: 11 failing lines; in the biggest file `unpack` wrote: 22). The sabotage check found two weak checks of the driver (`format: aml` was
  satisfied by `format: amlx`, the board names of `info` by the notes of the layout) and a layout offset nobody read; all three are tightened.
  The real `second` of `TWRP Recovery Amlogic S9xx.img` (77824 bytes, version 2, `gxl_p212_1g` and `gxl_p212_2g`, trees of 36670 and 37224
  bytes, page 2048, offsets 0x800 and 0x9800) is taken apart, the image comes back byte for byte, a tree of it made longer reaches the image
  and a reader written after u-boot finds it.
* **Not done**: a container is not made from a folder of trees (`dtbTool` derives the ids from the `amlogic-dt-id` property that the trees of the
  real file have -- `gxl_p212_1g` -- which would do for a recipe, as the QCDT tables are made from a folder); a container with ids that contain
  a space, with padding that is not zeros, or that another tool laid out in another way is refused by `unpack` as a file of its own, with the
  reason (`info` says `unpack: no, ...` and the same reason), and stays the file `second` in a boot image, with a note. (Zeros behind a
  container in a file of its own are the generic `fill`, kept.)

## `kernel_info/`: what a kernel says about itself (done, 25 Nov 2026)

Step c of the request of 17 Nov: learn from the kernel as much as there is to learn -- the build configuration, the symbol table, the
binaries glued to it, the initramfs built into it, the cryptographic keys, the text metadata -- save all of it in a folder named
`kernel_info`, and do not use it when the image is built again.

(6 Dec 2026: the key `--no-kernel-info`, which this section describes below, was taken out at the author's request -- the CLI is the five commands and
`-i`/`-o`, no other key -- and `unpack` always writes `kernel_info/`. What the section says about that key is how it was; the test now checks that the
key is refused like any unknown one.)

* **What `unpack` does** (`include/abr/kernelinfo.hpp` + `src/kernelinfo.cpp`: the analysis; `src/kernelinfo_out.cpp`: `summary.txt` and the
  files; `include/abr/kallsyms.hpp` + `src/kallsyms.cpp`: the symbol table; `main.cpp`: the calls and `--no-kernel-info`): beside every file
  `kernel` that is plain (its compression taken off, the glued trees cut away) it writes `kernel_info/` -- `summary.txt` (everything in one text,
  with the offsets), `config` (IKCONFIG: `IKCFG_ST`, a gzip stream, `IKCFG_ED`), `kallsyms.txt` (address, type, name, as `/proc/kallsyms`),
  `payload.bin` (what the compressed stream of a `zImage` or `bzImage` holds), `initramfs.cpio` + `initramfs/` + `initramfs.meta` (the folder made
  the way `ramdisk/` is; a second archive is `initramfs2.*`), `certs/NN-<CN>.der|pem` + `.txt` (subject, issuer, serial, validity, signature, key,
  sha256) and the PEM keys, `binaries/NN_<kind>_<offset>[_from_<codec>].elf|dtb|dts|txt|bin` (the vDSO, firmware, device trees with their
  sources, compressed streams that hold one), and `README.txt`. Boot and recovery images (headers 0 to 4), uImage, FIT (a folder for every
  kernel: `kernel_info`, `kernel_info_2`, ...), Sony ELF, Rockchip KRNL and Intel OSIP images are all hooked; the kinds of kernel that have a header are
  arm64 `Image`, ARM `zImage`, x86 `bzImage`, RISC-V `Image` and ELF, anything else is searched as a whole and called "kernel (no header that abr knows)".
  The offsets of the text and of the names are those of the file `kernel` (of `payload.bin` for a `zImage` or `bzImage`, and the second line of
  `summary.txt` says so).
* **Information only**: `pack` never reads the folder and the manifest never mentions it -- deleted, edited, replaced by a file or by a FIFO, the
  image comes back the same (checked). A second `unpack` replaces a folder that `abr` made (the first line of `README.txt` says so, `is_ours()`)
  and nothing else: a `kernel_info/` that is somebody else's is left alone, with a note; `--no-kernel-info` writes nothing and takes away one that
  `abr` made. The seven searches (the text, the configuration, the symbols, the streams, the plain archives, the certificates, the ELF files and trees) run side by
  side and are joined in the order of the offsets, so the result does not depend on the number of threads (1, 2 and 8 are compared).
  Nothing is guessed: a symbol table is reported only when its structure proves it, a stream only when it decodes, a certificate only when it
  parses.
* **The symbol table** is not marked in the kernel, so it is found by what `scripts/kallsyms.c` makes of it: the 256 tokens with the digits `0` to
  `9` in their places (0x30 to 0x39) and the index of 256 `u16` that proves them, the markers of every 256th name (4 or 8 bytes), the names (a length
  byte, an ULEB128 in 6.x), the number of symbols (`.long`, or the size of a pointer in old kernels), and the addresses in order -- absolute, or
  `s32` offsets from `relative_base`, or the x86-64 per-CPU variant -- with the alignment of each array (4, 8, or `.align 8` = 256 on ARM), both
  byte orders. One lesson of a real kernel: a table of 4-byte addresses behind zeros also reads as a sorted table of 8-byte ones (the first half of each
  number is zero), so the narrow reading is tried first; it is the other way round that is not sorted (a unit test of its own).
  Streams are looked for by their magic and the fields of their headers that can be checked on the spot (gzip, xz, zstd, bzip2, lz4 frame and
  legacy, lzo, lzma-alone) and decoded with `decompress(..., consumed)`; one that holds a cpio archive is an initramfs, any other is a file.
* **Verified by**: unit group `kinfo` (6462 checks: a writer of kallsyms tables in every layout and a matrix of 176 of them -- 3.x to 6.x, absolute,
  relative and per-CPU, 4 and 8 bytes, both byte orders, every alignment --, tables damaged in one place that must not be found, tables behind
  zeros, headers of every kind, DER certificates made by hand, cpio archives, ELF files and trees, what the writer puts in the folder, thread counts,
  cuts and flips that must never throw, noise that must give nothing); `tests/tools/kinfo_live.py` (2200 checks, 2320 with the real images; 13
  sections: a boot image with a plain kernel and every CLI behaviour above, a gzip kernel, header version 4, `zImage` and `bzImage`, glued trees,
  uImage, Sony ELF, KRNL, OSIP, a FIT with two kernels, 12 layouts of the symbol table, 110 runs on damaged kernels, the real kernels), which builds the kernels from what
  `cpio`, `openssl`, `dtc` and `gcc` make and judges the folders with the same programs (`cpio -t` lists the archive and the folder holds its
  files, `openssl x509` gives the serial, the dates, the key and the fingerprint of the text, `dtc` compiles every `.dts` to the blob that was in
  the kernel, `readelf` reads every ELF file) and with `zlib` (IKCONFIG, the payload of a `zImage`).
  **The real images**: 9 of the 14 carry a kernel. 8 symbol tables (40359 to 126517 symbols; 6 of them confirmed by the kernel itself: the address
  of `linux_proc_banner` in the table minus the offset of the banner `abr` found is where `"%s version %s ("` is, `__initramfs_start` is where the
  initramfs is; the other two, kernels 4.9.117+ and 5.4.125, hold only text symbols and have nothing to be confirmed by), 3 configurations (3022, 3349
  and 1678 options, `zlib` makes the same bytes), the one certificate of the 14 (`CN=sforshee`, RSA 2048, serial and sha256 as `openssl` says), the vDSO
  of 5 kernels (`readelf`), the initramfs of 8 (the default one: 3 entries in a gzip stream of 131 to 135 bytes) and a plain archive of 480 bytes in
  5.4.125; `boot_lk2nd.img` (a 295 KiB `zImage` of a bootloader) gives its header and nothing else. All images that went back byte for byte before still
  do (13 of 14; the 14th is the ext4 image that `abr` refuses with the reason). Every other unit group passes as before (21 groups).
  **The judges were judged twice**: the sabotage check changes one byte at a time in 57 places of the folder (the config, the listing, both
  archives, the files of the initramfs folders, every certificate file and the fields of its text, each kind of file in `binaries/`, `README.txt`,
  every field of `summary.txt`) and the driver has to fail on each: it found five places the driver did not read (the bytes of `initramfs.cpio`
  and `initramfs2.cpio`, the `flags` line, the byte order of the table of symbols, the line of a tree in a gzip stream), all are read now; then 12 deliberate breakages of
  `src/` (the order of the widths of the address table, the page size of the arm64 flags, the length of a plain cpio, a foreign folder removed,
  `--no-kernel-info` ignored, the label column of `summary.txt`, the payload offset of a `bzImage`, the sign of the relative offsets, the
  naming of a certificate, the name of the second initramfs, the one-line report, the name of a kernel without a header) -- each was caught by the
  unit group, the live driver or both.
* **Found on the way**: (1) the 4-before-8 reading of the address table above, on the 32-bit real kernels; (2) a label of 16 characters or more
  ran into its value in `summary.txt` (the column is 20 now, and there is always a blank); (3) the judge of a certificate told an RSA certificate from an EC one by
  the text of its CN (it goes by `openssl`'s output now); (4) the first layout of the test kernel put a tree 0x6000 bytes from the end, which is where the
  rule of "Device trees as text" takes a tree for a glued one (trees to the end of the field with only zeros or at most 64 KiB behind them) and the
  kernel was cut there -- the tree went to 0x5000, and the glued case has a test of its own; (5) the five judge gaps of the sabotage check above.
* **Not done**: a table of 256 symbols or fewer is not found (the markers prove nothing then); the kernel inside a ChromeOS (vboot) blob is not
  looked at; `initramfs.meta` is not judged by anything that is not `abr` (the ramdisk drivers judge the same writer); `abr info` does not say anything of
  the folder (it is written by `unpack` only); the two real tables in the relative layout (4.9.117+, 5.4.125) are text-only, and the real tables with
  data symbols are all absolute (3.14 to 3.18): the relative layout with data symbols is judged by the synthetic tables only (176 in the unit group,
  12 in the live driver).

## `kernel_info/binaries`: archives, and a stream is named by what it holds (done, 1 Dec 2026)

Point 2 of the request of 25/26 Nov: an image unpacked to `binaries/01_data_1981000_from_xz.bin`, which a hex editor showed to be a tar archive --
the check for archives, the extension that the signature says, or the archive unpacked.

* **Names by signature** (`include/abr/filetype.hpp` + `src/filetype.cpp`): a table of signatures, each taken only where it is proved -- a tar by the
  checksum of its header (the old V7 format too), a zip by its end record and the directory that it names, an `ar` library by its magic and a first
  member that holds together, a cpio by its header, the file systems by their superblocks, ELF/PE/DEX, pictures, scripts, `7z`/`rar`/`cab`, a text by
  every byte being well-formed UTF-8 with no control character but the white space. What a stream holds is looked at again, and a stream in a stream
  is decompressed too (the one in the kernel and three inside it; an inner stream has to be whole or followed by zeros alone):
  `NN_<kind>_<offset>[_from_<inner>...][_from_<codec>].<extension>` -- `01_tar_1981000_from_xz.tar`; what is not known stays `.bin`.
* **Archives as folders** (`include/abr/archive.hpp` + `src/archive.cpp`, `include/abr/utf8.hpp`): tar (V7, ustar, GNU, pax: long names and links,
  base-256 numbers), zip (zip64; stored, deflate, bzip2, LZMA, zstd; the CRC-32 is checked, an encrypted member is left out), `ar` (GNU and BSD names)
  and cpio (newc, crc, odc) are read into one tree that the writer of `ramdisk/` makes a folder of (`binaries/NN_..._from_xz/` and `.meta`, the owner,
  mode and time of every entry). Limits: 100,000 members, 256 MiB of data, 4,096 bytes of a name, 64 MiB of names; what a folder cannot hold is a
  note under the file in `summary.txt` (a name through `..`, a hard link that is a copy, an encrypted member ...). Archives that lie in the kernel as
  they are, not in a stream, are found too (a tar by `ustar` at byte 257 or by the checksum of an old header, a zip by its end record, zip64 as well,
  an `ar` library by `!<arch>`), and what is inside an archive that is found is not reported a second time as a file of its own.
* **Verified by**: the unit group `archive` (5228 checks: writers of tar, zip, `ar` and cpio that share no code with the readers, every kind of
  damage, the limits, a deterministic mutation fuzz, the table of signatures) and the group `kinfo` (6565 checks; the new part: archives in streams of
  every depth and as they lie); `kinfo_live.py` (2502 checks in 14 sections; the new one makes tar, zip, `ar` and cpio archives with `tar`, `zip`,
  `7z`, `ar` and `cpio`, puts them into kernels as they are and in streams of six codecs, one inside another, and judges the files, the names, the
  folders, the `.meta` and the lines of `summary.txt`; with the real images `tar -tf`, `7z l` and `ar t` list what `abr` took out of the kernels, and
  no `.bin` may be an archive to Python's `tarfile` or `zipfile`); the sabotage check (90 places now, 33 of them new: a changed byte in an archive,
  in a file of its folder, in a `.meta` or in a line of `summary.txt` is noticed in all 33); built and run with clang 20, with g++ 14 (the same counts)
  and with ASan + UBSan (clean).
* **Found on the way**: a zip64 and an old-format tar that lay in a kernel as they are were not found (the finder has them now); the hard link note
  had a wrong plural; the test fixtures drew their random numbers in an order that the standard leaves open (clang and g++ disagreed on the count of
  checks, one draw per statement now, the counts are the same); the live driver did not read the notes under an archive (it does now).
* **Not done**: `7z`, `rar` and `cab` are named but not unpacked; a stream that holds a file system is `.ext4`, `.squashfs`, ... and is not
  unpacked either (they are out of scope for `abr`).

## Root detection: Magisk, KernelSU, APatch (done, 25 Nov - 3 Dec 2026)

Point 1 of the request of 25/26 Nov: "is there root in the image: is it patched by Magisk / KernelSU / APatch". The command line stayed what it is (3 Dec: "we have strictly
`unpack`, `pack`, `info`, `help`, `version`" -- the switch `--no-root-info` that was written first was taken out again; the look is part of every `unpack`).

* **What is looked for** (`include/abr/rootinfo.hpp` + `src/rootinfo.cpp`): what each tool's own check looks for, never a name that happens to be somewhere.
  *Magisk*, in the ramdisk: confirmed by one of the three files that `magiskboot cpio ramdisk.cpio test` calls an image patched by (`.backup/.magisk`, `init.magisk.rc`,
  `overlay/init.magisk.rc`); the files of the patch next to them (`overlay.d/sbin/magisk*.xz`, `init-ld.xz`, `stub.xz` -- xz-decompressed, to see that an ELF file is inside --, the saved
  `.backup/init[.xz]`, `.backup/.rmlist`) are evidence, and traces alone without one of the three; the settings are the `KEY=VALUE` lines of `.backup/.magisk`; in the kernel `proca_magisk`
  (confirmed), `want_initramfs` and the 40 bytes of the RKP patch (traces). *KernelSU*: `kernelsu.ko` (an ELF relocatable object with `.modinfo`; its vermagic gives the KMI) in the
  ramdisk -- what `ksud boot-patch` tests for --, the capsule `KSULKM1` behind a kernel (`boot-patch-v2`; its SHA-256 of the module is checked), and KernelSU built in (`CONFIG_KSU=y`,
  three KernelSU symbols, or two of its strings; one string is a trace). *APatch*: the preset of KernelPatch in the kernel, taken when `kptools`' own test holds (offset =
  `kimg_size` rounded up to 4096, the saved first bytes start with an arm64 branch or `MZ` and a branch); the version is the one in the preset; the super key is **never shown**.
  *Other*: SuperSU's `launch_daemonsu.sh`, `sbin/su`, `init.xposed.rc` are told and do not count as one of the three. Nothing is guessed: Magisk's and KernelSU's versions are not
  told (the image does not hold them as a value).
* **Where it is wired** (`src/main.cpp`): `unpack` looks at every ramdisk on the threads that write the trees (one report each, put together in a fixed order by `rootinfo::combine`) and
  at every kernel (the kernel inside a zImage or a bzImage too: `kernelinfo::read_payload`), says `root: ...` on one line and writes
  `root_info.txt` only when there is a finding or a note; the file is replaced only when it is abr's (the first line), removed when a new unpack finds nothing, left alone and
  said so when it is somebody else's. The progress plan has a stage `root`. `info` says the same line for boot and vendor_boot images, with a line for each finding, and writes
  nothing. `pack` never reads the file.
* **Verified by**: the unit group `root` (79,485 checks: every layout of the three, names that must not match, a hostile text from the image that must not reach a terminal, the secret that
  must not appear in any output, damaged and cut ramdisks, capsules and presets, noise that must say nothing; the same count with clang 20, g++ 14 and ASan + UBSan, which are clean);
  the live driver `root_live.py` (822 checks without real data, 982 with it; the same with g++ 14 and under ASan + UBSan): the images are built the way the tools build them and put
  into boot v0, init_boot, vendor_boot v3 and v4; `info` has to say what `unpack` says; `pack` has to give the image back whatever happens to `root_info.txt`; replacing, removing, a
  foreign file, threads 1 and 8, damaged images; `readelf` judges the module of KernelSU. **Real data, read and never run**: the `boot_patch.sh` of the Magisk packages v27.0, v28.1
  and v30.0 gave the names (`.backup/.magisk`, `overlay.d/sbin/*.xz`), the settings and the byte patterns of the kernel (`proca_config` to `proca_magisk`, `skip_initramfs` to
  `want_initramfs`, and the 40 bytes of RKP are identical to the ones in `rootinfo.cpp`), and the driver builds ramdisks from those very commands with the programs of the packages; the real
  `kpimg-android` of KernelPatch 0.10.7, 0.12.0, 0.13.0 and 0.13.8 gave the header (the magic, the version as the bytes reserved/patch/minor/major, the flags, the compile time, 1352
  zero bytes of preset behind the 64-byte header), and the driver builds kernels around them: the version `abr` tells has to be the one in the file; the ten real images (boot,
  recovery, vendor_boot of phones, TWRP, lk2nd) are judged against the files of their own unpacked ramdisks and the bytes of their kernels: none is rooted, none is told so. The sabotage check
  (`ABR_SABOTAGE_ONLY=root tests/tools/sabotage_check.sh`, 28 places of `root_info.txt`, mode `SAB=root` of `abr_sabotage.py`) is noticed in all 28.
* **Found on the way**: names and values from an image reached the output unescaped (a terminal escape, a forged line) -- every such text goes through `textquote` now, with a test of
  hostile names; the first fixtures had a use after free (a pointer into a temporary report; ASan); `info` listed what it looked at in another order than `unpack` (ramdisk, kernel
  now in both); the live driver's judge of real images took the words "Magisk, KernelSU" of "no Magisk, KernelSU or APatch found" for a finding.
* **Not done, and why**: no boot image that was patched on a real phone by Magisk, KernelSU or APatch was at hand, so every positive case is built (from the real scripts and packages as far as
  they go, and the layout of the preset of `kptools` and the capsule of `ksud` from their sources); the preset layouts of older KernelPatch (the saved bytes 16 and 8 bytes earlier) are from the
  history of the source, not from an old patched kernel. The real tools were **not run**: the first plan was to run Magisk's `magiskboot` and KernelPatch's `kptools` as judges and
  patch real images with them; the sandbox's permission layer refused to execute downloaded binaries and that was not worked around. If the author wants that check it has to be done where
  those programs may run (`kptools -p -i kernel -k kpimg-android -s KEY -o patched`, then `abr info -i`; `magiskboot` through `boot_patch.sh`). It cannot say that a patched
  image is the one that boots, nor that a clean image means a device without root.

## Plain device trees in the `dt` and the `second` of a boot image (done, 3 Dec 2026)

What was left of the request of 17 Nov ("unpack everything that can be made readable and editable"): a boot image of header version 0 to 2 whose `dt` or `second` field
holds a dtb -- one tree, or several one behind the other -- was unpacked into a raw file (`dt.img`, `second`) that a person cannot read. (A `dt` that is a QCDT table and a
`second` that is an Amlogic `AML_` container were done before.)

* **What it does** (`src/main.cpp`, `src/layout.cpp`): a field that starts with the magic of a device tree (and has at least the 40 bytes of a header) goes through the machinery of the
  `dtb` section of the same image (`try_save_tree_section`, `load_tree_section`): the sources are `dt/entry<N>.dts` and `second/entry<N>.dts`, the manifest has `<field>_count`,
  `<field><N>_file`, `<field>_align` or `<field><N>_pad`, `<field>_tail_zeros` or `<field>_tail_file`, no file of the field itself is written, and `unpack` says, as always, that an untouched
  repack is the image byte for byte. A field that is no tree, or whose tree is cut short (a `totalsize` past the end of the field), is the file it was, with the reason in a note; a tree
  that cannot be read as a tree stays a `.dtb`. `repack` takes the trees of the manifest; a manifest that has the trees and the file (`second_file` + `second_count`) or the trees and the
  container (`second_format=aml`, `dt_format=qcdt`) is refused with the two keys named. `info` counts the trees in the line of the field (and in the line of the `dtb` of boot and
  vendor_boot images) and tells how many bytes follow the last one; the label of the `dt` line is `dt (QCDT):` only for a table; the layout of `unpack` and `info` has a row for each tree.
* **Verified by**: `dtb_live.py` (section 3; 930 checks in the driver now, 578 damaged-image runs): images with the field holding one, two and four trees, at alignments of 16 and 512,
  with gaps that follow no rule, with zeros and with a trailer behind the trees, each unpacked, judged by `dtc` (every source compiles to its tree), packed untouched (the image
  back byte for byte), edited (the tree that goes in is the one `dtc` compiles from the edited text, what follows it moves), a tree added and one taken out by hand in the manifest; a
  tree that is cut short and one that cannot be read; six manifests that contradict themselves; a file put in the place of the trees; the `second` and the `dt` holding trees at once; header
  version 2 with a `second` and a `dtb`; a vendor_boot; the image is read back by a reader written in the driver. Twelve changes made on purpose to the code (unpack, repack, `info`,
  layout), each noticed by the driver (one was not, until the "N bytes follow" text had a check of its own). Built with clang 20 and g++ 14 without a warning; the driver is clean under
  ASan + UBSan; the unit groups `layout`, `qcdt`, `aml` and the drivers `qcdt_live.py`, `aml_live.py` are as they were; of the real images ten unpack and come back byte for byte, the eleventh
  is an ext4 file system, as before.
* **Not done**: none of the real images has a plain tree in `dt` or `second` (the real `dt` is QCDT, the real `second` is `AML_`), so this is judged on images that the driver builds;
  the glued trees behind the kernels of a uImage, a Sony ELF image and a KRNL image are the next section; those of FIT, OSIP and ChromeOS images are still not looked at.

## Glued device trees behind the kernel of a uImage, a Sony ELF image and a Rockchip KRNL image (done, 3 Dec 2026)

The trees glued behind the stream of a boot image's kernel have been sources since 21 Nov (`kernel_dtb/`); the same kernels in the three other containers that `abr` unpacks
(`Image.gz-dtb` as the data of a U-Boot legacy image, as the kernel segment of a Sony ELF boot image, as the payload of a Rockchip `KRNL` image) were a file with the trees stuck to its end.

* **What it does** (`src/main.cpp`, `src/layout.cpp`): the kernel goes through the machinery of the boot image (`decode_component` with the cut, `record_component`, and the new `record_glued_trees`,
  which saves the trees as `<prefix>_dtb/entry<N>.dts` with `save_tree_section`; `load_component` already put `<prefix>_dtb_*` trees behind the stream for any prefix). The data of a uImage of type
  `kernel` or `kernel_noload` has the prefix `data` (`data_dtb/entry<N>.dts`, `data_dtb_count`, `data_dtb<N>_file`; the file `data.bin` is the kernel without them), the kernel segment of an ELF image
  the prefix of the segment (`kernel_dtb/`), the payload of a KRNL image that is no ramdisk `kernel` (`kernel_dtb/`). A uImage of another type, the other segments of an ELF image and the ramdisk of a
  KRNL image keep what is behind the data as data. `pack` puts the trees behind the stream before the sizes and checksums of the container are made (the two CRC-32 of a uImage, the segment sizes of the ELF
  image, the size and the Rockchip CRC of KRNL); an untouched pack is the image byte for byte. The layout of `unpack` and `info` has a row for each tree, at the offset in the image where the tree is
  (`data_dtb` at 64 + where the trees start; the file offset of the segment + ...; KRNL at 8 + ...); the first lines of `kernel_info/summary.txt` name the folder of the container (`data_dtb/` for a uImage).
* **Verified by**: `dtb_live.py` (section 4; 1339 checks in the driver now, 926 damaged-image runs, with the images of the part before): a uImage, a Sony ELF image and a KRNL image, each with a raw
  stream and a gzip stream and three trees of different sizes glued behind it; the image is read back by readers written in the driver (the two CRC-32 of the uImage, the segments by `elf_tool.read`, the
  Rockchip CRC of KRNL), `dtc` compiles every source to the tree that was glued, an untouched pack is the image byte for byte, an edited tree goes into its place and the others stay as they were, an edited
  kernel is a new stream with the trees behind it (the real decompressor of Python reads the gzip stream and finds the trees as the bytes that follow it), a manifest without the `_dtb` keys has no
  trees, the rows of the layout are checked at the offsets where the trees are, the summary of `kernel_info/` names the folder of the container, and a uImage that is a ramdisk keeps its data as one file.
  Twelve changes made on purpose to the code (for each of the three containers: the kernel not cut, the trees not recorded, no row for the trees in the layout; the wrong key of the rows of a uImage, the wrong
  offset of the rows of an ELF image, the folder in the summary always `kernel_dtb/`), each noticed by the driver (one was not, until the rows of the layout had their offsets checked, and the last one is
  noticed since the summary has its check). Built with clang 20 and g++ 14 without a warning, the driver is clean under ASan + UBSan; the unit groups `layout`, `legacy`, `kernel` and `kinfo` and the
  driver `kinfo_live.py` (2619 checks) are as they were.
* **Not done**: there is no real uImage, Sony ELF image or KRNL image with glued trees at hand (the real kernels with trees are the ones in boot images, which part one of this work already covers), so
  this is judged on images that the driver builds; the kernels of FIT, Intel OSIP and ChromeOS images are not looked at for glued trees.

## What the CI of 25 Nov showed, and what the fuzzer found on the way (4-5 Dec 2026)

The CI run 45538836538 (commit `4f140c9`) was red in two jobs; the other four were green. Looked at (the job logs, and the comments that the CI leaves on the commit; the artifact of the fuzzer
could not be downloaded from the sandbox, so what it held was looked for again here):

* **ASan job, the unit group `kernel`**: not a defect of `abr`. The test `test_find` took the first `at` bytes (20001 to 20013) of a kernel of 20000 bytes: a read of 1 to 13 bytes past the end of
  its own vector, which ASan stopped. The test builds the longer stream with filler now. (The same group had passed with clang and g++ without ASan, which is why it was not seen before.)
* **Windows job, one test of QCDT** (a source with a missing semicolon must say `bad.dts:`): a message that names a path of Windows said `"dir\\bad.dts": line 3`: `quote_shown`, which makes what a
  message shows of a name, put a text with a backslash in quotes and doubled it, as `quote` has to for a file. That is no fault of the test: a Windows user cannot copy a path out of such a message.
  `quote_shown` leaves a backslash alone now (a text that is in quotes for another reason has it doubled, as it must); `quote`, for what a file holds, is as it was. Unit tests in `manifest_test.cpp`.
* **ASan job, `fuzz_repack.py`**: one finding in 5050 runs, `allocation-size-too-big` in `operator new`. It could not be seen again with the seeds and the random numbers of this sandbox (three campaigns,
  one of them with the limit of ASan lowered to 1.1 GiB to see every large allocation: only legitimate ones, a 512 MiB buffer of the decompressors), so it was looked for in the code: every place
  where a number of the manifest is multiplied into a size. It is the **splash image** (`repack_splash`): `picture<N>_blocks` is a number of 32 bits, 512 bytes a block, and where the picture is
  coded again but the header was untouched, the data was padded to `blocks * 512` with no check -- `picture0_blocks=4294967295` asks for 2 TiB (`requested allocation size 0x1fffffffe00`, the
  request of the old binary under ASan, as in the CI log; without ASan a `std::bad_alloc`, or a machine with much swap that tries). The same key had a second fault that the fuzzer of this sandbox
  had found (`unknown-output`): in the branch that gives a picture back byte for byte, the number was written to the header as it was, so `picture0_blocks=6` for a picture of 37 blocks made an
  image that `info` and `unpack` of abr refuse ("the stream ends in a packet"). Fixed: a picture that is as it was cannot name fewer blocks than its data takes (0 stays allowed for the single
  picture: the images of Qualcomm's own say 0), the padding is made after the sum of what it makes is known (more than 1 GiB, the limit of every image of abr, is refused in words, naming the key),
  and the image is read again with the parser that `unpack` uses before it is written (`qc_problem`), so that a number that these checks do not know cannot make an image that abr refuses. No test
  had ever written a number into a `_blocks` key: `splash_live.py` has a section 5 now (8 targeted checks of the two finds, and 458 packs with 15 numbers for the first and the last picture of
  every image of Qualcomm's form, with the raw copies kept and dropped and the flag `last_padded` as it was and turned over: what is taken is read again by `info` and `unpack`, what is not says why
  and leaves no image). On the binary from before the change 45 of those checks fail (the two finds, and the same for 1 to 12 blocks of a picture of 37), on the new one none.
* **ASan job, the same search, a second place**: `<prefix>_lzma_dict`, the dictionary of an LZMA stream that the manifest names (up to 1.5 GiB, the greatest that a header may hold). liblzma asks for the
  memory of a dictionary when the encoder starts, about ten times its size -- 16 GiB for 1.5 GiB, and 2.25 GiB in the first `malloc` alone -- before it has looked at a byte of the data. The sanitizer stops
  that at 2 GiB; a machine without it said `lzma alone (en|de)coder init failed: rc=5 (these settings are not ones liblzma writes)`, when rc 5 is "not enough memory". Now `lzma_alone_memory` (liblzma's
  own `lzma_raw_encoder_memusage`) says what the settings take before anything is asked, and more than 2 GiB (`kMaxLzmaEncoderMemory`) is refused with the key, the memory and the limit, in `abr` and
  in the library function (a dictionary of 192 MiB takes 2081 MiB and is refused; 128 MiB takes about 1.4 GiB and is taken; 64 MiB, the greatest that `xz -9` and `lzma -9` use, takes about 700 MiB);
  `LZMA_MEM_ERROR` is told as what it is. No test had ever named a dictionary: a unit check in `levels` and a block of the matrix (four sizes refused, four taken and read back from the stream, the
  last four not under wine or an emulator).
* **The fuzzer again, with the parameters of the CI, on the sanitizer build that has the fixes** (`--iterations 2 --time-limit 900 --timeout 120 --jobs 2`, clang-20 with
  `-fsanitize=address,undefined`; the CI builds the same with g++-14): 1306 seeds (16 larger than 16 MiB skipped), 1071 unpacked, 2139 damaged directories, **5321 runs of abr, 0 findings**;
  `repack` took 953 of them and refused 1186 (each refusal said why in words; the most frequent are listed at the end of the log), 479 images were unpacked and repacked again. The CI run that
  found the splash number had 5050 runs and one finding.

What the fuzzer found when it was run again here:

* **`fuzz_repack.py` died with a finding in its hands.** A name that a mutator makes can hold a byte that is no UTF-8; `os.fsdecode` makes a surrogate of it, which the text file of the finding could
  not take (`UnicodeEncodeError`), and the whole campaign stopped. The finding is written with the escape now.
* **A name from the command line reached the terminal as it was** (the finding that stopped the campaign): the line `packed boot -> <the -o path>`, the title `layout of <name>`, `file:   <the -i path>` of
  `info`, `unpacked ... -> <folder>/`, `kernel_info: ... -> <folder>/kernel_info/`, `root: ... -> <folder>/root_info.txt`, and a few messages that name a file by the path (`read ... is not there`,
  `elf_layout_sizes does not fit ...`, `<the -i path>: <what the file is>`). The output filter that is on for a terminal hid it; the fuzzer runs without the filter to find what a message forgot.
  All of them are shown (`shown()`) now.
* **A name made a line of the manifest.** The header comment of every `manifest.txt` (`# abr boot manifest -- edit then `abr pack -i <folder> -o out.img``) and the comment of the layout block
  (`# layout of <the image> ...`) held the name of the folder or of the file as it was: a name with a line break in it (`two\nlines.img`) made the second half a line of its own in the manifest,
  where a hand-made name such as `kernel_file=/etc/passwd` would be a key. All the 24 header comments go through `shown()` and the layout comment through `escape_for_terminal`.
  A unit check (`layout_test.cpp`: every line of the manifest is a comment, a blank or a key that was there) and the section `names` of `console_live.py` (an escape sequence and a byte that is no UTF-8,
  a line break, a C1 control, a backslash; `info`, `unpack` and `pack` with the output filter off, as the fuzzer runs; skipped under wine, where Windows has no such names). Noticed by 8 of the
  checks on a build without the fixes and by none on the fixed one.
* **Two tests of the suite that passed for the wrong reason.** `tests/run_tests.sh` held that "without the filter stdout has the raw name" of the `packed` line: it was the line that forgot to escape
  that made the test pass; the test takes the escape as well now. And `kinfo_live.py` ran `zip`, `7z` and `ar` in the directory of what they pack with a path of the work directory that was relative
  (`run_tests.sh` gives it so), so that the pieces "zip, deflate", "zip, stored", "zip, bzip2", "zip64" and "zip, LZMA (7z)" were left out with a note and, for LZMA, the section stopped; the paths are
  absolute now, and those pieces are run.

### What a real image showed (5 Dec 2026)

A `boot.img` of a real device with KernelSU was supplied (`boot.7z`): 201,326,592 bytes, a whole partition of 192 MiB -- header v3, OS version 16.0.0, patch level 2026-07, a kernel of 28,655,640 bytes
that is not compressed, a gzip ramdisk of 1,261,493 bytes (2,772,736 unpacked, level 6), an unsigned AVB footer that protects the first 29,925,376 bytes. It is the first image of its kind that `abr` has
seen, and the first positive of the root detection that no test built.

* **Root**: `info` and `unpack` tell `root: KernelSU (built into the kernel)` with the three strings of the kernel as the evidence (`/data/adb/ksud` at 0x1428980, `u:object_r:ksu_file:s0` at 0x12887d6,
  `/data/adb/ksu/.allowlist` at 0x1201c98). `root_live.py` judges every real image whose kernel holds the first two strings by those strings themselves (one of eleven judged), and wants the line, the words
  "built into the kernel" and the string with its place in `root_info.txt`. Still not seen: an image patched by Magisk or APatch on a real phone.
* **Round trip**: unpack 1.3 s, pack 0.6 s, the image is **byte for byte** the one that was given; the hash check of the footer says OK. Three edits -- a file put into the ramdisk, one byte of the kernel
  changed, a kernel 100000 bytes longer (the protected size goes to 30,023,680) -- each give a footer whose hash descriptor `verify.py avb-footer` (nothing of `abr` in it) finds right, and the partition
  stays 192 MiB. The matrix does that now for every real image that has an AVB footer.
* **`kernel_info/`**: the configuration (5198 options, `CONFIG_KALLSYMS=y`), the initramfs (3 entries), one certificate, two ELF files (the vDSOs). **No symbol table**: a scan that is not `abr`'s (no array of
  offsets of the shape `kallsyms_offsets` has, no markers) finds none either, so the kernel was built, or later stripped, without it. What `summary.txt` said was "kernel built without CONFIG_KALLSYMS", which
  the configuration printed above it contradicted; it says now that the configuration says `CONFIG_KALLSYMS=y` and that the table is not in the image or is in a form `abr` does not know. A unit check, and
  `kinfo_live.py` scans the bytes of every real kernel for that array: to confirm a "none" and to show that the scan is not blind (it finds the array in the three real kernels that have a table of the
  relative kind).

### Verification of this work (5 Dec 2026)

* **Narrow, on three builds while the fixes were made** (clang-20 with `-Wall -Wextra -Wpedantic -Werror`, g++-14, clang-20 with ASan+UBSan; 0 warnings on the first two): the unit groups `levels` (1332
  checks), `kinfo` (6567), `kernel` (3083), `layout` (7841), `manifest` (522,866), `compression` (1810), `splash` (5650), `root` (79,485); the live drivers `splash_live` (2904 checks, also under ASan), `console_live`
  (143), `dtb_live` (1339), `kinfo_live` (2644: 10 real kernels with a configuration, 6 symbol tables confirmed by an independent scan, 1 kernel with `CONFIG_KALLSYMS=y` and no table), `root_live` (875: 11 real images
  judged, 9 with a ramdisk tree, 1 with KernelSU).
* **The fuzzer, with the parameters of the CI**, on the sanitizer build with the fixes (here, 4-5 Dec: 5321 runs; in the CI run of 5 Dec: 2445 damaged directories, **5782 runs of abr, 0 findings**; `repack`
  took 1019 and refused 1426, 495 images were unpacked and repacked again).
* **The one full local run** (`tests/run_tests.sh` on the clang-20 build, `ABR_REAL_IMAGES` with 12 files, no `ABR_REAL_ROOT_TOOLS`): **553 passed, 0 failed**, 16 minutes on 2 cores. The real image of 192 MiB went through
  the untouched repack, GNU cpio, the ChromeOS and Sony SIN wrappers, and the three AVB-footer checks by `verify.py`.
* **The CI run 47531556884** (commit `75cbe11`): all six jobs green, the numbers are in the table above. Why the CI has 564 and the local run 553 (compared line by line, the CI's clang-20 job with the local log):
  the CI has 3 comparisons with the third-party tools that the sandbox does not run (ChromeOS `futility --pack`, the developer keyblock of `vboot_reference`, the real `pxa-mkbootimg`), 19 checks that each judge named in
  `ABR_REQUIRE_ORACLES` is there; the check of dtc runs on the test sources of dtc too (`dtc_live`: 1200 checks in the CI, 474 here, where those sources are not at hand). The local run has the 11 checks of the real
  images (those are not in the repository). The local log names the judges it did without (`futility`, `sony_dump`, `elftool`; no real Magisk or KernelPatch).

### The release (6 Dec 2026)

* `main` was brought to the branch by a fast-forward (112 commits, `f6f5258` -> `b03ad0d`); the CI of that push, run 47608700196, is green on all six jobs
  (564 passed and 0 failed with g++-14, clang-20 and ASan+UBSan, 563 for arm64 under qemu-user, 561 for Windows under wine, android-arm64 builds; the
  `release` job is skipped, as it is on any push that is not a tag).
* A release is a tag `v<version>` (what `abr version` says: `1.YYYYMMDD.N`, the date of the commit and the number of that day's commits in its history).
  `.github/workflows/build.yml` has the job `release`: after every other job has passed on the tagged commit it publishes the three binaries, `SHA256SUMS`,
  `LICENSE` and `THIRD_PARTY_NOTICES.md`, with the section of `CHANGELOG.md` headed by the version as the text.
* **`v1.20261206.1`** (on `b03ad0d`) is the first release. The tag was made by the author: the session that wrote the commit could not push a tag (HTTP 403)
  or make a ref through the API (the proxy: "Write access to this GitHub API path is not permitted through this proxy"), and nothing was done to get around
  that. The run of the tag, 47617101303, passed all six jobs and the `release` job, which ran for the first time there: the page has `abr-linux-x86_64`
  (6446672 bytes), `abr-android-arm64` (4136032), `abr-windows-x86_64.exe` (5089280), `SHA256SUMS`, `LICENSE` and `THIRD_PARTY_NOTICES.md`; its text is the
  section of `CHANGELOG.md`; the sums that the job printed are the digests that the API gives for the three binaries; the job's own check said "tag:
  1.20261206.1; abr-linux-x86_64 version: 1.20261206.1".
* The key `--no-kernel-info` of that release was taken out at the author's request (see the section on `kernel_info/`): the commit that does it has the
  version `1.20261206.2`, and `CHANGELOG.md` has a section for that version above the one of `.1` (what changed, then the whole description: the page of
  the latest release has to tell what `abr` is; the section of `.1` stays as it was published).
  Local checks of that commit: the unit groups `kinfo`, `kernel`, `layout` and `console`, `kinfo_live.py` (2638 checks, 0 failed, with the real images)
  and the full matrix (553 passed, 0 failed, with the 11 real images; `futility`, `sony_dump`, `elftool` and the real Magisk and KernelPatch packages were not at hand).
* **`v1.20261206.2`** (on `03e780a`, which is `main` and the branch) is the second release; its page is titled `Same fix`, the author's words. The tag was made by the
  author too: `git push origin v1.20261206.2` from this session was refused again (HTTP 403), and nothing was done about that. The run of the tag, 47663198050,
  passed all six jobs and `release` (564 passed and 0 failed with g++-14, clang-20 and ASan+UBSan -- the fuzz of the repack there: 5765 runs, 0 findings --, 563 for
  arm64 under qemu-user, 561 for Windows under wine). The page has `abr-linux-x86_64` (6446672 bytes, sha256 `fc896bcc...`), `abr-android-arm64` (4135672,
  `4679b1af...`), `abr-windows-x86_64.exe` (5088256, `70873d05...`), `SHA256SUMS`, `LICENSE` and `THIRD_PARTY_NOTICES.md`; the sums that the job printed are the digests
  that the API gives; the job's own check said "tag: 1.20261206.2; abr-linux-x86_64 version: 1.20261206.2"; the text of the page is the section of `CHANGELOG.md`.
* The run of the push of `03e780a` to `main`, 47662381282: five jobs green at once. Its Windows job was slow, not stuck: that runner needed more than 70 minutes
  for the suite that the run of the tag did in 13 (the live drivers took 5 to 20 minutes each and the log went on with PASS lines). The log of a running job cannot
  be read through the API, so it looked like a hang; the session cancelled the run about seven seconds after `dtc_live` had passed, read the log, saw that it was slow,
  and ran the job again: attempt 2 passed (561 passed, 0 failed, 2 skipped, 13 minutes). A job that is only slow is not to be cancelled; the workflow sets no
  `timeout-minutes`, so a real hang would stop only after the six hours that GitHub allows.

## The kernel at a glance (30-31 Dec 2026)

The author wants the kernel version, its bitness and the rest to be seen right after `unpack` (as the old `kerver` of the utils told them). `unpack` now says, under
each `kernel_info:` line, and `info` says for every kernel: `linux` (the release), `arch` ("64-bit ARM64 (arm64 Image)"), `compiler`, `built` (build and builder).
The architecture: the header (arm64 Image, ARM zImage, `xloadflags` of a bzImage, ELF), else the ELF inside, the configuration, the vermagic, the compiler of the
banner, the names of the sources. `kernelinfo::read_identity` does it without a full `analyze`; `summary.txt` has a line `architecture`. Unit tests in
`test_identity` (kinfo), the whole suite passed locally with g++-14 (540 checks, 0 failures). On the branch `claude/kernel-identity` with a draft pull request;
not merged.

## Next steps (in order)

1. The user's requests of 17 Nov 2026, in this order (one commit per step; narrow checks while they are built, then the one full run):
   a. **The device trees as text wherever they are** -- done, the trees glued to the kernel of a boot image too (see "Device trees as
      text"); so are the kernels of a uImage, a Sony ELF image and a KRNL image (3 Dec); what is left of it (the kernels of FIT, OSIP and ChromeOS images) is part of step b; Amlogic's `AML_` container in `second` is done, and
      so are plain trees in the `dt` and `second` fields of a boot image (3 Dec).
   b. **Deeper than the first layer** for everything that has more inside it (the kernel, and what else `unpack` leaves as a file that a person
      cannot read or edit).
   c. **`kernel_info/`**: what can be learnt from the kernel -- the build configuration, the symbol table, the binaries glued to it, the
      initramfs inside it, the keys, the text metadata -- in a folder of its own that `pack` never reads. **Done** (25 Nov 2026, see
      "`kernel_info/`: what a kernel says about itself").
2. Then the one full run of the whole matrix, with the CI on all six jobs.
3. Housekeeping: AIK-like default levels as an opt-in, gzip OS-byte determinism, `zlib-ng` for faster gzip, splitting `main.cpp`, an atomic
   write of the manifest block that `pack` rewrites.
4. Not done, on purpose: CPIO odc/binary as trees and hard links, `loki patch`.

CI status of the branch: the newest runs are 47663198050 (the tag `v1.20261206.2`, commit `03e780a`, 6 Dec 2026, with the `release` job after the six) and 47662381282
(the push of the same commit to `main`; its Windows job was run again, see "The release"): all six jobs green in both -- 564 passed and 0 failed on x86-64 (g++-14, clang-20,
ASan+UBSan with fuzz runs of 5765 and 5785 and no finding), 563 for arm64 under qemu-user (1 skipped), 561 for Windows under wine (2 skipped); android-arm64 only builds.
Before them: 47617101303 (the tag `v1.20261206.1`) and 47608700196 (the push to `main`), commit `b03ad0d`, and 47531556884 (commit `75cbe11`, 5 Dec): the same six jobs
and the same pass counts; 45538836538 (commit `4f140c9`, 25 Nov) was red in two jobs -- the ASan+UBSan job (the unit group `kernel` read past its own vector; the fuzzer's
`allocation-size-too-big`) and Windows (one QCDT message that showed a path with a doubled backslash), see "What the CI of 25 Nov showed"; 44457320265 (19 Nov) and 44227684664 (18 Nov) were green on
all six jobs, 44186529977 (17 Nov) was red, and 44000758114 (commit `2cfef05`, 16 Nov) was green with 535 passed and 0 failed on x86-64, 534 for arm64 under qemu-user. Before those:
40763274252 (commit `ee11ff0`) had five jobs green and the fuzz step of the ASan job red (a `terminal` finding, fixed
in `501d515`); 40145515015 (commit `04d347c`, the bytes behind a uImage) was green on all **six** jobs: the
annotations of the jobs say "462 passed, 0 failed" for linux g++-14, clang-20, the ASan+UBSan build and arm64 under qemu-user,
"461 passed, 0 failed" for Windows under wine; android-arm64 only builds. The run before it, 40123468084 (commit `780f063`,
padding behind the components), was green on the same six (447 passed, 446 for Windows); 40038351307 (commit `7bccfc0`, the
tails of text fields) after it again (403 passed, 402 for Windows), and 39689458222 (commit `6e3ddd9`, hardening)
before that -- with `pipefail` in the workflow's shell, so a green that means something: 353 passed, 352 for Windows (whose
ASan job's fuzz step found nothing too). The runs before those (39020243483 for `750530f`, 38652019847, 38360970941,
37254228679) were green under the old shell, which could not have shown a failing suite.

### CI status: green as of commit `ea0206d` (run 35313499827)

The path here is worth recording since it involved real debugging, not
just "push and it worked":

1. First run (commit `43cb4cd`): all 3 jobs failed at the Build step,
   `logs` API 302-redirects to `productionresultssa1.blob.core.windows.net`,
   not in this sandbox's egress allowlist -- confirmed via the actual
   HTTP response, not assumed. `check-runs/{id}/annotations` (which
   doesn't redirect) only gave a generic "exit code 1". Added
   `.github/scripts/post_failure_log.py`, called from each job's
   `if: failure()` step, which posts the tail of a tee'd build.log as
   a plain commit comment via the API instead -- reachable from
   anywhere, no blob storage involved.
2. Second run (commit `38fd3d7`, diagnostics added): Build now
   *succeeded* on all 3 platforms (never confirmed why the first
   attempt failed there -- possibly transient), but Package failed on
   windows-x86_64/android-arm64 and Test failed on linux-x86_64.
3. Reproduced the mingw cross-build locally (installed mingw-w64 in
   the sandbox directly -- something the NDK build can't do here, no
   network access to dl.google.com) and got the real compiler error
   immediately: `fatal error: lzma.h: No such file or directory`.
   Root cause: `vendor_deps.cmake` never added an explicit
   `target_include_directories` for `liblzma`, unlike every other
   vendored dep. Native builds had been silently working all session
   because this sandbox had `liblzma-dev` installed system-wide from
   early pre-FetchContent experimentation, so `#include <lzma.h>` was
   quietly resolving to `/usr/include/lzma.h` while still *linking*
   the vendored static lib -- a header/library mismatch that happened
   to compile, masking the real gap. Confirmed the theory by removing
   `liblzma-dev` and rebuilding natively (still worked, using only the
   now-fixed vendored include path) and by rebuilding the mingw target
   (now produces a working `abr.exe`).
4. Third run (commit `ea0206d`, the fix): all 3 jobs green, all 3
   static binaries uploaded as artifacts.

Lesson worth keeping in mind for future work on this repo: a dev
package installed once for quick local iteration can silently mask a
real vendoring gap for the rest of a session. Prefer testing against a
cross-compilation target (even a locally-installable one like mingw)
over trusting a native build alone whenever "does this component
actually come from where I think it does" matters.


## Real device file validation + AIK format parity progress (this session)

The user sent a real vendor_boot.img from an OrangeFox recovery build
(`vendor_boot_ofox.img`, 64MiB) as the promised test case, plus links
to more (Yandex Disk `disk.yandex.ru/d/HbnFvaV-ihx0Tw` and Google Drive
`drive.google.com/drive/folders/1-kgXpos3bKC9NhoNBQls91pGXCT-sMOU` --
**neither is reachable from this sandbox** and the Google Drive
connector tool errored with "user didn't complete authentication", so
further test files need to come as direct chat uploads).

That one real file was extremely productive:
- Confirmed the core vendor_boot v4 multi-fragment/mixed-compression
  support (2 fragments, zstd + lz4_legacy) exactly as designed --
  content-level round trip was already perfect.
- Exposed a real gap: it has a trailing AVB hash-footer (unsigned,
  hash + property descriptor) after the vendor_boot content, which
  unpack correctly ignored (doesn't need it) but repack was silently
  dropping. Fixed generically for boot/vendor_boot/dtbo by reusing the
  existing VbmetaImage footer handling (`save_avb_footer`/
  `reattach_avb_footer` in main.cpp, named `*_avb_tail` at the time) rather than a vendor_boot-specific
  patch -- see git log for the full writeup. Whole 67108864-byte file
  now round-trips byte-for-byte. Added a synthetic permanent regression
  test mirroring this (18 tests total at that point).
- ~~Known limitation: an edited-and-repacked image keeps stale AVB
  hash-descriptor digests.~~ **Resolved later in this session**: the
  digests are now refreshed when the host changed (and a signed
  footer demands `--avb-key`); see "Round-tripping 14 real device
  images" below.

Followed up on the user's "Продолжай... тяни исходники, переделывай
под C++20" instruction to keep working through AIK format parity, per
the roadmap below. Studied AIK's actual `unpackimg.sh`/`repackimg.sh`
(osm0sis/Android-Image-Kitchen, AIK-Linux branch) for the real
detection cascade and orchestration, and its `bin/androidbootimg.magic`
for authoritative magic bytes/offsets for every format on the roadmap
list (BLOB, NOOK/NOOKTAB, CHROMEOS, DHTB, SIN, AOSP/AOSP_VNDR/AOSP-PXA,
ELF+MTK, KRNL, OSIP, LOKI, AMONET, QCDT, AVBv1/AVBv2 footers, Bump,
SEAndroid) -- this single file is the best reference for the whole
list and is worth re-reading rather than re-deriving; not vendored
into this repo (unclear/no stated license on that specific file).

Implemented and shipped, organized under `include/abr/legacy/` +
`src/legacy/` per the user's request to keep this separate from the
core AOSP-standard format code:
- **MTK sub-header** (`legacy/mtk.{hpp,cpp}`): wraps kernel and/or
  ramdisk independently inside an ordinary boot.img on MediaTek
  devices. 512-byte header, magic 0x58881688 LE, 0xFF-padded (not
  zero -- easy to miss), struct from osm0sis/mkmtkhdr's mtkimg.h.
  Wired transparently into `save_component`/`load_component` so it
  applies to any component (boot's kernel/ramdisk, vendor_boot's
  ramdisk fragments) uniformly.
- **DHTB wrapper** (`legacy/dhtb.{hpp,cpp}`): a 512-byte header (magic
  + SHA-256 integrity checksum, not a real signature) some
  Samsung/Qualcomm-based devices' bootloaders require around a whole
  boot.img, itself conventionally followed by a 16-byte
  "SEANDROIDENFORCE" footer and/or 4 bytes of 0xFF padding. Struct
  from osm0sis/dhtbsign's dhtbsign.c. Wired as a pre/post-processing
  step in `do_unpack`/`do_repack`, same pattern as the AVB tail.

Verification: compiled **real** `mkmtkhdr` and `dhtbsign` locally in
this sandbox (`gcc -o mkmtkhdr mkmtkhdr.c`, and dhtbsign + its bundled
libmincrypt sha256.c) and used them as independent oracles --
byte-identical round trips confirmed against both, including a
combined case (DHTB-wrapped + MTK-headered-kernel boot.img together).
This caught one real bug: `strip_mtk_header` never skipped the 4-byte
magic before reading size/name, misaligning every field by 4 bytes
(payload extraction was still correct, since that used a fixed offset
independent of the parse bug, but the recorded component type name
came out as garbage, e.g. "PM-C" instead of "KERNEL" -- a real
round-trip mismatch that a byte-identical check catches regardless of
whether the reference oracle is real or self-consistent). Fixed.
`dhtbsign` itself crashes on exit (double-free) but writes a complete,
correct file before crashing -- usable as an oracle regardless.

**Did not vendor mkmtkhdr.c/dhtbsign.c source into this repo** (unlike
mkbootimg.py): neither has a clear repo-level license, so the
permanent regression tests (`tests/run_tests.sh`) generate equivalent
fixtures directly in Python from this project's own documented struct
layout instead of redistributing that code. Real-tool verification
above was ad hoc (done once, this session, not repeatable via
`run_tests.sh`) -- 22/22 tests passing as of this update, all via
synthetic fixtures for MTK/DHTB specifically.

## Round-tripping 14 real device images

The user supplied 14 real dumps (`boot.7z.001-007`, "the lost files")
and a ChatGPT-written behaviour spec with the caveat "but it's not
exact -- think". The images are the ground truth; the spec was treated
as a hint and cross-checked (below). `tests/tools/roundtrip_dir.py`
unpacks and repacks every file and compares bytes.

| File | What it is | Before | After |
|---|---|---|---|
| `TWRP Recovery Amlogic S9xx.img` | boot v0, page 2048, sha1 id | identical | identical |
| `twrps905x4.img` | boot v0 | identical | identical |
| `boot (2).img`, `boot-sign.img` | 0x4040-byte BFBF/SSSS vendor wrapper around a boot v0, AVBv1 signature inside the payload, 236-byte signature trailer | not recognised (magic is not at offset 0) | identical; the AVBv1 signature inside reads VALID |
| `boot (3).img` | boot v0, page 4096, `id` = SHA-1 that also covers an (empty) dt entry | DIFF at 0x240 (the id) | identical |
| `boot (4).img` | boot v0 + AVBv1 `BootSignature` (2540-byte DER after the image, signed with the public AOSP test key) | DIFF: the DER blob was dropped | identical; signature VALID, and re-signing reproduces it byte for byte |
| `boot.emmc.win` | TWRP backup: boot v0 zero-filled up to 16 MiB | DIFF: output 8 MB, fill dropped | identical |
| `boot_32bit.img` | boot v1 + AVB hash footer | DIFF at the footer | identical |
| `boot_lk2nd.img` | lk2nd bootloader with a boot v0 whose header word 10 is a CAF/QCDT `dt_size` (8192) | unpack failed: "unsupported boot header version: 8192" | identical |
| `vendor_boot (2).img` | vendor_boot v4, 2 ramdisks, AVB hash footer | DIFF at the footer | identical |
| `vendor_boot_b-magisk_patched-27000.img` | vendor_boot v4 with an *empty* ramdisk table, page 2048, v3-sized `header_size` (Magisk/Amlogic style) | DIFF at 0x830, +2048 bytes | identical |
| `vendor_boot_ofox.img` | vendor_boot v4 + AVB hash footer | identical | identical |
| `vendor_dlkm.img` | vbmeta-footer partition with hashtree + FEC data between host and vbmeta | identical | identical (kept so while fixing the footer layout) |
| `recovery (2).img` | an **ext4 filesystem**, not a boot container | "unrecognized image format" | rejected with an explanation (filesystems are out of scope) |

4 of 14 identical before, 13 of 14 after; the 14th is intentionally
refused. Every file is now covered by a synthetic regression fixture
(`tests/tools/fixtures.py`), so the quirks stay fixed without needing the
real dumps.

### What the real files taught us

The recurring lesson matches the spec's own key rule ("keep what you do
not understand and give it back") -- but it applied to far more than
unknown *blocks*: it applied to header *fields*, to the bytes *around* the
container and to how a hash was *computed*.

- **Envelope** (`include/abr/envelope.hpp`): `[opaque prefix][container]
  [opaque tail][fill]`. The prefix is found by scanning the first 64 KiB
  for `ANDROID!`/`VNDRBOOT`; the tail is kept verbatim; a trailing run of
  >= 64 identical bytes is recorded as `pad_byte`/`pad_to` and the file is
  padded back to its original size after an edit. Nothing is dropped.
  If the vendor wrapper/signature data is kept while the container was
  edited, repack warns that it now describes the original image.
- **Boot `id`**: the scheme is detected by trying candidates against the
  stored value -- `sha1` (AOSP), `sha1_dt` (adds the CAF dt entry, even an
  empty one), `sha256`, `sha256_dt`, else `raw` (kept verbatim, never
  "corrected"). After an edit the id is recomputed with the same scheme.
- **Header word 10** (offset 40): <= 4 is `header_version`; 5..8 is an
  unsupported version (error); > 8 is a CAF/QCDT `dt_size` of a v0 header
  (osm0sis' `hdr_ver_max = 8`). The dt blob follows `second`.
- **Header fields kept although nothing parses them**: reserved words
  (v3/v4), a non-standard `header_size`, a non-standard
  `recovery_dtbo_offset`, non-zero data in the header page, and dumps whose
  last page was trimmed (`missing_tail_padding`).
- **vendor_boot v4** can declare no ramdisk table at all (one anonymous
  blob), at page 2048, with a v3-sized `header_size`.
- **AVB footer** (avbtool layout): `[host of original_image_size][zero pad
  to 4096][vbmeta blob][zero fill][64-byte AVBf footer at the partition
  end]`. The footer records the *unpadded* size, so a 2048-page host is
  usually *not* 4096-aligned. Hashtree footers keep tree/FEC between host
  and vbmeta, so `host_prefix` is kept as it was. The HASH descriptor digest
  is `H(salt || host)`; all three real footers verified against their host.
  After an edit the digests are refreshed; a signed footer (algorithm !=
  NONE) refuses to be rebuilt without `--avb-key`; a stale digest in the
  *source* is reported at unpack and left alone on an untouched repack.
- **AVBv1 BootSignature** (AOSP `boot_signer`): DER `SEQUENCE { INTEGER 1,
  X.509 cert, AlgorithmIdentifier sha256WithRSA, AuthenticatedAttributes
  { PrintableString "/boot", INTEGER length }, OCTET STRING signature }` at
  the page-aligned end of the image. Signed data = `image[0:length] ||
  DER(AuthenticatedAttributes)`, SHA-256, RSA PKCS#1 v1.5. The one in
  `boot (4).img` verifies with openssl against the public AOSP test key, so
  re-signing is feasible -- and `abr` now does it (see "AVBv1 boot
  signature, judged by two implementations" above).
- **BFBF/SSSS wrapper**: 0x4040-byte prefix (BFBF blocks at 0 and 0x100,
  SSSS sub-header at 0x4000); payload = boot image + AVBv1 DER + zeros, then
  a 236-byte trailer (148-byte signature + 88-byte `EEEE` TLV list). The
  SHA-1 at 0x140 covers `file[0x4000:EOF]`; `payload_size` is at 0x30,
  0x130 and 0x403c. The vendor RSA signature cannot be reproduced, so the
  wrapper is kept verbatim (not regenerated) and `abr` says so on an edit.
  The vendor that defined it is unidentified -- web searches found nothing.
- **Unpack self-check**: `unpack` now rebuilds the image in memory and
  compares it with the input, so a non-identical round trip is reported
  when unpacking rather than discovered on a device. Known case it flags:
  non-zero bytes in the page padding between components (abr zero-fills
  padding).

### Layering at repack

Build the container -> `Envelope::assemble` (prefix + container + tail +
fill) -> `reattach_avb_footer` (digests refreshed, vbmeta rebuilt, footer at
the partition end) -> DHTB wrap (outermost, recomputes its own SHA-256).

### Cross-check of the ChatGPT "UKA" specification

Useful as a checklist; wrong in places, and much wider than `abr`:

- *"boot v3-v4: header, kernel, ramdisk, **bootconfig (v4)**"* -- no.
  boot v4 adds a `boot_signature` (GKI) block after the ramdisk; bootconfig
  belongs to **vendor_boot** v4. abr implements both correctly.
- *"ramdisk_name[**16**], board_id[16]"* -- the AOSP vendor ramdisk table
  entry has `name[32]` and `board_id` = 16 x u32 (64 bytes), 108 bytes in
  all; confirmed on `vendor_boot_ofox.img` and `vendor_boot (2).img`.
- *"preserve unknown fields and tails"*, *"refuse to repack a
  contradictory header / out-of-range offsets"*, *"mark a signature invalid
  after a payload change"* -- right, and now actually enforced (see above).
- Stage 1 also lists **CPIO** (newc/crc/odc/binary), **MBN**, **FIT/ITB**
  and Qualcomm **ELF** loaders -- CPIO is done for newc/crc (odc and binary
  are kept as files, see below), FIT/ITB is done (1 Nov 2026, see "U-Boot FIT
  images"); MBN and the Qualcomm ELF loaders are not in abr yet (abr's ELF is
  the Sony boot-image ELF). Stage 2/3 (Rockchip, Amlogic upgrade packages, MediaTek
  logo/md1img, Tegra BLOB/BCT, Samsung tar.md5, sparse) is a different and
  much larger scope than "the boot-image family"; some of it already has a
  sibling tool in the suite (`tar_repacker`, `md1img_repacker`). Needs the
  user's decision before any of it is started here.

### Updated roadmap (next first)

1. ~~**AVBv1 BootSignature**~~ -- **done** (detect, verify, re-sign with the
   AOSP test key or `--avb1-key/--avb1-cert`; self-contained RSA).
2. ~~**CPIO ramdisk as a directory tree**~~ -- **done** for newc and crc
   (see "The ramdisk as a directory"); odc and binary archives stay files.
3. Remaining AIK parity: QCDT creation (`dtbTool`: a table made from
   several dtbs) and `loki patch` (the search in an `aboot.img`, loki's table
   of targets). Sony SIN, PXA, KRNL/RKCRC, AMONET, BLOB, OSIP, ChromeOS and
   the unpack / repack of LOKI are done, NOOK and SIN with synthetic fixtures
   only.
4. Spec stage 1 leftovers: MBN and the Qualcomm ELF loaders, CPIO odc/binary
   as trees and hard links (FIT/ITB is done). Spec stages 2/3: scope decision.
5. Housekeeping: CI should run the quirk suite; `main.cpp` is ~1200 lines
   and should be split per format.
