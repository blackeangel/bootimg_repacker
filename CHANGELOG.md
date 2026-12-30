# Changelog

The version of `abr` is `1.YYYYMMDD.N`: the date (UTC) of the commit that is built and the number of that day's commits in its history
(`cmake/AbrVersion.cmake`). A release is the tag `v<version>` on a commit of `main`. Its page has the binaries that the CI built on that commit --
they are published only when all six jobs (Linux x86-64 with g++-14 and with clang-20, the ASan+UBSan build with a fuzz run, Windows under wine,
arm64 under qemu-user, Android arm64) have passed there -- and, as its text, the part of this file under the heading of the version.

## Unreleased

**The kernel at a glance.** `unpack` says, under its `kernel_info:` line, and `info` says for every image with a kernel: the release (`linux:`), the architecture
and bitness (`arch: 64-bit ARM64 (arm64 Image)`), the compiler (`compiler:`) and the build and builder (`built:`). `kernel_info/summary.txt` has the line
`architecture` in its VERSION section.

## 1.20261206.2 -- 2026-12-06

**Changed since 1.20261206.1.** The key `--no-kernel-info` is taken out: the command line is the five commands with `-i` and `-o` and no other
key, and `unpack` always writes `kernel_info/` beside the kernel (`pack` never reads it, as before). Nothing else of the program is different.

**abr** is one static C++26 program, with no dependencies and no shell-outs, that takes the images of the Android boot family apart into a folder of
files you can read and edit, and builds them again -- byte for byte when nothing was edited:

    abr unpack -i ./input.img    -o ./output_folder
    abr pack   -i ./input_folder -o ./output_image.img
    abr info   -i ./input.img
    abr help
    abr version

**Files.** `abr-linux-x86_64`, `abr-android-arm64` (arm64-v8a) and `abr-windows-x86_64.exe`: one file each, nothing else to install (`chmod +x` the first
two). `SHA256SUMS` has their sums, `LICENSE` is GPL-3.0-or-later, `THIRD_PARTY_NOTICES.md` has the notices that have to travel with a binary.

**What it opens** (told from the file itself; `README.md` has a section for each): boot, init_boot and recovery images (header v0 to v4, Marvell's PXA
variant), vendor_boot and vendor_kernel_boot (v3, v4), dtbo, dtb, QCDT, Amlogic's `AML_`, vbmeta and AVB footers, U-Boot uImage and FIT, Sony ELF boot
images and SIN containers (read only), Rockchip KRNL, ASUS blobs, Intel OSIP, and the small firmware images of MediaTek (the preloader, `md1img`, logo,
`lk`, `tee`, ...) and Qualcomm (MBN, splash and logo pictures). The wrappers around them are kept and put back: MediaTek sub-headers, DHTB, amonet,
loki, ChromeOS (vboot) kernel blobs, the Nook, LG and Samsung headers and footers.

**How far it goes.** A ramdisk is a folder (permissions and symlinks in the manifest, multi-volume cpio included); a kernel comes out of its gzip, lz4,
zstd, xz, lzma, bzip2 or lzo wrapper; device trees are `.dts` sources (abr's own dtc, checked against dtc 1.7); splash pictures are PNG or BMP files; AVB
footers, vbmeta and boot signatures are made again when something was edited, with the key in the folder's `keys/` or, without one, a public test key
(abr says which). `unpack` also writes `kernel_info/` -- what a kernel says about itself: its configuration, the symbol table, the initramfs and the keys
inside it -- which `pack` never reads, and `info` and `unpack` say whether the image is rooted (Magisk, KernelSU, APatch).

**Verified.** The CI run of commit `b03ad0d`, the code of 1.20261206.1, which differs from this one by the key that was taken out and by the tests of it:
564 passed and 0 failed on x86-64 (g++-14 with every judge required, clang-20, the sanitizer build with a fuzz run of 5782 runs and no finding), 563 under
qemu-user arm64, 561 for Windows under wine. A full local run of this code with 11 real images of devices (boot, recovery and vendor_boot images, one of them
with KernelSU): 553 passed and 0 failed. The judges are the reference tools where there is one (dtc, dtbTool, mkimage, dumpimage, avbtool, GNU cpio, futility, mboot,
loki_tool, pxa-mkbootimg, ...) and independent writers and readers where there is not. The binaries on this page were built and tested by the CI run of
its tag; they are published only when all six jobs of that run have passed.

**Known limits.**
- The Android binary is built with the NDK; the CI does not run it (the same arm64 code runs under qemu-user as a Linux binary).
- Root detection has been seen on one real image (KernelSU built into the kernel); the other positives are images that the tests build. The version of
  Magisk or KernelSU is not told, only what in the image shows it.
- A ramdisk's hard links are not unpacked into the folder (that ramdisk stays one `ramdisk.cpio`), and only `newc` and `crc` archives become folders.
- Sony SIN is read and never written (v4 and v5 are not read); the firmware inside the small MediaTek images is kept as bytes; FAT volumes and GPT are
  recognised, not opened; MBN images cannot be signed, and the signatures of a FIT image are kept, not checked or made; filesystems (ext4, F2FS, EROFS,
  SquashFS) and sparse images are out of scope.

See `README.md` ("Not implemented (yet)") and `PROGRESS.md` for the details.

## 1.20261206.1 -- 2026-12-06

The first release.

**abr** is one static C++26 program, with no dependencies and no shell-outs, that takes the images of the Android boot family apart into a folder of
files you can read and edit, and builds them again -- byte for byte when nothing was edited:

    abr unpack -i ./input.img    -o ./output_folder
    abr pack   -i ./input_folder -o ./output_image.img
    abr info   -i ./input.img
    abr help
    abr version

**Files.** `abr-linux-x86_64`, `abr-android-arm64` (arm64-v8a) and `abr-windows-x86_64.exe`: one file each, nothing else to install (`chmod +x` the first
two). `SHA256SUMS` has their sums, `LICENSE` is GPL-3.0-or-later, `THIRD_PARTY_NOTICES.md` has the notices that have to travel with a binary.

**What it opens** (told from the file itself; `README.md` has a section for each): boot, init_boot and recovery images (header v0 to v4, Marvell's PXA
variant), vendor_boot and vendor_kernel_boot (v3, v4), dtbo, dtb, QCDT, Amlogic's `AML_`, vbmeta and AVB footers, U-Boot uImage and FIT, Sony ELF boot
images and SIN containers (read only), Rockchip KRNL, ASUS blobs, Intel OSIP, and the small firmware images of MediaTek (the preloader, `md1img`, logo,
`lk`, `tee`, ...) and Qualcomm (MBN, splash and logo pictures). The wrappers around them are kept and put back: MediaTek sub-headers, DHTB, amonet,
loki, ChromeOS (vboot) kernel blobs, the Nook, LG and Samsung headers and footers.

**How far it goes.** A ramdisk is a folder (permissions and symlinks in the manifest, multi-volume cpio included); a kernel comes out of its gzip, lz4,
zstd, xz, lzma, bzip2 or lzo wrapper; device trees are `.dts` sources (abr's own dtc, checked against dtc 1.7); splash pictures are PNG or BMP files; AVB
footers, vbmeta and boot signatures are made again when something was edited, with the key in the folder's `keys/` or, without one, a public test key
(abr says which). `unpack` also writes `kernel_info/` -- what a kernel says about itself: its configuration, the symbol table, the initramfs and the keys
inside it -- which `pack` never reads, and `info` and `unpack` say whether the image is rooted (Magisk, KernelSU, APatch).

**Verified.** The previous CI run of the same code (commit `75cbe11`; this release adds documents and the release job to it): 564 passed and 0 failed on
x86-64 (g++-14 with every judge required, clang-20, the sanitizer build with a fuzz run of 5782 runs and no finding), 563 under qemu-user arm64, 561 for
Windows under wine. A full local run with 11 real images of devices (boot, recovery and vendor_boot images, one of them with KernelSU): 553 passed and 0 failed. The judges are the reference tools where there is one (dtc,
dtbTool, mkimage, dumpimage, avbtool, GNU cpio, futility, mboot, loki_tool, pxa-mkbootimg, ...) and independent writers and readers where there is not.

**Known limits.**
- The Android binary is built with the NDK; the CI does not run it (the same arm64 code runs under qemu-user as a Linux binary).
- Root detection has been seen on one real image (KernelSU built into the kernel); the other positives are images that the tests build. The version of
  Magisk or KernelSU is not told, only what in the image shows it.
- A ramdisk's hard links are not unpacked into the folder (that ramdisk stays one `ramdisk.cpio`), and only `newc` and `crc` archives become folders.
- Sony SIN is read and never written (v4 and v5 are not read); the firmware inside the small MediaTek images is kept as bytes; FAT volumes and GPT are
  recognised, not opened; MBN images cannot be signed, and the signatures of a FIT image are kept, not checked or made; filesystems (ext4, F2FS, EROFS,
  SquashFS) and sparse images are out of scope.

See `README.md` ("Not implemented (yet)") and `PROGRESS.md` for the details.
