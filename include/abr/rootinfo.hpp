// SPDX-License-Identifier: GPL-3.0-or-later
//
// abr::rootinfo -- is an image rooted, and by what: Magisk, KernelSU or APatch.
//
// The three put root into a boot image in different places, and each leaves a structure that its own tools test for -- that is what is looked
// for here, in the ramdisk and in the kernel, and never a name that happens to be somewhere:
//
//   Magisk      the ramdisk. `magiskboot cpio ramdisk.cpio test` calls an image patched when one of three files is there:
//                   .backup/.magisk  (the settings of the patch: KEEPVERITY=false ..., and the SHA-1 of the stock image),
//                   init.magisk.rc, overlay/init.magisk.rc  (the layouts of the versions before it)
//               and that is what makes a Magisk finding "confirmed". What else the patch puts there is reported next to it: overlay.d/sbin/magisk*.xz and
//               init-ld.xz (the program, xz-compressed; abr decompresses it to see that a program is what is inside), the original init kept as
//               .backup/init(.xz), .backup/.rmlist (the entries the patch added). Without one of the three files these are "traces" only.
//               The kernel: the patcher renames the string proca_config to proca_magisk (Samsung PROCA) and, for the older devices that start
//               from the ramdisk of the kernel, skip_initramfs to want_initramfs, and rewrites the ten instructions (40 bytes) of Samsung's RKP check.
//
//   KernelSU    1. the ramdisk (a kernel module that init loads: `ksud boot-patch`): kernelsu.ko, which is what ksud itself tests for, with init
//                  replaced by ksuinit and the original kept as init.real; ksu_config (the settings of the module, one line of words),
//                  stock_image.sha1. The module is an ELF object, and its .modinfo tells the kernel it was built for (vermagic) and so the KMI
//                  (android14-6.1) that ksud picked it by.
//               2. the kernel image (`ksud boot-patch-v2`): a "capsule" behind the end of the kernel, which starts with KSULKM1\0, has the module in
//                  it, its SHA-256 in the header (it is checked here) and the settings of the module as text.
//               3. built into the kernel (a GKI or a vendor kernel that was built with it): CONFIG_KSU=y in the configuration that the kernel
//                  holds (CONFIG_IKCONFIG), kallsyms names that only KernelSU has (ksu_*, is_ksu_domain ...) or its strings
//                  (/data/adb/ksud, u:object_r:ksu_file:s0, /data/adb/ksu/.allowlist). Two of the strings, a symbol family or the configuration
//                  make it confirmed; one string alone is a trace. SUSFS (susfs_* symbols, CONFIG_KSU_SUSFS) is told as a detail of it.
//
//   APatch      the kernel only (KernelPatch: `kptools -p`). The kernel image gets the KernelPatch image appended at the next 4 KiB border behind it,
//               and in front of that the "preset": the bytes "KP1158" and two NULs, the version of KernelPatch, the build time, the sizes, the
//               first 8 bytes of the kernel as they were (the kernel's first instruction is changed to a branch into the preset), the super key (as text,
//               or its SHA-256 for a build with a root key), the settings, and behind the image the extra items ("kpe": the KPM modules and scripts that are
//               embedded). A preset is taken when what kptools tests for holds: its offset is the size the preset says the kernel had, rounded up to 4096,
//               and one of the places where the saved first bytes can be starts with an arm64 branch (or "MZ" and a branch).
//               The super key is NEVER shown: only whether the image holds it as text, as a hash or not at all.
//
// "Other": what Magisk's own test calls an image "patched by unsupported programs": sbin/launch_daemonsu.sh (SuperSU), sbin/su, init.xposed.rc. Told as
// traces; they are not one of the three, and `found()` does not count them.
//
// Nothing is guessed, and a version is told only when the image holds it as a field (APatch: the KernelPatch version in the preset). Magisk's and
// KernelSU's versions are not in the image as a value that can be told from the bytes of the programs: a number that is not proved is not shown.
// What abr reports is what is in the image. It cannot know that a patched image is the one that boots, or that a root that is not here is not on the
// device (a root that a running system adds, a bootloader that is unlocked, a module in another partition).
//
// The ramdisk is looked at as the kernel unpacks it: one cpio archive or several one after the other, a later entry over an earlier one with the same
// name, a leading "./" taken off. Nothing here writes: the caller prints and saves what summary() says. Never throws, whatever the bytes are.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "abr/byte_io.hpp"
#include "abr/kernelinfo.hpp"

namespace abr::rootinfo {

enum class Solution {
    Magisk,
    KernelSU,
    APatch,
    Other,  // an older su that is none of the three (SuperSU, a plain su in the ramdisk, Xposed): reported, but not "root by Magisk, KernelSU or APatch"
};
const char* solution_name(Solution solution);

enum class Strength {
    Traces,     // some of what the tool leaves, but not what its own check looks for
    Confirmed,  // what its own check looks for (or, for a kernel, a structure that is proved: the capsule's SHA-256, the preset's offset)
};
const char* strength_name(Strength strength);

struct Field {
    std::string name;
    std::string value;
};

// One thing that was found: `where` is what the caller called the place ("ramdisk", "kernel"), `what` what is there, short (a file name, a symbol, a
// string: ".backup/.magisk"), and `why` what it tells, as the rest of a sentence ("the settings of the patch; Magisk's own check looks for this file").
struct Evidence {
    std::string where;
    std::string what;
    std::string why;
};

struct Finding {
    Solution solution = Solution::Magisk;
    Strength strength = Strength::Traces;
    std::vector<std::string> methods;  // "patched ramdisk", "kernel module (LKM) in the ramdisk", "built into the kernel" ...
    std::string version;               // only a version that the image holds as a field (APatch: "0.13.9"); empty otherwise
    std::vector<Field> details;        // the settings the patch carries (KEEPVERITY=false ...), what the module was built for, the extra items of APatch
    std::vector<Evidence> evidence;
};

struct Report {
    std::vector<Finding> findings;
    std::vector<Field> checked;        // what was looked at, by the name the caller gave it: {"ramdisk", "123 entries"}, {"kernel", "24.1 MiB, 66321 symbols"}
    std::vector<std::string> notes;    // what is worth saying and is not a finding: a place that could not be read, a magic that is there and does not hold together

    // Is there Magisk, KernelSU or APatch (traces count)? An "Other" finding does not.
    bool found() const;
    // Is there something confirmed?
    bool confirmed() const;
    // Was anything looked at? (An image of a kind that has neither a kernel nor a ramdisk leaves this false, and `info` then says nothing about root.)
    bool looked() const { return !checked.empty(); }
};

// What `check_kernel` is given. `report`, when the caller has made one (kernelinfo::analyze), saves the searches for the symbols and the
// configuration; without it they are searched here.
struct KernelInput {
    std::string label;                           // "kernel", "kernel 2"
    const Bytes* bytes = nullptr;                // the kernel as it is in the image, decompressed
    const kernelinfo::Report* report = nullptr;
};

// Looks at a ramdisk (the decompressed bytes: a cpio archive, or several one after the other) and adds what it finds to `report`.
void check_ramdisk(Report& report, const std::string& label, const Bytes& ramdisk);

// Looks at a kernel and adds what it finds to `report`.
void check_kernel(Report& report, const KernelInput& kernel);

// Adds everything `from` holds to `into`: what was found in one place together with what was found in another (the findings of one solution become one
// finding, in the order of `into`). For the looks that run on several threads, each into a report of its own, put together in a fixed order afterwards.
// `from` is left empty.
void combine(Report& into, Report&& from);

// The file root_info.txt: all of the report as text. Its first line is what is_ours() looks for.
std::string summary(const Report& report);

// The one line for the console: "Magisk (patched ramdisk), KernelSU (built into the kernel)", or "none of Magisk, KernelSU, APatch (looked at ...)".
std::string one_line(const Report& report);

// The lines for `abr info` under that: one per finding and what it rests on. Empty for a report with nothing found.
std::vector<std::string> detail_lines(const Report& report);

// Is `text` (the start of a file) the start of what summary() writes? A file with that name that is not is somebody's, and is not touched.
bool is_ours(const std::string& text);

}  // namespace abr::rootinfo
