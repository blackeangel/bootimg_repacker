// SPDX-License-Identifier: GPL-3.0-or-later
//
// Checks of abr::rootinfo (include/abr/rootinfo.hpp). Run by tests/run_tests.sh as `abr_unit_tests root`.
//
// There is no patched image to try this on (Magisk, KernelSU and APatch are not on this machine), so every image here is built from what the tools'
// own sources say they write -- and what is NOT in an image is checked as much as what is:
//
//   * Magisk: the three files its own test looks for, in each of the layouts, with the settings file read the way it is written; the xz programs
//     next to it are decompressed to see that a program is inside; names with "./", archives one after the other with a later entry over an earlier
//     one; what is only a trace is told as a trace;
//   * the ramdisks of a TWRP recovery and of a plain Android image, which have files that LOOK like these (supersu/su, system/bin/magiskboot) and are
//     not: nothing is found in them;
//   * KernelSU: the module in the ramdisk (an ELF object whose .modinfo is read, the KMI taken from its vermagic), the capsule behind a kernel
//     (every field of its header is held to what the format says, down to the SHA-256 of the module; a byte changed anywhere in the header or the
//     module is not a capsule any more), and the kernel that has it built in (the configuration, the symbols, the strings: what is confirmed
//     by what, and one string alone is a trace);
//   * APatch: the preset of KernelPatch where kptools looks for it, with the version, the build, the extra items (KPM modules read from their
//     .kpm.info) and the super key -- which is NEVER in anything the library says, as text or as a hash, whatever way the image holds it;
//     a "KP1158" that is not at the place it has to be (a decoy in the kernel) is not a preset;
//   * the findings of one solution from different places (Magisk's ramdisk and its kernel patches) are one finding; "another su" is not one of the
//     three; the texts are printable ASCII;
//   * nothing throws, whatever the bytes are: every prefix of the fixtures, noise, and a byte changed anywhere in the headers.
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#include "abr/byte_io.hpp"
#include "abr/compression.hpp"
#include "abr/cpio.hpp"
#include "abr/kallsyms.hpp"
#include "abr/kernelinfo.hpp"
#include "abr/rootinfo.hpp"
#include "abr/sha.hpp"
#include "archive_writers.hpp"

using namespace abr;
using namespace abr::testing;

Bytes kinfo_kernel_with_symbols(const std::vector<std::string>& extra, uint64_t seed, size_t n);  // kernelinfo_test.cpp

namespace {

int g_failures = 0;
int g_checks = 0;

#define EXPECT(cond)                                                      \
    do {                                                                  \
        ++g_checks;                                                       \
        if (!(cond)) {                                                    \
            ++g_failures;                                                 \
            std::printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                 \
    } while (0)

#define EXPECT_MSG(cond, msg)                                                                      \
    do {                                                                                           \
        ++g_checks;                                                                                \
        if (!(cond)) {                                                                             \
            ++g_failures;                                                                          \
            std::printf("  FAIL %s:%d: %s -- %s\n", __FILE__, __LINE__, #cond, std::string(msg).c_str()); \
        }                                                                                          \
    } while (0)

using rootinfo::Evidence;
using rootinfo::Field;
using rootinfo::Finding;
using rootinfo::Report;
using rootinfo::Solution;
using rootinfo::Strength;

// --------------------------------------------------------------------------------------------------------------------------------- fixtures --

void set_le64(Bytes& b, size_t at, uint64_t v) {
    put_le32(b, at, static_cast<uint32_t>(v));
    put_le32(b, at + 4, static_cast<uint32_t>(v >> 32));
}

uint64_t get_le(const Bytes& b, size_t at, unsigned width) {
    uint64_t v = 0;
    for (unsigned i = 0; i < width; ++i) v |= static_cast<uint64_t>(b[at + i]) << (8 * i);
    return v;
}

std::string to_hex(const Bytes& b) {
    std::string s;
    char t[4];
    for (const uint8_t x : b) {
        std::snprintf(t, sizeof t, "%02x", x);
        s += t;
    }
    return s;
}

std::string hex_of(size_t v) {
    char t[24];
    std::snprintf(t, sizeof t, "0x%zx", v);
    return t;
}

// A file that filetype calls an ELF file: the magic, 64 bits, little endian, and noise.
Bytes elf_stub(size_t n, uint32_t seed) {
    Bytes b = pattern(n, seed);
    put_str(b, 0, std::string_view("\x7f"
                                   "ELF",
                                   4));
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    return b;
}

// A 64-bit little-endian ELF relocatable object that has one section made of NUL-separated strings: what a kernel module has as .modinfo and a
// KernelPatch module as .kpm.info.
Bytes make_object(const std::string& section, const std::vector<std::string>& items, uint16_t type = 1) {
    Bytes data;
    for (const std::string& s : items) {
        append(data, s);
        data.push_back(0);
    }
    std::string names(1, '\0');
    const size_t section_name = names.size();
    names += section;
    names.push_back('\0');
    const size_t shstr_name = names.size();
    names += ".shstrtab";
    names.push_back('\0');
    Bytes o(64, 0);
    put_str(o, 0, std::string_view("\x7f"
                                   "ELF",
                                   4));
    o[4] = 2;
    o[5] = 1;
    o[6] = 1;
    put_le16(o, 16, type);
    put_le16(o, 18, 183);  // EM_AARCH64
    put_le32(o, 20, 1);
    const size_t data_at = o.size();
    append(o, data);
    const size_t names_at = o.size();
    append(o, names);
    while (o.size() % 8 != 0) o.push_back(0);
    const size_t table = o.size();
    o.resize(table + 3 * 64, 0);
    set_le64(o, 0x28, table);
    put_le16(o, 0x34, 64);
    put_le16(o, 0x3A, 64);
    put_le16(o, 0x3C, 3);
    put_le16(o, 0x3E, 2);
    put_le32(o, table + 64, static_cast<uint32_t>(section_name));
    put_le32(o, table + 64 + 4, 1);
    set_le64(o, table + 64 + 0x18, data_at);
    set_le64(o, table + 64 + 0x20, data.size());
    put_le32(o, table + 128, static_cast<uint32_t>(shstr_name));
    put_le32(o, table + 128 + 4, 3);
    set_le64(o, table + 128 + 0x18, names_at);
    set_le64(o, table + 128 + 0x20, names.size());
    return o;
}

const char* kVermagic = "6.1.43-android14-11-g0123456789ab SMP preempt mod_unload modversions aarch64";

Bytes make_module(const std::string& vermagic = kVermagic) {
    return make_object(".modinfo", {"license=GPL", "author=weishu", "description=Android KernelSU", "name=kernelsu", "vermagic=" + vermagic, "srcversion=0123456789ABCDEF01234567"});
}

struct File {
    std::string name;
    Bytes data;
    uint32_t mode = 0100644;
};

File file(const std::string& name, std::string_view text) { return {name, bytes(text), 0100644}; }
File file(const std::string& name, const Bytes& data) { return {name, data, 0100644}; }

Bytes cpio_of(const std::vector<File>& files, const std::string& prefix = "") {
    cpio::Archive a;
    uint32_t ino = 1;
    for (const File& f : files) {
        cpio::Entry e = centry(prefix + f.name, f.mode, "");
        e.data = f.data;
        e.ino = ino++;
        a.entries.push_back(std::move(e));
    }
    return cpio::write(a);
}

Bytes joined(const Bytes& a, size_t zeros, const Bytes& b) {
    Bytes o = a;
    o.resize(o.size() + zeros, 0);
    append(o, b);
    return o;
}

const char* kMagiskConfig =
    "KEEPVERITY=false\nKEEPFORCEENCRYPT=true\nRECOVERYMODE=false\nVENDORBOOT=false\nPREINITDEVICE=sda12\nSHA1=0123456789abcdef0123456789abcdef01234567\n";

// What `magiskboot cpio` writes in a ramdisk of today (scripts/boot_patch.sh): init, the settings, the saved init, the programs.
std::vector<File> magisk_files() {
    std::vector<File> f;
    f.push_back({"init", elf_stub(3000, 3), 0100750});
    f.push_back(file(".backup/.magisk", kMagiskConfig));
    f.push_back(file(".backup/init.xz", compress(Codec::XZ, elf_stub(2500, 4))));
    f.push_back(file(".backup/.rmlist", std::string_view("overlay.d\0overlay.d/sbin\0overlay.d/sbin/magisk.xz\0", 50)));
    f.push_back(file("overlay.d/sbin/magisk.xz", compress(Codec::XZ, elf_stub(4000, 5))));
    f.push_back(file("overlay.d/sbin/init-ld.xz", compress(Codec::XZ, elf_stub(1500, 6))));
    f.push_back(file("system/etc/stock.rc", "service stock /system/bin/stock\n"));
    return f;
}

// A kernel: noise, so that no marker is in it by chance.
Bytes noise_kernel(size_t n, uint32_t seed) { return pattern(n, seed); }

// ------------------------------------------------------------------------------------------------------------------------------- helpers --

Report ramdisk_report(const Bytes& rd, const std::string& label = "ramdisk") {
    Report r;
    rootinfo::check_ramdisk(r, label, rd);
    return r;
}

Report kernel_report(const Bytes& k, const kernelinfo::Report* kr = nullptr, const std::string& label = "kernel") {
    Report r;
    rootinfo::KernelInput in;
    in.label = label;
    in.bytes = &k;
    in.report = kr;
    rootinfo::check_kernel(r, in);
    return r;
}

const Finding* get(const Report& r, Solution s) {
    for (const Finding& f : r.findings)
        if (f.solution == s) return &f;
    return nullptr;
}

bool has_what(const Finding* f, std::string_view part) {
    if (!f) return false;
    for (const Evidence& e : f->evidence)
        if (e.what.find(part) != std::string::npos) return true;
    return false;
}

const Evidence* evidence_of(const Finding* f, std::string_view part) {
    if (!f) return nullptr;
    for (const Evidence& e : f->evidence)
        if (e.what.find(part) != std::string::npos) return &e;
    return nullptr;
}

bool has_detail(const Finding* f, const std::string& name) {
    if (!f) return false;
    for (const Field& d : f->details)
        if (d.name == name) return true;
    return false;
}

std::string detail(const Finding* f, const std::string& name) {
    if (f)
        for (const Field& d : f->details)
            if (d.name == name) return d.value;
    return "<none>";
}

bool has_note(const Report& r, std::string_view part) {
    return std::any_of(r.notes.begin(), r.notes.end(), [&](const std::string& n) { return n.find(part) != std::string::npos; });
}

// For a report that is a temporary: what is asked is answered inside the one expression, and no pointer into it is kept.
size_t evidence_count(const Report& r, Solution s) {
    const Finding* f = get(r, s);
    return f ? f->evidence.size() : 0;
}

bool is_at(const Report& r, Solution s, Strength strength) {
    const Finding* f = get(r, s);
    return f && f->strength == strength;
}

size_t count_details(const Finding* f, const std::string& prefix) {
    size_t n = 0;
    if (f)
        for (const Field& d : f->details)
            if (d.name.rfind(prefix, 0) == 0) ++n;
    return n;
}

bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

// Every text the library makes is printable ASCII, a finding is never empty, and the first line of the file is the one that is_ours() knows.
void check_texts(const Report& r, const std::string& what) {
    const std::string one = rootinfo::one_line(r);
    const std::string all = rootinfo::summary(r);
    const auto clean = [](const std::string& s, bool lines) {
        for (const unsigned char c : s)
            if ((c < 0x20 && !(lines && c == '\n')) || c >= 0x7f) return false;
        return true;
    };
    EXPECT_MSG(clean(one, false), what + ": one_line is printable ASCII");
    EXPECT_MSG(clean(all, true), what + ": summary is printable ASCII");
    for (const std::string& l : rootinfo::detail_lines(r)) {
        EXPECT_MSG(clean(l, false), what + ": a detail line is printable ASCII");
        EXPECT_MSG(l.size() <= 200, what + ": a detail line is short");
    }
    EXPECT_MSG(rootinfo::is_ours(all), what + ": summary starts with what is_ours() knows");
    for (const Finding& f : r.findings) EXPECT_MSG(!f.evidence.empty(), what + ": no finding without evidence");
}

// The secrets are in no text at all.
void check_secret_absent(const Report& r, const std::vector<std::string>& secrets, const std::string& what) {
    std::string everything = rootinfo::one_line(r) + "\n" + rootinfo::summary(r);
    for (const std::string& l : rootinfo::detail_lines(r)) everything += l + "\n";
    for (const std::string& s : r.notes) everything += s + "\n";
    for (const Finding& f : r.findings) {
        everything += f.version + "\n";
        for (const Field& d : f.details) everything += d.name + " " + d.value + "\n";
        for (const Evidence& e : f.evidence) everything += e.where + " " + e.what + " " + e.why + "\n";
        for (const std::string& m : f.methods) everything += m + "\n";
    }
    for (const Field& c : r.checked) everything += c.name + " " + c.value + "\n";
    for (const std::string& s : secrets) EXPECT_MSG(!contains(everything, s), what + ": the secret \"" + s + "\" is in a text");
}

// ----------------------------------------------------------------------------------------------------------------------------------- Magisk --

void test_magisk_modern() {
    const Bytes rd = cpio_of(magisk_files());
    const Report r = ramdisk_report(rd);
    const Finding* m = get(r, Solution::Magisk);
    EXPECT(m != nullptr);
    EXPECT(r.findings.size() == 1);
    EXPECT(r.found() && r.confirmed() && r.looked());
    if (!m) return;
    EXPECT(m->strength == Strength::Confirmed);
    EXPECT(m->methods == std::vector<std::string>{"patched ramdisk"});
    EXPECT(m->version.empty());  // never a number that the image does not hold
    for (const char* what : {".backup/.magisk", "overlay.d/sbin/magisk.xz", "overlay.d/sbin/init-ld.xz", ".backup/init.xz", ".backup/.rmlist"})
        EXPECT_MSG(has_what(m, what), what);
    EXPECT(detail(m, "KEEPVERITY") == "false");
    EXPECT(detail(m, "KEEPFORCEENCRYPT") == "true");
    EXPECT(detail(m, "RECOVERYMODE") == "false");
    EXPECT(detail(m, "VENDORBOOT") == "false");
    EXPECT(detail(m, "PREINITDEVICE") == "sda12");
    EXPECT(detail(m, "SHA1") == "0123456789abcdef0123456789abcdef01234567");
    // the programs are looked into: what is in them is a program
    const Evidence* prog = evidence_of(m, "overlay.d/sbin/magisk.xz");
    EXPECT(prog && contains(prog->why, "xz stream") && contains(prog->why, "ELF"));
    const Evidence* saved = evidence_of(m, ".backup/init.xz");
    EXPECT(saved && contains(saved->why, "the init that was in the image before the patch"));
    const Evidence* list = evidence_of(m, ".backup/.rmlist");
    EXPECT(list && contains(list->why, "3 entries"));
    EXPECT(rootinfo::one_line(r) == "Magisk (patched ramdisk)");
    EXPECT(r.checked.size() == 1 && r.checked[0].name == "ramdisk" && contains(r.checked[0].value, "entries"));
    // the `info` lines say what it rests on, and the settings
    const std::vector<std::string> lines = rootinfo::detail_lines(r);
    EXPECT(lines.size() == 2 && contains(lines[0], "Magisk: .backup/.magisk") && contains(lines[1], "KEEPVERITY=false"));
    check_texts(r, "magisk modern");
}

void test_magisk_layouts() {
    // the three files that Magisk's own test looks for; each one alone is "patched"
    for (const char* name : {".backup/.magisk", "init.magisk.rc", "overlay/init.magisk.rc"}) {
        const Report r = ramdisk_report(cpio_of({file("init", elf_stub(100, 1)), file(name, "x\n")}));
        const Finding* m = get(r, Solution::Magisk);
        EXPECT_MSG(m && m->strength == Strength::Confirmed, name);
        EXPECT_MSG(has_what(m, name), name);
        EXPECT_MSG(r.confirmed(), name);
        check_texts(r, name);
    }
    // without one of them, what else the patch leaves is a trace, and says so
    struct Case {
        const char* name;
        const char* label;
    };
    for (const Case& c : {Case{"overlay.d/sbin/magisk64.xz", "the program"}, Case{"overlay.d/sbin/magisk32.xz", "the 32-bit program"}, Case{"overlay.d/sbin/init-ld.xz", "init-ld"},
                          Case{"overlay.d/sbin/stub.xz", "the stub"}, Case{".backup/init", "the saved init"}, Case{".backup/init.xz", "the saved init, xz"}, Case{".backup/.rmlist", "the list"}}) {
        const Report r = ramdisk_report(cpio_of({file("init", elf_stub(100, 1)), file(c.name, compress(Codec::XZ, elf_stub(200, 2)))}));
        const Finding* m = get(r, Solution::Magisk);
        EXPECT_MSG(m && m->strength == Strength::Traces, c.label);
        EXPECT_MSG(has_what(m, c.name), c.label);
        EXPECT_MSG(r.found() && !r.confirmed(), c.label);
        EXPECT_MSG(contains(rootinfo::one_line(r), "traces only"), c.label);
        check_texts(r, c.label);
    }
    // the files are the ones the patch puts in overlay.d/sbin, not any file of that directory
    const Report other = ramdisk_report(cpio_of({file("init", elf_stub(100, 1)), file("overlay.d/sbin/whatever", "x\n"), file("overlay.d/init.rc", "on early-init\n")}));
    EXPECT(!other.found() && other.findings.empty());
    // every program of the patch is listed, in the order of the names
    std::vector<File> many = {file(".backup/.magisk", "KEEPVERITY=true\n")};
    for (const char* n : {"magisk32.xz", "magisk64.xz", "stub.xz", "init-ld.xz"}) many.push_back(file(std::string("overlay.d/sbin/") + n, compress(Codec::XZ, elf_stub(300, 8))));
    const Report r = ramdisk_report(cpio_of(many));
    const Finding* m = get(r, Solution::Magisk);
    EXPECT(m && m->evidence.size() == 5);
    for (const char* n : {"magisk32.xz", "magisk64.xz", "stub.xz", "init-ld.xz"}) EXPECT_MSG(has_what(m, n), n);
}

void test_magisk_what_is_inside() {
    // an xz stream that holds something that is not a program, a damaged stream, a file that is not xz: told as they are
    const Bytes whole_stream = compress(Codec::XZ, elf_stub(2000, 9));
    const Bytes cut_stream(whole_stream.begin(), whole_stream.begin() + 100);
    const Report r = ramdisk_report(cpio_of({file(".backup/.magisk", "KEEPVERITY=true\n"), file("overlay.d/sbin/magisk.xz", compress(Codec::XZ, bytes(std::string(500, 'a')))),
                                             file("overlay.d/sbin/stub.xz", cut_stream), file("overlay.d/sbin/init-ld.xz", elf_stub(700, 10))}));
    const Finding* m = get(r, Solution::Magisk);
    EXPECT(m != nullptr);
    const Evidence* a = evidence_of(m, "magisk.xz");
    EXPECT(a && contains(a->why, "xz stream") && !contains(a->why, "ELF"));
    const Evidence* b = evidence_of(m, "stub.xz");
    EXPECT(b && (contains(b->why, "cannot be decompressed") || contains(b->why, "xz stream")));
    const Evidence* c = evidence_of(m, "init-ld.xz");
    EXPECT(c && contains(c->why, "ELF") && !contains(c->why, "stream"));
    check_texts(r, "what is inside");
}

void test_magisk_names_and_volumes() {
    // "./" in front of the names (find . | cpio), a "/" in front, a directory entry: the same findings
    for (const char* prefix : {"./", "/", ".//"}) {
        const Report r = ramdisk_report(cpio_of(magisk_files(), prefix));
        const Finding* m = get(r, Solution::Magisk);
        EXPECT_MSG(m && m->strength == Strength::Confirmed && has_what(m, ".backup/.magisk"), prefix);
    }
    // the ramdisk as the kernel unpacks it: the archives one after the other, the later entry over the earlier with the same name
    const Bytes stock = cpio_of({file("init", elf_stub(400, 1)), file("system/etc/stock.rc", "stock\n"), file(".backup/.magisk", "KEEPVERITY=false\nKEEPFORCEENCRYPT=false\n")});
    const Bytes layer = cpio_of({file(".backup/.magisk", "KEEPVERITY=true\n")});
    for (const size_t zeros : {size_t{0}, size_t{1}, size_t{3}, size_t{512}}) {
        const Bytes two = joined(stock, zeros, layer);
        const Report r = ramdisk_report(two);
        const Finding* m = get(r, Solution::Magisk);
        EXPECT_MSG(m != nullptr, std::to_string(zeros));
        EXPECT_MSG(detail(m, "KEEPVERITY") == "true", std::to_string(zeros));
        EXPECT_MSG(!has_detail(m, "KEEPFORCEENCRYPT"), "the settings are those of the last file: " + std::to_string(zeros));
        EXPECT_MSG(contains(r.checked[0].value, "2 cpio archives one after the other"), r.checked[0].value);
    }
    // the marker is only in the second archive; the first is a plain ramdisk
    const Report second = ramdisk_report(joined(cpio_of({file("init", elf_stub(400, 1))}), 4, cpio_of({file("init.magisk.rc", "x\n")})));
    EXPECT(get(second, Solution::Magisk) != nullptr);
    // zeros at the end are fill
    EXPECT(get(ramdisk_report(joined(cpio_of(magisk_files()), 4096, Bytes{})), Solution::Magisk) != nullptr);
    // something that is neither fill nor an archive behind them: what is before it is looked at, and the rest is a note
    Bytes junk = joined(cpio_of(magisk_files()), 4, bytes("this is not an archive"));
    const Report j = ramdisk_report(junk);
    EXPECT(get(j, Solution::Magisk) != nullptr && has_note(j, "neither zero fill nor another archive"));
    check_texts(j, "junk behind the archive");
}

void test_magisk_settings() {
    // the lines KEY=VALUE as the patcher writes them; what is not a setting is left out
    std::string text = "KEEPVERITY=false\r\nlower=case\nHAS SPACE=1\n=nokey\nNOVALUE\nPREINITDEVICE=\nGOOD_1=ok value\n";
    text += "LONG=" + std::string(300, 'x') + "\n";
    text += std::string("BIN=a") + '\x01' + "b\n";
    text += "SHA1=0123456789abcdef0123456789abcdef01234567";  // no line feed at the end
    const Report r = ramdisk_report(cpio_of({file(".backup/.magisk", text)}));
    const Finding* m = get(r, Solution::Magisk);
    EXPECT(m != nullptr);
    EXPECT(detail(m, "KEEPVERITY") == "false");
    EXPECT(detail(m, "GOOD_1") == "ok value");
    EXPECT(has_detail(m, "PREINITDEVICE") && detail(m, "PREINITDEVICE").empty());
    EXPECT(detail(m, "SHA1") == "0123456789abcdef0123456789abcdef01234567");
    for (const char* no : {"lower", "HAS SPACE", "", "NOVALUE", "LONG", "BIN"}) EXPECT_MSG(!has_detail(m, no), no);
    // a settings file with more lines than that is read up to a limit
    std::string many;
    for (int i = 0; i < 100; ++i) many += "K" + std::to_string(i) + "=v\n";
    const Report big = ramdisk_report(cpio_of({file(".backup/.magisk", many)}));
    EXPECT(get(big, Solution::Magisk) && get(big, Solution::Magisk)->details.size() == 24);
    // not a file of settings at all
    const Report bin = ramdisk_report(cpio_of({file(".backup/.magisk", pattern(300, 4))}));
    EXPECT(get(bin, Solution::Magisk) && get(bin, Solution::Magisk)->strength == Strength::Confirmed);
    check_texts(r, "settings");
    check_texts(big, "many settings");
    check_texts(bin, "binary settings");
}

void test_traps_and_plain_ramdisks() {
    // a TWRP recovery: it has su and magiskboot of its own, in places that no patch uses
    const Report twrp = ramdisk_report(cpio_of({file("init", elf_stub(300, 1)), file("supersu/su", elf_stub(200, 2)), file("system/bin/magiskboot", elf_stub(200, 3)),
                                                file("sbin/magiskboot", elf_stub(200, 4)), file("system/xbin/su", elf_stub(200, 5)), file("twres/twrp.conf", "x\n"),
                                                file("overlay.d/sbin/readme", "x\n")}));
    EXPECT(twrp.findings.empty() && !twrp.found());
    EXPECT(rootinfo::one_line(twrp) == "no Magisk, KernelSU or APatch found (looked at: ramdisk)");
    check_texts(twrp, "twrp");
    // an ordinary ramdisk, with names that have "magisk", "su" and "ksu" in them
    const Report plain = ramdisk_report(cpio_of({file("init", elf_stub(300, 1)), file("init.rc", "import /init.magisk.rc.not\n"), file("system/etc/ksu.conf", "x\n"),
                                                 file("sbin/sudo", elf_stub(100, 2)), file("kernelsu.ko.txt", "x\n"), file(".backup", ""), file("backup/.magisk", "x\n"),
                                                 file("init.magisk.rc.bak", "x\n"), file("data/.magisk", "x\n")}));
    EXPECT(plain.findings.empty());
    check_texts(plain, "plain");
    // KernelSU's other files without its module are not KernelSU
    const Report nomodule = ramdisk_report(cpio_of({file("init", elf_stub(300, 1)), file("init.real", elf_stub(300, 2)), file("ksu_config", "bundled=1\n"), file("stock_image.sha1", "0123456789abcdef0123456789abcdef01234567\n")}));
    EXPECT(nomodule.findings.empty());
}

void test_other_su() {
    for (const char* name : {"sbin/launch_daemonsu.sh", "boot/sbin/launch_daemonsu.sh", "sbin/su", "init.xposed.rc"}) {
        const Report r = ramdisk_report(cpio_of({file("init", elf_stub(100, 1)), file(name, "x\n")}));
        const Finding* o = get(r, Solution::Other);
        EXPECT_MSG(o && o->strength == Strength::Traces && has_what(o, name), name);
        EXPECT_MSG(!r.found() && !r.confirmed(), name);
        EXPECT_MSG(contains(rootinfo::one_line(r), "no Magisk, KernelSU or APatch found, but files of an older su or of Xposed"), rootinfo::one_line(r));
        EXPECT_MSG(contains(rootinfo::one_line(r), name), name);
        check_texts(r, name);
    }
    // with Magisk too: Magisk is what is told in the line, and "another su" stays a finding of its own
    const Report both = ramdisk_report(cpio_of({file(".backup/.magisk", "KEEPVERITY=true\n"), file("sbin/su", "x\n")}));
    EXPECT(get(both, Solution::Magisk) && get(both, Solution::Other));
    EXPECT(rootinfo::one_line(both) == "Magisk (patched ramdisk)");
}

void test_not_a_cpio() {
    EXPECT(ramdisk_report(Bytes{}).checked[0].value == "empty");
    const Report junk = ramdisk_report(pattern(5000, 12));
    EXPECT(junk.findings.empty() && junk.looked() && contains(junk.checked[0].value, "not a cpio archive"));
    const Report odc = ramdisk_report(odc_build({centry("init", 0100755, "x")}));
    EXPECT(odc.findings.empty() && contains(odc.checked[0].value, "old kind"));
    // cut in the middle of an entry
    const Bytes whole = cpio_of(magisk_files());
    const Report cut = ramdisk_report(Bytes(whole.begin(), whole.begin() + 300));
    EXPECT(cut.findings.empty() || get(cut, Solution::Magisk) != nullptr);
    check_texts(junk, "junk");
    check_texts(odc, "odc");
    check_texts(cut, "cut");
    EXPECT(rootinfo::one_line(junk) == "no Magisk, KernelSU or APatch found (looked at: ramdisk)");
}

// ----------------------------------------------------------------------------------------------------------------------- KernelSU in a ramdisk --

void test_kernelsu_module() {
    const Bytes ko = make_module();
    const std::vector<File> files = {{"init", elf_stub(2000, 1), 0100750},
                                     file("init.real", elf_stub(2500, 2)),
                                     file("kernelsu.ko", ko),
                                     file("ksu_config", "bundled=1 no_custom_rc\n"),
                                     file("stock_image.sha1", "0123456789ABCDEF0123456789abcdef01234567\n"),
                                     file("adb_debug.prop", "ro.debuggable=1\nro.adb.secure=0\n"),
                                     file("force_debuggable", "")};
    const Report r = ramdisk_report(cpio_of(files));
    const Finding* k = get(r, Solution::KernelSU);
    EXPECT(k && r.findings.size() == 1);
    EXPECT(r.found() && r.confirmed());
    if (!k) return;
    EXPECT(k->strength == Strength::Confirmed);
    EXPECT(k->methods == std::vector<std::string>{"kernel module (LKM) in the ramdisk, loaded by init"});
    for (const char* what : {"kernelsu.ko", "init.real", "ksu_config", "stock_image.sha1", "force_debuggable", "adb_debug.prop"}) EXPECT_MSG(has_what(k, what), what);
    EXPECT(detail(k, "module name") == "kernelsu");
    EXPECT(detail(k, "module author") == "weishu");
    EXPECT(detail(k, "module description") == "Android KernelSU");
    EXPECT(detail(k, "module license") == "GPL");
    EXPECT(detail(k, "module vermagic") == kVermagic);
    EXPECT(detail(k, "KMI") == "android14-6.1");
    EXPECT(detail(k, "ksu_config") == "bundled=1 no_custom_rc");
    EXPECT(detail(k, "stock image SHA-1") == "0123456789ABCDEF0123456789abcdef01234567");
    EXPECT(detail(k, "adb_debug.prop") == "ro.debuggable=1 ro.adb.secure=0");
    EXPECT(k->version.empty());
    EXPECT(rootinfo::one_line(r) == "KernelSU (kernel module (LKM) in the ramdisk, loaded by init)");
    check_texts(r, "kernelsu module");

    // the KMI is the kernel's version and the android release of the vermagic, whatever follows
    for (const auto& [vermagic, kmi] : std::vector<std::pair<std::string, std::string>>{
             {"5.10.168-android12-9-00001-gabcdef SMP preempt mod_unload modversions aarch64", "android12-5.10"},
             {"6.6.30-android15-8-g1234 SMP preempt mod_unload modversions aarch64", "android15-6.6"},
             {"5.15.0-android13-8-o SMP", "android13-5.15"},
             {"4.19.191 SMP preempt mod_unload", ""},
             {"6.1.43-g0123 SMP", ""},
             {"android14-6.1 SMP", ""}}) {
        const Report x = ramdisk_report(cpio_of({file("kernelsu.ko", make_module(vermagic))}));
        const Finding* f = get(x, Solution::KernelSU);
        EXPECT_MSG(f && detail(f, "KMI") == (kmi.empty() ? "<none>" : kmi), vermagic + " -> " + detail(f, "KMI"));
        EXPECT_MSG(f && detail(f, "module vermagic") == vermagic, vermagic);
    }
}

void test_kernelsu_module_not_a_module() {
    // the name of ksud's marker, but not a module: a trace, and why
    struct Case {
        const char* what;
        Bytes data;
    };
    Bytes dynamic = make_object(".modinfo", {"vermagic=x"}, 3);  // ET_DYN, not a relocatable object
    Bytes no_info = make_object(".other", {"vermagic=x"});
    Bytes elf32 = make_module();
    elf32[4] = 1;  // 32 bits: not read
    for (const Case& c : {Case{"not an ELF", pattern(500, 1)}, Case{"not relocatable", dynamic}, Case{"no .modinfo", no_info}, Case{"not 64 bits", elf32}, Case{"empty", Bytes{}}}) {
        const Report r = ramdisk_report(cpio_of({file("init", elf_stub(100, 1)), file("kernelsu.ko", c.data)}));
        const Finding* k = get(r, Solution::KernelSU);
        EXPECT_MSG(k && k->strength == Strength::Traces, c.what);
        EXPECT_MSG(k && contains(k->evidence[0].why, "a file of the name of the module, but"), c.what);
        EXPECT_MSG(r.found() && !r.confirmed(), c.what);
        check_texts(r, c.what);
    }
    // a module whose section table is damaged, in every way that a byte can be
    const Bytes ko = make_module();
    for (size_t i = 0x28; i < 0x40; ++i)
        for (const uint8_t x : {uint8_t{0x00}, uint8_t{0xff}, uint8_t{0x7f}}) {
            Bytes bad = ko;
            bad[i] = x;
            const Report r = ramdisk_report(cpio_of({file("kernelsu.ko", bad)}));
            check_texts(r, "damaged module at " + std::to_string(i));
        }
    // kernelsu.ko as a directory or a link is not a module
    cpio::Archive a;
    a.entries.push_back(centry("kernelsu.ko", 0120777, "/system/lib/kernelsu.ko"));
    const Report link = ramdisk_report(cpio::write(a));
    const Finding* k = get(link, Solution::KernelSU);
    EXPECT(k && k->strength == Strength::Traces && contains(k->evidence[0].why, "it is not a regular file"));
}

// --------------------------------------------------------------------------------------------------------------------- KernelSU in a kernel --

struct Capsule {
    Bytes module;
    std::string params;
    uint32_t version = 2;
};

Bytes make_capsule(const Capsule& c) {
    Bytes o(112, 0);
    put_str(o, 0, std::string_view("KSULKM1\0", 8));
    put_le32(o, 8, c.version);
    put_le32(o, 12, 112);
    const size_t module_off = o.size();
    append(o, c.module);
    while (o.size() % 16 != 0) o.push_back(0);
    const size_t fixup_off = o.size();
    const size_t fixups = 3;
    for (size_t i = 0; i < fixups * 16; ++i) o.push_back(static_cast<uint8_t>(i * 7));
    const size_t args_off = o.size();
    append(o, c.params);
    o.push_back(0);
    while (o.size() % 16 != 0) o.push_back(0);
    set_le64(o, 16, o.size());
    set_le64(o, 24, module_off);
    set_le64(o, 32, c.module.size());
    set_le64(o, 40, fixup_off);
    set_le64(o, 48, fixups);
    set_le64(o, 56, 1);
    const Bytes digest = hash::sha256(c.module);
    std::memcpy(o.data() + 64, digest.data(), 32);
    set_le64(o, 96, args_off);
    set_le64(o, 104, c.params.size() + 1);
    return o;
}

struct WithCapsule {
    Bytes image;
    size_t at = 0;
    Bytes module;
};

WithCapsule kernel_with_capsule(const std::string& params = "allow_shell=1", uint32_t seed = 21) {
    WithCapsule w;
    Capsule c;
    c.module = make_module();
    c.params = params;
    w.module = c.module;
    w.image = noise_kernel(0x5000 - 3, seed);
    while (w.image.size() % 16 != 0) w.image.push_back(0);
    w.at = w.image.size();
    append(w.image, make_capsule(c));
    w.image.resize((w.image.size() + 4095) & ~size_t{4095}, 0);
    return w;
}

void test_capsule() {
    const WithCapsule w = kernel_with_capsule();
    const Report r = kernel_report(w.image);
    const Finding* k = get(r, Solution::KernelSU);
    EXPECT(k && r.findings.size() == 1);
    EXPECT(r.found() && r.confirmed() && r.notes.empty());
    if (!k) return;
    EXPECT(k->strength == Strength::Confirmed);
    EXPECT(k->methods == std::vector<std::string>{"kernel module (LKM) in a capsule behind the kernel (ksud boot-patch-v2)"});
    EXPECT(has_what(k, "KSULKM1 capsule at " + hex_of(w.at)));
    const Evidence* e = evidence_of(k, "KSULKM1 capsule");
    EXPECT(e && contains(e->why, "version 2") && contains(e->why, "SHA-256 is the one in the header"));
    EXPECT(detail(k, "module SHA-256") == to_hex(hash::sha256(w.module)));
    EXPECT(detail(k, "module parameters") == "allow_shell=1");
    EXPECT(detail(k, "module vermagic") == kVermagic);
    EXPECT(detail(k, "KMI") == "android14-6.1");
    EXPECT(detail(k, "module name") == "kernelsu");
    EXPECT(r.checked.size() == 1 && r.checked[0].name == "kernel" && contains(r.checked[0].value, "bytes"));
    check_texts(r, "capsule");

    // the same with the parameters empty, and for a capsule of another version
    const Report none = kernel_report(kernel_with_capsule("").image);
    EXPECT(get(none, Solution::KernelSU) && !has_detail(get(none, Solution::KernelSU), "module parameters"));
    Capsule v3;
    v3.module = make_module();
    v3.version = 3;
    Bytes img = noise_kernel(0x2000, 5);
    append(img, make_capsule(v3));
    const Report r3 = kernel_report(img);
    const Finding* f3 = get(r3, Solution::KernelSU);
    EXPECT(f3 && evidence_of(f3, "KSULKM1") && contains(evidence_of(f3, "KSULKM1")->why, "version 3"));

    // the capsule need not be the last thing in the image: what follows it is not looked at
    Bytes trailing = w.image;
    append(trailing, pattern(777, 3));
    EXPECT(get(kernel_report(trailing), Solution::KernelSU) != nullptr);
}

// What a header must hold for the capsule to be one, by the bytes of the header (the format of ksud's lkm_image.rs).
bool capsule_header_holds(const Bytes& image, size_t c) {
    if (c + 112 > image.size()) return false;
    const uint64_t total = get_le(image, c + 16, 8), moff = get_le(image, c + 24, 8), mlen = get_le(image, c + 32, 8);
    const uint64_t foff = get_le(image, c + 40, 8), fcount = get_le(image, c + 48, 8), aoff = get_le(image, c + 96, 8), asize = get_le(image, c + 104, 8);
    if (std::memcmp(image.data() + c, "KSULKM1\0", 8) != 0) return false;
    if (get_le(image, c + 8, 4) == 0 || get_le(image, c + 12, 4) != 112) return false;
    if (total < 112 || total > image.size() - c) return false;
    if (moff < 112 || moff > total || mlen == 0 || mlen > total - moff) return false;
    if (foff > total || fcount > (total - foff) / 16) return false;
    if (aoff > total || asize == 0 || asize > total - aoff) return false;
    const Bytes digest = hash::sha256(Bytes(image.begin() + static_cast<std::ptrdiff_t>(c + moff), image.begin() + static_cast<std::ptrdiff_t>(c + moff + mlen)));
    return std::memcmp(digest.data(), image.data() + c + 64, 32) == 0;
}

void test_capsule_damage() {
    const WithCapsule w = kernel_with_capsule();
    EXPECT(capsule_header_holds(w.image, w.at));
    // every byte of the header and of the module, changed: what is a capsule still is exactly when the header still holds together
    const size_t module_end = w.at + 112 + w.module.size();
    size_t found_after = 0, tried = 0;
    for (size_t i = w.at; i < module_end; ++i)
        for (const uint8_t x : {uint8_t{0x01}, uint8_t{0x80}, uint8_t{0xff}}) {
            Bytes bad = w.image;
            bad[i] ^= x;
            const Report r = kernel_report(bad);
            const bool capsule = get(r, Solution::KernelSU) != nullptr;
            ++tried;
            if (capsule) ++found_after;
            EXPECT_MSG(capsule == capsule_header_holds(bad, w.at), "byte " + std::to_string(i - w.at) + " of the capsule ^ " + std::to_string(x));
            check_texts(r, "damaged capsule");
        }
    EXPECT(tried == (module_end - w.at) * 3);
    EXPECT(found_after > 0);  // what is not checked (the fixups, the flags, the version) does not make it one that is not
    // the parts that must never be accepted when changed
    for (size_t i = w.at; i < w.at + 8; ++i) {  // the magic
        Bytes bad = w.image;
        bad[i] ^= 0x20;
        EXPECT(get(kernel_report(bad), Solution::KernelSU) == nullptr);
    }
    for (size_t i = w.at + 12; i < w.at + 16; ++i) {  // the size of the header
        Bytes bad = w.image;
        bad[i] ^= 0x01;
        const Report r = kernel_report(bad);
        EXPECT(get(r, Solution::KernelSU) == nullptr && has_note(r, "not 112"));
    }
    for (size_t i = w.at + 64; i < w.at + 96; ++i) {  // the SHA-256
        Bytes bad = w.image;
        bad[i] ^= 0x01;
        const Report r = kernel_report(bad);
        EXPECT(get(r, Solution::KernelSU) == nullptr && has_note(r, "SHA-256 in its header is not that of the module"));
    }
    for (size_t i = w.at + 112; i < module_end; i += 3) {  // the module
        Bytes bad = w.image;
        bad[i] ^= 0x01;
        const Report r = kernel_report(bad);
        EXPECT_MSG(get(r, Solution::KernelSU) == nullptr, "module byte " + std::to_string(i - w.at - 112));
    }
    // cut short at every place
    const size_t capsule_total = static_cast<size_t>(get_le(w.image, w.at + 16, 8));  // what follows it (the fill up to the border) is not part of it
    for (size_t n = w.at; n < w.at + capsule_total; n += 11) {
        const Report r = kernel_report(Bytes(w.image.begin(), w.image.begin() + static_cast<std::ptrdiff_t>(n)));
        EXPECT_MSG(get(r, Solution::KernelSU) == nullptr, "cut at " + std::to_string(n - w.at));
    }
    // the magic in noise: a note, and no finding
    Bytes decoy = noise_kernel(5000, 8);
    put_str(decoy, 1000, std::string_view("KSULKM1\0", 8));
    const Report d = kernel_report(decoy);
    EXPECT(d.findings.empty() && has_note(d, "KSULKM1 is in the kernel but is not a KernelSU capsule"));
    // a decoy in front of the real one does not hide it
    Bytes both = w.image;
    put_str(both, 100, std::string_view("KSULKM1\0", 8));
    EXPECT(get(kernel_report(both), Solution::KernelSU) != nullptr);
}

kernelinfo::Report fake_report(const std::vector<std::string>& symbols, const std::string& config, bool with_symbols = true, bool with_config = true) {
    kernelinfo::Report r;
    if (with_symbols) {
        kallsyms::Table t;
        uint64_t addr = 0xffffff8008080000ull;
        for (const std::string& s : symbols) {
            kallsyms::Symbol x;
            x.address = addr += 0x40;
            x.type = 't';
            x.name = s;
            t.symbols.push_back(std::move(x));
        }
        r.kallsyms = std::move(t);
    }
    if (with_config) {
        kernelinfo::Config c;
        c.text = config;
        r.config = std::move(c);
    }
    return r;
}

Bytes with_string(Bytes k, size_t at, std::string_view s) {
    put_str(k, at, s);
    return k;
}

void test_kernelsu_builtin() {
    const Bytes k = noise_kernel(60000, 31);
    const std::vector<std::string> ordinary = {"do_sys_open", "vfs_read", "schedule"};

    // the configuration says it
    {
        const kernelinfo::Report kr = fake_report(ordinary, "CONFIG_FOO=y\nCONFIG_KSU=y\nCONFIG_KSU_DEBUG=n\nCONFIG_KSU_SUSFS=y\n# CONFIG_BAR is not set\n");
        const Report r = kernel_report(k, &kr);
        const Finding* f = get(r, Solution::KernelSU);
        EXPECT(f && f->strength == Strength::Confirmed);
        EXPECT(f && f->methods == std::vector<std::string>{"built into the kernel"});
        EXPECT(has_what(f, "CONFIG_KSU=y"));
        EXPECT(detail(f, "CONFIG_KSU_DEBUG") == "n" && detail(f, "CONFIG_KSU_SUSFS") == "y" && !has_detail(f, "CONFIG_KSU"));
        EXPECT(detail(f, "SUSFS") == "CONFIG_KSU_SUSFS is on in the configuration (it hides the traces of root)");
        EXPECT(rootinfo::one_line(r) == "KernelSU (built into the kernel)");
        check_texts(r, "ksu config");
    }
    // not set, or as a module
    {
        const kernelinfo::Report off = fake_report(ordinary, "# CONFIG_KSU is not set\nCONFIG_KSU_DEBUG=y\n");
        EXPECT(kernel_report(k, &off).findings.empty());
        const kernelinfo::Report mod = fake_report(ordinary, "CONFIG_KSU=m\n");
        const Report r = kernel_report(k, &mod);
        const Finding* f = get(r, Solution::KernelSU);
        EXPECT(f && f->strength == Strength::Traces && contains(f->methods[0], "configured as a module"));
        EXPECT(!r.confirmed());
    }
    // the symbols: three of KernelSU's make it, two do not
    {
        const kernelinfo::Report three = fake_report({"do_sys_open", "ksu_handle_execveat", "ksu_handle_faccessat", "ksu_allowlist_init", "schedule"}, "");
        const Report r_three = kernel_report(k, &three);
        const Finding* f = get(r_three, Solution::KernelSU);
        EXPECT(f && f->strength == Strength::Confirmed && has_what(f, "ksu_handle_execveat") && contains(evidence_of(f, "ksu_handle_execveat")->why, "3 symbols"));
        const kernelinfo::Report two = fake_report({"ksu_handle_execveat", "ksu_core_init"}, "");
        EXPECT(is_at(kernel_report(k, &two), Solution::KernelSU, Strength::Traces));
        const kernelinfo::Report named = fake_report({"is_ksu_domain", "is_task_ksu_domain", "setup_ksu_cred"}, "");
        EXPECT(is_at(kernel_report(k, &named), Solution::KernelSU, Strength::Confirmed));
        // names that only contain it, or have it in another place, are not
        const kernelinfo::Report not_ksu = fake_report({"xksu_handle", "my_ksu_", "ksu", "oksu_x", "ksuinit", "is_ksu", "kernelsu"}, "");
        EXPECT(kernel_report(k, &not_ksu).findings.empty());
        // many are listed up to a limit
        std::vector<std::string> names;
        for (int i = 0; i < 30; ++i) names.push_back("ksu_f" + std::to_string(100 + i));
        const kernelinfo::Report lots = fake_report(names, "");
        const Report r_lots = kernel_report(k, &lots);
        const Finding* l = get(r_lots, Solution::KernelSU);
        EXPECT(l && !has_what(l, "30 symbols") && evidence_of(l, "and 22 more") != nullptr && evidence_of(l, "and 22 more")->why.find("30 symbols") == 0);
    }
    // the strings: one is a trace, two are KernelSU
    {
        const Bytes one = with_string(k, 4000, "/data/adb/ksud");
        const Report r1 = kernel_report(one);
        const Finding* f1 = get(r1, Solution::KernelSU);
        EXPECT(f1 && f1->strength == Strength::Traces && has_what(f1, "/data/adb/ksud at " + hex_of(4000)));
        EXPECT(!r1.confirmed() && contains(rootinfo::one_line(r1), "traces only"));
        const Bytes two = with_string(one, 9000, "u:object_r:ksu_file:s0");
        EXPECT(is_at(kernel_report(two), Solution::KernelSU, Strength::Confirmed) && evidence_count(kernel_report(two), Solution::KernelSU) == 2);
        const Bytes three = with_string(two, 12000, "/data/adb/ksu/.allowlist");
        EXPECT(evidence_count(kernel_report(three), Solution::KernelSU) == 3);
        // each string alone, or one that is cut, is a trace or nothing
        EXPECT(is_at(kernel_report(with_string(k, 100, "u:object_r:ksu_file:s0")), Solution::KernelSU, Strength::Traces));
        EXPECT(is_at(kernel_report(with_string(k, 100, "/data/adb/ksu/.allowlist")), Solution::KernelSU, Strength::Traces));
        EXPECT(get(kernel_report(with_string(k, 100, "/data/adb/ksu")), Solution::KernelSU) == nullptr);
        EXPECT(get(kernel_report(with_string(k, 100, "/data/adb/ksd")), Solution::KernelSU) == nullptr);
    }
    // the strength is the best of what there is
    {
        const kernelinfo::Report kr = fake_report({"ksu_a"}, "CONFIG_KSU=y\n");
        const Bytes s = with_string(k, 100, "/data/adb/ksud");
        EXPECT(is_at(kernel_report(s, &kr), Solution::KernelSU, Strength::Confirmed) && evidence_count(kernel_report(s, &kr), Solution::KernelSU) == 3);
    }
    // SUSFS alone is not KernelSU: a note
    {
        const kernelinfo::Report kr = fake_report({"susfs_init", "susfs_add_sus_path", "schedule"}, "");
        const Report r = kernel_report(k, &kr);
        EXPECT(r.findings.empty() && has_note(r, "SUSFS (2 symbols named susfs_*)") && has_note(r, "nothing of KernelSU itself was found"));
        const kernelinfo::Report both = fake_report({"susfs_init", "ksu_a", "ksu_b", "ksu_c"}, "");
        const Report r_both = kernel_report(k, &both);
        const Finding* f = get(r_both, Solution::KernelSU);
        EXPECT(f && detail(f, "SUSFS") == "1 symbol named susfs_* (it hides the traces of root)");
    }
}

void test_kernelsu_builtin_from_bytes() {
    // no report from the caller: the symbols and the configuration are searched in the kernel itself
    const Bytes with_names = kinfo_kernel_with_symbols({"ksu_handle_execveat", "ksu_handle_faccessat", "ksu_handle_stat"}, 7, 300);
    const Report r = kernel_report(with_names);
    const Finding* f = get(r, Solution::KernelSU);
    EXPECT(f && f->strength == Strength::Confirmed && has_what(f, "ksu_handle_execveat"));
    EXPECT(r.checked.size() == 1 && contains(r.checked[0].value, "symbols"));
    const Report plain = kernel_report(kinfo_kernel_with_symbols({}, 7, 300));
    EXPECT(plain.findings.empty() && contains(plain.checked[0].value, "symbols"));
    const Report two = kernel_report(kinfo_kernel_with_symbols({"ksu_one", "ksu_two"}, 8, 300));
    EXPECT(get(two, Solution::KernelSU) && get(two, Solution::KernelSU)->strength == Strength::Traces);

    // the configuration that the kernel holds
    const auto ikcfg = [](const std::string& config) {
        Bytes k = noise_kernel(20000, 14);
        const Bytes gz = compress(Codec::GZIP, bytes(config));
        Bytes block;
        append(block, "IKCFG_ST");
        append(block, gz);
        append(block, "IKCFG_ED");
        std::memcpy(k.data() + 3000, block.data(), block.size());
        return k;
    };
    const Bytes on = ikcfg("# Automatically generated file\nCONFIG_A=y\nCONFIG_KSU=y\nCONFIG_KSU_SUSFS=y\n");
    {
        const Report r_on = kernel_report(on);
        const Finding* c = get(r_on, Solution::KernelSU);
        EXPECT(c && c->strength == Strength::Confirmed && has_what(c, "CONFIG_KSU=y") && detail(c, "CONFIG_KSU_SUSFS") == "y");
    }
    EXPECT(get(kernel_report(ikcfg("# Automatically generated file\nCONFIG_A=y\n# CONFIG_KSU is not set\n")), Solution::KernelSU) == nullptr);
}

// ----------------------------------------------------------------------------------------------------------------------------------- APatch --

struct Extra {
    int type = 1;
    std::string name;
    std::string event;
    int priority = 0;
    Bytes args;
    Bytes content;
};

Bytes extra_item(const Extra& x) {
    Bytes o(128, 0);
    put_str(o, 0, std::string_view("kpe\0", 4));
    put_le32(o, 4, static_cast<uint32_t>(x.priority));
    put_le32(o, 8, static_cast<uint32_t>(x.args.size()));
    put_le32(o, 12, static_cast<uint32_t>(x.content.size()));
    put_le32(o, 16, static_cast<uint32_t>(x.type));
    put_str(o, 20, x.name);
    put_str(o, 52, x.event);
    append(o, x.args);
    append(o, x.content);
    return o;
}

struct Patch {
    size_t kernel_size = 0x2345;       // the kernel before the patch
    uint32_t version = 0x000D0900;     // 0.13.9: the bytes are {_, patch, minor, major}
    uint64_t flags = 2;                // android, release, arm64
    std::string compile_time = "Jan  1 2024 00:00:00";
    uint32_t kernel_version = 0x050AD100;  // 5.10.209
    std::string key_text;
    Bytes key_hash;
    size_t backup_at = 160;
    bool efi = false;
    bool redirect = true;
    size_t kpimg_size = 0x1800;
    std::vector<Extra> extras;
    uint32_t seed = 1;
};

struct Patched {
    Bytes image;
    size_t at = 0;  // the preset
};

constexpr size_t kPresetSetup = 64;

Patched make_patched(const Patch& p) {
    Patched b;
    Bytes k = pattern(p.kernel_size, p.seed);
    const size_t entry = p.efi ? 4 : 0;
    if (p.efi) {
        k[0] = 'M';
        k[1] = 'Z';
        k[2] = 0x40;
        k[3] = 0xFA;
    }
    put_le32(k, entry, 0x14000010);  // b +0x40: what the kernel started with
    const Bytes first8(k.begin(), k.begin() + 8);
    const size_t c = (p.kernel_size + 4095) & ~size_t{4095};
    Bytes img = k;
    img.resize(c, 0);
    Bytes kp = pattern(p.kpimg_size, p.seed + 1);
    std::fill(kp.begin(), kp.begin() + 1416, uint8_t{0});
    put_str(kp, 0, std::string_view("KP1158\0\0", 8));
    put_le32(kp, 8, p.version);
    set_le64(kp, 16, p.flags);
    put_str(kp, 24, p.compile_time);
    put_le32(kp, kPresetSetup, p.kernel_version);
    set_le64(kp, kPresetSetup + 8, p.kernel_size);
    set_le64(kp, kPresetSetup + 16, p.kpimg_size);
    Bytes extras;
    for (const Extra& x : p.extras) append(extras, extra_item(x));
    set_le64(kp, kPresetSetup + 56, extras.size());
    std::memcpy(kp.data() + kPresetSetup + p.backup_at, first8.data(), 8);
    put_str(kp, kPresetSetup + p.backup_at + 8, p.key_text);
    if (!p.key_hash.empty()) std::memcpy(kp.data() + kPresetSetup + p.backup_at + 8 + 64, p.key_hash.data(), p.key_hash.size());
    append(img, kp);
    append(img, extras);
    if (p.redirect) {
        const int64_t off = static_cast<int64_t>(c + 4096) - static_cast<int64_t>(entry);
        put_le32(img, entry, 0x14000000u | (static_cast<uint32_t>(off / 4) & 0x03FFFFFFu));
    }
    b.image = std::move(img);
    b.at = c;
    return b;
}

const char* kSecret = "SECRETKEY123";

void test_apatch() {
    Patch p;
    p.key_text = kSecret;
    const Patched b = make_patched(p);
    const Report r = kernel_report(b.image);
    const Finding* a = get(r, Solution::APatch);
    EXPECT(a && r.findings.size() == 1);
    EXPECT(r.found() && r.confirmed() && r.notes.empty());
    if (!a) return;
    EXPECT(a->strength == Strength::Confirmed);
    EXPECT(a->version == "0.13.9");
    EXPECT(a->methods == std::vector<std::string>{"KernelPatch (the engine of APatch): its preset in the kernel image"});
    EXPECT(has_what(a, "KP1158 preset at " + hex_of(b.at)));
    const Evidence* e = evidence_of(a, "KP1158 preset");
    EXPECT(e && contains(e->why, "KernelPatch 0.13.9") && contains(e->why, "rounded up to 4096") && contains(e->why, hex_of(p.kernel_size)));
    EXPECT(has_what(a, "the first instruction of the kernel"));
    EXPECT(contains(evidence_of(a, "the first instruction")->why, hex_of(b.at + 4096)));
    EXPECT(detail(a, "compile time") == "Jan  1 2024 00:00:00");
    EXPECT(detail(a, "build") == "android, release, arm64");
    EXPECT(detail(a, "kernel it was made for") == "5.10.209");
    EXPECT(detail(a, "super key") == "stored in the image as text (not shown)");
    EXPECT(count_details(a, "extra item") == 0);
    EXPECT(rootinfo::one_line(r) == "APatch 0.13.9 (KernelPatch (the engine of APatch): its preset in the kernel image)");
    check_texts(r, "apatch");
    check_secret_absent(r, {kSecret}, "apatch");
}

void test_apatch_key() {
    const Bytes digest = hash::sha256(bytes(kSecret));
    struct Case {
        const char* what;
        std::string text;
        Bytes stored_hash;
        const char* want;
    };
    for (const Case& c : {Case{"as text", kSecret, {}, "stored in the image as text (not shown)"}, Case{"as a hash", "", digest, "stored in the image as a SHA-256 hash, not as text (not shown)"},
                          Case{"both", kSecret, digest, "stored in the image as text and as a SHA-256 hash (not shown)"}, Case{"none", "", {}, "not stored in the image"}}) {
        Patch p;
        p.key_text = c.text;
        p.key_hash = c.stored_hash;
        const Report r = kernel_report(make_patched(p).image);
        const Finding* a = get(r, Solution::APatch);
        EXPECT_MSG(a && detail(a, "super key") == c.want, std::string(c.what) + ": " + detail(a, "super key"));
        check_secret_absent(r, {kSecret, to_hex(digest), std::string(digest.begin(), digest.end())}, c.what);
        check_texts(r, c.what);
    }
    // a key of 63 characters (the longest), and of characters that are not printable: never shown, in any form
    Patch p;
    p.key_text = std::string(63, 'K') + "";
    const Report r = kernel_report(make_patched(p).image);
    check_secret_absent(r, {std::string(20, 'K')}, "long key");
    Patch q;
    q.key_text = std::string("\x01\x02\xff\xfe", 4) + "qzx7k2";
    check_secret_absent(kernel_report(make_patched(q).image), {"qzx7k2"}, "unprintable key");
    // the hash is only looked at in a version that has one (0.10.4 and before: the bytes after the key are the settings)
    Patch old;
    old.version = 0x000A0400;
    old.key_hash = digest;
    const Report r_old = kernel_report(make_patched(old).image);
    const Finding* o = get(r_old, Solution::APatch);
    EXPECT(o && o->version == "0.10.4" && detail(o, "super key") == "not stored in the image");
}

void test_apatch_builds() {
    struct Case {
        const char* what;
        uint64_t flags;
        const char* want;
    };
    for (const Case& c : {Case{"android release arm64", 2, "android, release, arm64"}, Case{"linux release arm64", 0, "linux, release, arm64"}, Case{"android debug arm64", 3, "android, debug, arm64"},
                          Case{"linux debug x86_64", 5, "linux, debug, x86_64"}}) {
        Patch p;
        p.flags = c.flags;
        EXPECT_MSG(detail(get(kernel_report(make_patched(p).image), Solution::APatch), "build") == c.want, c.what);
    }
    // the versions of KernelPatch
    for (const auto& [raw, text] : std::vector<std::pair<uint32_t, std::string>>{{0x000A0400, "0.10.4"}, {0x000D0100, "0.13.1"}, {0x000D0900, "0.13.9"}, {0x010203FF, "1.2.3"}, {0xFFFFFFFF, "255.255.255"}}) {
        Patch p;
        p.version = raw;
        p.backup_at = raw <= 0x000D01FF ? 144 : 160;
        const Report rv = kernel_report(make_patched(p).image);
        const Finding* a = get(rv, Solution::APatch);
        EXPECT_MSG(a && a->version == text, text + " -> " + (a ? a->version : "<none>"));
    }
    // an older preset has the saved bytes 16 earlier: found, and the super key is not claimed to be looked at
    Patch old;
    old.version = 0x000D0100;
    old.backup_at = 144;
    old.key_text = kSecret;
    const Report r = kernel_report(make_patched(old).image);
    const Finding* a = get(r, Solution::APatch);
    EXPECT(a && contains(detail(a, "super key"), "not looked at"));
    check_secret_absent(r, {kSecret}, "old layout");
    // 8 earlier
    Patch mid;
    mid.backup_at = 152;
    mid.key_text = kSecret;
    const Report r_mid = kernel_report(make_patched(mid).image);
    const Finding* m = get(r_mid, Solution::APatch);
    EXPECT(m && contains(detail(m, "super key"), "not looked at"));
    // the kernel is an EFI one: "MZ" and then the branch
    Patch efi;
    efi.efi = true;
    const Report r_efi = kernel_report(make_patched(efi).image);
    const Finding* f = get(r_efi, Solution::APatch);
    EXPECT(f && has_what(f, "the first instruction of the kernel"));
    // the first instruction is not redirected (a patch that stopped halfway, or a kernel that was put back): the preset is told, the branch is not
    Patch bare;
    bare.redirect = false;
    const Report r_bare = kernel_report(make_patched(bare).image);
    const Finding* n = get(r_bare, Solution::APatch);
    EXPECT(n && n->strength == Strength::Confirmed && !has_what(n, "the first instruction of the kernel"));
}

void test_apatch_extras() {
    Patch p;
    Extra kpm;
    kpm.type = 1;
    kpm.name = "hello";
    kpm.event = "pre-kernel-init";
    kpm.priority = 3;
    kpm.args = bytes("arg1=secret-argument");
    kpm.content = make_object(".kpm.info", {"name=hello", "version=1.2", "license=GPL v2", "author=someone", "description=says hello"});
    Extra shell;
    shell.type = 2;
    shell.name = "init.sh";
    shell.event = "post-fs-data";
    shell.content = bytes("#!/bin/sh\n");
    Extra kconfig;
    kconfig.type = 6;
    kconfig.name = "kconfig";
    kconfig.content = bytes("CONFIG_X=y\n");
    Extra raw;
    raw.type = 4;
    raw.name = "blob";
    raw.content = pattern(33, 5);
    p.extras = {kpm, kconfig, shell, raw};
    const Report r = kernel_report(make_patched(p).image);
    const Finding* a = get(r, Solution::APatch);
    EXPECT(a != nullptr);
    EXPECT(count_details(a, "extra item") == 3);  // the kconfig item is not a module or a script: not listed
    EXPECT(detail(a, "extra item 1") == "kpm \"hello\", event pre-kernel-init, priority 3, " + std::to_string(kpm.content.size()) + " bytes, version 1.2, author someone, license GPL v2, description says hello");
    EXPECT(detail(a, "extra item 2") == "shell \"init.sh\", event post-fs-data, priority 0, 10 bytes");
    EXPECT(detail(a, "extra item 3") == "raw \"blob\", priority 0, 33 bytes");
    check_secret_absent(r, {"secret-argument"}, "the arguments of a module are not shown");
    check_texts(r, "extras");

    // the items stop where kptools stops: type 0, a negative size, a size that goes past the end, no magic
    for (const char* how : {"type none", "negative args", "negative content", "too big", "no magic"}) {
        Patch q;
        Extra good = shell;
        Extra bad = shell;
        bad.name = "bad";
        q.extras = {good, bad, good};
        Patched b = make_patched(q);
        const size_t second = b.at + q.kpimg_size + extra_item(good).size();
        if (std::string(how) == "type none") put_le32(b.image, second + 16, 0);
        if (std::string(how) == "negative args") put_le32(b.image, second + 8, 0xFFFFFFF0u);
        if (std::string(how) == "negative content") put_le32(b.image, second + 12, 0x80000000u);
        if (std::string(how) == "too big") put_le32(b.image, second + 12, 0x7FFFFFFFu);
        if (std::string(how) == "no magic") b.image[second] = 'x';
        const Report r2 = kernel_report(b.image);
        const Finding* f = get(r2, Solution::APatch);
        EXPECT_MSG(f && count_details(f, "extra item") == 1 && detail(f, "extra item 1").find("init.sh") != std::string::npos, how);
        check_texts(r2, how);
    }
    // at most 64 are listed
    Patch many;
    for (int i = 0; i < 70; ++i) {
        Extra x = shell;
        x.name = "s" + std::to_string(i);
        many.extras.push_back(x);
    }
    EXPECT(count_details(get(kernel_report(make_patched(many).image), Solution::APatch), "extra item") == 64);
    // the extras that the preset says are there but are cut off
    Patch cut;
    cut.extras = {shell, shell};
    Patched cb = make_patched(cut);
    cb.image.resize(cb.image.size() - 40);
    const Report r_cut = kernel_report(cb.image);
    const Finding* c = get(r_cut, Solution::APatch);
    EXPECT(c && count_details(c, "extra item") == 1);
}

void test_apatch_not_a_preset() {
    Patch p;
    p.key_text = kSecret;
    const Patched good = make_patched(p);
    // the size of the kernel that the preset keeps is not what its place says
    {
        Bytes bad = good.image;
        put_le32(bad, good.at + kPresetSetup + 8, 0x2345 + 4096);
        const Report r = kernel_report(bad);
        EXPECT(r.findings.empty() && has_note(r, "KP1158 is in the kernel but is not a KernelPatch preset") && has_note(r, "rounded up to 4096"));
        check_texts(r, "size");
    }
    // a size that is not a size
    for (const uint32_t v : {0u, 0x80000000u, 0xFFFFFFFFu}) {
        Bytes bad = good.image;
        put_le32(bad, good.at + kPresetSetup + 8, v);
        const Report r = kernel_report(bad);
        EXPECT_MSG(r.findings.empty() && has_note(r, "is not a size"), std::to_string(v));
    }
    // what is kept of the first bytes of the kernel does not start with a branch
    {
        Bytes bad = good.image;
        for (size_t i = 0; i < 8; ++i) bad[good.at + kPresetSetup + 160 + i] = 0x55;
        const Report r = kernel_report(bad);
        EXPECT(r.findings.empty() && has_note(r, "do not start with a branch"));
    }
    // a branch that is not an arm64 `b`: bl (0x94...), b.cond (0x54...), 0
    for (const uint32_t insn : {0x94000010u, 0x54000040u, 0u, 0x24000010u, 0x1c000010u}) {
        Bytes bad = good.image;
        put_le32(bad, good.at + kPresetSetup + 160, insn);
        EXPECT_MSG(get(kernel_report(bad), Solution::APatch) == nullptr, std::to_string(insn));
    }
    // a backward branch is a branch
    {
        Bytes ok = good.image;
        put_le32(ok, good.at + kPresetSetup + 160, 0x17FFFFF0u);
        EXPECT(get(kernel_report(ok), Solution::APatch) != nullptr);
    }
    // cut where the preset does not fit
    for (const size_t cut : {size_t{0}, good.at - 1, good.at, good.at + 100, good.at + 1415}) {
        const Report r = kernel_report(Bytes(good.image.begin(), good.image.begin() + static_cast<std::ptrdiff_t>(cut)));
        EXPECT_MSG(get(r, Solution::APatch) == nullptr, std::to_string(cut));
        if (cut > good.at) EXPECT_MSG(has_note(r, "would not fit"), std::to_string(cut));
    }
    // the preset just fits
    EXPECT(get(kernel_report(Bytes(good.image.begin(), good.image.begin() + static_cast<std::ptrdiff_t>(good.at + 1416))), Solution::APatch) != nullptr);
    // the magic as it is written: six characters and two NULs; "KP1158" with something else after it is not it
    for (const std::string_view other : {std::string_view("KP1158\0\1", 8), std::string_view("KP1159\0\0", 8), std::string_view("kp1158\0\0", 8), std::string_view("KP1158  ", 8)}) {
        Bytes bad = good.image;
        put_str(bad, good.at, other);
        const Report r = kernel_report(bad);
        EXPECT_MSG(r.findings.empty(), std::string(other));
    }
    // a decoy in the kernel in front of the real one: not at its place, so not a preset; the real one is found
    {
        Bytes with_decoy = good.image;
        put_str(with_decoy, 0x500, std::string_view("KP1158\0\0", 8));
        put_str(with_decoy, 0x1000, std::string_view("KP1158\0\0", 8));
        const Report r = kernel_report(with_decoy);
        const Finding* a = get(r, Solution::APatch);
        EXPECT(a && has_what(a, "KP1158 preset at " + hex_of(good.at)));
        check_texts(r, "decoy first");
    }
    // a decoy only
    {
        Bytes d = noise_kernel(0x4000, 5);
        put_str(d, 0x1000, std::string_view("KP1158\0\0", 8));
        const Report r = kernel_report(d);
        EXPECT(r.findings.empty() && has_note(r, "KP1158 is in the kernel but is not a KernelPatch preset"));
        EXPECT(!has_note(r, "NOT") && has_note(r, "0x1000"));
    }
    // a preset that is not 4096-aligned cannot have been written by kptools, even when the size agrees with itself
    {
        Patch odd;
        Patched b = make_patched(odd);
        Bytes shifted(b.image.begin(), b.image.begin() + static_cast<std::ptrdiff_t>(b.at));
        shifted.resize(b.at + 16, 0);
        append(shifted, Bytes(b.image.begin() + static_cast<std::ptrdiff_t>(b.at), b.image.end()));
        EXPECT(get(kernel_report(shifted), Solution::APatch) == nullptr);
    }
    // kpimg bigger than what is in the image: a preset still, with a note
    {
        Patch big;
        big.kpimg_size = 0x1800;
        Patched b = make_patched(big);
        set_le64(b.image, b.at + kPresetSetup + 16, 0x100000);
        const Report r = kernel_report(b.image);
        EXPECT(get(r, Solution::APatch) != nullptr && has_note(r, "is not all in the kernel"));
        set_le64(b.image, b.at + kPresetSetup + 16, 0);
        EXPECT(has_note(kernel_report(b.image), "is not all in the kernel"));
    }
}

// What kptools tests for to call a kernel patched, from the bytes (the rule that rootinfo.hpp says).
bool preset_holds(const Bytes& image, size_t c) {
    if (c + 1416 > image.size() || std::memcmp(image.data() + c, "KP1158\0\0", 8) != 0) return false;
    const int32_t saved = static_cast<int32_t>(get_le(image, c + 64 + 8, 4));
    if (saved <= 0 || ((static_cast<uint64_t>(saved) + 4095) & ~uint64_t{4095}) != c) return false;
    const uint32_t version = static_cast<uint32_t>(get_le(image, c + 8, 4));
    const uint32_t num = (version >> 24) << 16 | ((version >> 16) & 0xff) << 8 | ((version >> 8) & 0xff);
    const std::array<size_t, 3> cand = num <= 0x000d01 ? std::array<size_t, 3>{144, 160, 152} : std::array<size_t, 3>{160, 144, 152};
    const auto branch = [&](size_t at) { return (get_le(image, at, 4) & 0xFC000000u) == 0x14000000u; };
    for (const size_t off : cand) {
        const size_t at = c + 64 + off;
        if (branch(at) || (image[at] == 'M' && image[at + 1] == 'Z' && branch(at + 4))) return true;
    }
    return false;
}

void test_apatch_damage() {
    Patch p;
    p.key_text = kSecret;
    const Patched b = make_patched(p);
    EXPECT(preset_holds(b.image, b.at));
    // every byte of the header and of the setup up to the settings, changed: it is a preset exactly when kptools' rule still holds
    size_t still = 0, gone = 0;
    for (size_t i = b.at; i < b.at + 64 + 340; ++i)
        for (const uint8_t x : {uint8_t{0x01}, uint8_t{0x80}, uint8_t{0xff}}) {
            Bytes bad = b.image;
            bad[i] ^= x;
            const Report r = kernel_report(bad);
            const bool found = get(r, Solution::APatch) != nullptr;
            EXPECT_MSG(found == preset_holds(bad, b.at), "byte " + std::to_string(i - b.at) + " ^ " + std::to_string(x));
            (found ? still : gone)++;
            check_texts(r, "damaged preset");
            check_secret_absent(r, {kSecret}, "damaged preset");
        }
    EXPECT(still > 0 && gone > 0);
    // the magic and the place can never be changed
    for (size_t i = b.at; i < b.at + 8; ++i) {
        Bytes bad = b.image;
        bad[i] ^= 0x40;
        EXPECT(get(kernel_report(bad), Solution::APatch) == nullptr);
    }
    // cut at every place after the start of the preset
    for (size_t n = b.at; n < b.image.size(); n += 13) {
        const Report r = kernel_report(Bytes(b.image.begin(), b.image.begin() + static_cast<std::ptrdiff_t>(n)));
        EXPECT_MSG((get(r, Solution::APatch) != nullptr) == (n >= b.at + 1416), "cut at " + std::to_string(n - b.at));
    }
}

// --------------------------------------------------------------------------------------------------------------------- Magisk in a kernel --

void test_magisk_kernel() {
    const Bytes k = noise_kernel(30000, 41);
    EXPECT(kernel_report(k).findings.empty());
    const Report none = kernel_report(k);
    EXPECT(rootinfo::one_line(none) == "no Magisk, KernelSU or APatch found (looked at: kernel)");
    check_texts(none, "clean kernel");

    // proca_magisk: the name that only the patch writes
    const Report proca = kernel_report(with_string(k, 777, std::string_view("proca_magisk\0", 13)));
    const Finding* a = get(proca, Solution::Magisk);
    EXPECT(a && a->strength == Strength::Confirmed && has_what(a, "proca_magisk at " + hex_of(777)));
    EXPECT(a && a->methods == std::vector<std::string>{"kernel patched by the boot patcher of Magisk"});
    // want_initramfs, and the RKP bytes, are traces
    const Report want = kernel_report(with_string(k, 5000, std::string_view("want_initramfs\0", 15)));
    EXPECT(get(want, Solution::Magisk) && get(want, Solution::Magisk)->strength == Strength::Traces && !want.confirmed());
    const char rkp_hex[] = "A1020054011440B93FA00F7140020054010840B93FA00F71E0010054001840B91FA00F7181010054";
    Bytes rkp;
    for (size_t i = 0; i + 1 < sizeof rkp_hex; i += 2) rkp.push_back(static_cast<uint8_t>(std::stoi(std::string(rkp_hex + i, 2), nullptr, 16)));
    EXPECT(rkp.size() == 40);
    Bytes rk = k;
    std::memcpy(rk.data() + 9000, rkp.data(), rkp.size());
    const Report rr = kernel_report(rk);
    const Finding* rf = get(rr, Solution::Magisk);
    EXPECT(rf && rf->strength == Strength::Traces && has_what(rf, "the RKP check as Magisk rewrites it, at " + hex_of(9000)));
    EXPECT(contains(evidence_of(rf, "RKP")->why, "40 bytes (ten instructions)"));
    // a byte of it different is not it
    for (size_t i = 0; i < rkp.size(); ++i) {
        Bytes bad = rk;
        bad[9000 + i] ^= 0x01;
        EXPECT_MSG(kernel_report(bad).findings.empty(), std::to_string(i));
    }
    // all three: one finding, three lines
    Bytes all = with_string(with_string(rk, 777, std::string_view("proca_magisk\0", 13)), 5000, std::string_view("want_initramfs\0", 15));
    const Report three = kernel_report(all);
    EXPECT(three.findings.size() == 1 && three.findings[0].evidence.size() == 3 && three.findings[0].strength == Strength::Confirmed);
    check_texts(three, "all three");
    // the names with something after or before them are other strings
    EXPECT(kernel_report(with_string(k, 100, "proca_magiskx")).findings.empty());
    EXPECT(kernel_report(with_string(k, 100, std::string_view("proca_magisl\0", 13))).findings.empty());
}

// A zImage keeps its kernel compressed behind a stub: what is looked at is the kernel inside, with the report that kernelinfo made of it and without.
void test_zimage() {
    const Bytes flat = with_string(Bytes(70000, 0x41), 1000, std::string_view("proca_magisk\0", 13));  // (compresses to next to nothing: the string is not in the stream)
    Bytes z(0x30, 0);
    put_le32(z, 0x24, 0x016f2818);
    append(z, pattern(0x200, 77));
    append(z, compress(Codec::GZIP, flat));
    put_le32(z, 0x2c, static_cast<uint32_t>(z.size()));

    const Report r = kernel_report(z);  // no report: the kernel inside is found here
    const Finding* m = get(r, Solution::Magisk);
    EXPECT(m && m->strength == Strength::Confirmed && has_what(m, "proca_magisk at " + hex_of(1000)));
    EXPECT(r.checked.size() == 1 && contains(r.checked[0].value, "the kernel inside the image"));
    check_texts(r, "zimage");

    const kernelinfo::Report kr = kernelinfo::analyze(z);
    EXPECT(kr.payload.has_value());
    const Report with_report = kernel_report(z, &kr);
    EXPECT(get(with_report, Solution::Magisk) != nullptr && rootinfo::summary(with_report) == rootinfo::summary(r));

    // read_payload() is what finds it, and says nothing for a kernel that is not kept like that
    const std::optional<kernelinfo::Payload> inner = kernelinfo::read_payload(z);
    EXPECT(inner && inner->plain == flat);
    EXPECT(!kernelinfo::read_payload(noise_kernel(5000, 3)) && !kernelinfo::read_payload(Bytes{}));

    // a stream that cannot be decompressed: the image is looked at as it is, and nothing is found in it, and nothing fails
    Bytes broken = z;
    for (size_t i = 0x230; i < 0x240; ++i) broken[i] ^= 0xff;
    const Report b = kernel_report(broken);
    EXPECT(b.findings.empty() && b.looked());
    check_texts(b, "zimage broken");
}

// ------------------------------------------------------------------------------------------------------------------------------- together --

void test_together() {
    // Magisk's ramdisk and Magisk's patches in the kernel: one finding, the evidence of both, and where each is from
    Report r;
    rootinfo::check_ramdisk(r, "ramdisk", cpio_of(magisk_files()));
    const Bytes k = with_string(noise_kernel(10000, 3), 500, std::string_view("proca_magisk\0", 13));
    rootinfo::KernelInput in;
    in.label = "kernel";
    in.bytes = &k;
    rootinfo::check_kernel(r, in);
    EXPECT(r.findings.size() == 1);
    const Finding* m = get(r, Solution::Magisk);
    EXPECT(m && m->strength == Strength::Confirmed);
    EXPECT(m && m->methods.size() == 2 && m->methods[0] == "patched ramdisk" && m->methods[1] == "kernel patched by the boot patcher of Magisk");
    EXPECT(evidence_of(m, ".backup/.magisk") && evidence_of(m, ".backup/.magisk")->where == "ramdisk");
    EXPECT(evidence_of(m, "proca_magisk") && evidence_of(m, "proca_magisk")->where == "kernel");
    EXPECT(r.checked.size() == 2 && r.checked[0].name == "ramdisk" && r.checked[1].name == "kernel");
    EXPECT(rootinfo::one_line(r) == "Magisk (patched ramdisk; kernel patched by the boot patcher of Magisk)");
    check_texts(r, "magisk together");

    // a trace in one place and the proof in the other: confirmed
    Report t;
    rootinfo::check_ramdisk(t, "ramdisk", cpio_of({file("overlay.d/sbin/magisk64.xz", compress(Codec::XZ, elf_stub(300, 1)))}));
    EXPECT(!t.confirmed());
    rootinfo::check_kernel(t, in);
    EXPECT(t.confirmed() && t.findings.size() == 1);

    // Magisk in the ramdisk and KernelSU in the kernel: two findings, in the order of the solutions
    const WithCapsule w = kernel_with_capsule();
    Report two;
    rootinfo::KernelInput kin;
    kin.label = "kernel";
    kin.bytes = &w.image;
    rootinfo::check_kernel(two, kin);
    rootinfo::check_ramdisk(two, "ramdisk", cpio_of(magisk_files()));
    EXPECT(two.findings.size() == 2);
    EXPECT(rootinfo::one_line(two).rfind("Magisk (patched ramdisk); KernelSU (", 0) == 0);
    const std::vector<std::string> lines = rootinfo::detail_lines(two);
    EXPECT(lines.size() >= 3 && lines[0].rfind("Magisk:", 0) == 0);
    check_texts(two, "two solutions");
    const std::string text = rootinfo::summary(two);
    EXPECT(text.find("\nMagisk -- confirmed\n") < text.find("\nKernelSU -- confirmed\n"));

    // APatch in the kernel, KernelSU's module in the ramdisk
    Patch p;
    Report three;
    const Patched b = make_patched(p);
    rootinfo::KernelInput pin;
    pin.label = "kernel";
    pin.bytes = &b.image;
    rootinfo::check_kernel(three, pin);
    rootinfo::check_ramdisk(three, "ramdisk", cpio_of({file("kernelsu.ko", make_module())}));
    EXPECT(three.findings.size() == 2 && get(three, Solution::KernelSU) && get(three, Solution::APatch));
    EXPECT(three.findings[0].solution == Solution::APatch);  // in the order they were found
    EXPECT(rootinfo::one_line(three).rfind("KernelSU (", 0) == 0);  // told in the order of the solutions
    check_texts(three, "apatch and kernelsu");

    // combine(): what two reports (made on different threads, say) found is the report that one look at both would have made, and the one that was added is empty
    {
        Report a, b, one;
        rootinfo::check_ramdisk(a, "ramdisk", cpio_of(magisk_files()));
        rootinfo::check_kernel(b, in);
        rootinfo::check_ramdisk(one, "ramdisk", cpio_of(magisk_files()));
        rootinfo::check_kernel(one, in);
        rootinfo::combine(a, std::move(b));
        EXPECT(rootinfo::summary(a) == rootinfo::summary(one));
        EXPECT(rootinfo::one_line(a) == rootinfo::one_line(one) && a.findings.size() == 1);
        EXPECT(b.findings.empty() && b.checked.empty() && b.notes.empty());
        // adding to a report that is empty, and adding an empty one
        Report empty_into;
        rootinfo::combine(empty_into, std::move(a));
        EXPECT(rootinfo::summary(empty_into) == rootinfo::summary(one) && a.findings.empty());
        rootinfo::combine(empty_into, Report{});
        EXPECT(rootinfo::summary(empty_into) == rootinfo::summary(one));
    }
}

void test_text() {
    Report empty;
    EXPECT(!empty.looked() && !empty.found() && !empty.confirmed());
    EXPECT(rootinfo::one_line(empty) == "no Magisk, KernelSU or APatch found");
    EXPECT(rootinfo::detail_lines(empty).empty());
    check_texts(empty, "empty");
    const std::string s = rootinfo::summary(empty);
    EXPECT(s.rfind("abr root detection -- Magisk, KernelSU, APatch\n", 0) == 0);
    EXPECT(contains(s, "`abr pack` never reads this file") && contains(s, "\nresult: no Magisk, KernelSU or APatch found\n"));
    EXPECT(rootinfo::is_ours(s));
    EXPECT(!rootinfo::is_ours("") && !rootinfo::is_ours("abr root detection") && !rootinfo::is_ours("somebody's notes\n") && !rootinfo::is_ours(" abr root detection -- Magisk, KernelSU, APatch"));
    EXPECT(std::string(rootinfo::solution_name(Solution::Magisk)) == "Magisk" && std::string(rootinfo::solution_name(Solution::KernelSU)) == "KernelSU" &&
           std::string(rootinfo::solution_name(Solution::APatch)) == "APatch");
    EXPECT(std::string(rootinfo::strength_name(Strength::Confirmed)) == "confirmed" && std::string(rootinfo::strength_name(Strength::Traces)) == "traces only");

    // the summary of a full report names every part
    Report r;
    rootinfo::check_ramdisk(r, "ramdisk", cpio_of(magisk_files()));
    const std::string full = rootinfo::summary(r);
    for (const char* part : {"\nMagisk -- confirmed\n", "  how:\n    patched ramdisk\n", "  evidence:\n    ramdisk: .backup/.magisk -- the settings of the patch", "  details:\n    KEEPVERITY: false\n",
                             "\nlooked at:\n  ramdisk: 7 entries\n"})
        EXPECT_MSG(contains(full, part), part);

    // long texts are cut in the lines of `info`
    Report long_one;
    Finding f;
    f.solution = Solution::Magisk;
    f.strength = Strength::Confirmed;
    f.evidence.push_back({"ramdisk", std::string(500, 'x'), ""});
    f.details.push_back({"k", std::string(500, 'y')});
    long_one.findings.push_back(f);
    long_one.notes.push_back(std::string(500, 'n'));
    const std::vector<std::string> lines = rootinfo::detail_lines(long_one);
    EXPECT(lines.size() == 3);
    for (const std::string& l : lines) EXPECT(l.size() == 200 && l.substr(197) == "...");
}

// ---------------------------------------------------------------------------------------------------------------------------------- robust --

// A text that a terminal shows without acting on it, and that a file shows without a line that nobody wrote: no control byte (the line feed only where
// `allow_lf`), no DEL, and no C1 control (U+0080 to U+009F, the bytes C2 80 to C2 9F, or one byte 0x80 to 0x9F).
bool terminal_safe(const std::string& s, bool allow_lf) {
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '\n' && allow_lf) continue;
        if (c < 0x20 || c == 0x7f) return false;
        if (c >= 0x80 && c <= 0x9f) return false;
        if (c == 0xc2 && i + 1 < s.size() && static_cast<unsigned char>(s[i + 1]) >= 0x80 && static_cast<unsigned char>(s[i + 1]) <= 0x9f) return false;
    }
    return true;
}

void check_terminal_safe(const Report& r, const std::string& what) {
    EXPECT_MSG(terminal_safe(rootinfo::summary(r), true), what + ": summary");
    EXPECT_MSG(terminal_safe(rootinfo::one_line(r), false), what + ": one_line");
    for (const std::string& l : rootinfo::detail_lines(r)) EXPECT_MSG(terminal_safe(l, false), what + ": a detail line");
    // nothing the image says made a line of its own in the file
    const std::string all = rootinfo::summary(r);
    for (const char* forged : {"\nresult: injected", "\nFORGED", "\nAPatch 9.9.9", "\nnotes:\n  injected"})
        EXPECT_MSG(!contains(all, forged), what + ": a forged line " + forged);
}

// What the image says is shown with what a terminal would act on written out, and nothing in it can make a line of its own.
void test_hostile_text() {
    const Bytes prog = compress(Codec::XZ, elf_stub(300, 3));
    const std::vector<std::string> tails = {std::string("\x1b[2J"),
                                            std::string("\nresult: injected"),
                                            std::string("\r\n\nFORGED -- confirmed"),
                                            std::string("\x9b" "31m"),
                                            std::string("\xc2\x9b" "31m"),
                                            std::string("\x01\x7f\x08"),
                                            std::string("\"quoted\\"),
                                            std::string("\xff\xfe")};
    // names of the files of the patch
    for (const std::string& tail : tails) {
        const Report r = ramdisk_report(cpio_of({file(".backup/.magisk", "KEEPVERITY=true\n"), file("overlay.d/sbin/magisk" + tail, prog)}));
        const Finding* m = get(r, Solution::Magisk);
        EXPECT_MSG(m && m->evidence.size() == 2, "a name with " + to_hex(bytes(tail)));
        check_terminal_safe(r, "name " + to_hex(bytes(tail)));
        check_texts(r, "name " + to_hex(bytes(tail)));
    }
    // a name that is well-formed UTF-8 is shown as it is
    {
        const std::string name = "overlay.d/sbin/magisk-\xc3\xa9.xz";
        const Report r = ramdisk_report(cpio_of({file(".backup/.magisk", "KEEPVERITY=true\n"), file(name, prog)}));
        const Finding* m = get(r, Solution::Magisk);
        EXPECT(m && has_what(m, name));
        check_terminal_safe(r, "utf-8 name");
    }
    // a name that is too long is cut
    {
        const Report r = ramdisk_report(cpio_of({file(".backup/.magisk", "KEEPVERITY=true\n"), file("overlay.d/sbin/magisk" + std::string(5000, 'x'), prog)}));
        const Finding* m = get(r, Solution::Magisk);
        EXPECT(m && m->evidence.size() == 2 && m->evidence[1].what.size() <= 200);
        check_texts(r, "long name");
    }
    // symbols of the kernel, and the options of its configuration
    {
        const Bytes k = noise_kernel(8000, 31);
        const kernelinfo::Report kr = fake_report({std::string("ksu_\x1b[2J"), std::string("ksu_a\nresult: injected"), std::string("ksu_b\xc2\x9b"), std::string("ksu_c")},
                                                  std::string("CONFIG_KSU=y\nCONFIG_KSU_X=\x1b[2J\nCONFIG_KSU_\x1bY=1\nCONFIG_KSU_Z=\"a\nresult: injected\"\n"));
        const Report r = kernel_report(k, &kr);
        const Finding* f = get(r, Solution::KernelSU);
        EXPECT(f && f->strength == Strength::Confirmed && has_detail(f, "CONFIG_KSU_X"));
        check_terminal_safe(r, "symbols and options");
        check_texts(r, "symbols and options");
    }
    // the text that fields of a module, of a capsule and of the items of KernelPatch carry
    {
        const WithCapsule w = kernel_with_capsule(std::string("allow\x1b[2J=1\nresult: injected"));
        const Report r = kernel_report(w.image);
        const Finding* f = get(r, Solution::KernelSU);
        EXPECT(f && has_detail(f, "module parameters"));
        check_terminal_safe(r, "capsule");
        check_texts(r, "capsule");
        Patch p;
        Extra x;
        x.type = 2;
        x.name = std::string("a\x1b[2Jb\nc");
        x.event = std::string("post\x1b[0m\nAPatch 9.9.9");
        x.content = bytes("#!/bin/sh\n");
        Extra y;
        y.type = 1;
        y.name = "kpm";
        y.content = make_object(".kpm.info", {std::string("version=1\x1b[2J.2"), std::string("author=some\nresult: injected"), "license=GPL"});
        p.extras = {x, y};
        p.compile_time = std::string("Jan \x1b[2J 1 2024");
        const Report ra = kernel_report(make_patched(p).image);
        EXPECT(get(ra, Solution::APatch) && count_details(get(ra, Solution::APatch), "extra item") == 2);
        check_terminal_safe(ra, "extras");
        check_texts(ra, "extras");
    }
    // the settings of the patch: only the lines that are made of what Magisk writes are shown
    {
        const Report r = ramdisk_report(cpio_of({file(".backup/.magisk", std::string("KEEPVERITY=true\nA=\x1b[2J\nB=x\x9b" "y\nC=\nresult: injected\n"))}));
        const Finding* m = get(r, Solution::Magisk);
        EXPECT(m && has_detail(m, "KEEPVERITY") && has_detail(m, "C") && !has_detail(m, "A") && !has_detail(m, "B"));
        check_terminal_safe(r, "settings");
    }
}

void test_robust() {
    std::mt19937_64 rng(2026);
    // noise as a ramdisk and as a kernel, and in front of a real structure
    for (int i = 0; i < 300; ++i) {
        const Bytes junk = pattern(rng() % 6000, static_cast<uint32_t>(rng()));
        check_texts(ramdisk_report(junk), "noise ramdisk");
        check_texts(kernel_report(junk), "noise kernel");
    }
    // every prefix of the Magisk ramdisk and of the KernelSU one: no throw, and a finding only with its evidence
    for (const std::vector<File>& files : {magisk_files(), std::vector<File>{file("init", elf_stub(300, 1)), file("kernelsu.ko", make_module()), file("ksu_config", "a=b\n")}}) {
        const Bytes whole = cpio_of(files);
        for (size_t n = 0; n <= whole.size(); n += 5) {
            const Report r = ramdisk_report(Bytes(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(n)));
            check_texts(r, "prefix " + std::to_string(n));
        }
        // and a byte changed, anywhere
        for (size_t i = 0; i < whole.size(); i += 3) {
            Bytes bad = whole;
            bad[i] ^= static_cast<uint8_t>(1 + rng() % 255);
            check_texts(ramdisk_report(bad), "changed " + std::to_string(i));
        }
    }
    // kernels: the capsule and the preset with noise, cut and changed round them
    const WithCapsule w = kernel_with_capsule();
    Patch p;
    p.key_text = kSecret;
    const Patched b = make_patched(p);
    for (const Bytes* image : {&w.image, &b.image}) {
        for (size_t n = 0; n <= image->size(); n += 37) check_texts(kernel_report(Bytes(image->begin(), image->begin() + static_cast<std::ptrdiff_t>(n))), "kernel prefix");
        for (int i = 0; i < 300; ++i) {
            Bytes bad = *image;
            for (int j = 0; j < 1 + static_cast<int>(rng() % 6); ++j) bad[rng() % bad.size()] ^= static_cast<uint8_t>(1 + rng() % 255);
            const Report r = kernel_report(bad);
            check_texts(r, "kernel changed");
            check_secret_absent(r, {kSecret}, "kernel changed");
        }
    }
    // an empty kernel, no kernel
    Report none;
    rootinfo::KernelInput in;
    in.label = "kernel";
    rootinfo::check_kernel(none, in);
    EXPECT(!none.looked());
    const Bytes empty;
    in.bytes = &empty;
    rootinfo::check_kernel(none, in);
    EXPECT(!none.looked() && none.findings.empty());
}

}  // namespace

int run_root_tests() {
    test_magisk_modern();
    test_magisk_layouts();
    test_magisk_what_is_inside();
    test_magisk_names_and_volumes();
    test_magisk_settings();
    test_traps_and_plain_ramdisks();
    test_other_su();
    test_not_a_cpio();
    test_kernelsu_module();
    test_kernelsu_module_not_a_module();
    test_capsule();
    test_capsule_damage();
    test_kernelsu_builtin();
    test_kernelsu_builtin_from_bytes();
    test_apatch();
    test_apatch_key();
    test_apatch_builds();
    test_apatch_extras();
    test_apatch_not_a_preset();
    test_apatch_damage();
    test_magisk_kernel();
    test_zimage();
    test_together();
    test_text();
    test_hostile_text();
    test_robust();
    std::printf("root: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
