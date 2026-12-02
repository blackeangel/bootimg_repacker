// SPDX-License-Identifier: GPL-3.0-or-later
//
// abr::rootinfo -- the searches and the text (what is looked for, and why, is in rootinfo.hpp).
#include "abr/rootinfo.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <exception>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string_view>

#include "abr/compression.hpp"
#include "abr/cpio.hpp"
#include "abr/filetype.hpp"
#include "abr/kallsyms.hpp"
#include "abr/sha.hpp"
#include "abr/textquote.hpp"

namespace abr::rootinfo {

namespace {

constexpr size_t kMaxListed = 8;                 // names of one kind that are listed before "and N more"
constexpr size_t kMaxText = 200;                 // the most of a text (a file's, a field's) that is shown
constexpr size_t kMaxSettings = 24;              // the most lines of a settings file that are read
constexpr size_t kMaxVolumes = 64;               // the most cpio archives one after the other
constexpr size_t kMaxProgram = size_t{64} << 20; // the most a compressed program is expanded to, to see what it is
constexpr size_t kMaxTries = 32;                 // the most places that are tried for one magic
constexpr size_t kMaxExtras = 64;                // the most extra items of KernelPatch that are listed

// ------------------------------------------------------------------------------------------------------------------------------- bytes --

bool fits(const Bytes& d, size_t at, size_t n) { return at <= d.size() && n <= d.size() - at; }

uint16_t rd16(const Bytes& d, size_t at) {
    if (!fits(d, at, 2)) return 0;
    return static_cast<uint16_t>(d[at] | d[at + 1] << 8);
}
uint32_t rd32(const Bytes& d, size_t at) {
    if (!fits(d, at, 4)) return 0;
    return static_cast<uint32_t>(d[at]) | static_cast<uint32_t>(d[at + 1]) << 8 | static_cast<uint32_t>(d[at + 2]) << 16 | static_cast<uint32_t>(d[at + 3]) << 24;
}
uint64_t rd64(const Bytes& d, size_t at) { return static_cast<uint64_t>(rd32(d, at)) | static_cast<uint64_t>(rd32(d, at + 4)) << 32; }

bool printable(uint8_t c) { return c >= 0x20 && c < 0x7f; }

std::string hex_at(size_t at) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%zx", at);
    return b;
}

std::string size_text(size_t n) {
    char b[32];
    if (n < size_t{1} << 20) std::snprintf(b, sizeof b, "%zu bytes", n);
    else std::snprintf(b, sizeof b, "%.1f MiB", static_cast<double>(n) / static_cast<double>(size_t{1} << 20));
    return b;
}

std::string plural(size_t n, const char* one, const char* many) { return std::to_string(n) + " " + (n == 1 ? one : many); }

// The printable text of the bytes [at, at + len): up to the first NUL, at most `limit` characters; a byte that is not printable shows as '?'.
std::string field_text(const Bytes& d, size_t at, size_t len, size_t limit = kMaxText) {
    std::string s;
    for (size_t i = 0; i < len && fits(d, at + i, 1) && d[at + i] != 0 && s.size() < limit; ++i) s.push_back(printable(d[at + i]) ? static_cast<char>(d[at + i]) : '?');
    return s;
}

// A name or a text that comes from inside the image, as it is shown: the way abr shows such text everywhere (textquote::quote_shown: what a terminal
// would act on is written as \xNN, and a text that a reader would not get back as it is gets quotes), cut at `limit` bytes first.
std::string shown(std::string_view text, size_t limit = kMaxText) { return textquote::quote_shown(text.substr(0, limit)); }

// The text of a whole file when it is text (printable ASCII, white space, a trailing NUL or line feed) and short; otherwise nothing.
std::string file_text(const Bytes& d, size_t limit = kMaxText) {
    std::string s;
    for (const uint8_t c : d) {
        if (c == 0) break;
        if (c == '\n' || c == '\r' || c == '\t') {
            if (!s.empty() && s.back() != ' ') s.push_back(' ');
            continue;
        }
        if (!printable(c)) return {};
        s.push_back(static_cast<char>(c));
        if (s.size() > limit) return {};
    }
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
}

// Every place in `d` where `needle` is (the first `max_hits` of them).
std::vector<size_t> find_all(const Bytes& d, std::string_view needle, size_t max_hits = kMaxTries) {
    std::vector<size_t> out;
    if (needle.empty() || d.size() < needle.size()) return out;
    const auto* first = reinterpret_cast<const uint8_t*>(needle.data());
    const std::boyer_moore_horspool_searcher<const uint8_t*> searcher(first, first + needle.size());
    const uint8_t* const end = d.data() + d.size();
    const uint8_t* at = d.data();
    while (out.size() < max_hits) {
        const uint8_t* hit = std::search(at, end, searcher);
        if (hit == end) break;
        out.push_back(static_cast<size_t>(hit - d.data()));
        at = hit + 1;
    }
    return out;
}

std::string join(const std::vector<std::string>& v, const char* sep) {
    std::string s;
    for (size_t i = 0; i < v.size(); ++i) s += (i ? sep : "") + v[i];
    return s;
}

// What a file inside the image is, for the line that names it: a stream is decompressed to see what it holds ("xz stream of 1.9 MiB that holds an ELF file").
std::string describe_blob(const Bytes& data) {
    try {
        const Codec codec = detect_codec(data);
        if (codec == Codec::NONE) return size_text(data.size()) + ", " + filetype::identify(data).description;
        const Bytes plain = decompress(codec, data, kMaxProgram);
        return std::string(codec_name(codec)) + " stream of " + size_text(data.size()) + " that holds " + filetype::identify(plain).description + " of " + size_text(plain.size());
    } catch (const std::exception&) {
        return size_text(data.size()) + ", a stream that cannot be decompressed";
    }
}

// ------------------------------------------------------------------------------------------------------------------------------- ELF --

// The sections of a 64-bit little-endian ELF object (a kernel module, a KernelPatch module): enough to read .modinfo and .kpm.info.
struct Section {
    std::string name;
    size_t offset = 0;
    size_t size = 0;
};
struct Elf {
    bool is_elf = false;     // the magic is there
    bool sections_ok = false;
    uint16_t type = 0;
    uint16_t machine = 0;
    std::vector<Section> sections;
};

Elf read_elf(const Bytes& d) {
    Elf e;
    if (d.size() < 64 || std::memcmp(d.data(), "\x7f" "ELF", 4) != 0) return e;
    e.is_elf = true;
    if (d[4] != 2 || d[5] != 1) return e;  // 64-bit, little endian: the only kind that arm64 and x86-64 modules are
    e.type = rd16(d, 16);
    e.machine = rd16(d, 18);
    const uint64_t shoff = rd64(d, 0x28);
    const uint16_t shentsize = rd16(d, 0x3A), shnum = rd16(d, 0x3C), shstrndx = rd16(d, 0x3E);
    if (shoff == 0 || shnum == 0 || shentsize != 64 || shstrndx >= shnum) return e;
    if (shoff > d.size() || static_cast<uint64_t>(shnum) * 64 > d.size() - shoff) return e;
    const size_t table = static_cast<size_t>(shoff);
    const size_t str_header = table + static_cast<size_t>(shstrndx) * 64;
    const uint64_t str_off = rd64(d, str_header + 0x18), str_size = rd64(d, str_header + 0x20);
    if (str_off > d.size() || str_size > d.size() - str_off) return e;
    for (size_t i = 0; i < shnum; ++i) {
        const size_t h = table + i * 64;
        const uint32_t name_at = rd32(d, h);
        const uint32_t type = rd32(d, h + 4);
        const uint64_t off = rd64(d, h + 0x18), size = rd64(d, h + 0x20);
        if (type == 8 || name_at >= str_size) continue;  // SHT_NOBITS has no bytes in the file
        if (off > d.size() || size > d.size() - off) continue;
        Section s;
        s.name = field_text(d, static_cast<size_t>(str_off) + name_at, static_cast<size_t>(str_size) - name_at, 64);
        s.offset = static_cast<size_t>(off);
        s.size = static_cast<size_t>(size);
        e.sections.push_back(std::move(s));
    }
    e.sections_ok = true;
    return e;
}

// The "key=value" strings of a section that is made of them (.modinfo of a module, .kpm.info of a KernelPatch module), in the order they are in.
std::vector<Field> info_section(const Bytes& d, const Elf& e, std::string_view section) {
    std::vector<Field> out;
    for (const Section& s : e.sections) {
        if (s.name != section) continue;
        size_t pos = s.offset;
        const size_t end = s.offset + s.size;
        while (pos < end && out.size() < 64) {
            size_t stop = pos;
            while (stop < end && d[stop] != 0) ++stop;
            const std::string item = field_text(d, pos, stop - pos);
            const size_t eq = item.find('=');
            if (eq != std::string::npos && eq > 0) out.push_back({item.substr(0, eq), item.substr(eq + 1)});
            pos = stop + 1;
        }
        break;
    }
    return out;
}

std::string info_value(const std::vector<Field>& info, std::string_view key) {
    for (const Field& f : info)
        if (f.name == key) return f.value;
    return {};
}

// The KMI a module is chosen by, from its vermagic ("6.1.43-android14-11-g0123abc SMP preempt mod_unload modversions aarch64"): "android14-6.1".
std::string kmi_of(const std::string& vermagic) {
    const std::string release = vermagic.substr(0, vermagic.find(' '));
    size_t i = 0;
    while (i < release.size() && release[i] >= '0' && release[i] <= '9') ++i;
    if (i == 0 || i >= release.size() || release[i] != '.') return {};
    size_t j = i + 1;
    while (j < release.size() && release[j] >= '0' && release[j] <= '9') ++j;
    if (j == i + 1) return {};
    const std::string kernel = release.substr(0, j);
    const size_t a = release.find("android", j);
    if (a == std::string::npos) return {};
    size_t k = a + 7;
    while (k < release.size() && release[k] >= '0' && release[k] <= '9') ++k;
    if (k == a + 7) return {};
    return release.substr(a, k - a) + "-" + kernel;
}

// What a kernel module (an ET_REL ELF) says about itself, as details of a finding.
void module_details(const Bytes& module, std::vector<Field>& details, std::vector<std::string>& problems) {
    const Elf elf = read_elf(module);
    if (!elf.is_elf) {
        problems.push_back("it is not an ELF file");
        return;
    }
    if (!elf.sections_ok) {
        problems.push_back("its section headers cannot be read (an ELF of another kind than 64 bits, little endian, or a damaged one)");
        return;
    }
    if (elf.type != 1) problems.push_back("it is an ELF file but not a relocatable object (a module is one)");
    const std::vector<Field> info = info_section(module, elf, ".modinfo");
    if (info.empty()) {
        problems.push_back("it has no .modinfo section");
        return;
    }
    for (const char* key : {"name", "author", "description", "license", "srcversion"}) {
        const std::string v = info_value(info, key);
        if (!v.empty()) details.push_back({std::string("module ") + key, v});
    }
    const std::string vermagic = info_value(info, "vermagic");
    if (!vermagic.empty()) {
        details.push_back({"module vermagic", vermagic});
        if (const std::string kmi = kmi_of(vermagic); !kmi.empty()) details.push_back({"KMI", kmi});
    }
}

// ------------------------------------------------------------------------------------------------------------------------- the findings --

Finding& finding_for(Report& r, Solution s) {
    for (Finding& f : r.findings)
        if (f.solution == s) return f;
    r.findings.emplace_back();
    r.findings.back().solution = s;
    return r.findings.back();
}

// Adds what was found to the finding of the same solution (a finding is one per solution: Magisk in the ramdisk and its kernel patches are one Magisk).
void merge(Report& r, Finding&& add) {
    if (add.evidence.empty()) return;
    Finding& f = finding_for(r, add.solution);
    if (add.strength == Strength::Confirmed) f.strength = Strength::Confirmed;
    for (std::string& m : add.methods)
        if (std::find(f.methods.begin(), f.methods.end(), m) == f.methods.end()) f.methods.push_back(std::move(m));
    if (f.version.empty()) f.version = add.version;
    for (Field& d : add.details) {
        const bool same = std::any_of(f.details.begin(), f.details.end(), [&](const Field& x) { return x.name == d.name && x.value == d.value; });
        if (!same) f.details.push_back(std::move(d));
    }
    for (Evidence& e : add.evidence) f.evidence.push_back(std::move(e));
}

Evidence evidence(const std::string& where, std::string what, std::string why) { return {where, std::move(what), std::move(why)}; }

// ------------------------------------------------------------------------------------------------------------------------------ ramdisk --

struct Tree {
    std::vector<cpio::Archive> volumes;
    std::map<std::string, const cpio::Entry*> by_name;  // the name without "./": the last entry of that name
    size_t entries = 0;
    std::string warning;  // what is behind the archives that were read, when it is not zero fill and not a cpio archive

    const cpio::Entry* find(const std::string& name) const {
        const auto it = by_name.find(name);
        return it == by_name.end() ? nullptr : it->second;
    }
    const Bytes* file(const std::string& name) const {
        const cpio::Entry* e = find(name);
        return e && e->type() == cpio::kRegular ? &e->data : nullptr;
    }
};

std::string normalized(const std::string& name) {
    std::string_view s = name;
    for (;;) {
        if (s.rfind("./", 0) == 0) s.remove_prefix(2);
        else if (!s.empty() && s[0] == '/') s.remove_prefix(1);
        else break;
    }
    while (s.size() > 1 && s.back() == '/') s.remove_suffix(1);
    return std::string(s);
}

// The archives of a ramdisk, the way the kernel unpacks them: one after the other, the zeros between them are fill.
bool read_tree(const Bytes& data, Tree& t, std::string& why) {
    if (cpio::looks_like_other_cpio(data.data(), data.size())) {
        why = "a cpio archive of an old kind (odc or binary), which no kernel takes as a ramdisk";
        return false;
    }
    if (!cpio::looks_like_cpio(data.data(), data.size())) {
        why = "not a cpio archive";
        return false;
    }
    size_t offset = 0;
    for (;;) {
        std::string error;
        auto parsed = cpio::parse(data.data() + offset, data.size() - offset, error);
        if (!parsed) {
            if (t.volumes.empty()) {
                why = error;
                return false;
            }
            t.warning = "the cpio archive number " + std::to_string(t.volumes.size() + 1) + " cannot be read (" + error + "): the ones before it were looked at";
            break;
        }
        const size_t end = offset + parsed->length;
        t.volumes.push_back(std::move(parsed->archive));
        size_t next = end;
        while (next < data.size() && data[next] == 0) ++next;
        if (next >= data.size()) break;
        if (!cpio::looks_like_cpio(data.data() + next, data.size() - next)) {
            t.warning = "there are " + plural(data.size() - next, "byte", "bytes") + " behind the last cpio archive that are neither zero fill nor another archive (not looked at)";
            break;
        }
        if (t.volumes.size() >= kMaxVolumes) {
            t.warning = "more than " + std::to_string(kMaxVolumes) + " cpio archives one after the other: the rest was not looked at";
            break;
        }
        offset = next;
    }
    for (const cpio::Archive& a : t.volumes)
        for (const cpio::Entry& e : a.entries) {
            const std::string name = normalized(e.name);
            if (name.empty() || name == ".") continue;
            t.by_name[name] = &e;
            ++t.entries;
        }
    return true;
}

// The lines KEY=VALUE of a settings file, as Magisk writes them (`echo "KEEPVERITY=$KEEPVERITY" > config`): the key is capital letters, digits and
// underscores, the value is printable and short. Anything else in the file is not a setting and is left out.
std::vector<Field> parse_settings(const Bytes& data) {
    std::vector<Field> out;
    size_t pos = 0;
    while (pos < data.size() && out.size() < kMaxSettings) {
        size_t eol = pos;
        while (eol < data.size() && data[eol] != '\n') ++eol;
        std::string_view line(reinterpret_cast<const char*>(data.data()) + pos, eol - pos);
        pos = eol + 1;
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        const size_t eq = line.find('=');
        if (eq == std::string_view::npos || eq == 0 || eq > 32) continue;
        const std::string_view key = line.substr(0, eq), value = line.substr(eq + 1);
        const bool key_ok = std::all_of(key.begin(), key.end(), [](char c) { return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; });
        const bool value_ok = value.size() <= 128 && std::all_of(value.begin(), value.end(), [](char c) { return printable(static_cast<uint8_t>(c)); });
        if (key_ok && value_ok) out.push_back({std::string(key), std::string(value)});
    }
    return out;
}

void magisk_in_ramdisk(Report& report, const std::string& where, const Tree& t) {
    Finding f;
    f.solution = Solution::Magisk;
    f.methods.push_back("patched ramdisk");
    // The three files that `magiskboot cpio test` calls "patched" for: the first thing it looks at, and so what makes a finding confirmed.
    for (const char* name : {".backup/.magisk", "init.magisk.rc", "overlay/init.magisk.rc"}) {
        const cpio::Entry* e = t.find(name);
        if (!e) continue;
        f.strength = Strength::Confirmed;
        f.evidence.push_back(evidence(where, name, std::string(std::strcmp(name, ".backup/.magisk") == 0 ? "the settings of the patch" : "an init script of the patch") + "; Magisk's own check for a patched image looks for this file"));
        if (std::strcmp(name, ".backup/.magisk") == 0 && e->type() == cpio::kRegular)
            for (Field& s : parse_settings(e->data)) f.details.push_back(std::move(s));
    }
    // What else the patch puts in: the program (xz) and the library next to it in overlay.d/sbin, the saved init, the list of what was added.
    constexpr std::string_view kOverlay = "overlay.d/sbin/";
    std::vector<std::string> overlay;
    for (const auto& [name, e] : t.by_name) {
        if (name.rfind(kOverlay, 0) != 0 || e->type() != cpio::kRegular) continue;
        const std::string base = name.substr(kOverlay.size());
        if (base.rfind("magisk", 0) == 0 || base.rfind("init-ld", 0) == 0 || base.rfind("stub", 0) == 0) overlay.push_back(name);
    }
    for (const std::string& name : overlay) f.evidence.push_back(evidence(where, shown(name), "a file of the patch: " + describe_blob(t.find(name)->data)));
    for (const char* name : {".backup/init", ".backup/init.xz"})
        if (const Bytes* b = t.file(name)) f.evidence.push_back(evidence(where, name, "the init that was in the image before the patch, kept by it: " + describe_blob(*b)));
    if (const Bytes* list = t.file(".backup/.rmlist")) {
        size_t names = 0;
        for (size_t i = 0, start = 0; i <= list->size(); ++i)
            if (i == list->size() || (*list)[i] == 0) {
                if (i > start) ++names;
                start = i + 1;
            }
        f.evidence.push_back(evidence(where, ".backup/.rmlist", "the names of " + plural(names, "entry", "entries") + " that the patch added (a restore removes them)"));
    }
    merge(report, std::move(f));
}

void kernelsu_in_ramdisk(Report& report, const std::string& where, const Tree& t) {
    const cpio::Entry* ko = t.find("kernelsu.ko");
    if (!ko) return;
    Finding f;
    f.solution = Solution::KernelSU;
    f.methods.push_back("kernel module (LKM) in the ramdisk, loaded by init");
    std::vector<std::string> problems;
    if (ko->type() == cpio::kRegular) module_details(ko->data, f.details, problems);
    else problems.push_back("it is not a regular file");
    // `ksud boot-patch` tests for this file to know that the image is patched, so it is what confirms; a file of that name that is not a module is a trace.
    f.strength = problems.empty() ? Strength::Confirmed : Strength::Traces;
    std::string why = "the kernel module of KernelSU (ksud tests for this file to know that the image is patched)";
    if (!problems.empty()) why = "a file of the name of the module, but " + join(problems, "; ");
    else why += ": " + size_text(ko->data.size());
    f.evidence.push_back(evidence(where, "kernelsu.ko", std::move(why)));
    if (const cpio::Entry* e = t.find("init.real"))
        f.evidence.push_back(evidence(where, "init.real", "the init that was in the image before the patch (init is KernelSU's ksuinit, which loads the module and starts this one)" + std::string(e->type() == cpio::kRegular ? ": " + describe_blob(e->data) : "")));
    if (const Bytes* b = t.file("ksu_config"))
        if (const std::string text = file_text(*b); !text.empty()) {
            f.evidence.push_back(evidence(where, "ksu_config", "the settings of the module"));
            f.details.push_back({"ksu_config", text});
        }
    if (const Bytes* b = t.file("stock_image.sha1")) {
        const std::string text = file_text(*b, 64);
        const bool hex = text.size() == 40 && std::all_of(text.begin(), text.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); });
        if (hex) {
            f.evidence.push_back(evidence(where, "stock_image.sha1", "the SHA-1 of the stock image that ksud backed up"));
            f.details.push_back({"stock image SHA-1", text});
        }
    }
    if (t.find("force_debuggable")) f.evidence.push_back(evidence(where, "force_debuggable", "makes the system debuggable (ksud --enable-adbd)"));
    if (const Bytes* b = t.file("adb_debug.prop")) {
        f.evidence.push_back(evidence(where, "adb_debug.prop", "properties for a debuggable adbd"));
        if (const std::string text = file_text(*b); !text.empty()) f.details.push_back({"adb_debug.prop", text});
    }
    merge(report, std::move(f));
}

// What Magisk's own check calls "patched by an unsupported program": the files of SuperSU and of older kinds of su, and Xposed.
void other_in_ramdisk(Report& report, const std::string& where, const Tree& t) {
    static const struct {
        const char* name;
        const char* what;
    } kinds[] = {
        {"sbin/launch_daemonsu.sh", "the script that starts the su daemon of SuperSU"},
        {"boot/sbin/launch_daemonsu.sh", "the script that starts the su daemon of SuperSU"},
        {"sbin/su", "an su program in the ramdisk"},
        {"init.xposed.rc", "the init script of Xposed"},
    };
    Finding f;
    f.solution = Solution::Other;
    f.strength = Strength::Traces;
    f.methods.push_back("files of an older su or of Xposed in the ramdisk");
    for (const auto& k : kinds)
        if (t.find(k.name)) f.evidence.push_back(evidence(where, k.name, std::string(k.what) + "; Magisk's own check calls such an image patched by an unsupported program"));
    merge(report, std::move(f));
}

// ------------------------------------------------------------------------------------------------------------------------------ kernel --

size_t first_of(const Bytes& d, std::string_view needle) {
    const std::vector<size_t> hits = find_all(d, needle, 1);
    return hits.empty() ? std::string::npos : hits[0];
}

Bytes from_hex(std::string_view text) {
    Bytes out;
    const auto digit = [](char c) { return c >= 'A' ? c - 'A' + 10 : c - '0'; };
    for (size_t i = 0; i + 1 < text.size(); i += 2) out.push_back(static_cast<uint8_t>(digit(text[i]) << 4 | digit(text[i + 1])));
    return out;
}

std::string to_hex(const uint8_t* p, size_t n) {
    std::string s;
    char b[4];
    for (size_t i = 0; i < n; ++i) {
        std::snprintf(b, sizeof b, "%02x", p[i]);
        s += b;
    }
    return s;
}

// The patches Magisk's boot patcher makes in a kernel (scripts/boot_patch.sh, "Binary Patches"): the ones that leave something to look for.
void magisk_in_kernel(Report& report, const std::string& where, const Bytes& k) {
    Finding f;
    f.solution = Solution::Magisk;
    f.methods.push_back("kernel patched by the boot patcher of Magisk");
    if (const size_t at = first_of(k, std::string_view("proca_magisk\0", 13)); at != std::string::npos) {
        f.strength = Strength::Confirmed;  // the name that only this patch writes
        f.evidence.push_back(evidence(where, "proca_magisk at " + hex_at(at), "Magisk renames the Samsung PROCA setting proca_config to this to switch PROCA off"));
    }
    if (const size_t at = first_of(k, std::string_view("want_initramfs\0", 15)); at != std::string::npos)
        f.evidence.push_back(evidence(where, "want_initramfs at " + hex_at(at), "Magisk renames skip_initramfs to this, so that a legacy system-as-root kernel loads the ramdisk"));
    // Samsung's RKP check, as the patch rewrites it (the branches that Magisk puts in): ten instructions.
    static const Bytes rkp = from_hex("A1020054011440B93FA00F7140020054010840B93FA00F71E0010054001840B91FA00F7181010054");
    const std::string_view needle(reinterpret_cast<const char*>(rkp.data()), rkp.size());
    if (const size_t at = first_of(k, needle); at != std::string::npos)
        f.evidence.push_back(evidence(where, "the RKP check as Magisk rewrites it, at " + hex_at(at), "the " + std::to_string(rkp.size()) + " bytes (ten instructions) that the patch writes over Samsung's RKP check"));
    merge(report, std::move(f));
}

// `ksud boot-patch-v2`: the module is put behind the kernel in a capsule (what its header holds together is checked, down to the SHA-256 of the module).
struct Capsule {
    size_t total = 0;
    size_t module_off = 0, module_len = 0;
    size_t args_off = 0, args_size = 0;
    uint32_t version = 0;
};

std::string read_capsule(const Bytes& d, size_t c, Capsule& cap) {
    constexpr size_t kHeader = 112;
    if (!fits(d, c, kHeader)) return "less than the 112 bytes of its header are left";
    const uint32_t version = rd32(d, c + 8), header = rd32(d, c + 12);
    const uint64_t total = rd64(d, c + 16), module_off = rd64(d, c + 24), module_len = rd64(d, c + 32);
    const uint64_t fixup_off = rd64(d, c + 40), fixup_count = rd64(d, c + 48), args_off = rd64(d, c + 96), args_size = rd64(d, c + 104);
    if (header != kHeader) return "the size of the header that it states is " + std::to_string(header) + ", not 112";
    if (version == 0) return "its version is 0";
    if (total < kHeader || total > d.size() - c) return "its size (" + std::to_string(total) + " bytes) is not inside the image";
    if (module_off < kHeader || module_off > total || module_len == 0 || module_len > total - module_off) return "the module does not lie inside it";
    if (fixup_off > total || fixup_count > (total - fixup_off) / 16) return "the table of fixups does not lie inside it";
    if (args_off > total || args_size == 0 || args_size > total - args_off) return "the parameters do not lie inside it";
    hash::Sha256 h;
    h.update(d.data() + c + module_off, static_cast<size_t>(module_len));
    const Bytes digest = h.finish();
    if (std::memcmp(digest.data(), d.data() + c + 64, 32) != 0) return "the SHA-256 in its header is not that of the module that is there";
    cap.total = static_cast<size_t>(total);
    cap.module_off = static_cast<size_t>(module_off);
    cap.module_len = static_cast<size_t>(module_len);
    cap.args_off = static_cast<size_t>(args_off);
    cap.args_size = static_cast<size_t>(args_size);
    cap.version = version;
    return {};
}

void kernelsu_capsule(Report& report, const std::string& where, const Bytes& k) {
    const std::vector<size_t> hits = find_all(k, std::string_view("KSULKM1\0", 8));
    std::string rejected;
    for (const size_t c : hits) {
        Capsule cap;
        if (const std::string why = read_capsule(k, c, cap); !why.empty()) {
            rejected = hex_at(c) + ": " + why;
            continue;
        }
        Finding f;
        f.solution = Solution::KernelSU;
        f.strength = Strength::Confirmed;
        f.methods.push_back("kernel module (LKM) in a capsule behind the kernel (ksud boot-patch-v2)");
        f.evidence.push_back(evidence(where, "KSULKM1 capsule at " + hex_at(c),
                                      "version " + std::to_string(cap.version) + ", " + size_text(cap.total) + ", with the module (" + size_text(cap.module_len) +
                                          ") whose SHA-256 is the one in the header"));
        const Bytes module(k.begin() + static_cast<std::ptrdiff_t>(c + cap.module_off), k.begin() + static_cast<std::ptrdiff_t>(c + cap.module_off + cap.module_len));
        std::vector<std::string> problems;
        module_details(module, f.details, problems);
        if (!problems.empty()) report.notes.push_back(where + ": the module in the KSULKM1 capsule: " + join(problems, "; "));
        f.details.push_back({"module SHA-256", to_hex(k.data() + c + 64, 32)});
        if (const std::string params = field_text(k, c + cap.args_off, cap.args_size); !params.empty()) f.details.push_back({"module parameters", params});
        merge(report, std::move(f));
        return;
    }
    if (!hits.empty()) report.notes.push_back(where + ": KSULKM1 is in the kernel but is not a KernelSU capsule (" + rejected + ")");
}

// KernelSU as a part of the kernel: the build configuration, the symbols, the strings.
void kernelsu_in_kernel(Report& report, const std::string& where, const Bytes& k, const kallsyms::Table* symbols, const kernelinfo::Config* config) {
    Finding f;
    f.solution = Solution::KernelSU;
    bool confirmed = false, built_in = false, as_module = false;
    size_t susfs_symbols = 0;
    bool susfs_config = false;

    if (config) {
        std::vector<Field> options;
        size_t pos = 0;
        const std::string& t = config->text;
        while (pos < t.size()) {
            size_t eol = t.find('\n', pos);
            if (eol == std::string::npos) eol = t.size();
            const std::string_view line(t.data() + pos, eol - pos);
            pos = eol + 1;
            if (line.rfind("CONFIG_KSU", 0) != 0) continue;
            const size_t eq = line.find('=');
            if (eq == std::string_view::npos) continue;
            const std::string key(line.substr(0, eq)), value(line.substr(eq + 1));
            if (key == "CONFIG_KSU") {
                built_in = built_in || value == "y";
                as_module = as_module || value == "m";
            }
            if (key == "CONFIG_KSU_SUSFS" && (value == "y" || value == "m")) susfs_config = true;
            if (options.size() < 16) options.push_back({shown(key, 64), shown(value, 64)});
        }
        if (built_in || as_module) {
            f.evidence.push_back(evidence(where, std::string("CONFIG_KSU=") + (built_in ? "y" : "m"), "in the build configuration that the kernel holds"));
            for (Field& o : options)
                if (o.name != "CONFIG_KSU") f.details.push_back(std::move(o));
        }
        if (built_in) confirmed = true;
    }

    if (symbols) {
        static const std::set<std::string> known = {"is_ksu_domain", "is_task_ksu_domain", "setup_ksu_cred"};
        std::set<std::string> names;
        for (const kallsyms::Symbol& s : symbols->symbols) {
            if (s.name.rfind("ksu_", 0) == 0 || known.count(s.name)) names.insert(shown(s.name, 64));
            else if (s.name.rfind("susfs_", 0) == 0) ++susfs_symbols;
        }
        if (!names.empty()) {
            std::vector<std::string> shown;
            for (const std::string& n : names) {
                if (shown.size() == kMaxListed) break;
                shown.push_back(n);
            }
            std::string what = join(shown, ", ");
            if (names.size() > shown.size()) what += " and " + std::to_string(names.size() - shown.size()) + " more";
            f.evidence.push_back(evidence(where, what, plural(names.size(), "symbol", "symbols") + " of KernelSU in the symbol table of the kernel"));
            if (names.size() >= 3) confirmed = true;
        }
    }

    static const struct {
        std::string_view text;
        const char* why;
    } strings[] = {
        {"/data/adb/ksud", "the path of ksud, the daemon of KernelSU"},
        {"u:object_r:ksu_file:s0", "the SELinux label of the files of KernelSU"},
        {"/data/adb/ksu/.allowlist", "the file that lists the apps that may have root"},
    };
    size_t found_strings = 0;
    for (const auto& s : strings)
        if (const size_t at = first_of(k, s.text); at != std::string::npos) {
            ++found_strings;
            f.evidence.push_back(evidence(where, "the string " + std::string(s.text) + " at " + hex_at(at), s.why));
        }
    if (found_strings >= 2) confirmed = true;

    if (f.evidence.empty()) {
        if (susfs_symbols > 0 || susfs_config)
            report.notes.push_back(where + ": the kernel has SUSFS (" + (susfs_symbols ? plural(susfs_symbols, "symbol", "symbols") + " named susfs_*" : std::string("CONFIG_KSU_SUSFS")) +
                                   "), which is added next to KernelSU, and nothing of KernelSU itself was found");
        return;
    }
    if (susfs_symbols > 0) f.details.push_back({"SUSFS", plural(susfs_symbols, "symbol", "symbols") + " named susfs_* (it hides the traces of root)"});
    else if (susfs_config) f.details.push_back({"SUSFS", "CONFIG_KSU_SUSFS is on in the configuration (it hides the traces of root)"});
    f.strength = confirmed ? Strength::Confirmed : Strength::Traces;
    f.methods.push_back(as_module && !built_in ? "configured as a module of the kernel (CONFIG_KSU=m): kernelsu.ko is not in the kernel image" : "built into the kernel");
    merge(report, std::move(f));
}

// KernelPatch (the engine of APatch): the preset in front of the KernelPatch image that is put behind the kernel. What kptools tests for to call a kernel patched.
bool arm64_branch_at(const Bytes& d, size_t at) { return fits(d, at, 4) && (rd32(d, at) & 0xFC000000u) == 0x14000000u; }

bool valid_saved_start(const Bytes& d, size_t at) {
    if (!fits(d, at, 8)) return false;
    if (arm64_branch_at(d, at)) return true;
    return d[at] == 'M' && d[at + 1] == 'Z' && arm64_branch_at(d, at + 4);
}

const char* extra_type_name(int32_t type) {
    switch (type) {
        case 1: return "kpm";
        case 2: return "shell";
        case 3: return "exec";
        case 4: return "raw";
        case 5: return "android_rc";
        case 6: return "kconfig";
        default: return "unknown";
    }
}

std::string version_text(uint32_t raw) { return std::to_string(raw >> 24) + "." + std::to_string((raw >> 16) & 0xff) + "." + std::to_string((raw >> 8) & 0xff); }

void apatch_in_kernel(Report& report, const std::string& where, const Bytes& d) {
    constexpr size_t kHeader = 64, kSetup = 1352;
    constexpr size_t kCurrentBackup = 160;  // where setup_preset_t keeps the first 8 bytes of the kernel (older versions: 16 or 8 bytes earlier)
    const std::vector<size_t> hits = find_all(d, std::string_view("KP1158\0\0", 8));
    std::string rejected;
    for (const size_t c : hits) {
        if (!fits(d, c, kHeader + kSetup)) {
            rejected = hex_at(c) + ": the preset would not fit in what is left of the image";
            continue;
        }
        const size_t setup = c + kHeader;
        const uint32_t version_raw = rd32(d, c + 8);
        const uint32_t version_num = (version_raw >> 24) << 16 | ((version_raw >> 16) & 0xff) << 8 | ((version_raw >> 8) & 0xff);
        const int32_t saved = static_cast<int32_t>(rd32(d, setup + 8));  // the size of the kernel before the patch, as a 32-bit number as kptools reads it
        if (saved <= 0) {
            rejected = hex_at(c) + ": the size of the kernel that it keeps is not a size";
            continue;
        }
        const uint64_t aligned = (static_cast<uint64_t>(saved) + 4095) & ~uint64_t{4095};
        if (aligned != c) {
            rejected = hex_at(c) + ": it is not at the size of the kernel that it keeps (" + hex_at(static_cast<size_t>(saved)) + ") rounded up to 4096";
            continue;
        }
        const std::array<size_t, 3> candidates = version_num <= 0x000d01 ? std::array<size_t, 3>{kCurrentBackup - 16, kCurrentBackup, kCurrentBackup - 8}
                                                                         : std::array<size_t, 3>{kCurrentBackup, kCurrentBackup - 16, kCurrentBackup - 8};
        size_t backup = 0;
        bool have_backup = false;
        for (const size_t cand : candidates)
            if (valid_saved_start(d, setup + cand)) {
                backup = cand;
                have_backup = true;
                break;
            }
        if (!have_backup) {
            rejected = hex_at(c) + ": the first bytes of the kernel that it keeps do not start with a branch";
            continue;
        }

        Finding f;
        f.solution = Solution::APatch;
        f.strength = Strength::Confirmed;
        f.methods.push_back("KernelPatch (the engine of APatch): its preset in the kernel image");
        f.version = version_text(version_raw);
        f.evidence.push_back(evidence(where, "KP1158 preset at " + hex_at(c), "the preset of KernelPatch " + f.version + ", where kptools looks for it: at the size of the kernel before the patch (" + hex_at(static_cast<size_t>(saved)) + ") rounded up to 4096"));
        // The patch changes the first instruction of the kernel to a branch to its start code, which is 4096 bytes behind the preset.
        const size_t entry = (d.size() >= 2 && d[0] == 'M' && d[1] == 'Z') ? 4 : 0;
        if (arm64_branch_at(d, entry)) {
            int64_t imm = rd32(d, entry) & 0x03FFFFFFu;
            if (imm & 0x02000000) imm -= 0x04000000;
            if (static_cast<int64_t>(entry) + imm * 4 == static_cast<int64_t>(c + 4096))
                f.evidence.push_back(evidence(where, "the first instruction of the kernel", "branches to " + hex_at(c + 4096) + ", 4096 bytes behind the preset: the start code of KernelPatch"));
        }

        const uint64_t flags = rd64(d, c + 16);
        f.details.push_back({"compile time", field_text(d, c + 24, 24)});
        f.details.push_back({"build", std::string((flags & 2) ? "android" : "linux") + ", " + ((flags & 1) ? "debug" : "release") + ", " + ((flags & 4) ? "x86_64" : "arm64")});
        f.details.push_back({"kernel it was made for", version_text(rd32(d, setup))});

        // The super key is never shown: only how the image holds it.
        std::string key = "not looked at (the preset of an older KernelPatch, laid out otherwise)";
        if (backup == kCurrentBackup) {
            const size_t at = setup + backup + 8;
            const bool as_text = d[at] != 0;
            bool as_hash = false;
            if (version_num > 0x000a04)
                for (size_t i = 0; i < 32; ++i)
                    if (d[at + 64 + i] != 0) as_hash = true;
            key = as_text && as_hash ? "stored in the image as text and as a SHA-256 hash (not shown)"
                  : as_text          ? "stored in the image as text (not shown)"
                  : as_hash          ? "stored in the image as a SHA-256 hash, not as text (not shown)"
                                     : "not stored in the image";
        }
        f.details.push_back({"super key", key});

        // The extra items ("kpe"): the KPM modules and scripts that are embedded behind the KernelPatch image.
        const uint64_t kpimg_size = rd64(d, setup + 16);
        const int32_t extra_size = static_cast<int32_t>(rd32(d, setup + 56));
        if (kpimg_size == 0 || kpimg_size > d.size() - c) {
            report.notes.push_back(where + ": the KernelPatch image that comes after the preset (" + std::to_string(kpimg_size) + " bytes by the preset) is not all in the kernel");
        } else if (extra_size > 0) {
            size_t pos = c + static_cast<size_t>(kpimg_size);
            const size_t end = static_cast<size_t>(extra_size) <= d.size() - pos ? pos + static_cast<size_t>(extra_size) : d.size();
            size_t listed = 0;
            while (listed < kMaxExtras && end - pos >= 128 && std::memcmp(d.data() + pos, "kpe\0", 4) == 0) {
                const int32_t priority = static_cast<int32_t>(rd32(d, pos + 4)), args_size = static_cast<int32_t>(rd32(d, pos + 8));
                const int32_t con_size = static_cast<int32_t>(rd32(d, pos + 12)), type = static_cast<int32_t>(rd32(d, pos + 16));
                if (type == 0 || args_size < 0 || con_size < 0) break;
                const uint64_t item = 128 + static_cast<uint64_t>(args_size) + static_cast<uint64_t>(con_size);
                if (item > end - pos) break;
                if (type != 6) {  // (the legacy item that holds a configuration is not a module or a script: kptools skips it)
                    std::string text = std::string(extra_type_name(type)) + " \"" + field_text(d, pos + 20, 32) + "\"";
                    if (const std::string event = field_text(d, pos + 52, 32); !event.empty()) text += ", event " + event;
                    text += ", priority " + std::to_string(priority) + ", " + size_text(static_cast<size_t>(con_size));
                    if (type == 1) {
                        const size_t body = pos + 128 + static_cast<size_t>(args_size);
                        const Bytes content(d.begin() + static_cast<std::ptrdiff_t>(body), d.begin() + static_cast<std::ptrdiff_t>(body + static_cast<size_t>(con_size)));
                        const std::vector<Field> info = info_section(content, read_elf(content), ".kpm.info");
                        for (const char* key_name : {"version", "author", "license", "description"})
                            if (const std::string v = info_value(info, key_name); !v.empty()) text += std::string(", ") + key_name + " " + v;
                    }
                    f.details.push_back({"extra item " + std::to_string(++listed), text});
                }
                pos += static_cast<size_t>(item);
            }
        }
        merge(report, std::move(f));
        return;
    }
    if (!hits.empty()) report.notes.push_back(where + ": KP1158 is in the kernel but is not a KernelPatch preset (" + rejected + ")");
}

}  // namespace

// ---------------------------------------------------------------------------------------------------------------------------- the API --

const char* solution_name(Solution s) {
    switch (s) {
        case Solution::Magisk: return "Magisk";
        case Solution::KernelSU: return "KernelSU";
        case Solution::APatch: return "APatch";
        case Solution::Other: return "another su";
    }
    return "?";
}

const char* strength_name(Strength s) { return s == Strength::Confirmed ? "confirmed" : "traces only"; }

bool Report::found() const {
    return std::any_of(findings.begin(), findings.end(), [](const Finding& f) { return f.solution != Solution::Other; });
}

bool Report::confirmed() const {
    return std::any_of(findings.begin(), findings.end(), [](const Finding& f) { return f.solution != Solution::Other && f.strength == Strength::Confirmed; });
}

void check_ramdisk(Report& report, const std::string& label, const Bytes& ramdisk) {
    try {
        Tree tree;
        std::string why;
        if (ramdisk.empty()) {
            report.checked.push_back({label, "empty"});
            return;
        }
        if (!read_tree(ramdisk, tree, why)) {
            report.checked.push_back({label, why + " (nothing to look for in it)"});
            return;
        }
        report.checked.push_back({label, plural(tree.entries, "entry", "entries") + (tree.volumes.size() > 1 ? " in " + std::to_string(tree.volumes.size()) + " cpio archives one after the other" : std::string())});
        if (!tree.warning.empty()) report.notes.push_back(label + ": " + tree.warning);
        magisk_in_ramdisk(report, label, tree);
        kernelsu_in_ramdisk(report, label, tree);
        other_in_ramdisk(report, label, tree);
    } catch (const std::exception& e) {
        report.notes.push_back(label + ": could not be looked at (" + e.what() + ")");
    }
}


void check_kernel(Report& report, const KernelInput& in) {
    try {
        if (!in.bytes || in.bytes->empty()) return;
        // A zImage or a bzImage keeps the kernel compressed: the kernel inside it is what is looked at (the one that kernelinfo unpacked from it, or
        // that is unpacked here when the caller has no report).
        const Bytes* flat = in.bytes;
        std::optional<kernelinfo::Payload> own_payload;
        std::optional<kallsyms::Table> own_symbols;
        std::optional<kernelinfo::Config> own_config;
        const kallsyms::Table* symbols = nullptr;
        const kernelinfo::Config* config = nullptr;
        if (in.report) {
            if (in.report->payload) flat = &in.report->payload->plain;
            if (in.report->kallsyms) symbols = &*in.report->kallsyms;
            if (in.report->config) config = &*in.report->config;
        } else {
            own_payload = kernelinfo::read_payload(*in.bytes);
            if (own_payload) flat = &own_payload->plain;
            own_symbols = kallsyms::find(*flat);
            own_config = kernelinfo::read_config(*flat);
            if (own_symbols) symbols = &*own_symbols;
            if (own_config) config = &*own_config;
        }
        const Bytes& image = *flat;
        std::string what = size_text(image.size());
        if (flat != in.bytes) what += " (the kernel inside the image)";
        if (symbols) what += ", " + plural(symbols->symbols.size(), "symbol", "symbols");
        if (config) what += ", the build configuration";
        report.checked.push_back({in.label, what});
        magisk_in_kernel(report, in.label, image);
        kernelsu_capsule(report, in.label, image);
        kernelsu_in_kernel(report, in.label, image, symbols, config);
        apatch_in_kernel(report, in.label, image);
    } catch (const std::exception& e) {
        report.notes.push_back(in.label + ": could not be looked at (" + e.what() + ")");
    }
}

void combine(Report& into, Report&& from) {
    for (Finding& f : from.findings) merge(into, std::move(f));
    for (Field& c : from.checked) into.checked.push_back(std::move(c));
    for (std::string& n : from.notes) into.notes.push_back(std::move(n));
    from = Report{};
}

namespace {

constexpr std::string_view kHeadline = "abr root detection -- Magisk, KernelSU, APatch";

std::vector<const Finding*> in_order(const Report& r) {
    std::vector<const Finding*> v;
    for (const Finding& f : r.findings) v.push_back(&f);
    std::stable_sort(v.begin(), v.end(), [](const Finding* a, const Finding* b) { return a->solution < b->solution; });
    return v;
}

std::string label_of(const Finding& f) { return f.version.empty() ? std::string(solution_name(f.solution)) : std::string(solution_name(f.solution)) + " " + f.version; }

std::string clip(std::string s, size_t n) {
    if (s.size() > n) {
        s.resize(n - 3);
        s += "...";
    }
    return s;
}

}  // namespace

std::string one_line(const Report& r) {
    std::vector<std::string> parts;
    std::vector<std::string> others;
    for (const Finding* f : in_order(r)) {
        if (f->solution == Solution::Other) {
            for (const Evidence& e : f->evidence) others.push_back(e.what);
            continue;
        }
        std::string s = label_of(*f);
        if (f->strength == Strength::Traces) s += ", traces only";
        if (!f->methods.empty()) s += " (" + join(f->methods, "; ") + ")";
        parts.push_back(std::move(s));
    }
    if (!parts.empty()) return join(parts, "; ");
    std::string s = "no Magisk, KernelSU or APatch found";
    if (!others.empty()) s += ", but files of an older su or of Xposed (" + join(others, ", ") + ")";
    std::vector<std::string> names;
    for (const Field& c : r.checked) names.push_back(c.name);
    if (!names.empty()) s += " (looked at: " + join(names, ", ") + ")";
    return s;
}

std::vector<std::string> detail_lines(const Report& r) {
    std::vector<std::string> out;
    for (const Finding* f : in_order(r)) {
        std::vector<std::string> whats;
        for (const Evidence& e : f->evidence) whats.push_back(e.what);
        const size_t shown = std::min(whats.size(), size_t{6});
        std::string line = label_of(*f) + ": " + join(std::vector<std::string>(whats.begin(), whats.begin() + static_cast<std::ptrdiff_t>(shown)), ", ");
        if (whats.size() > shown) line += " and " + std::to_string(whats.size() - shown) + " more";
        out.push_back(clip(std::move(line), 200));
        if (!f->details.empty()) {
            std::string d;
            for (const Field& x : f->details) d += (d.empty() ? "" : "; ") + x.name + "=" + x.value;
            out.push_back(clip(label_of(*f) + " details: " + d, 200));
        }
    }
    for (const std::string& n : r.notes) out.push_back(clip("note: " + n, 200));
    return out;
}

std::string summary(const Report& r) {
    std::string o(kHeadline);
    o += "\nInformation only: `abr pack` never reads this file, and nothing in the image depends on it.\n";
    o += "What abr tells is what is in the image. It cannot know that the image boots, or that a device has no root that this image does not carry.\n\n";
    o += "result: " + one_line(r) + "\n";
    for (const Finding* f : in_order(r)) {
        o += "\n" + label_of(*f) + " -- " + strength_name(f->strength) + "\n";
        if (!f->methods.empty()) o += "  how:\n    " + join(f->methods, "\n    ") + "\n";
        if (!f->evidence.empty()) {
            o += "  evidence:\n";
            for (const Evidence& e : f->evidence) o += "    " + e.where + ": " + e.what + (e.why.empty() ? std::string() : " -- " + e.why) + "\n";
        }
        if (!f->details.empty()) {
            o += "  details:\n";
            for (const Field& d : f->details) o += "    " + d.name + ": " + d.value + "\n";
        }
    }
    if (!r.notes.empty()) {
        o += "\nnotes:\n";
        for (const std::string& n : r.notes) o += "  " + n + "\n";
    }
    o += "\nlooked at:\n";
    for (const Field& c : r.checked) o += "  " + c.name + ": " + c.value + "\n";
    return o;
}

bool is_ours(const std::string& text) { return text.rfind(kHeadline, 0) == 0; }

}  // namespace abr::rootinfo
