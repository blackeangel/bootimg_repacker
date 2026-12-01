// SPDX-License-Identifier: GPL-3.0-or-later
//
// Checks of abr::archive (include/abr/archive.hpp) and abr::filetype (include/abr/filetype.hpp). Run by tests/run_tests.sh as
// `abr_unit_tests archive`.
//
//   * tar (V7, ustar, GNU with long names and links, pax with path / linkpath / size / mtime, base-256 numbers), zip (stored, deflate, bzip2, zstd,
//     LZMA, zip64, a comment, bytes behind the end, Windows names, symbolic links, directories), ar (GNU with the table of long names, BSD) and
//     cpio (newc, crc, odc) are read into a tree that has what the writer of the ramdisk folder needs of one -- every name once, a directory before
//     what is in it, link counts of 1, the inodes counted up -- and that folder is made of it;
//   * what a folder cannot hold is not made to hold it (a name that goes up through '..', a file below a file or below a link, a name twice,
//     hard links, what is encrypted or of a method nobody reads, a CRC-32 that is not the data's) and each of them is a line of `notes`;
//   * damage is read up to where it is: no end marker, a header whose checksum is wrong, data that runs past the end, a zip whose directory is cut;
//   * the limits (members, bytes of data, bytes of names, the length of a name) hold, and a few thousand damaged archives are read without a
//     crash, a throw or a tree that the folder writer would refuse;
//   * filetype::identify() tells the signatures apart, and does not take what only looks like one.
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <optional>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "abr/archive.hpp"
#include "abr/byte_io.hpp"
#include "abr/compression.hpp"
#include "abr/cpio.hpp"
#include "abr/filetype.hpp"
#include "abr/ramdisk_tree.hpp"
#include "abr/utf8.hpp"
#include "archive_writers.hpp"

using namespace abr;
using namespace abr::testing;
namespace fs = std::filesystem;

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

fs::path make_temp_dir() {
    static std::atomic<unsigned> counter{0};
    std::random_device rd;
    const fs::path base = fs::temp_directory_path();
    for (int i = 0; i < 100; ++i) {
        fs::path p = base / ("abr-archive-test-" + std::to_string(rd()) + "-" + std::to_string(counter++));
        std::error_code ec;
        if (fs::create_directory(p, ec)) return p;
    }
    throw std::runtime_error("cannot make a temporary directory");
}

struct TempDir {
    fs::path path = make_temp_dir();
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

// ----------------------------------------------------------------------------------------------------------------------------- the tree --

const cpio::Entry* at(const archive::Opened& o, const std::string& name) {
    for (const cpio::Entry& e : o.tree.entries)
        if (e.name == name) return &e;
    return nullptr;
}

std::string data_of(const archive::Opened& o, const std::string& name) {
    const cpio::Entry* e = at(o, name);
    return e ? str(e->data) : std::string("<no such entry>");
}

std::string names_of(const archive::Opened& o) {
    std::string s;
    for (const cpio::Entry& e : o.tree.entries) s += (s.empty() ? "" : " ") + e.name;
    return s;
}

std::string notes_of(const archive::Opened& o) {
    std::string s;
    for (const std::string& n : o.notes) s += (s.empty() ? "" : " | ") + n;
    return s;
}

bool noted(const archive::Opened& o, std::string_view needle) {
    for (const std::string& n : o.notes)
        if (n.find(needle) != std::string::npos) return true;
    return false;
}

bool is_ascii(const std::string& s) {
    return std::all_of(s.begin(), s.end(), [](char c) { return static_cast<uint8_t>(c) < 0x80; });
}

// What the folder writer takes: the tree of any archive that is not a cpio one.
void check_tree(const archive::Opened& o, const std::string& what) {
    std::set<std::string, std::less<>> seen, dirs;
    const auto& es = o.tree.entries;
    std::string why;
    for (size_t i = 0; i < es.size() && why.empty(); ++i) {
        const cpio::Entry& e = es[i];
        const std::string_view n = e.name;
        const auto bad = [&](const std::string& w) {
            if (why.empty()) why = "'" + std::string(n) + "': " + w;
        };
        if (n.empty() || n.front() == '/' || n.back() == '/') bad("a slash at an end");
        for (size_t from = 0; from <= n.size();) {
            size_t to = n.find('/', from);
            if (to == std::string_view::npos) to = n.size();
            const std::string_view part = n.substr(from, to - from);
            if (part.empty() || part == "." || part == "..") bad("a part that is empty, '.' or '..'");
            from = to + 1;
        }
        if (!utf8::valid(e.name)) bad("not UTF-8");
        if (n.find('\0') != std::string_view::npos) bad("a zero byte");
        if (!seen.emplace(n).second) bad("twice");
        const uint32_t t = e.type();
        if (t != cpio::kDirectory && t != cpio::kRegular && t != cpio::kSymlink && t != cpio::kCharDev && t != cpio::kBlockDev && t != cpio::kFifo) bad("a kind that a folder cannot hold");
        if (e.mode & ~(cpio::kTypeMask | 07777u)) bad("mode bits that are neither a kind nor permissions");
        if (t != cpio::kRegular && t != cpio::kSymlink && !e.data.empty()) bad("data on what is no file");
        if (t == cpio::kSymlink) {
            if (e.data.empty()) bad("a link without a target");
            else if (e.data.back() == '\n' || e.data.back() == '\r') bad("a target that ends in a line break");
            else if (std::find(e.data.begin(), e.data.end(), uint8_t{0}) != e.data.end()) bad("a target with a zero byte");
            else if (!utf8::valid(e.data.data(), e.data.size())) bad("a target that is not UTF-8");
        }
        if (const size_t slash = n.rfind('/'); slash != std::string_view::npos && dirs.find(n.substr(0, slash)) == dirs.end()) bad("its directory is not before it");
        if (t == cpio::kDirectory) dirs.emplace(n);
        if (e.nlink != 1) bad("a link count that is not 1");
        if (e.ino != 300000u + i) bad("an inode that is not counted up");
    }
    if (why.empty() && o.tree.trailer.ino != 300000u + es.size()) why = "the inode of the end record";
    EXPECT_MSG(why.empty(), what + ": " + why);
}

// The folder writer of the ramdisk takes the tree, and what it writes is what the tree has.
void expect_folder(const archive::Opened& o, const std::string& what) {
    TempDir t;
    const RamdiskTree r = extract_ramdisk_tree(cpio::write(o.tree), t.path, "x");
    EXPECT_MSG(r.created, what + ": " + r.reason);
    if (!r.created) return;
    for (const cpio::Entry& e : o.tree.entries) {
        if (!is_ascii(e.name)) continue;
        const fs::path p = t.path / "x" / e.name;
        std::error_code ec;
        if (e.type() == cpio::kDirectory) EXPECT_MSG(fs::is_directory(p, ec), what + ": " + e.name);
        else if (e.type() == cpio::kRegular) EXPECT_MSG(fs::is_regular_file(p, ec) && read_file(p) == e.data, what + ": " + e.name);
    }
}

// ------------------------------------------------------------------------------------------------------------------------------- tar --

void test_tar_basic() {
    std::vector<TarMember> ms;
    ms.push_back(dir_member("dir/"));
    ms.push_back(member("dir/hello.txt", '0', "hello\n"));
    {
        TarMember m = member("dir/run.sh", '0', "#!/bin/sh\necho hi\n", 0755);
        m.uid = 0;
        m.gid = 0;
        m.mtime = 1234567890;
        ms.push_back(m);
    }
    ms.push_back(symlink_member("dir/link", "hello.txt"));
    ms.push_back(hardlink_member("dir/hard", "dir/hello.txt"));
    {
        TarMember m = member("dev/null", '3', "", 0666);
        m.major = 1;
        m.minor = 3;
        ms.push_back(m);
    }
    ms.push_back(member("fifo", '6', "", 0600));
    ms.push_back(member("empty"));
    const Bytes tar = tar_build(ms);

    const auto p = archive::probe(tar);
    EXPECT(p && p->kind == archive::Kind::Tar && p->format == "POSIX ustar" && p->length == tar.size() && !p->cut && p->members == 8);
    std::string error;
    const auto o = archive::open(tar, error);
    EXPECT_MSG(o.has_value(), error);
    if (!o) return;
    check_tree(*o, "tar basic");
    EXPECT_MSG(names_of(*o) == "dir dir/hello.txt dir/run.sh dir/link dir/hard dev dev/null fifo empty", names_of(*o));
    EXPECT(o->files == 4 && o->directories == 2 && o->links == 1 && o->others == 2 && o->skipped == 0 && o->bytes == 30);
    const cpio::Entry* hello = at(*o, "dir/hello.txt");
    EXPECT(hello && hello->mode == (cpio::kRegular | 0644) && hello->uid == 1000 && hello->gid == 100 && hello->mtime == 1700000000 && str(hello->data) == "hello\n");
    const cpio::Entry* run = at(*o, "dir/run.sh");
    EXPECT(run && run->mode == (cpio::kRegular | 0755) && run->uid == 0 && run->gid == 0 && run->mtime == 1234567890);
    const cpio::Entry* link = at(*o, "dir/link");
    EXPECT(link && link->type() == cpio::kSymlink && str(link->data) == "hello.txt");
    EXPECT(data_of(*o, "dir/hard") == "hello\n" && at(*o, "dir/hard")->type() == cpio::kRegular);
    const cpio::Entry* dev = at(*o, "dev");
    EXPECT(dev && dev->mode == (cpio::kDirectory | 0755));  // not in the archive: made up
    const cpio::Entry* null = at(*o, "dev/null");
    EXPECT(null && null->type() == cpio::kCharDev && null->rdevmajor == 1 && null->rdevminor == 3 && (null->mode & 07777u) == 0666);
    EXPECT(at(*o, "fifo") && at(*o, "fifo")->type() == cpio::kFifo);
    EXPECT(at(*o, "empty") && at(*o, "empty")->data.empty());
    EXPECT(noted(*o, "1 hard link is a copy of the file it links to"));
    EXPECT_MSG(archive::describe(*o) == "a tar archive (POSIX ustar), 4 files, 2 directories, 1 link, 2 devices and fifos, 30 bytes of data", archive::describe(*o));
    expect_folder(*o, "tar basic");
}

void test_tar_formats() {
    {  // GNU: a name and a link target of more than 100 bytes
        const std::string long_dir(60, 'd');
        const std::string long_name = long_dir + "/" + std::string(150, 'f') + ".txt";
        const std::string long_target = std::string(120, 't') + "/target";
        std::vector<TarMember> ms;
        ms.push_back(member("././@LongLink", 'L', std::string_view(long_name.c_str(), long_name.size() + 1)));
        ms.push_back(member(long_name.substr(0, 100), '0', "x"));
        ms.push_back(member("././@LongLink", 'K', std::string_view(long_target.c_str(), long_target.size() + 1)));
        ms.push_back(symlink_member("l", long_target.substr(0, 100)));
        const Bytes tar = tar_build(ms, TarStyle::Gnu);
        const auto p = archive::probe(tar);
        EXPECT(p && p->format == "GNU tar" && p->members == 2);  // the two records of a long name and a long link are not members
        std::string error;
        const auto o = archive::open(tar, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            check_tree(*o, "gnu long names");
            EXPECT_MSG(data_of(*o, long_name) == "x", names_of(*o));
            EXPECT(at(*o, "l") && str(at(*o, "l")->data) == long_target);
            EXPECT(at(*o, long_dir) && at(*o, long_dir)->type() == cpio::kDirectory);
        }
    }
    {  // pax: path, linkpath, uid, mtime with a fraction, a size that the header does not have; a global header that is skipped
        const std::string pax_name = "pax/" + std::string(130, 'p') + "/file.txt";
        std::vector<TarMember> ms;
        ms.push_back(member("pax_global_header", 'g', pax_record("comment", "made by a test")));
        ms.push_back(member("PaxHeader/0", 'x', pax_record("path", pax_name) + pax_record("mtime", "1700000123.456") + pax_record("uid", "123456789") + pax_record("comment", "ignored")));
        {
            TarMember m = member("short", '0', "pax data\n");
            m.mtime = 5;
            m.uid = 7;
            ms.push_back(m);
        }
        ms.push_back(member("PaxHeader/1", 'x', pax_record("linkpath", std::string(130, 'q') + "/to") + pax_record("size", "0")));
        ms.push_back(symlink_member("sym", "short"));
        {
            TarMember m = member("PaxHeader/2", 'x', pax_record("size", "5"));
            ms.push_back(m);
            TarMember f = member("sized", '0', "12345");
            f.size_field = 0;  // the header says nothing; the data is 5 bytes, as the extended header says
            ms.push_back(f);
        }
        const Bytes tar = tar_build(ms);
        const auto p = archive::probe(tar);
        EXPECT_MSG(p && p->format == "pax" && p->members == 3, p ? p->format : "no archive");
        std::string error;
        const auto o = archive::open(tar, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            check_tree(*o, "pax");
            const cpio::Entry* e = at(*o, pax_name);
            EXPECT_MSG(e && str(e->data) == "pax data\n" && e->mtime == 1700000123 && e->uid == 123456789, names_of(*o));
            EXPECT(at(*o, "sym") && str(at(*o, "sym")->data) == std::string(130, 'q') + "/to");
            EXPECT_MSG(data_of(*o, "sized") == "12345", names_of(*o));
        }
    }
    {  // the old format: no magic, a file of type NUL, a directory that is a name with a slash at its end
        std::vector<TarMember> ms;
        ms.push_back(member("old/", '0'));
        ms.push_back(member("old/file", '\0', "old data"));
        ms.push_back(member("old/second", '0', "more"));
        const Bytes tar = tar_build(ms, TarStyle::V7);
        const auto p = archive::probe(tar);
        EXPECT_MSG(p && p->format == "old format" && p->members == 3, p ? p->format : "no archive");
        std::string error;
        const auto o = archive::open(tar, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            check_tree(*o, "old tar");
            EXPECT(at(*o, "old") && at(*o, "old")->type() == cpio::kDirectory);
            EXPECT(data_of(*o, "old/file") == "old data" && data_of(*o, "old/second") == "more");
        }
    }
    {  // numbers: base 256 (a size and an owner that octal cannot hold in the field), blanks in front of the digits, a blank instead of the NUL
        TarMember m = member("big", '0', "ten bytes!");
        Bytes h = tar_header(m, TarStyle::Gnu);
        std::memset(h.data() + 124, 0, 12);
        h[124] = 0x80;
        h[135] = 10;
        std::memset(h.data() + 108, 0, 8);
        h[108] = 0x80;
        h[113] = 0x2d;
        h[114] = 0xc6;
        h[115] = 0xc0;  // 3,000,000
        put_str(h, 100, "  644 \0 ");
        put_str(h, 116, " 000144 ");
        tar_fix_checksum(h);
        Bytes tar = h;
        append(tar, m.data);
        tar.resize(align_up(tar.size(), 512), 0);
        tar.resize(tar.size() + 1024, 0);
        std::string error;
        const auto o = archive::open(tar, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            const cpio::Entry* e = at(*o, "big");
            EXPECT_MSG(e && str(e->data) == "ten bytes!" && e->uid == 3000000 && (e->mode & 07777u) == 0644 && e->gid == 100, e ? std::to_string(e->uid) + " " + std::to_string(e->mode) : "no entry");
        }
    }
    {  // the prefix field of a ustar header
        TarMember m = member("file.txt", '0', "prefixed");
        m.prefix = "very/long/prefix/dir";
        std::string error;
        const auto o = archive::open(tar_build({m}), error);
        EXPECT_MSG(o.has_value(), error);
        if (o) EXPECT_MSG(data_of(*o, "very/long/prefix/dir/file.txt") == "prefixed", names_of(*o));
    }
}

void test_tar_paths() {
    std::vector<TarMember> ms;
    ms.push_back(member("/etc/passwd", '0', "root"));
    ms.push_back(member("../evil", '0', "x"));
    ms.push_back(member("a/../../b", '0', "y"));
    ms.push_back(member("./c", '0', "z"));
    ms.push_back(member("d//e", '0', "w"));
    ms.push_back(member("dup", '0', "first"));
    ms.push_back(member("dup", '0', "second"));
    ms.push_back(member("f", '0', "file"));
    ms.push_back(member("f/g", '0', "below a file"));
    ms.push_back(symlink_member("l", "/tmp"));
    ms.push_back(member("l/x", '0', "below a link"));
    ms.push_back(dir_member("dd/"));
    ms.push_back(member("dd", '0', "a file after the directory"));
    ms.push_back(dir_member("./"));
    ms.push_back(dir_member("."));
    ms.push_back(member("caf\xe9.txt", '0', "latin1"));
    ms.push_back(member("ok", '0', "ok"));
    std::string error;
    const auto o = archive::open(tar_build(ms), error);
    EXPECT_MSG(o.has_value(), error);
    if (!o) return;
    check_tree(*o, "tar paths");
    EXPECT(data_of(*o, "etc/passwd") == "root" && at(*o, "etc") && at(*o, "etc")->type() == cpio::kDirectory);
    EXPECT(noted(*o, "1 absolute name was made relative"));
    EXPECT(!at(*o, "../evil") && !at(*o, "evil") && !at(*o, "b") && noted(*o, "../evil: it is left out, its name goes up through '..'") && noted(*o, "a/../../b: it is left out"));
    EXPECT(data_of(*o, "c") == "z" && data_of(*o, "d/e") == "w");
    EXPECT(data_of(*o, "dup") == "second" && noted(*o, "1 name occurs more than once: the last one is kept"));
    EXPECT(data_of(*o, "f") == "file" && !at(*o, "f/g") && noted(*o, "f/g: it is left out, f is a file in the archive and cannot be a directory too"));
    EXPECT(at(*o, "l") && at(*o, "l")->type() == cpio::kSymlink && !at(*o, "l/x") && noted(*o, "l/x: it is left out, l is a link in the archive"));
    EXPECT(at(*o, "dd") && at(*o, "dd")->type() == cpio::kDirectory && noted(*o, "dd: it is left out, it is a file and the same name is a directory before it"));
    EXPECT_MSG(data_of(*o, "caf\xc3\xa9.txt") == "latin1" && noted(*o, "1 name is not UTF-8: read as Latin-1"), names_of(*o));
    EXPECT(data_of(*o, "ok") == "ok");
    EXPECT_MSG(o->skipped == 5, std::to_string(o->skipped) + ": " + notes_of(*o));
    expect_folder(*o, "tar paths");
}

void test_tar_special() {
    std::vector<TarMember> ms;
    ms.push_back(member("volume label", 'V'));
    ms.push_back(member("sparse", 'S', "sparse data"));
    ms.push_back(member("strange", 'Z', "?"));
    ms.push_back(member("dumpdir", 'D'));
    ms.push_back(member("fine", '0', "fine"));
    std::string error;
    const auto o = archive::open(tar_build(ms), error);
    EXPECT_MSG(o.has_value(), error);
    if (!o) return;
    check_tree(*o, "tar special");
    EXPECT_MSG(names_of(*o) == "fine" && o->skipped == 3, names_of(*o) + " " + notes_of(*o));
    EXPECT(noted(*o, "sparse: it is left out, it is a sparse file (GNU), which is not read"));
    EXPECT(noted(*o, "strange: it is left out, its type 'Z' is not one that is read"));
    EXPECT(noted(*o, "dumpdir: it is left out, it is a directory dump (GNU), which is not read"));
}

void test_tar_damage() {
    std::vector<TarMember> ms;
    ms.push_back(member("one", '0', "1111"));
    ms.push_back(member("two", '0', std::string(700, '2')));
    ms.push_back(member("three", '0', "3333"));
    ms.push_back(member("four", '0', std::string(2000, '4')));
    const Bytes whole = tar_build(ms, TarStyle::Ustar, true, 0);  // no padding up to a record
    {
        const auto p = archive::probe(whole);
        EXPECT(p && !p->cut && p->length == whole.size() && p->members == 4);
    }
    {  // no end marker
        const Bytes tar = tar_build(ms, TarStyle::Ustar, false);
        const auto p = archive::probe(tar);
        EXPECT(p && p->cut && p->length == tar.size() && p->members == 4);
        std::string error;
        const auto o = archive::open(tar, error);
        EXPECT(o && o->files == 4 && o->probe.cut && archive::describe(*o).find("cut short") != std::string::npos);
    }
    {  // zeros after the two empty blocks, up to the block of 10240, and more zeros behind that; garbage behind the end
        const Bytes tar = tar_build(ms);
        Bytes more = tar;
        more.resize(more.size() + 2048, 0);
        EXPECT(archive::probe(more) && archive::probe(more)->length == tar.size());
        Bytes junk = tar;
        append(junk, "garbage that is not part of the archive");
        EXPECT(archive::probe(junk) && archive::probe(junk)->length == tar.size() && !archive::probe(junk)->cut);
    }
    {  // a header whose checksum is wrong, in the middle
        Bytes tar = whole;
        const size_t third = 512 + 512 + 512 + 1024;  // one: header + 1 block; two: header + 2 blocks -> three begins at 512 + 512 + 512 + 1024
        tar[third + 3] ^= 0x20;
        const auto p = archive::probe(tar);
        EXPECT_MSG(p && p->cut && p->length == third && p->members == 2, p ? std::to_string(p->length) : "no archive");
        std::string error;
        const auto o = archive::open(tar, error);
        EXPECT(o && names_of(*o) == "one two" && noted(*o, "its checksum is wrong"));
    }
    {  // data that runs past the end
        const Bytes tar(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(whole.size() - 1536 - 1000));
        std::string error;
        const auto o = archive::open(tar, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) EXPECT_MSG(names_of(*o) == "one two three" && o->probe.cut && noted(*o, "runs past the end of the archive"), names_of(*o) + " | " + notes_of(*o));
    }
    {  // only the first block, and not even that
        const Bytes tar(whole.begin(), whole.begin() + 512);
        const auto p = archive::probe(tar);
        EXPECT(p && p->cut && p->members == 0);
        EXPECT(!archive::probe(Bytes(whole.begin(), whole.begin() + 511)));
    }
    {  // not tars
        EXPECT(!archive::probe(Bytes(4096, 0)));
        EXPECT(!archive::probe(pattern(4096, 1)));
        EXPECT(!archive::probe(bytes("ustar")));
        Bytes header = tar_header(member("x"), TarStyle::Ustar);
        header[10] ^= 1;  // the checksum is not the header's
        header.resize(10240, 0);
        EXPECT(!archive::probe(header));
        Bytes text(2048, ' ');
        put_str(text, 257, "ustar");
        EXPECT(!archive::probe(text));
    }
}

// ------------------------------------------------------------------------------------------------------------------------------- zip --

void test_zip_basic() {
    std::vector<ZipMember> ms;
    ms.push_back(zmember("a.txt", std::string(200, 'x') + "end\n"));
    ms.push_back(zdir("dir/"));
    {
        ZipMember m = zmember("dir/b.bin", "", 0);
        m.data = pattern(1000, 7);
        ms.push_back(m);
    }
    ms.push_back(zlink("link", "a.txt"));
    ms.push_back(zmember("deep/x/y.txt", "deep\n"));
    ms.push_back(zmember("empty.txt", "", 0));
    ms.push_back(zmember("bz.txt", std::string(300, 'b') + "bzip2\n", 12));
    ms.push_back(zmember("zs.txt", std::string(300, 'z') + "zstd\n", 93));
    {
        ZipMember m = zmember("lz.txt", std::string(300, 'l') + "lzma\n", 14);
        m.flags = 2;  // the stream ends with the end marker
        ms.push_back(m);
    }
    {
        ZipMember m = zmember("ts.txt", "timestamp", 0);
        m.unix_time = 1700000000;
        ms.push_back(m);
    }
    ZipOptions opt;
    opt.comment = "a zip comment";
    const Bytes clean = zip_build(ms, opt);
    opt.trailing = Bytes(100, 'J');
    const Bytes zip = zip_build(ms, opt);

    const auto p = archive::probe(zip);
    EXPECT_MSG(p && p->kind == archive::Kind::Zip && p->format == "zip" && p->length == clean.size() && !p->cut && p->members == 10, p ? std::to_string(p->length) + " " + std::to_string(clean.size()) : "no archive");
    std::string error;
    const auto o = archive::open(zip, error);
    EXPECT_MSG(o.has_value(), error);
    if (!o) return;
    check_tree(*o, "zip basic");
    EXPECT_MSG(o->skipped == 0, notes_of(*o));
    EXPECT(data_of(*o, "a.txt") == std::string(200, 'x') + "end\n");
    EXPECT(at(*o, "a.txt") && at(*o, "a.txt")->mode == (cpio::kRegular | 0644) && at(*o, "a.txt")->mtime == 1715949014);
    EXPECT(at(*o, "dir") && at(*o, "dir")->mode == (cpio::kDirectory | 0755));
    EXPECT(at(*o, "dir/b.bin") && at(*o, "dir/b.bin")->data == pattern(1000, 7));
    EXPECT(at(*o, "link") && at(*o, "link")->type() == cpio::kSymlink && str(at(*o, "link")->data) == "a.txt");
    EXPECT(at(*o, "deep") && at(*o, "deep/x") && at(*o, "deep")->type() == cpio::kDirectory && data_of(*o, "deep/x/y.txt") == "deep\n");
    EXPECT(at(*o, "empty.txt") && at(*o, "empty.txt")->data.empty());
    EXPECT(data_of(*o, "bz.txt") == std::string(300, 'b') + "bzip2\n");
    EXPECT(data_of(*o, "zs.txt") == std::string(300, 'z') + "zstd\n");
    EXPECT_MSG(data_of(*o, "lz.txt") == std::string(300, 'l') + "lzma\n", notes_of(*o));
    EXPECT(at(*o, "ts.txt") && at(*o, "ts.txt")->mtime == 1700000000);
    EXPECT_MSG(archive::describe(*o).rfind("a zip archive (zip), 8 files, 3 directories, 1 link, ", 0) == 0, archive::describe(*o));
    expect_folder(*o, "zip basic");
}

void test_zip_variants() {
    {  // zip64: the numbers are in the extra fields and the record in front of the end record
        ZipOptions opt;
        opt.zip64 = true;
        opt.comment = "64";
        std::vector<ZipMember> ms = {zmember("one.txt", "first\n"), zdir("d/"), zmember("d/two.txt", std::string(500, '2'), 0)};
        const Bytes zip = zip_build(ms, opt);
        const auto p = archive::probe(zip);
        EXPECT_MSG(p && p->format == "zip64" && p->length == zip.size() && p->members == 3, p ? p->format : "no archive");
        std::string error;
        const auto o = archive::open(zip, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            check_tree(*o, "zip64");
            EXPECT(data_of(*o, "one.txt") == "first\n" && data_of(*o, "d/two.txt") == std::string(500, '2'));
        }
    }
    {  // names of DOS and Windows: the separator is a backslash
        std::vector<ZipMember> ms;
        for (const char* name : {"dir\\file.txt", "..\\up.txt", "plain.txt"}) {
            ZipMember m = zmember(name, "dos", 0);
            m.host = 0;
            m.external = 0x20;
            ms.push_back(m);
        }
        ZipMember d = zdir("win\\");
        d.host = 0;
        d.external = 0x10;
        ms.push_back(d);
        std::string error;
        const auto o = archive::open(zip_build(ms), error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            check_tree(*o, "dos names");
            EXPECT_MSG(data_of(*o, "dir/file.txt") == "dos" && data_of(*o, "plain.txt") == "dos" && !at(*o, "up.txt") && at(*o, "win") && at(*o, "win")->type() == cpio::kDirectory, names_of(*o));
            EXPECT(at(*o, "plain.txt")->mode == (cpio::kRegular | 0644));
        }
    }
    {  // a Unix zip: a backslash is a part of a name
        ZipMember m = zmember("a\\b.txt", "unix", 0);
        std::string error;
        const auto o = archive::open(zip_build({m}), error);
        EXPECT(o && at(*o, "a\\b.txt"));
    }
    {  // an empty zip, and an empty zip's end record in the comment of another one
        Bytes empty(22, 0);
        put_str(empty, 0, "PK\x05\x06");
        const auto p = archive::probe(empty);
        EXPECT(p && p->kind == archive::Kind::Zip && p->members == 0 && p->length == 22);
        std::string error;
        const auto o = archive::open(empty, error);
        EXPECT(o && o->files == 0 && o->tree.entries.empty());
        ZipOptions opt;
        opt.comment = std::string("PK\x05\x06") + std::string(18, '\0') + "tail";
        const Bytes zip = zip_build({zmember("real.txt", "real")}, opt);
        const auto q = archive::probe(zip);
        EXPECT_MSG(q && q->members == 1 && q->length == zip.size(), q ? std::to_string(q->members) : "no archive");
        ZipOptions opt2;
        opt2.comment = std::string("PK\x05\x06") + std::string(18, 'Z');
        const auto q2 = archive::probe(zip_build({zmember("real.txt", "real")}, opt2));
        EXPECT(q2 && q2->members == 1);
    }
    {  // something in front of a zip is not a zip that begins at its first byte; the zip itself is one
        const Bytes zip = zip_build({zmember("a.txt", "hello hello hello")});
        Bytes in_front = bytes("MZ program of the self-extracting kind");
        const size_t front = in_front.size();
        append(in_front, zip);
        EXPECT(!archive::probe(in_front));
        EXPECT(archive::probe(in_front.data() + front, in_front.size() - front));
    }
}

void test_zip_what_is_left_out() {
    std::vector<ZipMember> ms;
    ms.push_back(zmember("good.txt", "good"));
    {
        ZipMember m = zmember("bad_crc.txt", "bad crc", 8);
        m.bad_crc = true;
        ms.push_back(m);
    }
    {
        ZipMember m = zmember("secret.txt", "encrypted", 0);
        m.flags = 1;
        ms.push_back(m);
    }
    ms.push_back(zmember("method99.txt", "method", 0));
    ms.back().method = 99;
    {
        ZipMember m = zmember("too_big_claim.txt", std::string(1000, 'c'), 8);
        m.size_claim = 2000;
        ms.push_back(m);
    }
    {
        ZipMember m = zmember("too_small_claim.txt", std::string(1000, 'c'), 8);
        m.size_claim = 500;
        ms.push_back(m);
    }
    {
        ZipMember m = zmember("stored_sizes.txt", "stored", 0);
        m.size_claim = 3;
        ms.push_back(m);
    }
    {
        ZipMember m = zmember("not_a_stream.txt", "x", 8);
        m.payload = pattern(40, 9);
        ms.push_back(m);
    }
    {
        ZipMember m = zmember("huge.txt", "x", 0);
        m.big_size_claim = uint64_t{300} << 20;
        ms.push_back(m);
    }
    ms.push_back(zmember("../up.txt", "up", 0));
    {
        ZipMember m = zmember("device", "", 0);
        m.external = 020666u << 16;
        ms.push_back(m);
    }
    {
        ZipMember m = zmember("wrong_offset.txt", "offset", 0);
        m.wrong_offset = 3;
        ms.push_back(m);
    }
    ZipOptions opt;
    opt.zip64 = false;
    std::string error;
    const auto o = archive::open(zip_build(ms, opt), error);
    EXPECT_MSG(o.has_value(), error);
    if (!o) return;
    check_tree(*o, "zip left out");
    EXPECT_MSG(names_of(*o) == "good.txt", names_of(*o));
    EXPECT_MSG(o->skipped == 11, std::to_string(o->skipped) + ": " + notes_of(*o));
    EXPECT(noted(*o, "bad_crc.txt: it is left out, its CRC-32 is not that of its data"));
    EXPECT(noted(*o, "secret.txt: it is left out, it is encrypted"));
    EXPECT(noted(*o, "method99.txt: it is left out, its method (99) is not one that is read"));
    EXPECT_MSG(noted(*o, "too_big_claim.txt: it is left out, it holds less data than its size says"), notes_of(*o));
    EXPECT(noted(*o, "too_small_claim.txt: it is left out, it holds more data than its size says"));
    EXPECT(noted(*o, "stored_sizes.txt: it is left out, it is stored, but its two sizes differ"));
    EXPECT(noted(*o, "not_a_stream.txt: it is left out"));
    EXPECT(noted(*o, "huge.txt: it is left out, the archive holds more than 256.0 MiB of data"));
    EXPECT(noted(*o, "../up.txt: it is left out, its name goes up through '..'"));
    EXPECT(noted(*o, "device: it is left out, it is a device node or a fifo, which a zip does not carry"));
    EXPECT(noted(*o, "wrong_offset.txt: it is left out, its local header is not where the central directory says"));
    EXPECT_MSG(archive::describe(*o).find("11 members left out") != std::string::npos, archive::describe(*o));
}

void test_zip_damage() {
    const std::vector<ZipMember> ms = {zmember("a", "aaaa", 0), zmember("b", "bbbb", 0), zmember("c", "cccc", 0)};
    const Bytes zip = zip_build(ms);
    EXPECT(archive::probe(zip) && archive::probe(zip)->members == 3);
    {  // the end record cut
        EXPECT(!archive::probe(Bytes(zip.begin(), zip.end() - 3)));
        std::string error;
        EXPECT(!archive::open(Bytes(zip.begin(), zip.end() - 3), error) && !error.empty());
    }
    {  // the end record says that there are more entries than the directory has
        Bytes b = zip;
        const size_t eocd = b.size() - 22;
        put_le16(b, eocd + 8, 6);
        put_le16(b, eocd + 10, 6);
        const auto p = archive::probe(b);
        EXPECT(p && p->cut && p->members == 3);
        std::string error;
        const auto o = archive::open(b, error);
        EXPECT(o && o->files == 3 && noted(*o, "the central directory ends after 3 of its 6 entries"));
    }
    {  // the directory is not where the end record says
        Bytes b = zip;
        const size_t eocd = b.size() - 22;
        put_le32(b, eocd + 16, 5);
        EXPECT(!archive::probe(b));
    }
    {  // a directory that is not one
        Bytes b = zip;
        const size_t eocd = b.size() - 22;
        const uint32_t cd_at = static_cast<uint32_t>(b[eocd + 16] | b[eocd + 17] << 8);
        b[cd_at] ^= 1;
        EXPECT(!archive::probe(b));
    }
    EXPECT(!archive::probe(bytes("PK\x03\x04 and then something that is not a zip")));
    EXPECT(!archive::probe(bytes("PK")));
}

// -------------------------------------------------------------------------------------------------------------------------------- ar --

void test_ar() {
    const std::vector<ArMember> ms = {{"short.o", bytes("object one")}, {"a_name_that_is_too_long_for_a_header.o", bytes("odd")}, {"even.txt", bytes("1234")}};
    {
        const Bytes ar = ar_gnu(ms);
        const auto p = archive::probe(ar);
        EXPECT_MSG(p && p->kind == archive::Kind::Ar && p->format == "GNU ar" && p->length == ar.size() && p->members == 3, p ? p->format : "no archive");
        std::string error;
        const auto o = archive::open(ar, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            check_tree(*o, "gnu ar");
            EXPECT_MSG(names_of(*o) == "short.o a_name_that_is_too_long_for_a_header.o even.txt", names_of(*o));
            EXPECT(data_of(*o, "short.o") == "object one" && data_of(*o, "a_name_that_is_too_long_for_a_header.o") == "odd" && data_of(*o, "even.txt") == "1234");
            EXPECT(at(*o, "short.o")->mode == (cpio::kRegular | 0644) && at(*o, "short.o")->uid == 1000 && at(*o, "short.o")->gid == 100 && at(*o, "short.o")->mtime == 1700000000);
            EXPECT_MSG(archive::describe(*o).rfind("an ar archive (GNU ar), 3 files, ", 0) == 0, archive::describe(*o));
            expect_folder(*o, "gnu ar");
        }
        // without a symbol table, and with only short names it is "ar" too
        const Bytes plain = ar_gnu({{"x.o", bytes("x")}}, false);
        EXPECT(archive::probe(plain) && archive::probe(plain)->format == "GNU ar");  // (a name with a slash at its end is the GNU way)
    }
    {
        const Bytes ar = ar_bsd(ms);
        const auto p = archive::probe(ar);
        EXPECT_MSG(p && p->format == "BSD ar" && p->members == 3, p ? p->format : "no archive");
        std::string error;
        const auto o = archive::open(ar, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            check_tree(*o, "bsd ar");
            EXPECT_MSG(data_of(*o, "short.o") == "object one" && data_of(*o, "a_name_that_is_too_long_for_a_header.o") == "odd" && data_of(*o, "even.txt") == "1234", names_of(*o));
        }
    }
    {  // damage
        const Bytes ar = ar_gnu(ms);
        const Bytes cut(ar.begin(), ar.end() - 3);
        const auto p = archive::probe(cut);
        EXPECT(p && p->cut && p->members == 2);
        std::string error;
        const auto o = archive::open(cut, error);
        EXPECT(o && o->files == 2 && noted(*o, "runs past the end of the archive"));
        Bytes bad = ar;
        const size_t second = ar.size() - 4 - 60 - 4 - 60 - 8;  // somewhere in the headers of the last members
        bad[second] ^= 0x55;
        const auto q = archive::probe(bad);
        EXPECT(q);  // the first members are still there
        EXPECT(!archive::probe(bytes("!<arch>\nnot a header of a member, not at all, not even sixty bytes of it")));
        EXPECT(!archive::probe(bytes("!<arch>\n")));
        EXPECT(!archive::probe(bytes("!<thin>\n")));
    }
}

// ------------------------------------------------------------------------------------------------------------------------------ cpio --

void test_cpio() {
    std::vector<cpio::Entry> es = {centry("d", cpio::kDirectory | 0755), centry("d/f", cpio::kRegular | 0644, "payload"), centry("d/l", cpio::kSymlink | 0777, "f")};
    es[1].uid = 1000;
    es[1].mtime = 1650000000;
    es[1].ino = 5;
    es[1].devmajor = 8;
    es[1].devminor = 1;
    {
        const Bytes odc = odc_build(es);
        const auto p = archive::probe(odc);
        EXPECT_MSG(p && p->kind == archive::Kind::Cpio && p->format == "odc" && p->length == odc.size() && p->members == 3, p ? p->format : "no archive");
        std::string error;
        const auto o = archive::open(odc, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            EXPECT(o->tree.entries.size() == 3 && o->files == 1 && o->directories == 1 && o->links == 1);
            const cpio::Entry* f = at(*o, "d/f");
            EXPECT(f && str(f->data) == "payload" && f->uid == 1000 && f->mtime == 1650000000 && f->ino == 5 && f->devmajor == 8 && f->devminor == 1 && f->mode == (cpio::kRegular | 0644));
            EXPECT_MSG(archive::describe(*o).rfind("a cpio archive (odc), 1 file, 1 directory, 1 link, ", 0) == 0, archive::describe(*o));
        }
        // damage: a field that is not octal, a record that runs past the end, no trailer
        Bytes bad = odc;
        bad[30] = 'x';
        std::string error2;
        EXPECT(!archive::open(bad, error2) && !error2.empty() && !archive::probe(bad));
        const Bytes cut(odc.begin(), odc.end() - 40);
        EXPECT(!archive::probe(cut));
    }
    for (const cpio::Magic magic : {cpio::Magic::NEWC, cpio::Magic::CRC}) {
        cpio::Archive a;
        a.magic = magic;
        a.entries = es;
        for (size_t i = 0; i < a.entries.size(); ++i) a.entries[i].ino = 1 + static_cast<uint32_t>(i);
        a.trailer.ino = 4;
        Bytes wire = cpio::write(a);
        const size_t exact = wire.size();
        wire.resize(wire.size() + 100, 0);
        const auto p = archive::probe(wire);
        const char* want = magic == cpio::Magic::NEWC ? "newc" : "crc";
        EXPECT_MSG(p && p->kind == archive::Kind::Cpio && p->format == want && p->members == 3 && p->length <= wire.size() && p->length >= exact, p ? p->format : "no archive");
        std::string error;
        const auto o = archive::open(wire, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) EXPECT(data_of(*o, "d/f") == "payload" && o->files == 1);
    }
    EXPECT(!archive::probe(bytes("07070")));
    EXPECT(!archive::probe(bytes("0707013 not an archive")));
}

// ------------------------------------------------------------------------------------------------------------------------------ limits --

void test_limits() {
    {  // more members than are read: the first kMaxMembers are, the rest is said
        std::vector<TarMember> ms;
        ms.reserve(archive::kMaxMembers + 1);
        for (size_t i = 0; i < archive::kMaxMembers + 1; ++i) ms.push_back(member("f" + std::to_string(i)));
        const Bytes tar = tar_build(ms);
        const auto p = archive::probe(tar);
        EXPECT(p && p->cut && p->members == archive::kMaxMembers);
        std::string error;
        const auto o = archive::open(tar, error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            EXPECT(o->files == archive::kMaxMembers && o->probe.cut && noted(*o, "it has more than 100000 members: the rest is not read"));
            EXPECT_MSG(archive::describe(*o).find("cut short") != std::string::npos, archive::describe(*o));
        }
    }
    {  // a name that is too long, in the GNU way and the pax way
        const std::string name(archive::kMaxName + 10, 'n');
        std::vector<TarMember> ms;
        ms.push_back(member("././@LongLink", 'L', std::string_view(name.c_str(), name.size() + 1)));
        ms.push_back(member(name.substr(0, 100), '0', "x"));
        ms.push_back(member("short", '0', "y"));
        std::string error;
        const auto o = archive::open(tar_build(ms, TarStyle::Gnu), error);
        EXPECT_MSG(o.has_value(), error);
        if (o) EXPECT_MSG(names_of(*o) == "short" && noted(*o, "its name is longer than 4096 bytes"), names_of(*o) + " | " + notes_of(*o));
    }
    {  // hard links that would make the data more than is read: every copy is counted, and the 256 MiB that are allowed are allowed to the byte
        const size_t each = 8u << 20;
        std::vector<TarMember> ms;
        ms.push_back(member("big", '0', ""));
        ms.back().data = Bytes(each, 'B');
        for (int i = 0; i < 40; ++i) ms.push_back(hardlink_member("copy" + std::to_string(i), "big"));
        std::string error;
        const auto o = archive::open(tar_build(ms), error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            EXPECT_MSG(o->files == 32 && o->bytes == archive::kMaxTotal && o->skipped == 9 && o->tree.entries.size() == 32, std::to_string(o->files) + " files, " + std::to_string(o->skipped) + " left out");
            EXPECT_MSG(noted(*o, "copy31: it is left out, the archive holds more than 256.0 MiB of data") && noted(*o, "31 hard links are copies of the files they link to"), notes_of(*o));
        }
    }
    {  // paths so deep that their names together are more than is kept (64 MiB): the tree is cut there, and it takes no time to say so
        std::string chain;
        for (int i = 0; i < 900; ++i) chain += "a/";
        std::vector<TarMember> ms;
        for (int i = 0; i < 400; ++i) {
            const std::string name = "d" + std::to_string(i) + "/" + chain + "file";
            ms.push_back(member("././@LongLink", 'L', std::string_view(name.c_str(), name.size() + 1)));
            ms.push_back(member(name.substr(0, 100), '0', "x"));
        }
        std::string error;
        const auto o = archive::open(tar_build(ms, TarStyle::Gnu), error);
        EXPECT_MSG(o.has_value(), error);
        if (o) {
            check_tree(*o, "deep paths");
            EXPECT_MSG(o->probe.cut && o->tree.entries.size() < archive::kMaxMembers && o->tree.entries.size() > 50000 && noted(*o, "its names are more than 64.0 MiB in all: the rest is not read"),
                       std::to_string(o->tree.entries.size()) + " " + notes_of(*o));
        }
    }
}

// --------------------------------------------------------------------------------------------------------------------------------- fuzz --

// What a damaged archive may turn into: whatever, but not a crash, not a throw, and not a tree that a folder cannot be made of.
void check_mutations(const char* what, const Bytes& seed_archive, bool is_cpio, uint32_t seed, int rounds) {
    std::mt19937 g(seed);
    int opened = 0;
    for (int round = 0; round < rounds; ++round) {
        Bytes b = seed_archive;
        const int kind = static_cast<int>(g() % 5);
        const int edits = 1 + static_cast<int>(g() % 6);
        if (kind == 0) {
            for (int k = 0; k < edits; ++k) b[g() % b.size()] = static_cast<uint8_t>(g());
        } else if (kind == 1) {
            b.resize(g() % b.size());
        } else if (kind == 2) {
            for (int k = 0; k < edits; ++k) b[g() % b.size()] ^= static_cast<uint8_t>(1u << (g() % 8));
        } else if (kind == 3) {
            const size_t at_ = g() % b.size();
            const size_t len = std::min<size_t>(b.size() - at_, 1 + g() % 64);
            for (size_t k = 0; k < len; ++k) b[at_ + k] = static_cast<uint8_t>(g());
        } else {
            const size_t at_ = g() % b.size();
            const size_t count = 1 + g() % 40;  // (not in the argument list of insert(): the order in which the arguments are evaluated is not the same in every compiler)
            const uint8_t value = static_cast<uint8_t>(g());
            b.insert(b.begin() + static_cast<std::ptrdiff_t>(at_), count, value);
        }
        if (b.empty()) continue;
        try {
            const auto p = archive::probe(b);
            std::string error;
            const auto o = archive::open(b, error);
            if (o) {
                ++opened;
                if (!is_cpio) {
                    check_tree(*o, std::string(what) + " mutated " + std::to_string(round));
                    if (round % 40 == 0) expect_folder(*o, std::string(what) + " mutated " + std::to_string(round));
                }
                if (p) EXPECT(p->length <= b.size() && p->kind == o->probe.kind);
            }
        } catch (const std::exception& e) {
            EXPECT_MSG(false, std::string(what) + " mutated " + std::to_string(round) + " threw: " + e.what());
        }
    }
    EXPECT_MSG(opened > rounds / 20, std::string(what) + ": too few mutations are archives still (" + std::to_string(opened) + ")");
}

void test_fuzz() {
    std::vector<TarMember> tms = {dir_member("d/"), member("d/a.txt", '0', "alpha"), symlink_member("d/l", "a.txt"), hardlink_member("d/h", "d/a.txt"), member("e", '0', std::string(1500, 'e'))};
    check_mutations("tar", tar_build(tms, TarStyle::Ustar, true, 0), false, 11, 600);
    check_mutations("gnu tar", tar_build({member("././@LongLink", 'L', std::string_view(std::string(130, 'x').c_str(), 131)), member(std::string(100, 'x'), '0', "long")}, TarStyle::Gnu, true, 0), false, 12, 400);
    check_mutations("pax", tar_build({member("PaxHeader/0", 'x', pax_record("path", "p/q/r") + pax_record("mtime", "5.5")), member("x", '0', "pax")}, TarStyle::Ustar, true, 0), false, 13, 400);
    std::vector<ZipMember> zms = {zmember("a.txt", std::string(300, 'a')), zdir("d/"), zmember("d/b", "bbb", 0), zlink("l", "a.txt")};
    check_mutations("zip", zip_build(zms), false, 21, 800);
    ZipOptions opt64;
    opt64.zip64 = true;
    check_mutations("zip64", zip_build(zms, opt64), false, 22, 400);
    check_mutations("ar", ar_gnu({{"a.o", bytes("aaa")}, {"a_long_member_name_here.o", bytes("bbbb")}}), false, 31, 400);
    check_mutations("bsd ar", ar_bsd({{"a.o", bytes("aaa")}, {"a long name.o", bytes("bbbb")}}), false, 32, 300);
    check_mutations("odc", odc_build({centry("d", cpio::kDirectory | 0755), centry("d/f", cpio::kRegular | 0644, std::string(1500, 'p'))}), true, 41, 300);
    cpio::Archive a;
    a.entries = {centry("d", cpio::kDirectory | 0755), centry("d/f", cpio::kRegular | 0644, std::string(1500, 'p'))};
    a.entries[0].ino = 1;
    a.entries[1].ino = 2;
    a.trailer.ino = 3;
    check_mutations("newc", cpio::write(a), true, 42, 300);
}

// ------------------------------------------------------------------------------------------------------------------------------ filetype --

Bytes sized(size_t n) { return Bytes(n, 0); }

struct Want {
    const char* label;
    Bytes data;
    const char* kind;
    const char* ext;
    filetype::Family family;
};

void check_type(const Want& w) {
    const filetype::Type t = filetype::identify(w.data);
    EXPECT_MSG(t.kind == w.kind && t.extension == w.ext && t.family == w.family, std::string(w.label) + ": " + t.kind + "." + t.extension + " (" + t.description + ")");
}

Bytes pe_file(uint16_t characteristics, uint16_t subsystem) {
    Bytes b = sized(0x200);
    put_str(b, 0, "MZ");
    put_le32(b, 0x3c, 0x80);
    put_str(b, 0x80, std::string_view("PE\0\0", 4));
    put_le16(b, 0x80 + 22, characteristics);
    put_le16(b, 0x80 + 24, 0x20b);
    put_le16(b, 0x80 + 24 + 68, subsystem);
    return b;
}

Bytes ext_superblock(uint32_t compat, uint32_t incompat, uint16_t state = 1) {
    Bytes b = sized(2048);
    put_le32(b, 0x404, 1000);
    put_le32(b, 0x418, 2);
    put_le16(b, 0x438, 0xef53);
    put_le16(b, 0x43a, state);
    put_le32(b, 0x44c, 1);
    put_le32(b, 0x45c, compat);
    put_le32(b, 0x460, incompat);
    return b;
}

Bytes with_magic(size_t size, size_t at_, std::string_view magic) {
    Bytes b = sized(size);
    put_str(b, at_, magic);
    return b;
}

void test_filetype() {
    const Bytes text = bytes("The same text, a few times over: the same text, a few times over.\n");
    Bytes big_text;
    for (int i = 0; i < 50; ++i) append(big_text, text);
    using F = filetype::Family;

    // the streams of every codec
    check_type({"gzip", compress(Codec::GZIP, big_text), "gzip", "gz", F::Compressed});
    check_type({"xz", compress(Codec::XZ, big_text), "xz", "xz", F::Compressed});
    check_type({"bzip2", compress(Codec::BZIP2, big_text), "bzip2", "bz2", F::Compressed});
    check_type({"zstd", compress(Codec::ZSTD, big_text), "zstd", "zst", F::Compressed});
    check_type({"lz4", compress(Codec::LZ4, big_text), "lz4", "lz4", F::Compressed});
    check_type({"lz4 legacy", compress(Codec::LZ4_LEGACY, big_text), "lz4", "lz4", F::Compressed});
    check_type({"lzma", compress(Codec::LZMA, big_text), "lzma", "lzma", F::Compressed});
    check_type({"lzo", compress(Codec::LZO, big_text), "lzop", "lzo", F::Compressed});
    EXPECT(filetype::identify(compress(Codec::XZ, big_text)).codec == Codec::XZ);
    EXPECT(!filetype::identify(big_text).codec);

    // the archives
    check_type({"tar", tar_build({member("a", '0', "tar")}), "tar", "tar", F::Archive});
    check_type({"zip", zip_build({zmember("a", "zip")}), "zip", "zip", F::Archive});
    check_type({"ar", ar_gnu({{"a.o", bytes("ar")}}), "ar", "a", F::Archive});
    check_type({"odc", odc_build({centry("a", cpio::kRegular | 0644, "odc")}), "cpio", "cpio", F::Archive});
    {
        cpio::Archive a;
        a.entries = {centry("a", cpio::kRegular | 0644, "newc")};
        check_type({"newc", cpio::write(a), "cpio", "cpio", F::Archive});
    }
    EXPECT(filetype::identify(tar_build({member("a")})).archive && filetype::identify(zip_build({zmember("a", "x")})).archive);
    EXPECT(filetype::identify(tar_build({member("a")})).description == "a tar archive (POSIX ustar)");
    EXPECT(filetype::identify(ar_gnu({{"a.o", bytes("ar")}})).description == "an ar archive (GNU ar)");
    check_type({"7z", with_magic(64, 0, "7z\xbc\xaf\x27\x1c"), "7z", "7z", F::Archive});
    check_type({"rar", with_magic(64, 0, "Rar!\x1a\x07\x00"), "rar", "rar", F::Archive});
    check_type({"cab", with_magic(64, 0, std::string_view("MSCF\0\0\0\0", 8)), "cab", "cab", F::Archive});
    {  // archives that begin like one and are not
        const filetype::Type z = filetype::identify(with_magic(100, 0, "PK\x03\x04"));
        EXPECT(z.kind == "zip" && !z.archive && z.description.find("cannot be read as a folder") != std::string::npos);
        const filetype::Type a = filetype::identify(with_magic(100, 0, "!<arch>\n"));
        EXPECT(a.kind == "ar" && !a.archive);
        const filetype::Type c = filetype::identify(with_magic(100, 0, "070701"));
        EXPECT(c.kind == "cpio" && !c.archive);
    }

    // executables and what is in a firmware
    {
        Bytes elf = sized(64);
        put_str(elf, 0, "\x7f" "ELF");
        elf[4] = 2;
        elf[5] = 1;
        check_type({"elf", elf, "elf", "elf", F::Executable});
        elf[4] = 3;  // not a class of ELF
        EXPECT(filetype::identify(elf).kind == "data");
    }
    check_type({"pe exe", pe_file(0x0102, 3), "pe", "exe", F::Executable});
    check_type({"pe dll", pe_file(0x2102, 3), "dll", "dll", F::Executable});
    check_type({"efi", pe_file(0x0102, 10), "efi", "efi", F::Executable});
    {
        Bytes mz = sized(0x200);
        put_str(mz, 0, "MZ");
        put_le32(mz, 0x3c, 0x80);  // no "PE" there
        EXPECT(filetype::identify(mz).kind == "data");
        EXPECT(filetype::identify(bytes("MZ")).kind == "data");
    }
    check_type({"dex", with_magic(0x80, 0, std::string_view("dex\n035\0", 8)), "dex", "dex", F::Executable});
    check_type({"vdex", with_magic(0x80, 0, std::string_view("vdex027\0", 8)), "vdex", "vdex", F::Executable});
    check_type({"art", with_magic(0x80, 0, std::string_view("art\n099\0", 8)), "art", "art", F::Executable});
    check_type({"arm64 Image", with_magic(0x80, 0x38, "ARM\x64"), "kernel", "img", F::Firmware});
    {
        Bytes z = sized(0x80);
        put_le32(z, 0x24, 0x016f2818);
        check_type({"zImage", z, "kernel", "zimage", F::Firmware});
    }
    check_type({"dtb", with_magic(64, 0, "\xd0\x0d\xfe\xed"), "dtb", "dtb", F::Firmware});
    check_type({"dtbo", with_magic(64, 0, "\xd7\xb7\xab\x1e"), "dtbo", "dtbo", F::Firmware});
    check_type({"sparse", with_magic(64, 0, "\x3a\xff\x26\xed"), "sparse", "simg", F::Firmware});
    check_type({"boot", with_magic(4096, 0, "ANDROID!"), "boot", "img", F::Firmware});
    check_type({"vendor_boot", with_magic(4096, 0, "VNDRBOOT"), "vendor_boot", "img", F::Firmware});
    check_type({"vbmeta", with_magic(256, 0, "AVB0"), "vbmeta", "img", F::Firmware});
    check_type({"uimage", with_magic(64, 0, "\x27\x05\x19\x56"), "uimage", "uimage", F::Firmware});

    // file systems
    check_type({"squashfs", with_magic(256, 0, "hsqs"), "squashfs", "squashfs", F::FileSystem});
    check_type({"squashfs be", with_magic(256, 0, "sqsh"), "squashfs", "squashfs", F::FileSystem});
    check_type({"cramfs", with_magic(256, 0, "\x45\x3d\xcd\x28"), "cramfs", "cramfs", F::FileSystem});
    check_type({"romfs", with_magic(256, 0, "-rom1fs-"), "romfs", "romfs", F::FileSystem});
    check_type({"ubifs", with_magic(256, 0, "\x31\x18\x10\x06"), "ubifs", "ubifs", F::FileSystem});
    check_type({"ubi", with_magic(256, 0, "UBI#"), "ubi", "ubi", F::FileSystem});
    check_type({"xfs", with_magic(512, 0, "XFSB"), "xfs", "xfs", F::FileSystem});
    check_type({"erofs", [] { Bytes b = sized(0x500); put_le32(b, 0x400, 0xe0f5e1e2u); return b; }(), "erofs", "erofs", F::FileSystem});
    check_type({"f2fs", [] { Bytes b = sized(0x500); put_le32(b, 0x400, 0xf2f52010u); return b; }(), "f2fs", "f2fs", F::FileSystem});
    check_type({"ext4", ext_superblock(0x4, 0x2c2), "ext4", "ext4", F::FileSystem});
    check_type({"ext3", ext_superblock(0x4, 0x2), "ext3", "ext3", F::FileSystem});
    check_type({"ext2", ext_superblock(0x0, 0x2), "ext2", "ext2", F::FileSystem});
    EXPECT(filetype::identify(ext_superblock(0x4, 0x2c2, 0)).kind == "data");  // a state that no file system has
    EXPECT(filetype::identify(sized(2048)).kind == "data");
    check_type({"btrfs", with_magic(0x10100, 0x10040, "_BHRfS_M"), "btrfs", "btrfs", F::FileSystem});
    check_type({"iso", with_magic(0x8100, 0x8001, "CD001"), "iso", "iso", F::FileSystem});
    check_type({"ntfs", with_magic(512, 3, "NTFS    "), "ntfs", "ntfs", F::FileSystem});
    {
        Bytes fat = sized(512);
        fat[0] = 0xeb;
        fat[2] = 0x90;
        put_str(fat, 0x52, "FAT32   ");
        fat[510] = 0x55;
        fat[511] = 0xaa;
        check_type({"fat", fat, "fat", "fat", F::FileSystem});
        fat[510] = 0;  // no boot signature
        EXPECT(filetype::identify(fat).kind == "data");
    }
    check_type({"jffs2", [] { Bytes b = sized(64); b[0] = 0x85; b[1] = 0x19; b[2] = 0x02; b[3] = 0xe0; return b; }(), "jffs2", "jffs2", F::FileSystem});
    check_type({"jffs2 be", [] { Bytes b = sized(64); b[0] = 0x19; b[1] = 0x85; b[2] = 0xe0; b[3] = 0x02; return b; }(), "jffs2", "jffs2", F::FileSystem});
    EXPECT(filetype::identify([] { Bytes b = sized(64); b[0] = 0x85; b[1] = 0x19; b[2] = 0x99; b[3] = 0x99; return b; }()).kind == "data");
    check_type({"luks", with_magic(512, 0, "LUKS\xba\xbe"), "luks", "luks", F::FileSystem});

    // pictures and documents
    check_type({"png", with_magic(64, 0, "\x89PNG\r\n\x1a\n"), "png", "png", F::Image});
    check_type({"jpeg", with_magic(64, 0, "\xff\xd8\xff\xe0"), "jpeg", "jpg", F::Image});
    check_type({"gif", with_magic(64, 0, "GIF89a"), "gif", "gif", F::Image});
    check_type({"gif87", with_magic(64, 0, "GIF87a"), "gif", "gif", F::Image});
    {
        Bytes bmp = sized(60);
        put_str(bmp, 0, "BM");
        put_le32(bmp, 2, 60);
        put_le32(bmp, 10, 54);
        put_le32(bmp, 14, 40);
        check_type({"bmp", bmp, "bmp", "bmp", F::Image});
        put_le32(bmp, 14, 41);  // no header of a bitmap has this size
        EXPECT(filetype::identify(bmp).kind == "data");
        EXPECT(filetype::identify(bytes("BM and some text of a note")).kind == "text");
    }
    check_type({"webp", [] { Bytes b = sized(64); put_str(b, 0, "RIFF"); put_str(b, 8, "WEBP"); return b; }(), "webp", "webp", F::Image});
    check_type({"wav", [] { Bytes b = sized(64); put_str(b, 0, "RIFF"); put_str(b, 8, "WAVE"); return b; }(), "wav", "wav", F::Document});
    EXPECT(filetype::identify([] { Bytes b = sized(64); put_str(b, 0, "RIFF"); put_str(b, 8, "AVI "); return b; }()).kind == "data");
    check_type({"pdf", bytes("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n"), "pdf", "pdf", F::Document});
    check_type({"sqlite", with_magic(100, 0, std::string_view("SQLite format 3\0", 16)), "sqlite", "sqlite", F::Document});

    // text: every byte is looked at
    check_type({"text", text, "text", "txt", F::Text});
    check_type({"text, utf-8", bytes("Привет, мир! Это текст.\n"), "text", "txt", F::Text});
    check_type({"text, padded", [&] { Bytes b = text; b.resize(b.size() + 30, 0); return b; }(), "text", "txt", F::Text});
    check_type({"text, one NUL at its end", [&] { Bytes b = text; b.push_back(0); return b; }(), "text", "txt", F::Text});
    check_type({"pem", bytes("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), "pem", "pem", F::Key});
    check_type({"xml", bytes("<?xml version=\"1.0\"?>\n<a/>\n"), "xml", "xml", F::Text});
    check_type({"sh", bytes("#!/bin/sh\necho hi\n"), "script", "sh", F::Text});
    check_type({"bash", bytes("#!/system/bin/bash -e\necho hi\n"), "script", "sh", F::Text});
    check_type({"env python", bytes("#!/usr/bin/env python3\nprint(1)\n"), "script", "py", F::Text});
    check_type({"env -S python", bytes("#!/usr/bin/env -S python3 -u\nprint(1)\n"), "script", "py", F::Text});
    check_type({"perl", bytes("#!/usr/bin/perl\nprint 1;\n"), "script", "pl", F::Text});
    check_type({"other script", bytes("#!/bin/mystery\nbody body\n"), "script", "txt", F::Text});
    EXPECT(filetype::identify(bytes("#!/usr/bin/env python3\nprint(1)\n")).description == "a script for python3");
    EXPECT(filetype::identify(bytes("short")).kind == "data");                         // less than eight bytes
    EXPECT(filetype::identify(bytes("some text\x01 with a control character")).kind == "data");
    EXPECT(filetype::identify(bytes(std::string_view("some text\0with a NUL in the middle", 33))).kind == "data");
    EXPECT(filetype::identify(bytes("some text \xe9 that is Latin-1, not UTF-8")).kind == "data");
    EXPECT(filetype::identify(bytes("some text \xc0\xaf that is an overlong form")).kind == "data");
    EXPECT(filetype::identify(bytes("some text \xed\xa0\x80 that is a surrogate")).kind == "data");
    EXPECT(filetype::identify(bytes("tabs\tand\nline feeds\r\nand a form feed\f are text")).kind == "text");
    {
        Bytes der = {0x30, 0x82, 0x01, 0x00};
        const Bytes body = pattern(256, 3);
        append(der, body);
        der[4] = 0x02;
        check_type({"der", der, "der", "der", F::Key});
        der.push_back(0);  // not the whole of it any more
        EXPECT(filetype::identify(der).kind == "data");
        Bytes small = {0x30, 0x05, 0x02, 0x01, 0x07, 0x05, 0x00};
        check_type({"small der", small, "der", "der", F::Key});
    }

    // nothing
    check_type({"empty", Bytes{}, "empty", "bin", F::Data});
    check_type({"zeros", sized(4096), "data", "bin", F::Data});
    check_type({"noise", pattern(4096, 5), "data", "bin", F::Data});
    EXPECT(filetype::identify(nullptr, 0).kind == "empty");
    for (size_t n = 1; n < 12; ++n) {  // every prefix of a few signatures: nothing reads past what it is given
        for (const char* magic : {"\x7f" "ELF", "PK\x03\x04", "!<arch>\n", "\xd0\x0d\xfe\xed", "ANDROID!", "dex\n035", "\x89PNG\r\n\x1a\n", "SQLite format 3"}) {
            const Bytes b = bytes(std::string_view(magic).substr(0, n));
            (void)filetype::identify(b);
        }
    }
    EXPECT(filetype::is_text(reinterpret_cast<const uint8_t*>("12345678"), 8) && !filetype::is_text(reinterpret_cast<const uint8_t*>("1234567"), 7));
}

}  // namespace

int run_archive_tests() {
    std::puts("tar");
    test_tar_basic();
    test_tar_formats();
    test_tar_paths();
    test_tar_special();
    test_tar_damage();
    std::puts("zip");
    test_zip_basic();
    test_zip_variants();
    test_zip_what_is_left_out();
    test_zip_damage();
    std::puts("ar, cpio");
    test_ar();
    test_cpio();
    std::puts("limits");
    test_limits();
    std::puts("damaged archives");
    test_fuzz();
    std::puts("file types");
    test_filetype();

    if (g_failures == 0) std::printf("archive: ok (%d checks)\n", g_checks);
    else std::printf("archive: %d failure(s)\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
