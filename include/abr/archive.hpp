// SPDX-License-Identifier: GPL-3.0-or-later
//
// abr::archive -- the archives that lie inside other files, read so that they can be written as a folder: tar, zip, ar and cpio (newc, crc and
// the old odc).
//
// The kernel of a boot image, a ramdisk or a firmware partition holds files that are archives themselves: an xz stream whose bytes are a tar,
// a zip behind the end of a program, a static library. `abr unpack` writes what it finds in a kernel (kernel_info/binaries/) with the
// extension that its signature says, and an archive that it can read as a folder as well.
//
// A folder is what abr already has a writer for: ramdisk_tree.hpp makes a directory and a metadata file (owner, mode, time, the order) of a
// cpio archive in memory. So every archive is read into one: open() returns the entries as an abr::cpio::Archive of the newc kind, made so that
// the folder writer takes it -- every name once, a directory before what is in it, every link count 1, the inodes counted up from 300000.
// What a folder cannot hold is not made to: a name that goes up through '..' is refused (and said), an absolute name is made relative, a hard
// link of a tar is a copy of the file it links to, a member that is encrypted or of a method nobody here reads is left out, and so is one whose
// check value (the CRC-32 of a zip) is not the data's. Each of these is a line in `notes`; nothing is guessed, nothing is repaired.
//
// The readers are strict about what makes an archive: a tar is a header block whose checksum is right (and, for a file that is not a ustar one,
// a name, a mode and a size that are what a tar writes); a zip is an end-of-central-directory record whose directory is where it says and
// begins with the signature of one; an ar is its eight-byte magic and a first member whose header ends with "`\n". Without that a signature
// alone is not taken: "PK" and "ustar" and "!<arch>" occur in a kernel as the strings of the code that reads them.
//
// Everything here is bounded: at most kMaxMembers members, at most kMaxTotal bytes of data in all, a name of at most kMaxName bytes. An
// archive that is more is read up to there, and says so. Nothing throws on any bytes.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "abr/byte_io.hpp"
#include "abr/cpio.hpp"

namespace abr::archive {

constexpr size_t kMaxMembers = 100000;           // members that are read; the rest is not
constexpr uint64_t kMaxTotal = uint64_t{256} << 20;  // bytes of data that are read, in all the members
constexpr size_t kMaxName = 4096;                 // bytes of a path

enum class Kind { Tar, Zip, Ar, Cpio };
const char* kind_name(Kind kind);  // "tar", "zip", "ar", "cpio"

// What the structure of an archive says of it, without reading the data of the members.
struct Probe {
    Kind kind = Kind::Tar;
    std::string format;   // "POSIX ustar", "pax", "GNU tar", "ustar" (another version of the word), "old format", "zip", "zip64", "GNU ar", "BSD ar", "newc", "crc", "odc"
    size_t length = 0;    // the bytes it takes, from its start through its end: a tar's two empty blocks (and the zeros that fill up to the
                          // block of 10240 bytes), a zip's end-of-central-directory record with its comment, an ar's last member, a cpio's
                          // trailer. What follows is not part of it.
    bool cut = false;     // it ends before its end (a tar without its empty blocks, a zip whose central directory is cut): what is there is read
    size_t members = 0;   // the entries it lists (the ones that are not files too: directories, links)
};

// Is there an archive at `data`? Looks at the structure only; never throws.
std::optional<Probe> probe(const uint8_t* data, size_t size);
inline std::optional<Probe> probe(const Bytes& data) { return probe(data.data(), data.size()); }

// An archive read.
struct Opened {
    Probe probe;
    cpio::Archive tree;       // the entries, in the order of the archive, a made-up directory (mode 0755) before a file whose directory is not in it
    size_t files = 0;         // of what is in `tree`:
    size_t directories = 0;
    size_t links = 0;         //   symbolic links
    size_t others = 0;        //   device nodes and fifos
    size_t skipped = 0;       // members that are not in it, with the reason in `notes`
    std::vector<std::string> notes;
    uint64_t bytes = 0;       // the data of all the files in `tree`
};

// Reads the archive that begins at `data` (which may go on behind its end). `error` says why not when nothing is returned. Never throws.
std::optional<Opened> open(const uint8_t* data, size_t size, std::string& error);
inline std::optional<Opened> open(const Bytes& data, std::string& error) { return open(data.data(), data.size(), error); }

// A line for a person, with its article so that it reads after "holds": "a tar archive (POSIX ustar), 12 files, 3 directories, 1 link, 4.2 KiB of data".
std::string describe(const Opened& opened);

}  // namespace abr::archive
