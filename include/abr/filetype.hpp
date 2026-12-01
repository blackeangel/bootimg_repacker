// SPDX-License-Identifier: GPL-3.0-or-later
//
// abr::filetype -- what a file is, told by its signature.
//
// `abr unpack` writes what it finds inside a kernel (kernel_info/binaries/) under the name its content calls for: a stream that was decompressed
// and turned out to be a tar archive is `...tar`, not `...bin`; a file system image is `.ext4` or `.squashfs`; an archive that abr can read is
// written as a folder as well. identify() is the one place that knows the signatures.
//
// A signature that can be anything is not taken for what it looks like. The archives are proved by what they are made of (archive::probe():
// a tar's header checksum, a zip's directory that is where its end record says, an ar's member headers), the files that begin with two bytes
// ("MZ", "BM") by a field of the header that has to hold, the file systems by their superblocks at the places where they keep them, and a text
// by every one of its bytes. What is not proved is "data" (extension `.bin`): nothing here guesses.
//
// What identify() says is about the bytes it is given and the start of them; a file that has something put in front of it is "data".
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

#include "abr/byte_io.hpp"
#include "abr/compression.hpp"

namespace abr::filetype {

enum class Family {
    Data,        // nothing that is known
    Text,        // text, scripts, XML
    Archive,     // tar, zip, ar, cpio, 7z, rar, cab
    Compressed,  // a stream of a codec (abr can decompress them)
    FileSystem,  // ext4, erofs, squashfs, f2fs, ...
    Executable,  // ELF, PE, DEX, ...
    Firmware,    // Android boot images, vbmeta, sparse images, device trees, U-Boot images, kernels
    Image,       // pictures
    Document,    // PDF, SQLite
    Key,         // PEM blocks and DER (certificates, keys, signatures)
};

struct Type {
    std::string kind = "data";         // one word that goes into a file name: "tar", "elf", "squashfs", "text", "data"
    std::string extension = "bin";     // without the dot: "tar", "elf", "squashfs", "txt", "bin"
    std::string description = "data";  // with its article, to read after "holds": "a tar archive (GNU tar)", "an ELF file", "an ext4 file system"
    Family family = Family::Data;
    std::optional<Codec> codec;        // Compressed: the codec that decompresses it
    bool archive = false;              // archive::open() can read it: it can be written as a folder
};

// What the bytes are. Never throws; the result for something that is not known is kind "data", extension "bin".
Type identify(const uint8_t* data, size_t size);
inline Type identify(const Bytes& data) { return identify(data.data(), data.size()); }

// Is it text: well-formed UTF-8 of at least eight bytes, with no control character but the white space (a tab, a line feed, a form feed, a
// carriage return), optionally followed by NUL bytes (a C string, or the padding of a text that sits in a field)?
bool is_text(const uint8_t* data, size_t size);

}  // namespace abr::filetype
