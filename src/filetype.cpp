// SPDX-License-Identifier: GPL-3.0-or-later
//
// abr::filetype -- see filetype.hpp.
#include "abr/filetype.hpp"

#include <algorithm>
#include <cstring>
#include <exception>
#include <string_view>

#include "abr/archive.hpp"
#include "abr/cpio.hpp"
#include "abr/utf8.hpp"

namespace abr::filetype {

namespace {

// The bytes that are looked at: every read stays inside them.
struct View {
    const uint8_t* d;
    size_t n;

    bool fits(size_t at, size_t len) const { return at <= n && len <= n - at; }
    bool has(size_t at, std::string_view magic) const { return fits(at, magic.size()) && std::memcmp(d + at, magic.data(), magic.size()) == 0; }
    uint16_t u16(size_t at) const { return fits(at, 2) ? static_cast<uint16_t>(d[at] | d[at + 1] << 8) : uint16_t{0}; }
    uint16_t u16be(size_t at) const { return fits(at, 2) ? static_cast<uint16_t>(d[at] << 8 | d[at + 1]) : uint16_t{0}; }
    uint32_t u32(size_t at) const {
        if (!fits(at, 4)) return 0;
        return static_cast<uint32_t>(d[at]) | static_cast<uint32_t>(d[at + 1]) << 8 | static_cast<uint32_t>(d[at + 2]) << 16 | static_cast<uint32_t>(d[at + 3]) << 24;
    }
};

Type make(const char* kind, const char* extension, std::string description, Family family, bool archive = false) {
    Type t;
    t.kind = kind;
    t.extension = extension;
    t.description = std::move(description);
    t.family = family;
    t.archive = archive;
    return t;
}

Type compressed(Codec codec) {
    Type t;
    t.family = Family::Compressed;
    t.codec = codec;
    switch (codec) {
        case Codec::GZIP: t.kind = "gzip", t.extension = "gz", t.description = "a gzip stream"; break;
        case Codec::XZ: t.kind = "xz", t.extension = "xz", t.description = "an xz stream"; break;
        case Codec::BZIP2: t.kind = "bzip2", t.extension = "bz2", t.description = "a bzip2 stream"; break;
        case Codec::ZSTD: t.kind = "zstd", t.extension = "zst", t.description = "a zstd stream"; break;
        case Codec::LZ4: t.kind = "lz4", t.extension = "lz4", t.description = "an lz4 stream"; break;
        case Codec::LZ4_LEGACY: t.kind = "lz4", t.extension = "lz4", t.description = "an lz4 stream (the legacy format)"; break;
        case Codec::LZMA: t.kind = "lzma", t.extension = "lzma", t.description = "an lzma stream"; break;
        case Codec::LZO: t.kind = "lzop", t.extension = "lzo", t.description = "an lzop file"; break;
        case Codec::ZLIB: t.kind = "zlib", t.extension = "zlib", t.description = "a zlib stream"; break;
        case Codec::NONE: break;
    }
    return t;
}

Type archive_type(const archive::Probe& p) {
    const std::string format = " (" + p.format + ")";
    switch (p.kind) {
        case archive::Kind::Tar: return make("tar", "tar", "a tar archive" + format, Family::Archive, true);
        case archive::Kind::Zip: return make("zip", "zip", "a zip archive" + (p.format == "zip" ? std::string() : format), Family::Archive, true);
        case archive::Kind::Ar: return make("ar", "a", "an ar archive" + format, Family::Archive, true);
        case archive::Kind::Cpio: return make("cpio", "cpio", "a cpio archive" + format, Family::Archive, true);
    }
    return Type{};
}

// ---------------------------------------------------------------------------------------------------------------------------- file systems --

std::optional<Type> file_system(const View& v) {
    if (v.has(0, "hsqs") || v.has(0, "sqsh")) return make("squashfs", "squashfs", "a squashfs file system", Family::FileSystem);
    if (v.has(0, "\x45\x3d\xcd\x28") || v.has(0, "\x28\xcd\x3d\x45")) return make("cramfs", "cramfs", "a cramfs file system", Family::FileSystem);
    if (v.has(0, "-rom1fs-")) return make("romfs", "romfs", "a romfs file system", Family::FileSystem);
    if (v.has(0, "\x31\x18\x10\x06")) return make("ubifs", "ubifs", "a UBIFS file system", Family::FileSystem);
    if (v.has(0, "UBI#")) return make("ubi", "ubi", "a UBI image", Family::FileSystem);
    if (v.has(0, "XFSB")) return make("xfs", "xfs", "an XFS file system", Family::FileSystem);
    if (v.has(0, "LUKS\xba\xbe")) return make("luks", "luks", "a LUKS encrypted volume", Family::FileSystem);
    if (v.u16(0) == 0x1985 || v.u16be(0) == 0x1985) {  // JFFS2: the magic and the type of the first node
        const bool be = v.u16be(0) == 0x1985;
        const uint16_t type = be ? v.u16be(2) : v.u16(2);
        if (type == 0xe001 || type == 0xe002 || type == 0x2003 || type == 0x2004 || type == 0x2006) return make("jffs2", "jffs2", "a JFFS2 file system", Family::FileSystem);
    }
    if (v.fits(0x400, 4) && v.u32(0x400) == 0xe0f5e1e2u) return make("erofs", "erofs", "an erofs file system", Family::FileSystem);
    if (v.fits(0x400, 4) && v.u32(0x400) == 0xf2f52010u) return make("f2fs", "f2fs", "an f2fs file system", Family::FileSystem);
    if (v.fits(0x400, 0x60) && v.u16(0x438) == 0xef53) {
        // the superblock of ext2, ext3 and ext4: fields that hold for every one of them
        const uint32_t block_size_log = v.u32(0x418), revision = v.u32(0x44c);
        const uint16_t state = v.u16(0x43a);
        if (block_size_log <= 6 && revision <= 1 && state != 0 && state <= 7 && v.u32(0x404) != 0) {
            const uint32_t compat = v.u32(0x45c), incompat = v.u32(0x460);
            constexpr uint32_t kExt4Features = 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x1000 | 0x2000 | 0x4000 | 0x8000 | 0x10000 | 0x20000;
            if (incompat & kExt4Features) return make("ext4", "ext4", "an ext4 file system", Family::FileSystem);
            if ((compat & 0x4) || (incompat & 0xc)) return make("ext3", "ext3", "an ext3 file system", Family::FileSystem);
            return make("ext2", "ext2", "an ext2 file system", Family::FileSystem);
        }
    }
    if (v.has(0x10040, "_BHRfS_M")) return make("btrfs", "btrfs", "a Btrfs file system", Family::FileSystem);
    if (v.has(0x8001, "CD001")) return make("iso", "iso", "an ISO 9660 image", Family::FileSystem);
    if (v.has(3, "NTFS    ")) return make("ntfs", "ntfs", "an NTFS file system", Family::FileSystem);
    if (v.fits(0, 512) && v.u16(510) == 0xaa55 && ((v.d[0] == 0xeb && v.d[2] == 0x90) || v.d[0] == 0xe9) && (v.has(0x36, "FAT") || v.has(0x52, "FAT32")))
        return make("fat", "fat", "a FAT file system", Family::FileSystem);
    return std::nullopt;
}

// ----------------------------------------------------------------------------------------------------------------------------- executables --

std::optional<Type> executable(const View& v) {
    if (v.has(0, "\x7f" "ELF") && v.fits(0, 20) && (v.d[4] == 1 || v.d[4] == 2) && (v.d[5] == 1 || v.d[5] == 2)) return make("elf", "elf", "an ELF file", Family::Executable);
    if (v.has(0, "dex\n") && v.fits(0, 8) && v.d[4] >= '0' && v.d[4] <= '9' && v.d[5] >= '0' && v.d[5] <= '9' && v.d[6] >= '0' && v.d[6] <= '9' && v.d[7] == 0)
        return make("dex", "dex", "a Dalvik executable (DEX)", Family::Executable);
    if (v.has(0, "vdex") && v.fits(0, 8) && v.d[4] >= '0' && v.d[4] <= '9') return make("vdex", "vdex", "a VDEX file", Family::Executable);
    if (v.has(0, "art\n") && v.fits(0, 8) && v.d[4] >= '0' && v.d[4] <= '9') return make("art", "art", "an ART image", Family::Executable);
    if (v.has(0x38, "ARM\x64") && v.fits(0, 0x40)) return make("kernel", "img", "an arm64 kernel Image", Family::Firmware);
    if (v.fits(0x24, 4) && v.u32(0x24) == 0x016f2818u) return make("kernel", "zimage", "an ARM zImage", Family::Firmware);
    if (v.has(0, "MZ") && v.fits(0, 0x40)) {
        const uint32_t pe = v.u32(0x3c);
        if (pe >= 0x40 && v.has(pe, std::string_view("PE\0\0", 4)) && v.fits(pe, 24 + 70)) {
            const uint16_t characteristics = v.u16(pe + 22), subsystem = v.u16(pe + 24 + 68);
            if (subsystem >= 10 && subsystem <= 13) return make("efi", "efi", "an EFI application", Family::Executable);
            if (characteristics & 0x2000) return make("dll", "dll", "a Windows DLL", Family::Executable);
            return make("pe", "exe", "a Windows executable (PE)", Family::Executable);
        }
    }
    return std::nullopt;
}

// ----------------------------------------------------------------------------------------------------------------------- firmware and more --

std::optional<Type> firmware(const View& v) {
    if (v.has(0, "\xd0\x0d\xfe\xed")) return make("dtb", "dtb", "a device tree", Family::Firmware);
    if (v.has(0, "\xd7\xb7\xab\x1e")) return make("dtbo", "dtbo", "a device tree overlay table", Family::Firmware);
    if (v.has(0, "\x3a\xff\x26\xed")) return make("sparse", "simg", "an Android sparse image", Family::Firmware);
    if (v.has(0, "ANDROID!")) return make("boot", "img", "an Android boot image", Family::Firmware);
    if (v.has(0, "VNDRBOOT")) return make("vendor_boot", "img", "an Android vendor boot image", Family::Firmware);
    if (v.has(0, "AVB0")) return make("vbmeta", "img", "an Android vbmeta image", Family::Firmware);
    if (v.has(0, "\x27\x05\x19\x56")) return make("uimage", "uimage", "a U-Boot legacy image", Family::Firmware);
    return std::nullopt;
}

std::optional<Type> picture_or_document(const View& v) {
    if (v.has(0, "\x89PNG\r\n\x1a\n")) return make("png", "png", "a PNG image", Family::Image);
    if (v.has(0, "\xff\xd8\xff")) return make("jpeg", "jpg", "a JPEG image", Family::Image);
    if (v.has(0, "GIF87a") || v.has(0, "GIF89a")) return make("gif", "gif", "a GIF image", Family::Image);
    if (v.has(0, "RIFF") && v.fits(0, 12)) {
        if (v.has(8, "WEBP")) return make("webp", "webp", "a WebP image", Family::Image);
        if (v.has(8, "WAVE")) return make("wav", "wav", "a WAV sound", Family::Document);
    }
    if (v.has(0, "BM") && v.fits(0, 26)) {  // two bytes: the size of the file, the reserved fields, the size of the header that follows
        const uint32_t file_size = v.u32(2), dib = v.u32(14);
        if (file_size >= 26 && file_size <= v.n && v.u16(6) == 0 && v.u16(8) == 0 && (dib == 12 || dib == 40 || dib == 52 || dib == 56 || dib == 64 || dib == 108 || dib == 124))
            return make("bmp", "bmp", "a BMP image", Family::Image);
    }
    if (v.has(0, "%PDF-")) return make("pdf", "pdf", "a PDF document", Family::Document);
    if (v.has(0, std::string_view("SQLite format 3\0", 16))) return make("sqlite", "sqlite", "a SQLite database", Family::Document);
    return std::nullopt;
}

// The name of the program that a script starts with: "#!/usr/bin/env python3" is python3.
std::string interpreter(const View& v) {
    size_t i = 2;
    const auto word = [&]() {
        while (i < v.n && (v.d[i] == ' ' || v.d[i] == '\t')) ++i;
        std::string w;
        while (i < v.n && v.d[i] != ' ' && v.d[i] != '\t' && v.d[i] != '\n' && v.d[i] != '\r' && w.size() < 256) w += static_cast<char>(v.d[i++]);
        return w;
    };
    std::string path = word();
    if (const size_t slash = path.rfind('/'); slash != std::string::npos) path.erase(0, slash + 1);
    if (path == "env") {
        std::string next = word();
        while (next == "-S" || next == "-i" || next.rfind("-", 0) == 0) next = word();  // the options of env
        path = next;
    }
    return path;
}

Type script(const View& v) {
    const std::string program = interpreter(v);
    const auto is = [&](std::string_view p) { return program.rfind(p, 0) == 0; };
    const char* ext = "txt";
    if (program == "sh" || program == "bash" || program == "ash" || program == "dash" || program == "zsh" || program == "ksh" || program == "mksh") ext = "sh";
    else if (is("python")) ext = "py";
    else if (is("perl")) ext = "pl";
    else if (is("ruby")) ext = "rb";
    return make("script", ext, program.empty() ? std::string("a script") : "a script for " + program, Family::Text);
}

// A DER SEQUENCE that is the whole of the bytes (to the last one): a certificate, a key or a signature.
bool is_der(const View& v) {
    if (v.n < 4 || v.d[0] != 0x30) return false;
    if (v.d[1] < 0x80) return 2 + size_t{v.d[1]} == v.n;
    if (v.d[1] == 0x81) return 3 + size_t{v.d[2]} == v.n;
    if (v.d[1] == 0x82) return 4 + (size_t{v.d[2]} << 8 | v.d[3]) == v.n;
    if (v.d[1] == 0x83) return v.n >= 5 && 5 + (size_t{v.d[2]} << 16 | size_t{v.d[3]} << 8 | v.d[4]) == v.n;
    return false;
}

}  // namespace

bool is_text(const uint8_t* data, size_t size) {
    constexpr size_t kLook = size_t{16} << 20;  // a text that is longer is judged by its first bytes
    size_t n = std::min(size, kLook);
    while (n > 0 && data[n - 1] == 0) --n;  // the NUL of a C string, or the padding
    if (n < 8) return false;
    for (size_t i = 0; i < n; ++i) {
        const uint8_t c = data[i];
        if (c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f') return false;
        if (c == 0x7f) return false;
    }
    if (n < size && n == kLook) {
        // cut in the middle of a character: what is looked at stops at the last whole one
        size_t cut = n;
        while (cut > 0 && cut > n - 4 && (data[cut - 1] & 0xc0) == 0x80) --cut;
        if (cut > 0 && data[cut - 1] >= 0xc0) --cut;
        n = cut;
    }
    return utf8::valid(data, n);
}

Type identify(const uint8_t* data, size_t size) {
    try {
        const View v{data, size};
        if (size == 0) return make("empty", "bin", "an empty file", Family::Data);

        // a stream of a codec: the first bytes are all that is asked of it, the callers decompress it and see
        {
            const Bytes head(data, data + std::min<size_t>(size, 32));
            if (const Codec codec = detect_codec(head); codec != Codec::NONE) return compressed(codec);
        }

        // the archives: proved by what they are made of
        if (const auto p = archive::probe(data, size)) return archive_type(*p);
        if (v.has(0, "PK\x03\x04") || v.has(0, "PK\x05\x06")) return make("zip", "zip", "a zip archive that cannot be read as a folder", Family::Archive);
        if (v.has(0, "!<arch>\n")) return make("ar", "a", "an ar archive that cannot be read as a folder", Family::Archive);
        if (v.has(0, "07070") || cpio::looks_like_other_cpio(data, size)) return make("cpio", "cpio", "a cpio archive that cannot be read as a folder", Family::Archive);
        if (v.has(0, "7z\xbc\xaf\x27\x1c")) return make("7z", "7z", "a 7z archive", Family::Archive);
        if (v.has(0, "Rar!\x1a\x07")) return make("rar", "rar", "a RAR archive", Family::Archive);
        if (v.has(0, std::string_view("MSCF\0\0\0\0", 8))) return make("cab", "cab", "a cabinet (CAB) archive", Family::Archive);

        if (auto t = firmware(v)) return *t;
        if (auto t = executable(v)) return *t;
        if (auto t = file_system(v)) return *t;
        if (auto t = picture_or_document(v)) return *t;

        if (is_text(data, size)) {
            if (v.has(0, "-----BEGIN ")) return make("pem", "pem", "a PEM block (a certificate or a key)", Family::Key);
            if (v.has(0, "<?xml")) return make("xml", "xml", "an XML document", Family::Text);
            if (v.has(0, "#!")) return script(v);
            return make("text", "txt", "text", Family::Text);
        }
        if (is_der(v)) return make("der", "der", "DER data (a certificate, a key or a signature)", Family::Key);
    } catch (const std::exception&) {
    }
    return Type{};
}

}  // namespace abr::filetype
