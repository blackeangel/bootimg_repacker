// SPDX-License-Identifier: GPL-3.0-or-later
//
// Writers of the archives that the tests read: tar (V7, ustar, GNU with long names, pax records), zip (stored, deflate, bzip2, zstd, LZMA, zip64,
// a comment, Windows names), ar (GNU, BSD) and cpio (odc). They build an archive from nothing -- the oracles of the archive reader are the formats'
// own rules, not a tool that is installed -- and can build one that is damaged in the way a test asks for (a wrong checksum, a wrong CRC, a size that
// is not the size of the data, a local header that is not where the directory says).
//
// Used by archive_test.cpp (the readers) and kernelinfo_test.cpp (archives that lie in a kernel).
#pragma once

#include <zlib.h>

#include <algorithm>
#include <cstdint>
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

namespace abr::testing {

inline Bytes bytes(std::string_view s) { return Bytes(s.begin(), s.end()); }
inline std::string str(const Bytes& b) { return std::string(b.begin(), b.end()); }

inline void append(Bytes& to, const Bytes& more) { to.insert(to.end(), more.begin(), more.end()); }
inline void append(Bytes& to, std::string_view more) { to.insert(to.end(), more.begin(), more.end()); }
inline void append_le16(Bytes& b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}
inline void append_le32(Bytes& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
inline void append_le64(Bytes& b, uint64_t v) {
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
inline void put_le16(Bytes& b, size_t at, uint32_t v) {
    b[at] = static_cast<uint8_t>(v);
    b[at + 1] = static_cast<uint8_t>(v >> 8);
}
inline void put_le32(Bytes& b, size_t at, uint32_t v) {
    for (int i = 0; i < 4; ++i) b[at + static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
}
inline void put_str(Bytes& b, size_t at, std::string_view s) { std::memcpy(b.data() + at, s.data(), s.size()); }

// Bytes that no codec makes much smaller.
inline Bytes pattern(size_t n, uint32_t seed) {
    std::mt19937 g(seed);
    Bytes b(n);
    for (uint8_t& x : b) x = static_cast<uint8_t>(g());
    return b;
}

// ------------------------------------------------------------------------------------------------------------------------------- writers --

inline void put_octal(Bytes& b, size_t at, size_t width, uint64_t v) {
    std::string digits;
    do {
        digits.insert(digits.begin(), static_cast<char>('0' + (v & 7)));
        v >>= 3;
    } while (v);
    const size_t w = width - 1;
    if (digits.size() > w) digits.erase(0, digits.size() - w);
    digits.insert(0, w - digits.size(), '0');
    std::memcpy(b.data() + at, digits.data(), w);
    b[at + w] = 0;
}

enum class TarStyle { V7, Ustar, Gnu };

struct TarMember {
    std::string name;
    char type = '0';
    uint32_t mode = 0644, uid = 1000, gid = 100;
    uint64_t mtime = 1700000000;
    std::string link;
    Bytes data;
    uint32_t major = 0, minor = 0;
    std::string prefix;                  // the prefix field of a ustar header
    std::optional<uint64_t> size_field;  // what the header says, when that is not the size of the data
};

inline void tar_fix_checksum(Bytes& h) {
    std::memset(h.data() + 148, ' ', 8);
    uint32_t sum = 0;
    for (const uint8_t c : h) sum += c;
    char buf[16];
    std::snprintf(buf, sizeof buf, "%06o", sum);
    std::memcpy(h.data() + 148, buf, 6);
    h[154] = 0;
    h[155] = ' ';
}

inline Bytes tar_header(const TarMember& m, TarStyle style) {
    Bytes h(512, 0);
    std::memcpy(h.data(), m.name.data(), std::min<size_t>(m.name.size(), 100));
    put_octal(h, 100, 8, m.mode);
    put_octal(h, 108, 8, m.uid);
    put_octal(h, 116, 8, m.gid);
    put_octal(h, 124, 12, m.size_field.value_or(m.data.size()));
    put_octal(h, 136, 12, m.mtime);
    h[156] = static_cast<uint8_t>(m.type);
    std::memcpy(h.data() + 157, m.link.data(), std::min<size_t>(m.link.size(), 100));
    if (style == TarStyle::Ustar) put_str(h, 257, std::string_view("ustar\0" "00", 8));
    if (style == TarStyle::Gnu) put_str(h, 257, std::string_view("ustar  \0", 8));
    if (style != TarStyle::V7) {
        put_str(h, 265, "user");
        put_str(h, 297, "group");
        put_octal(h, 329, 8, m.major);
        put_octal(h, 337, 8, m.minor);
        std::memcpy(h.data() + 345, m.prefix.data(), std::min<size_t>(m.prefix.size(), 155));
    }
    tar_fix_checksum(h);
    return h;
}

inline Bytes tar_member(const TarMember& m, TarStyle style) {
    Bytes out = tar_header(m, style);
    append(out, m.data);
    out.resize(align_up(out.size(), 512), 0);
    return out;
}

// The members, the two empty blocks that end an archive, and zeros up to a multiple of `record`.
inline Bytes tar_build(const std::vector<TarMember>& ms, TarStyle style = TarStyle::Ustar, bool end_marker = true, size_t record = 10240) {
    Bytes out;
    for (const TarMember& m : ms) append(out, tar_member(m, style));
    if (end_marker) {
        out.resize(out.size() + 1024, 0);
        if (record) out.resize(align_up(out.size(), record), 0);
    }
    return out;
}

inline TarMember member(const std::string& name, char type = '0', std::string_view data = "", uint32_t mode = 0644) {
    TarMember m;
    m.name = name;
    m.type = type;
    m.data = bytes(data);
    m.mode = mode;
    return m;
}
inline TarMember dir_member(const std::string& name) { return member(name, '5', "", 0755); }
inline TarMember symlink_member(const std::string& name, const std::string& target) {
    TarMember m = member(name, '2', "", 0777);
    m.link = target;
    return m;
}
inline TarMember hardlink_member(const std::string& name, const std::string& target) {
    TarMember m = member(name, '1');
    m.link = target;
    return m;
}

// "27 path=a/b\n": the length counts the whole record.
inline std::string pax_record(const std::string& key, const std::string& value) {
    const std::string body = " " + key + "=" + value + "\n";
    size_t len = body.size() + 1;
    for (int i = 0; i < 6; ++i) len = body.size() + std::to_string(len).size();
    return std::to_string(len) + body;
}

// ---- zip

inline Bytes raw_deflate(const Bytes& d) {
    z_stream s;
    std::memset(&s, 0, sizeof s);
    deflateInit2(&s, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
    Bytes out(deflateBound(&s, static_cast<uLong>(d.size())) + 16);
    s.next_in = const_cast<Bytef*>(d.data());
    s.avail_in = static_cast<uInt>(d.size());
    s.next_out = out.data();
    s.avail_out = static_cast<uInt>(out.size());
    deflate(&s, Z_FINISH);
    out.resize(s.total_out);
    deflateEnd(&s);
    return out;
}

struct ZipMember {
    std::string name;
    Bytes data;
    uint16_t method = 8;
    uint16_t flags = 0;
    uint8_t host = 3;                       // made by: 3 Unix, 0 MS-DOS
    uint32_t external = 0100644u << 16;
    bool bad_crc = false;
    std::optional<uint32_t> size_claim;     // the size that the headers say, when it is not the size of the data
    std::optional<uint64_t> big_size_claim;
    std::optional<Bytes> payload;           // the bytes of the stream, when they are not made from the data
    std::optional<uint32_t> unix_time;      // an extended-timestamp field
    uint16_t dos_date = static_cast<uint16_t>((2024 - 1980) << 9 | 5 << 5 | 17);
    uint16_t dos_time = static_cast<uint16_t>(12 << 11 | 30 << 5 | 7);
    std::optional<uint32_t> wrong_offset;   // the offset of the local header that the central directory says
};

inline Bytes zip_payload(const ZipMember& m) {
    if (m.payload) return *m.payload;
    switch (m.method) {
        case 0: return m.data;
        case 8: return raw_deflate(m.data);
        case 12: return compress(Codec::BZIP2, m.data);
        case 93: return compress(Codec::ZSTD, m.data);
        case 14: {  // a version, the size of the properties, the properties, and the stream that the encoder wrote (with the end marker)
            const Bytes alone = compress(Codec::LZMA, m.data);
            Bytes out = {9, 20, 5, 0};
            out.insert(out.end(), alone.begin(), alone.begin() + 5);
            out.insert(out.end(), alone.begin() + 13, alone.end());
            return out;
        }
        default: return m.data;
    }
}

struct ZipOptions {
    bool zip64 = false;
    std::string comment;
    Bytes trailing;
};

inline Bytes zip_build(const std::vector<ZipMember>& ms, const ZipOptions& opt = {}) {
    Bytes out;
    std::vector<size_t> offsets;
    std::vector<Bytes> payloads;
    for (const ZipMember& m : ms) {
        offsets.push_back(out.size());
        payloads.push_back(zip_payload(m));
        const Bytes& pl = payloads.back();
        uint32_t crc = static_cast<uint32_t>(crc32(0, m.data.data(), static_cast<uInt>(m.data.size())));
        if (m.bad_crc) crc ^= 1;
        const uint32_t usize = m.size_claim.value_or(static_cast<uint32_t>(m.data.size()));
        Bytes extra;
        if (m.unix_time) {
            append_le16(extra, 0x5455);
            append_le16(extra, 5);
            extra.push_back(1);
            append_le32(extra, *m.unix_time);
        }
        append_le32(out, 0x04034b50);
        append_le16(out, 20);
        append_le16(out, m.flags);
        append_le16(out, m.method);
        append_le16(out, m.dos_time);
        append_le16(out, m.dos_date);
        append_le32(out, crc);
        append_le32(out, static_cast<uint32_t>(pl.size()));
        append_le32(out, usize);
        append_le16(out, static_cast<uint32_t>(m.name.size()));
        append_le16(out, static_cast<uint32_t>(extra.size()));
        append(out, m.name);
        append(out, extra);
        append(out, pl);
    }
    const size_t cd_at = out.size();
    for (size_t i = 0; i < ms.size(); ++i) {
        const ZipMember& m = ms[i];
        const Bytes& pl = payloads[i];
        uint32_t crc = static_cast<uint32_t>(crc32(0, m.data.data(), static_cast<uInt>(m.data.size())));
        if (m.bad_crc) crc ^= 1;
        const uint64_t usize = m.big_size_claim ? *m.big_size_claim : m.size_claim.value_or(static_cast<uint32_t>(m.data.size()));
        const uint64_t offset = m.wrong_offset ? *m.wrong_offset : offsets[i];
        Bytes extra;
        if (opt.zip64) {
            append_le16(extra, 0x0001);
            append_le16(extra, 24);
            append_le64(extra, usize);
            append_le64(extra, pl.size());
            append_le64(extra, offset);
        }
        if (m.unix_time) {
            append_le16(extra, 0x5455);
            append_le16(extra, 5);
            extra.push_back(1);
            append_le32(extra, *m.unix_time);
        }
        append_le32(out, 0x02014b50);
        append_le16(out, static_cast<uint32_t>(m.host << 8 | 20));
        append_le16(out, 20);
        append_le16(out, m.flags);
        append_le16(out, m.method);
        append_le16(out, m.dos_time);
        append_le16(out, m.dos_date);
        append_le32(out, crc);
        append_le32(out, opt.zip64 ? 0xffffffffu : static_cast<uint32_t>(pl.size()));
        append_le32(out, opt.zip64 ? 0xffffffffu : static_cast<uint32_t>(usize));
        append_le16(out, static_cast<uint32_t>(m.name.size()));
        append_le16(out, static_cast<uint32_t>(extra.size()));
        append_le16(out, 0);  // the comment
        append_le16(out, 0);  // the disk
        append_le16(out, 0);  // internal attributes
        append_le32(out, m.external);
        append_le32(out, opt.zip64 ? 0xffffffffu : static_cast<uint32_t>(offset));
        append(out, m.name);
        append(out, extra);
    }
    const size_t cd_size = out.size() - cd_at;
    if (opt.zip64) {
        const size_t rec_at = out.size();
        append_le32(out, 0x06064b50);
        append_le64(out, 44);
        append_le16(out, 45);
        append_le16(out, 45);
        append_le32(out, 0);
        append_le32(out, 0);
        append_le64(out, ms.size());
        append_le64(out, ms.size());
        append_le64(out, cd_size);
        append_le64(out, cd_at);
        append_le32(out, 0x07064b50);
        append_le32(out, 0);
        append_le64(out, rec_at);
        append_le32(out, 1);
    }
    append_le32(out, 0x06054b50);
    append_le16(out, 0);
    append_le16(out, 0);
    append_le16(out, opt.zip64 ? 0xffff : static_cast<uint32_t>(ms.size()));
    append_le16(out, opt.zip64 ? 0xffff : static_cast<uint32_t>(ms.size()));
    append_le32(out, opt.zip64 ? 0xffffffffu : static_cast<uint32_t>(cd_size));
    append_le32(out, opt.zip64 ? 0xffffffffu : static_cast<uint32_t>(cd_at));
    append_le16(out, static_cast<uint32_t>(opt.comment.size()));
    append(out, opt.comment);
    append(out, opt.trailing);
    return out;
}

inline ZipMember zmember(const std::string& name, std::string_view data, uint16_t method = 8) {
    ZipMember m;
    m.name = name;
    m.data = bytes(data);
    m.method = method;
    return m;
}
inline ZipMember zdir(const std::string& name) {
    ZipMember m;
    m.name = name;
    m.method = 0;
    m.external = 040755u << 16 | 0x10;
    return m;
}
inline ZipMember zlink(const std::string& name, const std::string& target) {
    ZipMember m = zmember(name, target, 0);
    m.external = 0120777u << 16;
    return m;
}

// ---- ar

inline Bytes ar_header(const std::string& name16, uint64_t size, uint32_t mode = 0100644) {
    char b[80];
    std::snprintf(b, sizeof b, "%-16s%-12llu%-6u%-6u%-8o%-10llu`\n", name16.c_str(), 1700000000ull, 1000u, 100u, mode, static_cast<unsigned long long>(size));
    return Bytes(b, b + 60);
}

struct ArMember {
    std::string name;
    Bytes data;
};

inline void ar_add(Bytes& out, const Bytes& header, const Bytes& data) {
    append(out, header);
    append(out, data);
    if (data.size() & 1) out.push_back('\n');
}

inline Bytes ar_gnu(const std::vector<ArMember>& ms, bool symbol_table = true) {
    Bytes out = bytes("!<arch>\n");
    if (symbol_table) ar_add(out, ar_header("/", 8, 0), Bytes(8, 0));
    std::string table;
    std::vector<std::string> fields;
    for (const ArMember& m : ms) {
        if (m.name.size() <= 15) {
            fields.push_back(m.name + "/");
        } else {
            fields.push_back("/" + std::to_string(table.size()));
            table += m.name + "/\n";
        }
    }
    if (!table.empty()) ar_add(out, ar_header("//", table.size(), 0), bytes(table));
    for (size_t i = 0; i < ms.size(); ++i) ar_add(out, ar_header(fields[i], ms[i].data.size()), ms[i].data);
    return out;
}

inline Bytes ar_bsd(const std::vector<ArMember>& ms) {
    Bytes out = bytes("!<arch>\n");
    ar_add(out, ar_header("__.SYMDEF", 8, 0), Bytes(8, 0));
    for (const ArMember& m : ms) {
        if (m.name.size() <= 16 && m.name.find(' ') == std::string::npos) {
            ar_add(out, ar_header(m.name, m.data.size()), m.data);
        } else {
            Bytes data = bytes(m.name);
            append(data, m.data);
            ar_add(out, ar_header("#1/" + std::to_string(m.name.size()), data.size()), data);
        }
    }
    return out;
}

// ---- cpio, the old portable kind

inline Bytes odc_build(const std::vector<cpio::Entry>& es) {
    const auto field = [](uint64_t v, int width) {
        char b[24];
        std::snprintf(b, sizeof b, "%0*llo", width, static_cast<unsigned long long>(v));
        return std::string(b);
    };
    Bytes out;
    const auto one = [&](const cpio::Entry& e) {
        append(out, "070707");
        append(out, field(e.devmajor << 8 | e.devminor, 6));
        append(out, field(e.ino, 6));
        append(out, field(e.mode, 6));
        append(out, field(e.uid, 6));
        append(out, field(e.gid, 6));
        append(out, field(e.nlink, 6));
        append(out, field(e.rdevmajor << 8 | e.rdevminor, 6));
        append(out, field(e.mtime, 11));
        append(out, field(e.name.size() + 1, 6));
        append(out, field(e.data.size(), 11));
        append(out, e.name);
        out.push_back(0);
        append(out, e.data);
    };
    for (const cpio::Entry& e : es) one(e);
    cpio::Entry trailer;
    trailer.name = cpio::kTrailerName;
    trailer.nlink = 1;
    one(trailer);
    return out;
}

inline cpio::Entry centry(const std::string& name, uint32_t mode, std::string_view data = "") {
    cpio::Entry e;
    e.name = name;
    e.mode = mode;
    e.data = bytes(data);
    e.nlink = 1;
    e.mtime = 1700000000;
    return e;
}

}  // namespace abr::testing
