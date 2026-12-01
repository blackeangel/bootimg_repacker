// SPDX-License-Identifier: GPL-3.0-or-later
//
// abr::archive -- tar, zip, ar and cpio read into a cpio::Archive. See archive.hpp.
#include "abr/archive.hpp"

#include <zlib.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <exception>
#include <functional>
#include <map>
#include <string_view>
#include <unordered_map>

#include "abr/compression.hpp"
#include "abr/utf8.hpp"

namespace abr::archive {

const char* kind_name(Kind kind) {
    switch (kind) {
        case Kind::Tar: return "tar";
        case Kind::Zip: return "zip";
        case Kind::Ar: return "ar";
        case Kind::Cpio: return "cpio";
    }
    return "archive";
}

namespace {

constexpr uint32_t kDefaultFileMode = 0644;
constexpr uint32_t kDefaultDirectoryMode = 0755;
constexpr size_t kTarBlock = 512;
constexpr size_t kTarRecord = 10240;  // GNU tar fills an archive up to a multiple of this with zeros

// ---------------------------------------------------------------------------------------------------------------------------------- bytes --

uint16_t le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | p[1] << 8); }
uint32_t le32(const uint8_t* p) { return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 | static_cast<uint32_t>(p[2]) << 16 | static_cast<uint32_t>(p[3]) << 24; }
uint64_t le64(const uint8_t* p) { return uint64_t{le32(p)} | uint64_t{le32(p + 4)} << 32; }

bool all_zero(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i)
        if (p[i] != 0) return false;
    return true;
}

// The text of a field that ends at its first NUL (or at its end).
std::string field_text(const uint8_t* p, size_t n) {
    size_t len = 0;
    while (len < n && p[len] != 0) ++len;
    return std::string(reinterpret_cast<const char*>(p), len);
}

std::string bytes_text(uint64_t n) {
    char b[48];
    if (n < 1024) std::snprintf(b, sizeof b, "%llu bytes", static_cast<unsigned long long>(n));
    else if (n < (1u << 20)) std::snprintf(b, sizeof b, "%.1f KiB", static_cast<double>(n) / 1024.0);
    else if (n < (1u << 30)) std::snprintf(b, sizeof b, "%.1f MiB", static_cast<double>(n) / (1024.0 * 1024.0));
    else std::snprintf(b, sizeof b, "%.1f GiB", static_cast<double>(n) / (1024.0 * 1024.0 * 1024.0));
    return b;
}

std::string plural(size_t n, const char* one, const char* many) { return std::to_string(n) + " " + (n == 1 ? one : many); }

// Days from 1970-01-01 to a date of the proleptic Gregorian calendar (Howard Hinnant's algorithm).
int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

// A zip's date and time (MS-DOS, local time that is not told: taken as UTC) as seconds since 1970.
int64_t dos_time(uint16_t date, uint16_t time) {
    const unsigned day = date & 31u, month = (date >> 5) & 15u;
    if (day == 0 || month == 0 || month > 12) return 0;
    const int64_t days = days_from_civil(1980 + (date >> 9), month, day);
    return days * 86400 + int64_t{(time >> 11) & 31u} * 3600 + int64_t{(time >> 5) & 63u} * 60 + int64_t{time & 31u} * 2;
}

// ---------------------------------------------------------------------------------------------------------------------------- the members --

// One entry of an archive as its reader sees it. The data of a file is read when it is asked for (a zip's is inflated then).
struct Member {
    std::string name;       // as the archive has it (bytes)
    char type = 'f';        // f file, d directory, l symbolic link, h hard link, c / b device, p fifo, ? one that is not taken (`why`)
    uint32_t mode = kDefaultFileMode;
    uint32_t uid = 0, gid = 0;
    int64_t mtime = 0;
    std::string target;     // l and h
    uint32_t rmajor = 0, rminor = 0;
    uint64_t size = 0;      // of the data of a file (what the archive says)
    std::function<bool(Bytes&, std::string&)> read;  // f: the data; false, with the reason, when it cannot be had
    std::string why;        // ?: what keeps it out
    bool backslashes = false;  // a zip of DOS or Windows: '\' is the separator
};

struct Listing {
    Kind kind = Kind::Tar;
    std::string format;
    size_t length = 0;
    bool cut = false;
    std::vector<Member> members;
    std::vector<std::string> notes;
    size_t entries = 0;     // all that the archive lists, the ones that are not members (a symbol table) not counted
};

// ----------------------------------------------------------------------------------------------------------------------------------- tar --

// A number of a tar header: octal digits between blanks and NULs, or (GNU) base 256 with the high bit of the first byte set.
bool tar_number(const uint8_t* f, size_t n, uint64_t& out) {
    if (n == 0) return false;
    if (f[0] & 0x80) {
        if (f[0] == 0xff) return false;  // negative
        uint64_t v = f[0] & 0x7fu;
        for (size_t i = 1; i < n; ++i) {
            if (v >> 56) return false;
            v = v << 8 | f[i];
        }
        out = v;
        return true;
    }
    size_t i = 0;
    while (i < n && f[i] == ' ') ++i;
    uint64_t v = 0;
    for (; i < n && f[i] >= '0' && f[i] <= '7'; ++i) {
        if (v >> 61) return false;
        v = v * 8 + (f[i] - '0');
    }
    for (; i < n; ++i)
        if (f[i] != 0 && f[i] != ' ') return false;
    out = v;
    return true;
}

bool tar_checksum_ok(const uint8_t* b) {
    uint64_t stored;
    if (!tar_number(b + 148, 8, stored)) return false;
    uint64_t unsigned_sum = 0;
    int64_t signed_sum = 0;
    for (size_t i = 0; i < kTarBlock; ++i) {
        const uint8_t c = (i >= 148 && i < 156) ? uint8_t{' '} : b[i];
        unsigned_sum += c;
        signed_sum += static_cast<int8_t>(c);
    }
    return stored == unsigned_sum || static_cast<int64_t>(stored) == signed_sum;
}

bool tar_type_known(uint8_t t) { return t == 0 || (t >= '0' && t <= '7') || t == 'g' || t == 'x' || t == 'L' || t == 'K' || t == 'S' || t == 'D' || t == 'M' || t == 'N' || t == 'V'; }

// What the first block has to be for the bytes to be taken for a tar: the checksum, and for a header without the magic what a tar writes.
bool tar_first_block_ok(const uint8_t* b) {
    if (all_zero(b, kTarBlock) || !tar_checksum_ok(b)) return false;
    uint64_t size = 0;
    if (!tar_number(b + 124, 12, size)) return false;
    if (!tar_type_known(b[156])) return false;
    if (std::memcmp(b + 257, "ustar", 5) == 0) return true;
    // the old format has no magic: it is a name of printable characters, and a mode and a time that are numbers
    uint64_t mode = 0, mtime = 0;
    if (!tar_number(b + 100, 8, mode) || !tar_number(b + 136, 12, mtime)) return false;
    if (b[0] == 0) return false;
    for (size_t i = 0; i < 100 && b[i] != 0; ++i)
        if (b[i] < 0x20 || b[i] == 0x7f) return false;
    return true;
}

// The records of an extended header ("27 path=a/b/c\n"): the length counts the whole record.
void parse_pax(const uint8_t* p, size_t n, std::map<std::string, std::string>& into) {
    size_t i = 0;
    while (i < n) {
        size_t len = 0, j = i;
        bool any = false;
        while (j < n && p[j] >= '0' && p[j] <= '9' && len < 100000000) {
            len = len * 10 + (p[j] - '0');
            ++j;
            any = true;
        }
        if (!any || j >= n || p[j] != ' ' || len < (j - i) + 3 || len > n - i) return;
        const size_t rec_end = i + len;
        if (p[rec_end - 1] != '\n') return;
        const std::string_view rec(reinterpret_cast<const char*>(p + j + 1), rec_end - 1 - (j + 1));
        if (const size_t eq = rec.find('='); eq != std::string_view::npos) into[std::string(rec.substr(0, eq))] = std::string(rec.substr(eq + 1));
        i = rec_end;
    }
}

bool pax_number(const std::map<std::string, std::string>& m, const char* key, uint64_t& out) {
    const auto it = m.find(key);
    if (it == m.end() || it->second.empty()) return false;
    uint64_t v = 0;
    for (const char c : it->second) {
        if (c == '.') break;  // the fraction of a time
        if (c < '0' || c > '9' || v > (UINT64_MAX - 9) / 10) return false;
        v = v * 10 + static_cast<uint64_t>(c - '0');
    }
    out = v;
    return true;
}

std::optional<Listing> read_tar(const uint8_t* d, size_t n) {
    if (n < kTarBlock || !tar_first_block_ok(d)) return std::nullopt;
    Listing L;
    L.kind = Kind::Tar;
    const bool posix = std::memcmp(d + 257, "ustar\0", 6) == 0;
    const bool gnu = std::memcmp(d + 257, "ustar ", 6) == 0;
    L.format = posix ? "POSIX ustar" : gnu ? "GNU tar" : std::memcmp(d + 257, "ustar", 5) == 0 ? "ustar" : "old format";

    std::map<std::string, std::string> global, local;
    std::string long_name, long_link;
    bool has_long_name = false, has_long_link = false;
    size_t pos = 0;
    for (;;) {
        if (L.members.size() >= kMaxMembers) {
            L.notes.push_back("it has more than " + std::to_string(kMaxMembers) + " members: the rest is not read");
            L.cut = true;
            L.length = pos;
            break;
        }
        if (n - pos < kTarBlock) {
            L.cut = true;  // no end marker, or half a block
            L.length = n;
            break;
        }
        const uint8_t* b = d + pos;
        if (all_zero(b, kTarBlock)) {
            pos += kTarBlock;
            if (n - pos >= kTarBlock && all_zero(d + pos, kTarBlock)) pos += kTarBlock;
            while (pos % kTarRecord != 0 && n - pos >= kTarBlock && all_zero(d + pos, kTarBlock)) pos += kTarBlock;
            L.length = pos;
            break;
        }
        if (!tar_checksum_ok(b)) {
            L.cut = true;
            L.length = pos;
            L.notes.push_back("the block at byte " + std::to_string(pos) + " is not a header (its checksum is wrong): the archive is read up to there");
            break;
        }
        const uint8_t type = b[156];
        uint64_t size = 0;
        if (!tar_number(b + 124, 12, size)) {
            L.cut = true;
            L.length = pos;
            L.notes.push_back("the size in the header at byte " + std::to_string(pos) + " is not a number: the archive is read up to there");
            break;
        }
        if (uint64_t v; pax_number(local, "size", v) || pax_number(global, "size", v)) size = v;
        const bool no_data = type >= '1' && type <= '6';  // a link, a device, a directory, a fifo: whatever its size says, no data follows
        const uint64_t data_len = no_data ? 0 : size;
        if (data_len > n - pos - kTarBlock) {
            L.cut = true;
            L.length = n;
            L.notes.push_back("the data of the member at byte " + std::to_string(pos) + " runs past the end of the archive: it is not read");
            break;
        }
        const uint8_t* data = b + kTarBlock;
        const size_t padded = static_cast<size_t>((data_len + kTarBlock - 1) / kTarBlock * kTarBlock);
        const size_t next = std::min(n, pos + kTarBlock + padded);

        if (type == 'x' || type == 'g') {
            parse_pax(data, static_cast<size_t>(data_len), type == 'x' ? local : global);
            if (posix) L.format = "pax";
        } else if (type == 'L') {
            long_name = field_text(data, static_cast<size_t>(data_len));
            has_long_name = true;
        } else if (type == 'K') {
            long_link = field_text(data, static_cast<size_t>(data_len));
            has_long_link = true;
        } else if (type == 'V') {
            // the label of a volume: not a member
        } else {
            Member m;
            if (const auto it = local.find("path"); it != local.end()) m.name = it->second;
            else if (has_long_name) m.name = long_name;
            else {
                m.name = field_text(b, 100);
                if (posix) {
                    const std::string prefix = field_text(b + 345, 155);
                    if (!prefix.empty()) m.name = prefix + "/" + m.name;
                }
            }
            if (const auto it = local.find("linkpath"); it != local.end()) m.target = it->second;
            else if (has_long_link) m.target = long_link;
            else m.target = field_text(b + 157, 100);

            uint64_t v = 0;
            m.mode = tar_number(b + 100, 8, v) ? static_cast<uint32_t>(v & 07777u) : kDefaultFileMode;
            m.uid = tar_number(b + 108, 8, v) ? static_cast<uint32_t>(std::min<uint64_t>(v, 0xffffffffu)) : 0;
            m.gid = tar_number(b + 116, 8, v) ? static_cast<uint32_t>(std::min<uint64_t>(v, 0xffffffffu)) : 0;
            m.mtime = tar_number(b + 136, 12, v) ? static_cast<int64_t>(std::min<uint64_t>(v, 0x7fffffffffu)) : 0;
            if (pax_number(local, "uid", v)) m.uid = static_cast<uint32_t>(std::min<uint64_t>(v, 0xffffffffu));
            if (pax_number(local, "gid", v)) m.gid = static_cast<uint32_t>(std::min<uint64_t>(v, 0xffffffffu));
            if (pax_number(local, "mtime", v)) m.mtime = static_cast<int64_t>(std::min<uint64_t>(v, 0x7fffffffffu));
            m.size = data_len;

            switch (type) {
                case 0:
                case '0':
                case '7':
                    if (!m.name.empty() && m.name.back() == '/') {  // (what old tars wrote for a directory)
                        m.type = 'd';
                        break;
                    }
                    m.type = 'f';
                    m.read = [data, data_len](Bytes& out, std::string&) {
                        out.assign(data, data + data_len);
                        return true;
                    };
                    break;
                case '1': m.type = 'h'; break;
                case '2': m.type = 'l'; break;
                case '3':
                case '4':
                    m.type = type == '3' ? 'c' : 'b';
                    if (tar_number(b + 329, 8, v)) m.rmajor = static_cast<uint32_t>(std::min<uint64_t>(v, 0xffffffffu));
                    if (tar_number(b + 337, 8, v)) m.rminor = static_cast<uint32_t>(std::min<uint64_t>(v, 0xffffffffu));
                    break;
                case '5': m.type = 'd'; break;
                case '6': m.type = 'p'; break;
                case 'S': m.type = '?'; m.why = "it is a sparse file (GNU), which is not read"; break;
                case 'D': m.type = '?'; m.why = "it is a directory dump (GNU), which is not read"; break;
                case 'M': m.type = '?'; m.why = "it goes on from another volume, which is not read"; break;
                case 'N': m.type = '?'; m.why = "it is a name in the old GNU way, which is not read"; break;
                default: m.type = '?'; m.why = std::string("its type '") + static_cast<char>(type) + "' is not one that is read"; break;
            }
            L.members.push_back(std::move(m));
            ++L.entries;
            local.clear();
            long_name.clear();
            long_link.clear();
            has_long_name = has_long_link = false;
        }
        pos = next;
    }
    return L;
}

// ------------------------------------------------------------------------------------------------------------------------------------ ar --

bool ar_decimal(const uint8_t* f, size_t n, uint64_t& out) {
    size_t i = 0;
    uint64_t v = 0;
    bool any = false;
    for (; i < n && f[i] >= '0' && f[i] <= '9'; ++i) {
        if (v > (UINT64_MAX - 9) / 10) return false;
        v = v * 10 + static_cast<uint64_t>(f[i] - '0');
        any = true;
    }
    for (; i < n; ++i)
        if (f[i] != ' ') return false;
    if (!any) return false;
    out = v;
    return true;
}

std::string trimmed_right(const uint8_t* p, size_t n, uint8_t pad = ' ') {
    while (n > 0 && p[n - 1] == pad) --n;
    return std::string(reinterpret_cast<const char*>(p), n);
}

std::optional<Listing> read_ar(const uint8_t* d, size_t n) {
    constexpr size_t kHeader = 60;
    if (n < 8 + kHeader || std::memcmp(d, "!<arch>\n", 8) != 0) return std::nullopt;
    Listing L;
    L.kind = Kind::Ar;
    bool gnu = false, bsd = false;
    std::string long_names;
    size_t pos = 8;
    size_t headers = 0;
    while (n - pos >= kHeader) {
        const uint8_t* h = d + pos;
        uint64_t size = 0;
        if (h[58] != '`' || h[59] != '\n' || !ar_decimal(h + 48, 10, size)) {
            if (headers == 0) return std::nullopt;
            L.cut = true;
            L.length = pos;
            L.notes.push_back("the block at byte " + std::to_string(pos) + " is not a header of a member: the archive is read up to there");
            break;
        }
        ++headers;
        const size_t data_at = pos + kHeader;
        if (size > n - data_at) {
            L.cut = true;
            L.length = n;
            L.notes.push_back("the data of the member at byte " + std::to_string(pos) + " runs past the end of the archive: it is not read");
            break;
        }
        const uint8_t* data = d + data_at;
        size_t data_len = static_cast<size_t>(size);
        const std::string raw = trimmed_right(h, 16);
        pos = std::min(n, data_at + data_len + (data_len & 1));
        L.length = pos;

        if (raw == "/" || raw == "/SYM64/") {  // the symbol table (GNU)
            gnu = true;
            continue;
        }
        if (raw == "//") {  // the long names (GNU)
            gnu = true;
            long_names.assign(reinterpret_cast<const char*>(data), data_len);
            continue;
        }
        if (raw.rfind("__.SYMDEF", 0) == 0) {  // the symbol table (BSD)
            bsd = true;
            continue;
        }
        if (L.members.size() >= kMaxMembers) {
            L.notes.push_back("it has more than " + std::to_string(kMaxMembers) + " members: the rest is not read");
            L.cut = true;
            break;
        }
        Member m;
        std::string name = raw;
        if (raw.rfind("#1/", 0) == 0) {  // BSD: the name is the first bytes of the data
            bsd = true;
            uint64_t len = 0;
            if (!ar_decimal(reinterpret_cast<const uint8_t*>(raw.data()) + 3, raw.size() - 3, len) || len > data_len) {
                m.type = '?';
                m.why = "its long name is not what the header says";
                m.name = raw;
                L.members.push_back(std::move(m));
                ++L.entries;
                continue;
            }
            name = trimmed_right(data, static_cast<size_t>(len), 0);
            data += len;
            data_len -= static_cast<size_t>(len);
        } else if (raw.size() >= 2 && raw[0] == '/' && raw[1] >= '0' && raw[1] <= '9') {  // GNU: an offset into the table of long names
            gnu = true;
            uint64_t off = 0;
            bool ok = ar_decimal(reinterpret_cast<const uint8_t*>(raw.data()) + 1, raw.size() - 1, off) && off < long_names.size();
            if (ok) {
                const size_t end = long_names.find('\n', static_cast<size_t>(off));
                name = long_names.substr(static_cast<size_t>(off), (end == std::string::npos ? long_names.size() : end) - static_cast<size_t>(off));
                if (!name.empty() && name.back() == '/') name.pop_back();
            } else {
                m.type = '?';
                m.why = "its long name is not in the table of long names";
                m.name = raw;
                L.members.push_back(std::move(m));
                ++L.entries;
                continue;
            }
        } else if (!name.empty() && name.back() == '/') {
            gnu = true;
            name.pop_back();
        }
        uint64_t v = 0;
        m.name = name;
        m.mtime = ar_decimal(h + 16, 12, v) ? static_cast<int64_t>(std::min<uint64_t>(v, 0x7fffffffffu)) : 0;
        m.uid = ar_decimal(h + 28, 6, v) ? static_cast<uint32_t>(std::min<uint64_t>(v, 0xffffffffu)) : 0;
        m.gid = ar_decimal(h + 34, 6, v) ? static_cast<uint32_t>(std::min<uint64_t>(v, 0xffffffffu)) : 0;
        {  // the mode is octal
            size_t i = 0;
            uint64_t mode = 0;
            while (i < 8 && h[40 + i] >= '0' && h[40 + i] <= '7') mode = mode * 8 + (h[40 + i++] - '0');
            m.mode = i ? static_cast<uint32_t>(mode & 07777u) : kDefaultFileMode;
        }
        m.size = data_len;
        m.type = 'f';
        m.read = [data, data_len](Bytes& out, std::string&) {
            out.assign(data, data + data_len);
            return true;
        };
        L.members.push_back(std::move(m));
        ++L.entries;
    }
    if (headers == 0) return std::nullopt;
    L.format = bsd ? "BSD ar" : gnu ? "GNU ar" : "ar";
    return L;
}

// ----------------------------------------------------------------------------------------------------------------------------------- zip --

constexpr uint32_t kZipLocal = 0x04034b50, kZipCentral = 0x02014b50, kZipEnd = 0x06054b50, kZip64End = 0x06064b50, kZip64Locator = 0x07064b50;

// Inflates a raw deflate stream (what a zip holds) that must be exactly `expect` bytes of data.
bool raw_inflate(const uint8_t* src, uint64_t n, uint64_t expect, Bytes& out, std::string& why) {
    if (n > 0xffffffffu) {
        why = "its data is more than 4 GiB";
        return false;
    }
    z_stream s;
    std::memset(&s, 0, sizeof s);
    if (inflateInit2(&s, -15) != Z_OK) {
        why = "the inflater cannot start";
        return false;
    }
    struct End {
        z_stream* s;
        ~End() { inflateEnd(s); }
    } end{&s};
    s.next_in = const_cast<Bytef*>(src);
    s.avail_in = static_cast<uInt>(n);
    out.clear();
    size_t produced = 0;
    for (;;) {
        if (produced == out.size()) {
            const uint64_t want = std::min<uint64_t>(std::max<uint64_t>(uint64_t{out.size()} * 2, 1u << 16), expect + 1);
            if (want <= out.size()) {
                why = "it holds more data than its size says";
                return false;
            }
            out.resize(static_cast<size_t>(want));
        }
        s.next_out = out.data() + produced;
        s.avail_out = static_cast<uInt>(out.size() - produced);
        const int rc = inflate(&s, Z_NO_FLUSH);
        produced = static_cast<size_t>(s.next_out - out.data());
        if (produced > expect) {
            why = "it holds more data than its size says";
            return false;
        }
        if (rc == Z_STREAM_END) break;
        if (rc == Z_OK) continue;
        if (rc == Z_BUF_ERROR && s.avail_out == 0) continue;
        why = rc == Z_BUF_ERROR ? "its data ends before the end of its stream" : "its data is not a deflate stream";
        return false;
    }
    out.resize(produced);
    if (produced != expect) {
        why = "it holds less data than its size says";
        return false;
    }
    return true;
}

struct ZipEnd {
    size_t at = 0;            // of the end-of-central-directory record
    size_t length = 0;        // through its comment
    uint64_t entries = 0;
    uint64_t cd_size = 0;
    uint64_t cd_offset = 0;
    size_t cd_limit = 0;      // the directory ends before this: the end record, or the zip64 end record that stands in front of it
    bool zip64 = false;
};

// Is the directory that an end record names where it has to be: whole before the end record, and (when it has entries) at the signature of one?
bool zip_directory_fits(const uint8_t* d, const ZipEnd& z) {
    if (z.cd_size > z.cd_limit || z.cd_offset > z.cd_limit - z.cd_size) return false;
    if (z.entries == 0) return z.cd_size == 0 && z.at == 0;  // (what is empty is a zip of 22 bytes: a record like that inside a comment is not one)
    return z.cd_size >= 46 && le32(d + z.cd_offset) == kZipCentral;
}

// The end record: the last place in the last 64 KiB where the signature is, a comment fits behind it, and the directory is where it says.
// (The signature can be in a comment: what makes a record is that the directory it names is there.)
std::optional<ZipEnd> find_zip_end(const uint8_t* d, size_t n) {
    if (n < 22) return std::nullopt;
    const size_t lowest = n - 22 > 65535 ? n - 22 - 65535 : 0;
    for (size_t at = n - 22 + 1; at-- > lowest;) {
        if (le32(d + at) != kZipEnd) continue;
        const size_t comment = le16(d + at + 20);
        if (comment > n - at - 22) continue;
        ZipEnd z;
        z.at = at;
        z.length = at + 22 + comment;
        z.entries = le16(d + at + 10);
        z.cd_size = le32(d + at + 12);
        z.cd_offset = le32(d + at + 16);
        z.cd_limit = at;
        if (z.entries == 0xffff || z.cd_size == 0xffffffffu || z.cd_offset == 0xffffffffu) {
            // the numbers of a zip64 archive are in a record of their own, which a locator in front of the end record points to
            if (at >= 20 && le32(d + at - 20) == kZip64Locator) {
                const uint64_t rec = le64(d + at - 20 + 8);
                if (rec <= at - 20 && at - 20 - rec >= 56 && le32(d + rec) == kZip64End) {
                    z.entries = le64(d + rec + 32);
                    z.cd_size = le64(d + rec + 40);
                    z.cd_offset = le64(d + rec + 48);
                    z.cd_limit = static_cast<size_t>(rec);
                    z.zip64 = true;
                }
            }
        }
        if (zip_directory_fits(d, z)) return z;
    }
    return std::nullopt;
}

std::optional<Listing> read_zip(const uint8_t* d, size_t n) {
    if (n < 22 || (le32(d) != kZipLocal && le32(d) != kZipEnd)) return std::nullopt;
    const auto end = find_zip_end(d, n);
    if (!end) return std::nullopt;
    // The directory is `cd_offset` bytes from where the archive begins; what is in front of a zip (a program that unpacks it) moves it, and
    // such a file is not one that begins with the signature of a zip.
    const size_t cd_at = static_cast<size_t>(end->cd_offset);
    const size_t cd_end = cd_at + static_cast<size_t>(end->cd_size);

    Listing L;
    L.kind = Kind::Zip;
    L.format = end->zip64 ? "zip64" : "zip";
    L.length = end->length;
    size_t pos = cd_at;
    uint64_t seen = 0;
    while (seen < end->entries) {
        if (L.members.size() >= kMaxMembers) {
            L.notes.push_back("it has more than " + std::to_string(kMaxMembers) + " members: the rest is not read");
            L.cut = true;
            break;
        }
        if (cd_end - pos < 46 || le32(d + pos) != kZipCentral) {
            L.cut = true;
            L.notes.push_back("the central directory ends after " + std::to_string(seen) + " of its " + std::to_string(end->entries) + " entries");
            break;
        }
        const uint8_t* c = d + pos;
        const uint16_t made_by = le16(c + 4), flags = le16(c + 8), method = le16(c + 10);
        const uint16_t dtime = le16(c + 12), ddate = le16(c + 14);
        const uint32_t crc = le32(c + 16);
        uint64_t csize = le32(c + 20), usize = le32(c + 24);
        const size_t name_len = le16(c + 28), extra_len = le16(c + 30), comment_len = le16(c + 32);
        const uint32_t external = le32(c + 38);
        uint64_t local_off = le32(c + 42);
        if (cd_end - pos - 46 < name_len + extra_len + comment_len) {
            L.cut = true;
            L.notes.push_back("the central directory ends in the middle of an entry");
            break;
        }
        const uint8_t* name = c + 46;
        const uint8_t* extra = name + name_len;
        // the extra fields: zip64 sizes (only for the fields that hold all ones) and the time of the extended-timestamp field
        int64_t mtime = dos_time(ddate, dtime);
        for (size_t e = 0; e + 4 <= extra_len;) {
            const uint16_t id = le16(extra + e), len = le16(extra + e + 2);
            if (e + 4 + len > extra_len) break;
            const uint8_t* body = extra + e + 4;
            if (id == 0x0001) {
                size_t o = 0;
                if (usize == 0xffffffffu && o + 8 <= len) usize = le64(body + o), o += 8;
                if (csize == 0xffffffffu && o + 8 <= len) csize = le64(body + o), o += 8;
                if (local_off == 0xffffffffu && o + 8 <= len) local_off = le64(body + o), o += 8;
            } else if (id == 0x5455 && len >= 5 && (body[0] & 1)) {
                mtime = static_cast<int64_t>(le32(body + 1));
            }
            e += 4u + len;
        }
        pos += 46 + name_len + extra_len + comment_len;
        ++seen;

        Member m;
        const bool unix_host = (made_by >> 8) == 3 || (made_by >> 8) == 19;  // Unix, or Darwin
        m.backslashes = !unix_host && ((made_by >> 8) == 0 || (made_by >> 8) == 10);
        m.name.assign(reinterpret_cast<const char*>(name), name_len);
        m.mtime = mtime;
        m.size = usize;
        m.mode = kDefaultFileMode;
        const uint32_t unix_mode = unix_host ? (external >> 16) : 0;
        if (unix_host && (unix_mode & 07777u)) m.mode = unix_mode & 07777u;
        const bool dir_name = !m.name.empty() && (m.name.back() == '/' || (m.backslashes && m.name.back() == '\\'));
        const uint32_t kind_bits = unix_mode & cpio::kTypeMask;
        if (dir_name || kind_bits == cpio::kDirectory || (!unix_host && (external & 0x10u))) {
            m.type = 'd';
            if (!(unix_host && (unix_mode & 07777u))) m.mode = kDefaultDirectoryMode;
        } else if (kind_bits == cpio::kSymlink) {
            m.type = 'l';
        } else if (kind_bits == 0 || kind_bits == cpio::kRegular) {
            m.type = 'f';
        } else {
            m.type = '?';
            m.why = "it is a device node or a fifo, which a zip does not carry";
        }
        if (m.type == 'f' || m.type == 'l') {
            if (flags & 0x1u) {
                m.type = '?';
                m.why = "it is encrypted";
            } else {
                m.read = [=](Bytes& out, std::string& why) {
                    if (local_off > n || n - local_off < 30 || le32(d + local_off) != kZipLocal) {
                        why = "its local header is not where the central directory says";
                        return false;
                    }
                    const uint8_t* lh = d + local_off;
                    const uint64_t data_at = local_off + 30 + le16(lh + 26) + le16(lh + 28);
                    if (data_at > n || csize > n - data_at) {
                        why = "its data runs past the end of the archive";
                        return false;
                    }
                    const uint8_t* src = d + data_at;
                    switch (method) {
                        case 0:
                            if (csize != usize) {
                                why = "it is stored, but its two sizes differ";
                                return false;
                            }
                            out.assign(src, src + csize);
                            break;
                        case 8:
                            if (!raw_inflate(src, csize, usize, out, why)) return false;
                            break;
                        case 12:
                        case 93: {
                            try {
                                out = decompress(method == 12 ? Codec::BZIP2 : Codec::ZSTD, Bytes(src, src + csize), static_cast<size_t>(usize));
                            } catch (const std::exception& e) {
                                why = std::string("its data is damaged (") + e.what() + ")";
                                return false;
                            }
                            if (out.size() != usize) {
                                why = "it holds other than the size it says";
                                return false;
                            }
                            break;
                        }
                        case 14: {  // LZMA: a version, the size of the properties (5), the properties, the stream
                            if (csize < 9 || src[2] != 5 || src[3] != 0) {
                                why = "its LZMA header is not the one a zip has";
                                return false;
                            }
                            // (a stream that ends with the marker says so in the flags, and then its size is not what the decoder is told)
                            Bytes alone(src + 4, src + 9);
                            for (int i = 0; i < 8; ++i) alone.push_back((flags & 0x2u) ? uint8_t{0xff} : static_cast<uint8_t>(usize >> (8 * i)));
                            alone.insert(alone.end(), src + 9, src + csize);
                            try {
                                out = decompress(Codec::LZMA, alone, static_cast<size_t>(usize));
                            } catch (const std::exception& e) {
                                why = std::string("its data is damaged (") + e.what() + ")";
                                return false;
                            }
                            if (out.size() != usize) {
                                why = "it holds other than the size it says";
                                return false;
                            }
                            break;
                        }
                        default:
                            why = "its method (" + std::to_string(method) + ") is not one that is read";
                            return false;
                    }
                    if (crc32(0, out.data(), static_cast<uInt>(out.size())) != crc) {
                        why = "its CRC-32 is not that of its data";
                        return false;
                    }
                    return true;
                };
            }
        }
        L.members.push_back(std::move(m));
        ++L.entries;
    }
    return L;
}

// -------------------------------------------------------------------------------------------------------------------------- cpio (odc) --

bool odc_octal(const uint8_t* p, size_t n, uint64_t& out) {
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        if (p[i] < '0' || p[i] > '7') return false;
        v = v * 8 + (p[i] - '0');
    }
    out = v;
    return true;
}

// The old portable archive: a 76-byte header of octal fields, the name, the data -- no padding. Not read by cpio::parse().
std::optional<cpio::Archive> parse_odc(const uint8_t* d, size_t n, size_t& length, std::string& error) {
    constexpr size_t kOdcHeader = 76;
    cpio::Archive a;
    size_t pos = 0;
    for (;;) {
        if (n - pos < kOdcHeader || std::memcmp(d + pos, "070707", 6) != 0) {
            error = pos == 0 ? "it does not begin like a cpio archive" : "the archive ends before its trailer";
            return std::nullopt;
        }
        const uint8_t* h = d + pos;
        uint64_t dev, ino, mode, uid, gid, nlink, rdev, mtime, namesize, filesize;
        if (!odc_octal(h + 6, 6, dev) || !odc_octal(h + 12, 6, ino) || !odc_octal(h + 18, 6, mode) || !odc_octal(h + 24, 6, uid) || !odc_octal(h + 30, 6, gid) ||
            !odc_octal(h + 36, 6, nlink) || !odc_octal(h + 42, 6, rdev) || !odc_octal(h + 48, 11, mtime) || !odc_octal(h + 59, 6, namesize) || !odc_octal(h + 65, 11, filesize)) {
            error = "a header of the archive has a field that is not octal";
            return std::nullopt;
        }
        pos += kOdcHeader;
        if (namesize == 0 || namesize > n - pos || filesize > n - pos - namesize || mtime > 0xffffffffu || filesize > 0xffffffffu) {
            error = "a record of the archive runs past its end";
            return std::nullopt;
        }
        if (d[pos + namesize - 1] != 0) {
            error = "a name of the archive has no NUL";
            return std::nullopt;
        }
        cpio::Entry e;
        e.ino = static_cast<uint32_t>(ino);
        e.mode = static_cast<uint32_t>(mode);
        e.uid = static_cast<uint32_t>(uid);
        e.gid = static_cast<uint32_t>(gid);
        e.nlink = static_cast<uint32_t>(nlink);
        e.mtime = static_cast<uint32_t>(mtime);
        e.devmajor = static_cast<uint32_t>(dev >> 8 & 0xff);
        e.devminor = static_cast<uint32_t>(dev & 0xff);
        e.rdevmajor = static_cast<uint32_t>(rdev >> 8 & 0xff);
        e.rdevminor = static_cast<uint32_t>(rdev & 0xff);
        e.name.assign(reinterpret_cast<const char*>(d + pos), static_cast<size_t>(namesize) - 1);
        pos += static_cast<size_t>(namesize);
        e.data.assign(d + pos, d + pos + filesize);
        pos += static_cast<size_t>(filesize);
        if (e.name == cpio::kTrailerName) {
            a.trailer = std::move(e);
            length = pos;
            return a;
        }
        if (a.entries.size() >= kMaxMembers) {
            error = "it has more than " + std::to_string(kMaxMembers) + " entries";
            return std::nullopt;
        }
        a.entries.push_back(std::move(e));
    }
}

// --------------------------------------------------------------------------------------------------------------------------------- tree --

constexpr size_t kMaxNotes = 100;  // the notes that are kept; the rest is counted
constexpr uint64_t kMaxNameBytes = uint64_t{64} << 20;  // the bytes of all the paths together (every one is kept twice while the tree is made)

class Notes {
public:
    explicit Notes(std::vector<std::string>& into) : into_(into) {}
    void add(std::string text) {
        if (kept_ < kMaxNotes) {
            into_.push_back(std::move(text));
            ++kept_;
        } else {
            ++more_;
        }
    }
    void finish() {
        if (more_) into_.push_back("and " + std::to_string(more_) + " more of the same kind of lines are not shown");
        more_ = 0;
    }

private:
    std::vector<std::string>& into_;
    size_t kept_ = 0, more_ = 0;
};

std::string parent_of(const std::string& path) {
    const size_t slash = path.rfind('/');
    return slash == std::string::npos ? std::string() : path.substr(0, slash);
}

// The entries of the archive that is being made: every name once, a directory before what is in it.
class TreeBuilder {
public:
    explicit TreeBuilder(Notes& notes) : notes_(notes) {}

    // false: the entry is not added, and `notes` says why.
    bool add(const std::string& path, uint32_t type, uint32_t perm, uint32_t uid, uint32_t gid, int64_t mtime, Bytes data = {}, uint32_t rmajor = 0, uint32_t rminor = 0) {
        // The directories that are not in the tree yet, the one nearest to the root last. Every ancestor of a name that is in the tree is in it,
        // so the nearest one that is there is enough to know that the ones above it are.
        std::vector<std::string> missing;
        for (std::string parent = parent_of(path); !parent.empty(); parent = parent_of(parent)) {
            const auto it = index_.find(parent);
            if (it == index_.end()) {
                missing.push_back(parent);
                continue;
            }
            if (entries_[it->second].type() != cpio::kDirectory) {
                notes_.add(path + ": it is left out, " + parent + " is a " + kind_word(entries_[it->second].type()) + " in the archive and cannot be a directory too");
                return false;
            }
            break;
        }
        if (const auto it = index_.find(path); it != index_.end()) {
            cpio::Entry& e = entries_[it->second];
            if (e.type() != type) {
                notes_.add(path + ": it is left out, it is a " + kind_word(type) + " and the same name is a " + kind_word(e.type()) + " before it");
                return false;
            }
            e.mode = type | (perm & 07777u);
            e.uid = uid;
            e.gid = gid;
            e.mtime = clamp_time(mtime);
            if (type != cpio::kDirectory) {
                e.data = std::move(data);
                e.rdevmajor = rmajor;
                e.rdevminor = rminor;
                ++replaced_;
            }
            return true;
        }
        size_t new_name_bytes = path.size();
        for (const std::string& m : missing) new_name_bytes += m.size();
        if (entries_.size() + missing.size() + 1 > kMaxMembers) {
            full_ = true;
            full_why_ = "it has more than " + std::to_string(kMaxMembers) + " members";
            return false;
        }
        if (name_bytes_ + new_name_bytes > kMaxNameBytes) {
            full_ = true;
            full_why_ = "its names are more than " + bytes_text(kMaxNameBytes) + " in all";
            return false;
        }
        name_bytes_ += new_name_bytes;
        for (size_t i = missing.size(); i-- > 0;) push(missing[i], cpio::kDirectory, kDefaultDirectoryMode, uid, gid, mtime, {}, 0, 0);
        push(path, type, perm, uid, gid, mtime, std::move(data), rmajor, rminor);
        return true;
    }

    const cpio::Entry* find(const std::string& path) const {
        const auto it = index_.find(path);
        return it == index_.end() ? nullptr : &entries_[it->second];
    }
    bool full() const { return full_; }
    const std::string& full_why() const { return full_why_; }
    size_t replaced() const { return replaced_; }

    cpio::Archive finish() {
        cpio::Archive a;
        a.magic = cpio::Magic::NEWC;
        a.upper_hex = false;
        for (size_t i = 0; i < entries_.size(); ++i) entries_[i].ino = 300000u + static_cast<uint32_t>(i);
        a.trailer.ino = 300000u + static_cast<uint32_t>(entries_.size());
        a.entries = std::move(entries_);
        return a;
    }

private:
    static const char* kind_word(uint32_t type) {
        switch (type) {
            case cpio::kDirectory: return "directory";
            case cpio::kSymlink: return "link";
            case cpio::kRegular: return "file";
            default: return "device or fifo";
        }
    }
    static uint32_t clamp_time(int64_t t) { return t < 0 ? 0 : t > 0xffffffffll ? 0xffffffffu : static_cast<uint32_t>(t); }
    void push(const std::string& path, uint32_t type, uint32_t perm, uint32_t uid, uint32_t gid, int64_t mtime, Bytes data, uint32_t rmajor, uint32_t rminor) {
        cpio::Entry e;
        e.name = path;
        e.mode = type | (perm & 07777u);
        e.uid = uid;
        e.gid = gid;
        e.mtime = clamp_time(mtime);
        e.nlink = 1;
        e.data = std::move(data);
        e.rdevmajor = rmajor;
        e.rdevminor = rminor;
        index_[path] = entries_.size();
        entries_.push_back(std::move(e));
    }

    Notes& notes_;
    std::vector<cpio::Entry> entries_;
    std::unordered_map<std::string, size_t> index_;
    size_t replaced_ = 0;
    size_t name_bytes_ = 0;
    bool full_ = false;
    std::string full_why_;
};

// A path of an archive as a path of a folder: no leading slash, no '.' parts; refused (`why`) when it goes up through '..'. Empty for the root.
bool clean_path(std::string_view raw, bool backslashes, std::string& out, std::string& why, bool& absolute) {
    out.clear();
    absolute = false;
    if (raw.find('\0') != std::string_view::npos) {
        why = "its name has a zero byte";
        return false;
    }
    std::string s(raw);
    if (backslashes) std::replace(s.begin(), s.end(), '\\', '/');
    if (!s.empty() && s.front() == '/') absolute = true;
    size_t i = 0;
    while (i <= s.size()) {
        size_t j = s.find('/', i);
        if (j == std::string::npos) j = s.size();
        const std::string_view part(s.data() + i, j - i);
        if (part == "..") {
            why = "its name goes up through '..'";
            return false;
        }
        if (!part.empty() && part != ".") {
            if (!out.empty()) out += '/';
            out.append(part);
        }
        i = j + 1;
    }
    if (out.size() > kMaxName) {
        why = "its name is longer than " + std::to_string(kMaxName) + " bytes";
        return false;
    }
    return true;
}

// The name of a member as UTF-8 text: what is not UTF-8 is read as Latin-1.
std::string name_text(const std::string& raw, size_t& latin1) {
    if (utf8::valid(raw)) return raw;
    ++latin1;
    return utf8::from_latin1(raw);
}

Opened build(Listing& L) {
    Opened o;
    o.probe.kind = L.kind;
    o.probe.format = L.format;
    o.probe.length = L.length;
    o.probe.cut = L.cut;
    o.probe.members = L.entries;
    o.notes = L.notes;
    Notes notes(o.notes);
    TreeBuilder tree(notes);
    uint64_t total = 0;
    size_t latin1 = 0, absolute = 0, hard_copies = 0;
    const auto skip = [&](const std::string& shown, const std::string& why) {
        ++o.skipped;
        notes.add(shown + ": it is left out, " + why);
    };
    // An entry that the tree does not take (it says why) is a member that is left out.
    const auto added = [&](bool ok) {
        if (!ok && !tree.full()) ++o.skipped;
    };
    // Room for `size` more bytes of data? (What the archive says; the readers check it against what is there.)
    const auto room = [&](uint64_t size) { return size <= kMaxTotal - std::min<uint64_t>(total, kMaxTotal); };
    for (Member& m : L.members) {
        if (tree.full()) break;
        const std::string shown = name_text(m.name, latin1);
        if (m.type == '?') {
            skip(shown, m.why);
            continue;
        }
        std::string path, why;
        bool abs = false;
        if (!clean_path(shown, m.backslashes, path, why, abs)) {
            skip(shown, why);
            continue;
        }
        if (abs) ++absolute;
        if (path.empty()) continue;  // the root ("./")
        switch (m.type) {
            case 'd': added(tree.add(path, cpio::kDirectory, m.mode, m.uid, m.gid, m.mtime)); break;
            case 'c': added(tree.add(path, cpio::kCharDev, m.mode, m.uid, m.gid, m.mtime, {}, m.rmajor, m.rminor)); break;
            case 'b': added(tree.add(path, cpio::kBlockDev, m.mode, m.uid, m.gid, m.mtime, {}, m.rmajor, m.rminor)); break;
            case 'p': added(tree.add(path, cpio::kFifo, m.mode, m.uid, m.gid, m.mtime)); break;
            case 'h': {  // a hard link: a copy of the file it links to (a folder has no way to say it)
                std::string target, target_why;
                bool target_abs = false;
                const cpio::Entry* e = nullptr;
                if (clean_path(name_text(m.target, latin1), m.backslashes, target, target_why, target_abs) && !target.empty()) e = tree.find(target);
                if (!e || e->type() != cpio::kRegular) {
                    skip(shown, "it is a hard link to " + name_text(m.target, latin1) + ", which is not a file before it");
                    break;
                }
                if (!room(e->data.size())) {
                    skip(shown, "the archive holds more than " + bytes_text(kMaxTotal) + " of data");
                    break;
                }
                Bytes copy = e->data;
                total += copy.size();
                if (tree.add(path, cpio::kRegular, m.mode, m.uid, m.gid, m.mtime, std::move(copy))) ++hard_copies;
                else added(false);
                break;
            }
            case 'f':
            case 'l': {
                if (!room(m.size)) {
                    skip(shown, "the archive holds more than " + bytes_text(kMaxTotal) + " of data");
                    break;
                }
                Bytes data;
                std::string read_why;
                if (m.read) {
                    if (!m.read(data, read_why)) {
                        skip(shown, read_why.empty() ? std::string("its data cannot be read") : read_why);
                        break;
                    }
                    total += data.size();
                }
                if (m.type == 'f') {
                    added(tree.add(path, cpio::kRegular, m.mode, m.uid, m.gid, m.mtime, std::move(data)));
                    break;
                }
                // a link: its target is in the header (tar), or is the data (zip)
                std::string target = m.target.empty() ? std::string(data.begin(), data.end()) : m.target;
                target = name_text(target, latin1);
                if (target.empty() || target.find('\0') != std::string::npos || target.find('\n') != std::string::npos || target.size() > kMaxName) {
                    skip(shown, "it is a link whose target cannot be the target of a link in a folder");
                    break;
                }
                added(tree.add(path, cpio::kSymlink, m.mode & 07777u ? m.mode : 0777u, m.uid, m.gid, m.mtime, Bytes(target.begin(), target.end())));
                break;
            }
            default: break;
        }
    }
    if (tree.full()) {
        notes.add(tree.full_why() + ": the rest is not read");
        o.probe.cut = true;
    }
    if (latin1) notes.add(std::to_string(latin1) + (latin1 == 1 ? " name is" : " names are") + " not UTF-8: read as Latin-1");
    if (absolute) notes.add(std::to_string(absolute) + (absolute == 1 ? " absolute name was" : " absolute names were") + " made relative (it is a folder, not the root of a system)");
    if (hard_copies) notes.add(std::to_string(hard_copies) + (hard_copies == 1 ? " hard link is a copy of the file it links to" : " hard links are copies of the files they link to"));
    if (tree.replaced()) notes.add(std::to_string(tree.replaced()) + (tree.replaced() == 1 ? " name occurs" : " names occur") + " more than once: the last one is kept");
    notes.finish();
    o.tree = tree.finish();
    return o;
}

void count(Opened& o) {
    o.files = o.directories = o.links = o.others = 0;
    o.bytes = 0;
    for (const cpio::Entry& e : o.tree.entries) {
        switch (e.type()) {
            case cpio::kRegular:
                ++o.files;
                o.bytes += e.data.size();
                break;
            case cpio::kDirectory: ++o.directories; break;
            case cpio::kSymlink: ++o.links; break;
            default: ++o.others; break;
        }
    }
}

// The listing of whatever archive begins at `data`; the cpio kinds are not listings and are left to the callers.
std::optional<Listing> list(const uint8_t* data, size_t size) {
    if (size >= 4 && (le32(data) == kZipLocal || le32(data) == kZipEnd)) return read_zip(data, size);
    if (size >= 8 && std::memcmp(data, "!<arch>\n", 8) == 0) return read_ar(data, size);
    return read_tar(data, size);
}

bool is_cpio_magic(const uint8_t* data, size_t size) { return size >= 6 && std::memcmp(data, "07070", 5) == 0 && (data[5] == '1' || data[5] == '2' || data[5] == '7'); }

// The cpio archive at `data`: any of the three magics.
std::optional<cpio::Archive> read_cpio(const uint8_t* data, size_t size, std::string& format, size_t& length, std::string& error) {
    if (data[5] == '7') {
        auto a = parse_odc(data, size, length, error);
        if (!a) return std::nullopt;
        format = "odc";
        return a;
    }
    auto parsed = cpio::parse(data, size, error);
    if (!parsed) return std::nullopt;
    format = parsed->archive.magic == cpio::Magic::CRC ? "crc" : "newc";
    length = parsed->length;
    return std::move(parsed->archive);
}

}  // namespace

std::optional<Probe> probe(const uint8_t* data, size_t size) {
    try {
        Probe p;
        if (is_cpio_magic(data, size)) {
            std::string error;
            const auto a = read_cpio(data, size, p.format, p.length, error);
            if (!a) return std::nullopt;
            p.kind = Kind::Cpio;
            p.members = a->entries.size();
            return p;
        }
        const auto L = list(data, size);
        if (!L) return std::nullopt;
        p.kind = L->kind;
        p.format = L->format;
        p.length = L->length;
        p.cut = L->cut;
        p.members = L->entries;
        return p;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<Opened> open(const uint8_t* data, size_t size, std::string& error) {
    try {
        error.clear();
        if (is_cpio_magic(data, size)) {
            Opened o;
            o.probe.kind = Kind::Cpio;
            auto a = read_cpio(data, size, o.probe.format, o.probe.length, error);
            if (!a) return std::nullopt;
            o.tree = std::move(*a);
            o.probe.members = o.tree.entries.size();
            count(o);
            return o;
        }
        auto L = list(data, size);
        if (!L) {
            error = "it is not a tar, zip or ar archive";
            return std::nullopt;
        }
        Opened o = build(*L);
        count(o);
        return o;
    } catch (const std::exception& e) {
        error = e.what();
        return std::nullopt;
    }
}

std::string describe(const Opened& o) {
    const std::string kind = std::string(kind_name(o.probe.kind)) + " archive";
    std::string s = (o.probe.kind == Kind::Ar ? "an " : "a ") + kind + " (" + o.probe.format + "), " + plural(o.files, "file", "files");
    if (o.directories) s += ", " + plural(o.directories, "directory", "directories");
    if (o.links) s += ", " + plural(o.links, "link", "links");
    if (o.others) s += ", " + plural(o.others, "device or fifo", "devices and fifos");
    s += ", " + bytes_text(o.bytes) + " of data";
    if (o.skipped) s += ", " + plural(o.skipped, "member", "members") + " left out";
    if (o.probe.cut) s += ", cut short";
    return s;
}

}  // namespace abr::archive
