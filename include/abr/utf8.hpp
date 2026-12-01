// SPDX-License-Identifier: GPL-3.0-or-later
//
// abr::utf8 -- two small helpers for the names and the texts that come out of archives and kernels.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace abr::utf8 {

// Is every byte of [data, data + size) part of a well-formed UTF-8 character (RFC 3629: no overlong form, no surrogate, nothing above U+10FFFF)?
inline bool valid(const uint8_t* data, size_t size) {
    size_t i = 0;
    while (i < size) {
        const uint8_t c = data[i];
        if (c < 0x80) {
            ++i;
            continue;
        }
        size_t length;
        uint32_t code;
        if (c >= 0xc2 && c <= 0xdf) {
            length = 2;
            code = c & 0x1fu;
        } else if (c >= 0xe0 && c <= 0xef) {
            length = 3;
            code = c & 0x0fu;
        } else if (c >= 0xf0 && c <= 0xf4) {
            length = 4;
            code = c & 0x07u;
        } else {
            return false;
        }
        if (size - i < length) return false;
        for (size_t k = 1; k < length; ++k) {
            if ((data[i + k] & 0xc0) != 0x80) return false;
            code = code << 6 | (data[i + k] & 0x3fu);
        }
        if (length == 3 && (code < 0x800 || (code >= 0xd800 && code <= 0xdfff))) return false;
        if (length == 4 && (code < 0x10000 || code > 0x10ffff)) return false;
        i += length;
    }
    return true;
}
inline bool valid(std::string_view text) { return valid(reinterpret_cast<const uint8_t*>(text.data()), text.size()); }

// The bytes read as ISO 8859-1 (each byte is the code point of its own number), written as UTF-8: for a name that is not UTF-8 and has to be shown.
inline std::string from_latin1(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char ch : text) {
        const auto c = static_cast<uint8_t>(ch);
        if (c < 0x80) {
            out += ch;
        } else {
            out += static_cast<char>(0xc0 | c >> 6);
            out += static_cast<char>(0x80 | (c & 0x3f));
        }
    }
    return out;
}

}  // namespace abr::utf8
