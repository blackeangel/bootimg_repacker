// SPDX-License-Identifier: GPL-3.0-or-later
//
// Checks of manifest.txt (include/abr/manifest.hpp) and of the quoting it shares with ramdisk.meta
// (include/abr/textquote.hpp). Run by tests/run_tests.sh as `abr_unit_tests manifest`.
//
//   * a value comes back from save() and load() as the very bytes it was -- whatever they are: a command line with a
//     space at its end (real images have them), a line break (an image could use it to add keys to the manifest that
//     unpack writes), quotes, backslashes, control bytes, bytes that are not UTF-8 -- and what is written has no line
//     break and no control byte but the end of its line;
//   * a manifest that was written by hand, or by an earlier abr, reads as it always did (white space around the key
//     and the value, CRLF line ends, comments, lines without '=');
//   * a quoted value that is wrong is an error that says which line;
//   * the name of a file a manifest asks repack to open has to lie in the directory of the manifest;
//   * a name that a value gives (the prefix of an ELF segment) is letters, digits and underscores, and a key goes into a message
//     as text that a terminal only shows.
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "abr/boot_image.hpp"
#include "abr/asn1.hpp"
#include "abr/byte_io.hpp"
#include "abr/dtb.hpp"
#include "abr/legacy/mtk.hpp"
#include "abr/legacy/osip.hpp"
#include "abr/manifest.hpp"
#include "abr/textquote.hpp"
#include "abr/uimage.hpp"
#include "abr/vendor_boot.hpp"

using namespace abr;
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

bool contains(const std::string& haystack, std::string_view needle) { return haystack.find(needle) != std::string::npos; }

#define EXPECT_HAS(text, needle)                                                                        \
    do {                                                                                                \
        const std::string t_ = (text);                                                                  \
        ++g_checks;                                                                                     \
        if (!contains(t_, (needle))) {                                                                  \
            ++g_failures;                                                                               \
            std::printf("  FAIL %s:%d: \"%s\" does not say \"%s\"\n", __FILE__, __LINE__, t_.c_str(), \
                        std::string(needle).c_str());                                                   \
        }                                                                                               \
    } while (0)

std::string printable(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (c >= 0x20 && c < 0x7F) out += static_cast<char>(c);
        else {
            char buf[8];
            std::snprintf(buf, sizeof buf, "<%02x>", c);
            out += buf;
        }
    }
    return out;
}

struct TempDir {
    fs::path path;
    TempDir() {
        static unsigned counter = 0;
        path = fs::temp_directory_path() /
               ("abr_manifest_test_" + std::to_string(static_cast<unsigned long>(std::random_device{}())) + "_" +
                std::to_string(counter++));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void write_text(const fs::path& p, const std::string& text) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << text;
}

std::string read_text(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// quote() then unquote(): the same bytes, and a line of the file that is one line
bool quoted_roundtrip(const std::string& s, bool quote_empty) {
    const std::string q = textquote::quote(s, quote_empty);
    for (unsigned char c : q)
        if (c < 0x20 || c == 0x7F) return false;
    std::string back, why;
    if (!textquote::unquote(q, back, why)) return false;
    return back == s;
}

void test_quote_basics() {
    std::puts("quoting: what stays as it is, and what is put in quotes");
    EXPECT(textquote::quote("console=ttyS0 androidboot.hardware=qcom", false) == "console=ttyS0 androidboot.hardware=qcom");
    EXPECT(textquote::quote("a  b", false) == "a  b");  // white space inside is no problem
    EXPECT(textquote::quote("a\"b", false) == "a\"b");  // nor is a quote that does not open the value
    EXPECT(textquote::quote("x=y#z", false) == "x=y#z");
    EXPECT(textquote::quote("\xc3\xbc\xd0\x94", false) == "\xc3\xbc\xd0\x94");  // UTF-8 stays readable
    EXPECT(textquote::quote("", false).empty());
    EXPECT(textquote::quote("", true) == "\"\"");
    EXPECT(textquote::quote("end ", false) == "\"end \"");
    EXPECT(textquote::quote(" start", false) == "\" start\"");
    EXPECT(textquote::quote("end\t", false) == "\"end\\t\"");
    EXPECT(textquote::quote("   ", false) == "\"   \"");
    EXPECT(textquote::quote("\"x", false) == "\"\\\"x\"");
    EXPECT(textquote::quote("a\\b", false) == "\"a\\\\b\"");
    EXPECT(textquote::quote("a\nb", false) == "\"a\\nb\"");
    EXPECT(textquote::quote("a\rb", false) == "\"a\\rb\"");
    EXPECT(textquote::quote(std::string("a\0b", 3), false) == "\"a\\x00b\"");
    EXPECT(textquote::quote("a\x7f", false) == "\"a\\x7f\"");
    EXPECT(textquote::quote("a\x1b[31m", false) == "\"a\\x1b[31m\"");  // an escape sequence is not passed to a terminal

    std::puts("quoting: reading");
    std::string out, why;
    EXPECT(textquote::unquote("plain value  ", out, why) && out == "plain value");  // white space at the end goes
    EXPECT(textquote::unquote("plain\r", out, why) && out == "plain");
    EXPECT(textquote::unquote("", out, why) && out.empty());
    EXPECT(textquote::unquote("\"\"", out, why) && out.empty());
    EXPECT(textquote::unquote("\"  in  \"", out, why) && out == "  in  ");
    EXPECT(textquote::unquote("\"a\\\\b\\\"c\\n\\t\\r\\x41\\xFF\"", out, why) && out == std::string("a\\b\"c\n\t\rA\xff"));
    EXPECT(textquote::unquote("\"closed\"   ", out, why) && out == "closed");  // white space after the closing quote is nothing
    EXPECT(textquote::unquote("\"closed\"\r", out, why) && out == "closed");
    EXPECT(textquote::unquote("a\"b", out, why) && out == "a\"b");  // a quote that is not the first character is nothing special

    std::puts("quoting: what is wrong with a quoted string");
    EXPECT(!textquote::unquote("\"open", out, why));
    EXPECT_HAS(why, "not closed");
    EXPECT(!textquote::unquote("\"ends\\", out, why));
    EXPECT_HAS(why, "backslash");
    EXPECT(!textquote::unquote("\"a\\qb\"", out, why));
    EXPECT_HAS(why, "unknown escape");
    EXPECT(!textquote::unquote("\"a\\x4\"", out, why));
    EXPECT_HAS(why, "two hexadecimal digits");
    EXPECT(!textquote::unquote("\"a\\x", out, why));
    EXPECT_HAS(why, "two hexadecimal digits");
    EXPECT(!textquote::unquote("\"a\\x4", out, why));  // (the end of the text comes after one digit)
    EXPECT_HAS(why, "two hexadecimal digits");
    EXPECT(!textquote::unquote("\"a\\xZZ\"", out, why));
    EXPECT_HAS(why, "two hexadecimal digits");
    EXPECT(!textquote::unquote("\"a\" b", out, why));
    EXPECT_HAS(why, "after the closing quote");
    EXPECT(!textquote::unquote("\"a\"\"b\"", out, why));
    EXPECT_HAS(why, "after the closing quote");
}

void test_quote_every_byte() {
    std::puts("quoting: every byte, alone and at the edges of a text");
    size_t cases = 0;
    for (int b = 0; b < 256; ++b) {
        const std::string c(1, static_cast<char>(b));
        for (const std::string& s : {c, "x" + c, c + "x", "x" + c + "x", " " + c, c + " ", c + c, "\"" + c, c + "\"", "\\" + c, c + "\\",
                                     "a=" + c, c + "\n", "\t" + c + "\t"}) {
            EXPECT(quoted_roundtrip(s, false));
            EXPECT(quoted_roundtrip(s, true));
            // what is plain is itself; what is not is in quotes
            const std::string q = textquote::quote(s, false);
            EXPECT(q == s || (q.size() >= 2 && q.front() == '"' && q.back() == '"'));
            ++cases;
        }
    }
    std::printf("    %zu texts exact\n", cases);
}

void test_quote_random() {
    std::puts("quoting: random texts");
    std::mt19937 rng(20261020);
    std::string special = "\"\\ \t\r\n=#'x\x7f\x80\xff";
    special += '\0';
    size_t n = 0;
    for (; n < 20000; ++n) {
        std::string s;
        const size_t len = rng() % 40;
        for (size_t i = 0; i < len; ++i) {
            switch (rng() % 4) {
                case 0: s += special[rng() % special.size()]; break;
                case 1: s += static_cast<char>(rng() & 0xFF); break;
                default: s += static_cast<char>('a' + rng() % 26); break;
            }
        }
        if (!quoted_roundtrip(s, false) || !quoted_roundtrip(s, true)) {
            ++g_failures;
            std::printf("  FAIL: \"%s\" does not come back from quote() and unquote()\n", printable(s).c_str());
            break;
        }
        ++g_checks;
    }
    std::printf("    %zu random texts exact\n", n);
}

// What a terminal gets of quote_shown(): decoded by a validator of its own (the code point worked out, the range of each length
// checked), not the one in textquote.cpp. No control character, no C1 control, nothing that is not UTF-8.
bool terminal_safe(const std::string& out, bool layout = false) {
    for (size_t i = 0; i < out.size();) {
        const unsigned char c = static_cast<unsigned char>(out[i]);
        if ((c < 0x20 && !(layout && (c == '\n' || c == '\t'))) || c == 0x7F) return false;
        if (c < 0x80) { ++i; continue; }
        size_t n = 0;
        uint32_t cp = 0;
        uint32_t least = 0;
        if ((c & 0xE0) == 0xC0) { n = 2; cp = c & 0x1F; least = 0x80; }
        else if ((c & 0xF0) == 0xE0) { n = 3; cp = c & 0x0F; least = 0x800; }
        else if ((c & 0xF8) == 0xF0) { n = 4; cp = c & 0x07; least = 0x10000; }
        else return false;
        if (i + n > out.size()) return false;
        for (size_t k = 1; k < n; ++k) {
            const unsigned char d = static_cast<unsigned char>(out[i + k]);
            if ((d & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (d & 0x3F);
        }
        if (cp < least || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) || (cp >= 0x80 && cp <= 0x9F)) return false;
        i += n;
    }
    return true;
}

bool shown_roundtrip(const std::string& s) {
    const std::string q = textquote::quote_shown(s);
    std::string back, why;
    return terminal_safe(q) && textquote::unquote(q, back, why) && back == s;
}

void test_quote_shown() {
    std::puts("quoting for a terminal: C1 controls and what is not UTF-8 are escaped, UTF-8 is not");
    EXPECT(textquote::quote_shown("console=ttyS0 androidboot.hardware=qcom") == "console=ttyS0 androidboot.hardware=qcom");
    EXPECT(textquote::quote_shown("") == "");
    EXPECT(textquote::quote_shown("\xc3\xbc\xd0\x94 \xe2\x82\xac \xf0\x9f\x98\x80") == "\xc3\xbc\xd0\x94 \xe2\x82\xac \xf0\x9f\x98\x80");
    EXPECT(textquote::quote_shown("a\xc2\xa0z") == "a\xc2\xa0z");  // U+00A0, the first character after the C1 controls
    EXPECT(textquote::quote_shown("\xc2\x9b") == "\"\\xc2\\x9b\"");  // U+009B: CSI
    EXPECT(textquote::quote_shown("a\xc2\x80z") == "\"a\\xc2\\x80z\"");
    EXPECT(textquote::quote_shown("\xc2\x9f") == "\"\\xc2\\x9f\"");
    EXPECT(textquote::quote_shown("\x9b" "2J") == "\"\\x9b" "2J\"");  // CSI as a single byte
    EXPECT(textquote::quote_shown("\xff") == "\"\\xff\"");
    EXPECT(textquote::quote_shown("\xc0\xaf") == "\"\\xc0\\xaf\"");                  // an overlong "/"
    EXPECT(textquote::quote_shown("\xed\xa0\x80") == "\"\\xed\\xa0\\x80\"");         // a surrogate
    EXPECT(textquote::quote_shown("\xf4\x90\x80\x80") == "\"\\xf4\\x90\\x80\\x80\"");  // above U+10FFFF
    EXPECT(textquote::quote_shown("\xf4\x8f\xbf\xbf") == "\xf4\x8f\xbf\xbf");              // U+10FFFF itself is a character
    EXPECT(textquote::quote_shown("\xf0\x90\x80\x80") == "\xf0\x90\x80\x80");              // U+10000, the first of four bytes
    EXPECT(textquote::quote_shown("\xf0\x80\x80\x80") == "\"\\xf0\\x80\\x80\\x80\"");  // an overlong form of U+0000
    EXPECT(textquote::quote_shown("\xf0\x8f\xbf\xbf") == "\"\\xf0\\x8f\\xbf\\xbf\"");  // an overlong form of U+FFFF
    EXPECT(textquote::quote_shown("\xf5\x80\x80\x80") == "\"\\xf5\\x80\\x80\\x80\"");  // a lead byte that UTF-8 does not have
    EXPECT(textquote::quote_shown("\xe0\x9f\xbf") == "\"\\xe0\\x9f\\xbf\"");              // an overlong form of U+07FF
    EXPECT(textquote::quote_shown("\xe0\xa0\x80") == "\xe0\xa0\x80");                        // U+0800
    EXPECT(textquote::quote_shown("\xed\x9f\xbf") == "\xed\x9f\xbf");                        // U+D7FF, the last before the surrogates
    EXPECT(textquote::quote_shown("\xee\x80\x80") == "\xee\x80\x80");                        // U+E000, the first after them
    EXPECT(textquote::quote_shown("a\xe2\x82") == "\"a\\xe2\\x82\"");                // cut off at the end
    EXPECT(textquote::quote_shown("a\xe2z") == "\"a\\xe2z\"");                       // cut off by an ASCII character
    EXPECT(textquote::quote_shown("\x80") == "\"\\x80\"");                           // a continuation byte alone
    EXPECT(textquote::quote_shown("a\x1b[31m") == "\"a\\x1b[31m\"");                 // what quote() does stays
    EXPECT(textquote::quote_shown("end ") == "\"end \"");
    EXPECT(textquote::quote_shown("a\nb") == "\"a\\nb\"");
    // a backslash alone is shown as it is (a path of Windows), and is doubled when the text is in quotes for another reason; `quote` (for a file) is as it was
    EXPECT(textquote::quote_shown("C:\\Users\\me\\work\\bad.dts") == "C:\\Users\\me\\work\\bad.dts");
    EXPECT(textquote::quote_shown("lv_qcdt_work/badsource\\bad.dts") == "lv_qcdt_work/badsource\\bad.dts");
    EXPECT(textquote::quote_shown("\\") == "\\");
    EXPECT(textquote::quote_shown("a\\b\x1b") == "\"a\\\\b\\x1b\"");
    EXPECT(textquote::quote_shown("a\\ ") == "\"a\\\\ \"");  // (a blank at the end is a reason to quote)
    EXPECT(textquote::quote("C:\\Users\\me", false) == "\"C:\\\\Users\\\\me\"");
    EXPECT(textquote::quote_shown("\xc3\xbc\n") == "\"\xc3\xbc\\n\"");  // UTF-8 inside quotes stays
    EXPECT(textquote::quote_shown("\xc3\xbc") == textquote::quote("\xc3\xbc", false));

    size_t cases = 0;
    for (int b = 0; b < 256; ++b) {
        const std::string c(1, static_cast<char>(b));
        for (const std::string& s : {c, "x" + c, c + "x", "x" + c + "x", " " + c, c + " ", c + c, "\"" + c, c + "\"", "\\" + c,
                                     "\xc2" + c, "\xe2\x82" + c, c + "\x82", "\xc3" + c + "\xbc"}) {
            EXPECT(shown_roundtrip(s));
            ++cases;
        }
    }
    // every sequence of three bytes from the bytes at the edges of the ranges of UTF-8
    const unsigned char edge[] = {0x00, 0x09, 0x0A, 0x1B, 0x20, 0x22, 0x41, 0x5C, 0x7E, 0x7F, 0x80, 0x8F, 0x90, 0x9B, 0x9F, 0xA0,
                                  0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xE1, 0xEC, 0xED, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xFF};
    for (unsigned char x : edge)
        for (unsigned char y : edge)
            for (unsigned char z : edge) {
                const std::string s{static_cast<char>(x), static_cast<char>(y), static_cast<char>(z)};
                EXPECT(shown_roundtrip(s));
                // a text that is well-formed UTF-8 with no C1 control or control character, and that quote() leaves as it is, stays as it is
                if (terminal_safe(s) && textquote::quote(s, false) == s) EXPECT(textquote::quote_shown(s) == s);
                ++cases;
            }
    std::mt19937 rng(20261021);
    const std::vector<std::string> pieces = {"a", "Z", " ", "=", "\"", "\\", "\n", "\x1b", "\x07", "\x7f", "\xc2\x9b", "\xc2\xa0", "\xc3\xbc",
                                             "\xe2\x82\xac", "\xf0\x9f\x98\x80", "\xff", "\x9b", "\xc0", "\xed\xa0", "\xe2\x82", "\x80"};
    for (size_t n = 0; n < 20000; ++n) {
        std::string s;
        const size_t len = rng() % 12;
        for (size_t i = 0; i < len; ++i) s += pieces[rng() % pieces.size()];
        EXPECT(shown_roundtrip(s));
        ++cases;
    }
    std::printf("    %zu texts safe for a terminal and exact\n", cases);
}

// What the stream buffer passes on of what is written to it: `parts` one after the other, then a flush.
std::string through_filter(const std::vector<std::string>& parts, bool by_byte = false) {
    std::ostringstream target;
    textquote::TerminalSafeBuf buf(target.rdbuf());
    std::ostream os(&buf);
    for (const std::string& p : parts) {
        if (by_byte) for (char c : p) os.put(c);
        else os.write(p.data(), static_cast<std::streamsize>(p.size()));
    }
    os.flush();
    return target.str();
}

void test_terminal_filter() {
    std::puts("the stream buffer for a terminal: what a terminal would act on is written as escapes");
    EXPECT(through_filter({"plain text, 100% fine: a\\b \"c\"\n\tindented\n"}) == "plain text, 100% fine: a\\b \"c\"\n\tindented\n");
    EXPECT(through_filter({""}).empty());
    EXPECT(through_filter({"a\x1b[2Jb"}) == "a\\x1b[2Jb");
    EXPECT(through_filter({"\x1b]0;title\x07"}) == "\\x1b]0;title\\x07");
    EXPECT(through_filter({"a\rb\bc\x7f" "d\x01"}) == "a\\x0db\\x08c\\x7f" "d\\x01");
    EXPECT(through_filter({std::string("a\0b", 3)}) == "a\\x00b");
    EXPECT(through_filter({"\x0b\x0c"}) == "\\x0b\\x0c");  // vertical tab, form feed
    EXPECT(through_filter({"\xc3\xbc\xd0\x94 \xe2\x82\xac \xf0\x9f\x98\x80\n"}) == "\xc3\xbc\xd0\x94 \xe2\x82\xac \xf0\x9f\x98\x80\n");
    EXPECT(through_filter({"a\xc2\xa0z"}) == "a\xc2\xa0z");
    EXPECT(through_filter({"\xc2\x9b" "2J"}) == "\\xc2\\x9b" "2J");  // CSI in UTF-8
    EXPECT(through_filter({"\xc2\x80\xc2\x9f"}) == "\\xc2\\x80\\xc2\\x9f");
    EXPECT(through_filter({"\x9b" "2J"}) == "\\x9b" "2J");  // CSI as one byte
    EXPECT(through_filter({"\xff\xc0\xaf\xed\xa0\x80\xf4\x90\x80\x80"}) == "\\xff\\xc0\\xaf\\xed\\xa0\\x80\\xf4\\x90\\x80\\x80");
    EXPECT(through_filter({"a\xe2z"}) == "a\\xe2z");                                // cut off by an ASCII character
    EXPECT(through_filter({"a\xe2\x82"}) == "a\\xe2\\x82");                         // cut off by the end (the flush)
    EXPECT(through_filter({"\xe2\x82", "\xac"}) == "\xe2\x82\xac");                // a character in two writes
    EXPECT(through_filter({"\xe2", "\x82", "\xac"}) == "\xe2\x82\xac");            // and in three
    EXPECT(through_filter({"\xe2\x82\xac"}, true) == "\xe2\x82\xac");              // a byte at a time
    EXPECT(through_filter({"\xc2", "\x9b"}) == "\\xc2\\x9b");                       // a C1 control in two writes
    EXPECT(through_filter({"\xe2\x82", "z"}) == "\\xe2\\x82z");                     // a character that the next write does not go on with
    EXPECT(through_filter({"\xf0\x9f", "\x98", "\x80"}) == "\xf0\x9f\x98\x80");
    EXPECT(through_filter({"\xf0\x9f", "\x98"}) == "\\xf0\\x9f\\x98");              // never finished
    EXPECT(through_filter({"\xed", "\xa0\x80"}) == "\\xed\\xa0\\x80");              // a surrogate, cut and then not UTF-8
    EXPECT(through_filter({"\\x1b"}) == "\\x1b");                                   // an escape that is written out is text

    // the same text in any pieces comes out the same, and a terminal gets nothing it would act on
    std::mt19937 rng(20261021);
    const std::vector<std::string> pieces = {"a", "Z", " ", "\n", "\t", "\x1b", "\x07", "\r", "\x7f", "\x01", "\xc2\x9b", "\xc2\xa0", "\xc3\xbc",
                                             "\xe2\x82\xac", "\xf0\x9f\x98\x80", "\xff", "\x9b", "\xc0", "\xed\xa0", "\xe2\x82", "\x80", "\\x1b"};
    size_t cases = 0;
    for (size_t n = 0; n < 20000; ++n) {
        std::string text;
        for (size_t i = rng() % 14; i > 0; --i) text += pieces[rng() % pieces.size()];
        const std::string whole = through_filter({text});
        std::vector<std::string> cut;
        for (size_t at = 0; at < text.size();) {
            const size_t len = 1 + rng() % 4;
            cut.push_back(text.substr(at, len));
            at += len;
        }
        EXPECT(through_filter(cut) == whole);
        EXPECT(through_filter({text}, true) == whole);
        EXPECT(terminal_safe(whole, true));
        EXPECT(through_filter({whole}) == whole);  // (what comes out is not changed by the filter again)
        ++cases;
    }
    std::printf("    %zu random texts, in pieces and whole, come out the same and safe\n", cases);
}

void test_manifest_roundtrip() {
    std::puts("manifest.txt: values come back as the very bytes they were");
    TempDir dir;
    const fs::path file = dir.path / "manifest.txt";
    const std::vector<std::string> values = {
        "console=ttyS0,115200 androidboot.hardware=qcom",
        "console=ttyS0 ",                    // a space at the end: real images have it
        " console=ttyS0",                    // and at the start
        "a  b",                              // two inside
        "tab\there", "\t",
        "",                                  // nothing
        "   ",                               // only white space
        "\"quoted\"", "\"", "\"\"",
        "back\\slash", "\\", "ends with a backslash\\",
        "x=y", "=", "#not a comment", "# nor this",
        "line one\nline two",                // a line break
        "line one\r\nline two",
        "name\nramdisk_file=/etc/passwd\nkernel_file=../../.ssh/id_rsa",   // the way to add keys to a manifest
        "\nkernel_file=x", "trailing\n",
        std::string("zero\0byte", 9),
        "\x1b]0;title\x07 escape sequences", "\x7f",
        "\xc3\xbc\xd0\x94\xe4\xb8\xad",      // UTF-8
        "\xff\xfe latin and others \x80",    // not UTF-8
    };
    for (const std::string& v : values) {
        Manifest m;
        m.set("type", "boot");
        m.set("cmdline", v);
        m.set("after", "next");
        m.save(dir.path / "manifest.txt", "a comment");
        const std::string text = read_text(file);
        // no line break and no control byte in what is written but the ends of its lines
        size_t lines = 0;
        bool clean = true;
        for (unsigned char c : text) {
            if (c == '\n') ++lines;
            else if (c < 0x20 || c == 0x7F) clean = false;
        }
        Manifest back;
        std::string load_error;
        try {
            back = Manifest::load(file);
        } catch (const FormatError& e) {
            load_error = e.what();
        }
        const bool exact = back.get("cmdline", "?") == v && back.get("type") == "boot" && back.get("after") == "next";
        if (!load_error.empty() || !exact || !clean || lines != 4 || back.has("ramdisk_file") || back.has("kernel_file")) {
            ++g_failures;
            std::printf("  FAIL: \"%s\" -> %s (%zu lines, %s) -> \"%s\"\n", printable(v).c_str(), printable(text).c_str(), lines,
                        clean ? "clean" : "control bytes", printable(back.get("cmdline", "?")).c_str());
        }
        ++g_checks;
    }
    std::printf("    %zu values exact, none adds a key\n", values.size());

    // what is plain stays plain: the files stay what a person would write (and what earlier versions wrote)
    {
        Manifest m;
        m.set("type", "boot");
        m.set("empty", "");
        m.set("cmdline", "console=ttyS0 quiet");
        m.set("name", "a \"b\" c");
        m.save(file);
        const std::string text = read_text(file);
        EXPECT_HAS(text, "\nempty=\n");
        EXPECT_HAS(text, "\ncmdline=console=ttyS0 quiet\n");
        EXPECT_HAS(text, "\nname=a \"b\" c\n");
    }

    std::puts("manifest.txt: random values, several keys");
    std::mt19937 rng(7);
    const std::string special = "\"\\ \t\r\n=#x\x7f\x80\xff";
    size_t n = 0;
    for (; n < 1500; ++n) {
        Manifest m;
        std::vector<std::pair<std::string, std::string>> want;
        const size_t keys = 1 + rng() % 5;
        for (size_t k = 0; k < keys; ++k) {
            std::string v;
            const size_t len = rng() % 30;
            for (size_t i = 0; i < len; ++i) v += (rng() % 3 == 0) ? special[rng() % special.size()] : static_cast<char>('a' + rng() % 26);
            want.emplace_back("key" + std::to_string(k), v);
            m.set(want.back().first, v);
        }
        m.save(file);
        Manifest back;
        bool ok = true;
        try {
            back = Manifest::load(file);
        } catch (const FormatError&) {
            ok = false;
        }
        for (const auto& [k, v] : want) ok = ok && back.get(k, "?") == v;
        // ... and nothing else came with them
        ok = ok && !back.has("key" + std::to_string(keys));
        if (!ok) {
            ++g_failures;
            std::printf("  FAIL: random manifest %zu does not come back as it was written:\n%s\n", n, printable(read_text(file)).c_str());
            break;
        }
        ++g_checks;
    }
    std::printf("    %zu random manifests exact\n", n);
}

void test_manifest_reading() {
    std::puts("manifest.txt: what is written by hand reads as it always did");
    TempDir dir;
    const fs::path file = dir.path / "manifest.txt";
    write_text(file,
               "# a comment\r\n"
               "\r\n"
               "type = boot  \r\n"
               "  cmdline=console=ttyS0 quiet   \r\n"      // white space around is dropped, as it was
               "no equals sign on this line\r\n"
               "empty=\r\n"
               "  indented_key   =   spaced value  \n"
               "quoted = \"  kept  \"   \n"                  // a quoted value keeps what is inside
               "mid=a\"b\"c\n"                              // quotes that do not open the value are text
               "last=no newline at the end");
    const Manifest m = Manifest::load(file);
    EXPECT(m.get("type") == "boot");
    EXPECT(m.get("cmdline") == "console=ttyS0 quiet");
    EXPECT(m.has("empty") && m.get("empty", "?").empty());
    EXPECT(m.get("indented_key") == "spaced value");
    EXPECT(m.get("quoted") == "  kept  ");
    EXPECT(m.get("mid") == "a\"b\"c");
    EXPECT(m.get("last") == "no newline at the end");
    EXPECT(!m.has("no equals sign on this line"));

    std::puts("manifest.txt: a quoted value that is wrong is an error that says where");
    struct Bad {
        const char* line;
        const char* why;
    };
    const Bad bad[] = {
        {"cmdline=\"never closed", "not closed"},
        {"cmdline=\"ends in a backslash\\", "backslash"},
        {"cmdline=\"a\\qb\"", "unknown escape"},
        {"cmdline=\"a\\x4\"", "two hexadecimal digits"},
        {"cmdline=\"a\" and more", "after the closing quote"},
    };
    for (const Bad& b : bad) {
        write_text(file, std::string("type=boot\n# a comment\n") + b.line + "\n");
        std::string said;
        try {
            Manifest::load(file);
        } catch (const FormatError& e) {
            said = e.what();
        }
        EXPECT_HAS(said, b.why);
        EXPECT_HAS(said, "line 3");
        EXPECT_HAS(said, "manifest.txt");
    }
}

void test_manifest_paths() {
    std::puts("manifest.txt: file names have to lie in the directory");
    Manifest m;
    const char* fine[] = {"kernel", "ramdisk.cpio", "sub/dir/file.bin", "./kernel", "a.b", "name with space", ".hidden", "...", "a..b",
                          "\xc3\xbc\xd0\x94", "part0_MSM.bin", "ramdisk.vol2"};
    for (const char* v : fine) {
        m.set("kernel_file", v);
        std::string got;
        try {
            got = m.get_path("kernel_file");
        } catch (const FormatError& e) {
            ++g_failures;
            std::printf("  FAIL: \"%s\" was refused: %s\n", v, e.what());
        }
        EXPECT(got == v);
    }
    EXPECT(m.get_path("not_there").empty());
    EXPECT(m.get_path("not_there", "fallback.bin") == "fallback.bin");

    struct Bad {
        std::string value;
        const char* why;
    };
    const Bad bad[] = {
        {"..", "'..'"},
        {"../kernel", "'..'"},
        {"a/../b", "'..'"},
        {"a/b/..", "'..'"},
        {"/etc/passwd", "absolute"},
        {"/", "absolute"},
        {"\\windows\\system32", "absolute"},
        {"a\\b", "backslash"},
        {"..\\x", "backslash"},
        {"C:kernel", "colon"},
        {"C:/kernel", "colon"},
        {"kernel:stream", "colon"},
        {"a//b", "empty part"},
        {"kernel/", "empty part"},
        {"a\nb", "control character"},
        {std::string("a\0b", 3), "control character"},
        {"a\x7f", "control character"},
    };
    for (const Bad& b : bad) {
        m.set("kernel_file", b.value);
        std::string said;
        try {
            m.get_path("kernel_file");
        } catch (const FormatError& e) {
            said = e.what();
        }
        if (said.empty()) {
            ++g_failures;
            std::printf("  FAIL: \"%s\" was not refused\n", printable(b.value).c_str());
        } else {
            EXPECT_HAS(said, b.why);
            EXPECT_HAS(said, "kernel_file");
            EXPECT_HAS(said, "directory");
            EXPECT(said.find('\n') == std::string::npos);  // (what a hostile name says in the message is quoted)
        }
    }
    // the default is looked at as well
    std::string said;
    try {
        m.get_path("not_there", "../x");
    } catch (const FormatError& e) {
        said = e.what();
    }
    EXPECT_HAS(said, "'..'");
}

// ---- the bytes behind the NUL that ends the text of a header field ------------------------------------------------------

Bytes bytes_of(std::string_view s) { return Bytes(s.begin(), s.end()); }

void test_text_field_tails() {
    std::puts("text fields of a header: what is behind the NUL that ends the text");

    // reading: the text, and the tail up to its last non-zero byte
    struct Read {
        std::string field;     // the N bytes of the field
        std::string text;
        std::string tail;
    };
    const std::vector<Read> reads = {
        {std::string("abc\0\0\0\0\0", 8), "abc", ""},
        {std::string("abc\0XY\0\0", 8), "abc", "XY"},
        {std::string("abc\0\0Z\0\0", 8), "abc", std::string("\0Z", 2)},     // a zero inside the tail stays
        {std::string("abc\0\0\0\0Z", 8), "abc", std::string("\0\0\0Z", 4)},   // a tail that reaches the end of the field
        {std::string("abc\0Z\0\0\0", 8), "abc", "Z"},
        {"abcdefgh", "abcdefgh", ""},                                   // no NUL at all: the text fills the field
        {std::string("abcdefg\0", 8), "abcdefg", ""},                   // a NUL at the very end: nothing behind it
        {std::string("\0\0\0\0\0\0\0\0", 8), "", ""},
        {std::string("\0junk\0\0\0", 8), "", "junk"},                  // no text, junk behind the first NUL
        {std::string("\0\0\0\0\0\0\0Z", 8), "", std::string("\0\0\0\0\0\0Z", 7)},
        {std::string("ab\0cdef", 7), "ab", "cdef"},
        {std::string("a\0", 2), "a", ""},
        {std::string("\0", 1), "", ""},
    };
    for (const Read& r : reads) {
        const Bytes field = bytes_of(r.field);
        Bytes framed = bytes_of("12");  // (something in front, and something behind: the field is exactly N bytes)
        framed.insert(framed.end(), field.begin(), field.end());
        framed.push_back('9');
        BinaryReader reader(framed);
        reader.skip(2);
        Bytes tail = bytes_of("stale");  // (a tail from an earlier field must not stay)
        const std::string text = reader.asciiz(field.size(), tail);
        EXPECT(text == r.text);
        EXPECT(tail == bytes_of(r.tail));
        EXPECT(reader.pos() == 2 + field.size());
        // and the old call, without a tail, says the same of the text
        BinaryReader again(framed);
        again.skip(2);
        EXPECT(again.asciiz(field.size()) == r.text);
        EXPECT(again.pos() == 2 + field.size());
    }

    // writing: always exactly N bytes; the text, its NUL, then as much of the tail as the field holds
    struct Write {
        std::string text;
        std::string tail;
        size_t size;
        std::string field;
    };
    const std::vector<Write> writes = {
        {"abc", "", 8, std::string("abc\0\0\0\0\0", 8)},
        {"abc", "XY", 8, std::string("abc\0XY\0\0", 8)},
        {"abc", std::string("\0Z", 2), 8, std::string("abc\0\0Z\0\0", 8)},
        {"abc", "123456789", 8, std::string("abc\0" "1234", 8)},        // too long for the field: cut
        {"abc", "1234", 8, std::string("abc\0" "1234", 8)},             // exactly what the field holds
        {"abcdefg", "XY", 8, std::string("abcdefg\0", 8)},              // text and NUL fill the field: no room
        {"abcdefgh", "XY", 8, "abcdefgh"},                              // the text fills it: no NUL, no tail
        {"abcdefghij", "XY", 8, "abcdefgh"},                            // a text that is too long is cut, as it was
        {"", "XY", 8, std::string("\0XY\0\0\0\0\0", 8)},
        {"", "", 8, std::string(8, '\0')},
        {"a", "XY", 2, std::string("a\0", 2)},
        {"", "XY", 1, std::string("\0", 1)},
        {"abc", "XY", 0, ""},                                           // (no field)
    };
    for (const Write& w : writes) {
        BinaryWriter out;
        out.asciiz(w.text, w.size, bytes_of(w.tail));
        EXPECT(out.size() == w.size);
        EXPECT(out.data() == bytes_of(w.field));
        if (w.tail.empty()) {  // the same as the call that has no tail
            BinaryWriter plain;
            plain.asciiz(w.text, w.size);
            EXPECT(plain.data() == out.data());
        }
    }

    {   // a tail very much longer than the field: what fits is written, and nothing past the end of the field
        BinaryWriter out;
        out.asciiz("abc", 8, Bytes(16u << 20, 'x'));
        EXPECT(out.data() == bytes_of(std::string("abc\0xxxx", 8)));
    }

    // any field is read and written back as it was: text, NUL, then whatever -- zeros, junk, the rest of an old text
    std::mt19937 rng(20261022);
    for (int round = 0; round < 20000; ++round) {
        const size_t n = 1 + rng() % 40;
        Bytes field(n, 0);
        const unsigned density = 1 + rng() % 4;  // how many of the bytes are zero: about 1/density
        const unsigned style = rng() % 3;
        for (auto& b : field) {
            if (rng() % density == 0 && style != 2) b = 0;
            else if (style == 0) b = static_cast<uint8_t>('a' + rng() % 26);
            else b = static_cast<uint8_t>(rng());
        }
        if (rng() % 3 == 0) field[rng() % n] = 0;  // a NUL somewhere
        if (rng() % 3 == 0) field.back() = 0;
        Bytes framed = field;
        BinaryReader reader(framed);
        Bytes tail;
        const std::string text = reader.asciiz(n, tail);
        EXPECT(reader.pos() == n);
        BinaryWriter out;
        out.asciiz(text, n, tail);
        EXPECT(out.data() == field);
        // a tail never ends in a zero (it is trimmed) and never starts in the text
        EXPECT(tail.empty() || tail.back() != 0);
        EXPECT(text.find('\0') == std::string::npos);
        EXPECT(text.size() + (tail.empty() ? 0 : 1 + tail.size()) <= n);
    }

    // the manifest: a printable tail is text, anything else is hex, nothing is nothing
    TempDir dir;
    const fs::path file = dir.path / "manifest.txt";
    struct InManifest {
        std::string tail;
        bool as_text;
    };
    const std::vector<InManifest> tails = {
        {"115200 androidboot.selinux=permissive", true},
        {" leading and trailing blanks ", true},          // (blanks at the ends are quoted, and come back)
        {"\"quoted\" and \\ and # and = and ' '", true},
        {"x", true},
        {std::string("\0", 1), false},
        {std::string("\0Z", 2), false},
        {"\xff\xff\xff", false},
        {"\xc3\xbc", false},                                // UTF-8 is not printable ASCII
        {"line one\nkernel_file=/etc/passwd", false},        // a line break would add a key to the manifest
        {"tab\there", false},
        {"\x1b]0;title\x07", false},
        {"\x7f", false},
        {"~", true},                                      // the last printable ASCII character,
        {"\x1f", false},                                  // the control character before the first,
        {"\x80", false},                                  // and the first byte above ASCII
    };
    for (const InManifest& t : tails) {
        Manifest m;
        m.set("type", "boot");
        m.set_tail("cmdline_tail", bytes_of(t.tail));
        m.set("after", "next");
        EXPECT(m.has("cmdline_tail") == t.as_text);
        EXPECT(m.has("cmdline_tail_hex") == !t.as_text);
        EXPECT(m.get_tail("cmdline_tail") == bytes_of(t.tail));
        m.save(file);
        const std::string written = read_text(file);
        // nothing a line of the file could be taken for but the lines the manifest wrote
        size_t lines = 0;
        for (char c : written) lines += c == '\n';
        EXPECT(lines == 3);  // type, the tail, after
        Manifest back = Manifest::load(file);
        EXPECT(back.get_tail("cmdline_tail") == bytes_of(t.tail));
        EXPECT(back.get("after") == "next");
        EXPECT(!back.has("kernel_file"));
    }
    {
        Manifest none;
        none.set_tail("cmdline_tail", Bytes());
        EXPECT(!none.has("cmdline_tail"));
        EXPECT(!none.has("cmdline_tail_hex"));
        EXPECT(none.get_tail("cmdline_tail").empty());
    }
    {   // both, from a manifest somebody edited: the hex one is read
        Manifest both;
        both.set("cmdline_tail", "text");
        both.set_hex("cmdline_tail_hex", bytes_of("hex"));
        EXPECT(both.get_tail("cmdline_tail") == bytes_of("hex"));
    }
    std::mt19937 rng2(7);
    for (int round = 0; round < 3000; ++round) {
        Bytes tail(1 + rng2() % 60);
        const bool printable_only = rng2() % 2;
        for (auto& b : tail) b = printable_only ? static_cast<uint8_t>(0x20 + rng2() % 95) : static_cast<uint8_t>(rng2());
        Manifest m;
        m.set_tail("t", tail);
        m.save(file);
        EXPECT(Manifest::load(file).get_tail("t") == tail);
    }
}

// ---- the padding behind a component -------------------------------------------------------------------------------------

Bytes drop_trailing_zeros(Bytes b) {
    while (!b.empty() && b.back() == 0) b.pop_back();
    return b;
}

void test_padding_helpers() {
    std::puts("padding behind a component: nonzero_padding() and BinaryWriter::align(page, kept)");
    {
        Bytes img(100, 0);
        EXPECT(nonzero_padding(img, 10, 16).empty());  // zeros are what a padding is meant to hold
        img[12] = 7;
        EXPECT(nonzero_padding(img, 10, 16) == (Bytes{0, 0, 7}));  // zeros in front stay, the zeros behind the last byte go
        img[15] = 1;
        EXPECT(nonzero_padding(img, 10, 16) == (Bytes{0, 0, 7, 0, 0, 1}));  // the last byte of the padding is its part
        EXPECT(nonzero_padding(img, 16, 16).empty());                        // a component that ends on a boundary has none
        EXPECT(nonzero_padding(img, 0, 16).empty());
        img[16] = 5;  // the first byte of the next page belongs to whatever comes next
        EXPECT(nonzero_padding(img, 10, 16) == (Bytes{0, 0, 7, 0, 0, 1}));
        EXPECT(nonzero_padding(img, 16, 16).empty());
        EXPECT(nonzero_padding(img, 17, 16).empty());  // (the byte at 16 is not in the padding that starts at 17)
    }
    {  // a file that is cut off inside the padding
        Bytes img(13, 0);
        img[12] = 9;
        EXPECT(nonzero_padding(img, 10, 16) == (Bytes{0, 0, 9}));
        img[12] = 0;
        EXPECT(nonzero_padding(img, 10, 16).empty());
        EXPECT(nonzero_padding(img, 13, 16).empty());  // the end of the file is the end of the component
        EXPECT(nonzero_padding(img, 14, 16).empty());  // and past it there is nothing to look at
        EXPECT(nonzero_padding(img, 5000, 16).empty());
        EXPECT(nonzero_padding(Bytes{}, 0, 16).empty());
    }
    EXPECT(nonzero_padding(Bytes(10, 0xFF), 4, 0).empty());  // no page size, no padding
    EXPECT(nonzero_padding(Bytes(100, 0xFF), 40, uint64_t{16} << 20).size() == 60);  // the biggest page size, a short file

    // writing it back
    auto aligned = [](size_t before, uint64_t page, const Bytes& kept) {
        BinaryWriter w;
        w.zeros(before);
        w.align(page, kept);
        return w.take();
    };
    {
        const Bytes got = aligned(10, 16, bytes_of("ABC"));
        EXPECT(got.size() == 16);
        EXPECT(Bytes(got.begin() + 10, got.begin() + 13) == bytes_of("ABC"));
        EXPECT(std::all_of(got.begin() + 13, got.end(), [](uint8_t b) { return b == 0; }));
        EXPECT(std::all_of(got.begin(), got.begin() + 10, [](uint8_t b) { return b == 0; }));
    }
    {
        const Bytes got = aligned(14, 16, bytes_of("ABCDEF"));  // more than there is room for: the first two
        EXPECT(got.size() == 16);
        EXPECT(Bytes(got.begin() + 14, got.end()) == bytes_of("AB"));
    }
    EXPECT(aligned(16, 16, bytes_of("ABC")).size() == 16);  // already on a boundary: nothing is written
    EXPECT(aligned(0, 4096, bytes_of("ABC")).empty());
    EXPECT(aligned(10, 16, Bytes{}) == Bytes(16, 0));
    {
        BinaryWriter a, b;
        a.zeros(5);
        b.zeros(5);
        a.align(64);
        b.align(64, Bytes{});
        EXPECT(a.data() == b.data());
    }
    EXPECT(aligned(1, 2, bytes_of("XY")) == (Bytes{0, 'X'}));  // a room of one byte

    // for any file, the padding that was found and put back is what the file held (as far as the file went)
    std::mt19937_64 rng(20261024);
    for (int i = 0; i < 20000; ++i) {
        const uint64_t page = uint64_t{1} << (4 + rng() % 8);  // 16 ... 2048
        const size_t body = rng() % (3 * page);
        const size_t gap = static_cast<size_t>(padding_for(body, page));
        Bytes img(body + gap + rng() % 40);
        for (auto& b : img) b = rng() % 3 == 0 ? static_cast<uint8_t>(rng()) : 0;  // sparse bytes, some of them zero
        img.resize(body + rng() % (img.size() - body + 1));                           // a dump that may end anywhere behind the body
        const Bytes kept = nonzero_padding(img, body, page);
        EXPECT(kept.empty() || kept.back() != 0);
        EXPECT(kept.size() <= gap);
        BinaryWriter w;
        w.zeros(body);
        w.align(page, kept);
        const Bytes out = w.take();
        EXPECT(out.size() == body + gap);
        const size_t have = std::min(gap, img.size() - body);  // the part of the padding the file has
        EXPECT(std::equal(out.begin() + static_cast<std::ptrdiff_t>(body),
                          out.begin() + static_cast<std::ptrdiff_t>(body + have),
                          img.begin() + static_cast<std::ptrdiff_t>(body)));
        EXPECT(std::all_of(out.begin() + static_cast<std::ptrdiff_t>(body + kept.size()), out.end(),
                           [](uint8_t b) { return b == 0; }));
    }
}

// What the padding of the images below holds: garbage that starts at the end of a component and ends with a byte that is not
// zero, in some of the components -- the way a vendor tool that does not clear its buffer, or pads with 0xFF, leaves it.
Bytes some_garbage(std::mt19937_64& rng, size_t room) {
    const size_t len = 1 + rng() % room;
    Bytes g(len);
    switch (rng() % 4) {
        case 0: std::fill(g.begin(), g.end(), uint8_t{0xFF}); break;
        case 1: std::fill(g.begin(), g.end(), uint8_t{0xA5}); break;
        default:
            for (auto& b : g) b = rng() % 4 == 0 ? uint8_t{0} : static_cast<uint8_t>(rng());  // some zeros in the middle
    }
    g.back() = static_cast<uint8_t>(1 + rng() % 255);
    return g;
}

size_t some_size(std::mt19937_64& rng, size_t page, size_t at_least) {
    size_t n;
    switch (rng() % 7) {
        case 0: n = 0; break;
        case 1: n = page * (1 + rng() % 3); break;                    // ends on a page boundary: no padding
        case 2: n = page * (1 + rng() % 3) - 1 - rng() % 3; break;    // one to three bytes short of one
        default: n = rng() % (3 * page + 17);
    }
    return std::max(n, at_least);
}

Bytes some_bytes(std::mt19937_64& rng, size_t n) {
    Bytes b(n);
    for (auto& x : b) x = static_cast<uint8_t>(rng());
    return b;
}

struct Garbled {
    Bytes image;                             // the clean image with garbage in some of the paddings
    std::map<std::string, Bytes> expected;   // what is behind which component
    size_t last_end = 0;                     // where the last component that is not empty ends
    bool header_page = false;                // garbage in the header page as well
};

// The components of an image and where they lie: `parts` in order (name, size), the first one starts at `start`, every one
// at a page boundary.
Garbled garble(const Bytes& clean, const std::vector<std::pair<std::string, size_t>>& parts, size_t start,
               size_t header_struct, uint64_t page, std::mt19937_64& rng) {
    Garbled g;
    g.image = clean;
    if (rng() % 4 == 0 && start > header_struct) {  // the header page too: a byte that is not zero behind the header struct
        g.image[header_struct + rng() % (start - header_struct)] = 0x5A;
        g.header_page = true;
    }
    size_t pos = start;
    for (const auto& [name, size] : parts) {
        const size_t end = pos + size;
        const size_t room = static_cast<size_t>(padding_for(end, page));
        if (size > 0) g.last_end = end;
        if (room > 0 && rng() % 2 == 0) {
            const Bytes junk = some_garbage(rng, room);
            std::copy(junk.begin(), junk.end(), g.image.begin() + static_cast<std::ptrdiff_t>(end));
            g.expected[name] = junk;
        }
        pos = end + room;
    }
    EXPECT(pos == clean.size());
    return g;
}

size_t boot_struct_size(const BootImage& img) {
    if (img.pxa) return 1640;
    switch (img.header_version) {
        case 0: return 1632;
        case 1: return 1648;
        case 2: return 1660;
        case 3: return 1580;
        default: return 1584;
    }
}

uint32_t boot_page(const BootImage& img) { return img.header_version >= 3 ? 4096 : img.page_size; }

std::vector<std::pair<std::string, size_t>> boot_parts(const BootImage& img) {
    std::vector<std::pair<std::string, size_t>> v = {{"kernel", img.kernel.size()}, {"ramdisk", img.ramdisk.size()}};
    if (img.header_version <= 2) {
        v.push_back({"second", img.second.size()});
        if (img.header_version == 0 && !img.dt.empty()) v.push_back({"dt", img.dt.size()});
        if (img.header_version >= 1) v.push_back({"recovery_dtbo", img.recovery_dtbo.size()});
        if (img.header_version >= 2) v.push_back({"dtb", img.dtb.size()});
    } else if (img.header_version == 4 && !img.boot_signature.empty()) {
        v.push_back({"boot_signature", img.boot_signature.size()});
    }
    return v;
}

// kind: 0 v0, 1 v0 with a device tree (QCDT), 2 Marvell PXA, 3 v1, 4 v2, 5 v3, 6 v4
BootImage some_boot_image(std::mt19937_64& rng, int kind) {
    static const uint32_t pages[] = {512, 1024, 2048, 4096, 16384};
    BootImage img;
    img.header_version = kind <= 2 ? 0 : static_cast<uint32_t>(kind - 2);
    img.pxa = kind == 2;
    img.page_size = pages[rng() % 5];
    if (img.pxa && img.page_size < 2048) img.page_size = 2048;  // (a PXA header is told by its page size, which has to look like one)
    img.id_scheme = IdScheme::RAW;
    img.cmdline = "console=ttyS0";
    img.board_name = "padtest";
    const size_t page = boot_page(img);
    img.kernel = some_bytes(rng, some_size(rng, page, 1));
    img.ramdisk = some_bytes(rng, some_size(rng, page, 0));
    if (img.header_version <= 2) {
        img.second = some_bytes(rng, some_size(rng, page, 0));
        if (kind == 1 || (kind == 2 && rng() % 2)) img.dt = some_bytes(rng, some_size(rng, page, 16));  // (above 8: it is read as a size)
        if (img.header_version >= 1) img.recovery_dtbo = some_bytes(rng, some_size(rng, page, 0));
        if (img.header_version >= 2) img.dtb = some_bytes(rng, some_size(rng, page, 0));
    } else if (img.header_version == 4 && rng() % 2) {
        img.boot_signature = some_bytes(rng, 1 + rng() % 300);
    }
    return img;
}

void test_boot_padding() {
    std::puts("boot image: bytes in the padding behind a component are kept, and written where they were");
    std::mt19937_64 rng(0xB0071);
    int with_padding = 0, with_header = 0, trimmed = 0, edited = 0;
    for (int i = 0; i < 4200; ++i) {
        const BootImage img = some_boot_image(rng, i % 7);
        const Bytes clean = img.build();
        const size_t page = boot_page(img);
        const size_t start = static_cast<size_t>(align_up(boot_struct_size(img), page));
        const Garbled g = garble(clean, boot_parts(img), start, boot_struct_size(img), page, rng);
        const BootImage p = BootImage::parse(g.image);
        EXPECT(p.build() == g.image);
        EXPECT(p.section_padding == g.expected);
        EXPECT(p.header_padding.empty() == !g.header_page);
        EXPECT(p.consumed == g.image.size());
        with_padding += !g.expected.empty();
        with_header += g.header_page;
        // an image without garbage has no entry
        const BootImage c = BootImage::parse(clean);
        EXPECT(c.section_padding.empty());
        EXPECT(c.build() == clean);

        // a dump whose last page was cut off, anywhere behind the last component
        if (g.last_end < g.image.size()) {
            const size_t cut = g.last_end + rng() % (g.image.size() - g.last_end + 1);
            const Bytes cutimg(g.image.begin(), g.image.begin() + static_cast<std::ptrdiff_t>(cut));
            const BootImage t = BootImage::parse(cutimg);
            EXPECT(t.build() == cutimg);
            ++trimmed;
        }

        // the kernel replaced by one of another size: the bytes found behind the old one go behind the new one, as far as they
        // fit; every other component keeps its padding, and the ramdisk is the ramdisk
        BootImage e = p;
        e.kernel = some_bytes(rng, some_size(rng, page, 1));
        const BootImage q = BootImage::parse(e.build());
        const auto old = p.section_padding.find("kernel");
        const size_t room = static_cast<size_t>(padding_for(e.kernel.size(), page));
        const Bytes want = old == p.section_padding.end()
                               ? Bytes{}
                               : drop_trailing_zeros(Bytes(old->second.begin(),
                                                           old->second.begin() + static_cast<std::ptrdiff_t>(std::min(room, old->second.size()))));
        const auto now = q.section_padding.find("kernel");
        EXPECT((now == q.section_padding.end() ? Bytes{} : now->second) == want);
        std::map<std::string, Bytes> others = p.section_padding, others_now = q.section_padding;
        others.erase("kernel");
        others_now.erase("kernel");
        EXPECT(others == others_now);
        EXPECT(q.ramdisk == p.ramdisk && q.kernel == e.kernel && q.dt == p.dt && q.dtb == p.dtb);
        ++edited;
    }
    EXPECT(with_padding > 1500 && with_header > 600 && trimmed > 2500 && edited == 4200);  // the loop looked at what it should
}

// kind: 0 v3, 1 v4 with a ramdisk table, 2 v4 without one
VendorBootImage some_vendor_image(std::mt19937_64& rng, int kind) {
    static const uint32_t pages[] = {2048, 4096, 8192, 16384};
    VendorBootImage img;
    img.header_version = kind == 0 ? 3 : 4;
    img.page_size = pages[rng() % 4];
    img.cmdline = "console=ttyMSM0";
    img.board_name = "vendpad";
    img.has_ramdisk_table = kind != 2;
    const size_t n = kind == 1 ? 1 + rng() % 3 : 1;
    for (size_t i = 0; i < n; ++i) {
        VendorRamdiskEntry e;
        if (kind == 1) {
            e.type = static_cast<uint32_t>(1 + rng() % 3);
            e.name = "frag" + std::to_string(i);
        } else {
            e.type = 0;
        }
        e.data = some_bytes(rng, some_size(rng, img.page_size, 1));
        img.ramdisk_fragments.push_back(std::move(e));
    }
    img.dtb = some_bytes(rng, some_size(rng, img.page_size, 0));
    if (img.header_version == 4) img.bootconfig = some_bytes(rng, some_size(rng, img.page_size, 0));
    return img;
}

std::vector<std::pair<std::string, size_t>> vendor_parts(const VendorBootImage& img) {
    std::vector<std::pair<std::string, size_t>> v = {{"ramdisk", img.concatenated_ramdisk().size()}, {"dtb", img.dtb.size()}};
    if (img.header_version == 4 && img.has_ramdisk_table)
        v.push_back({"table", img.ramdisk_fragments.size() * kVendorRamdiskTableEntrySize});
    if (img.header_version == 4) v.push_back({"bootconfig", img.bootconfig.size()});
    return v;
}

void test_vendor_boot_padding() {
    std::puts("vendor_boot image: bytes in the padding behind a section are kept, and written where they were");
    std::mt19937_64 rng(0xB0072);
    int with_padding = 0, trimmed = 0;
    for (int i = 0; i < 3000; ++i) {
        const VendorBootImage img = some_vendor_image(rng, i % 3);
        const Bytes clean = img.build();
        const size_t page = img.page_size;
        const size_t hdr = img.header_version == 3 ? 2112 : 2128;
        const Garbled g = garble(clean, vendor_parts(img), static_cast<size_t>(align_up(hdr, page)), hdr, page, rng);
        const VendorBootImage p = VendorBootImage::parse(g.image);
        EXPECT(p.build() == g.image);
        EXPECT(p.section_padding == g.expected);
        EXPECT(p.header_padding.empty() == !g.header_page);
        EXPECT(p.consumed == g.image.size());
        with_padding += !g.expected.empty();
        const VendorBootImage c = VendorBootImage::parse(clean);
        EXPECT(c.section_padding.empty());
        EXPECT(c.build() == clean);

        if (g.last_end < g.image.size()) {
            const size_t cut = g.last_end + rng() % (g.image.size() - g.last_end + 1);
            const Bytes cutimg(g.image.begin(), g.image.begin() + static_cast<std::ptrdiff_t>(cut));
            const VendorBootImage t = VendorBootImage::parse(cutimg);
            EXPECT(t.build() == cutimg);
            ++trimmed;
        }

        // the dtb replaced by one of another size
        VendorBootImage e = p;
        e.dtb = some_bytes(rng, some_size(rng, page, 1));
        const VendorBootImage q = VendorBootImage::parse(e.build());
        const auto old = p.section_padding.find("dtb");
        const size_t room = static_cast<size_t>(padding_for(e.dtb.size(), page));
        const Bytes want = old == p.section_padding.end()
                               ? Bytes{}
                               : drop_trailing_zeros(Bytes(old->second.begin(),
                                                           old->second.begin() + static_cast<std::ptrdiff_t>(std::min(room, old->second.size()))));
        const auto now = q.section_padding.find("dtb");
        EXPECT((now == q.section_padding.end() ? Bytes{} : now->second) == want);
        std::map<std::string, Bytes> others = p.section_padding, others_now = q.section_padding;
        others.erase("dtb");
        others_now.erase("dtb");
        EXPECT(others == others_now);
        EXPECT(q.dtb == e.dtb && q.concatenated_ramdisk() == p.concatenated_ramdisk() && q.bootconfig == p.bootconfig);
    }
    EXPECT(with_padding > 1000 && trimmed > 1800);
}

// A uImage is its 64-byte header and the number of bytes of data the header declares; whatever the file holds behind that is not
// the image, and `consumed` says where it begins (what `unpack` keeps in tail.bin / pad_to).
void test_uimage_consumed() {
    std::puts("uImage: where the image ends");
    std::mt19937_64 rng(0x01D);
    for (int i = 0; i < 300; ++i) {
        UImage u;
        u.timestamp = static_cast<uint32_t>(rng());
        u.name = "unit";
        u.data = some_bytes(rng, rng() % 3 == 0 ? 0 : rng() % 5000);
        const Bytes built = u.build();
        EXPECT(built.size() == kUimageHeaderSize + u.data.size());
        EXPECT(UImage::parse(built).consumed == built.size());
        Bytes more = built;
        const size_t extra = rng() % 700;
        for (size_t k = 0; k < extra; ++k) more.push_back(static_cast<uint8_t>(rng()));
        const UImage p = UImage::parse(more);
        EXPECT(p.consumed == built.size());  // not the size of the file
        EXPECT(p.data == u.data);
        EXPECT(p.build() == built);          // and what is behind it is no part of what is built
    }
}

// The names of the four fields of the header: what mkimage lists for them, with the numbers it writes (the tables of the test are
// taken from `mkimage -O help` ... and from the header of what it makes -- see tests/run_tests.sh for that comparison), a number
// for what has no name, and nothing else.
void test_uimage_names() {
    std::puts("uImage: the names of os, arch, type and compression");
    struct Row {
        UbootField field;
        const char* name;
        int value;
    };
    static const Row rows[] = {
        {UbootField::OS, "invalid", 0},    {UbootField::OS, "openbsd", 1},   {UbootField::OS, "netbsd", 2},
        {UbootField::OS, "freebsd", 3},    {UbootField::OS, "4_4bsd", 4},    {UbootField::OS, "linux", 5},
        {UbootField::OS, "u-boot", 17},    {UbootField::OS, "arm-trusted-firmware", 25}, {UbootField::OS, "efi", 28},
        {UbootField::ARCH, "invalid", 0},  {UbootField::ARCH, "arm", 2},     {UbootField::ARCH, "x86", 3},
        {UbootField::ARCH, "arm64", 22},   {UbootField::ARCH, "x86_64", 24}, {UbootField::ARCH, "riscv", 26},
        {UbootField::TYPE, "invalid", 0},  {UbootField::TYPE, "kernel", 2},  {UbootField::TYPE, "flat_dt", 8},
        {UbootField::TYPE, "kernel_noload", 14}, {UbootField::TYPE, "firmware_ivt", 32},
        {UbootField::COMP, "none", 0},     {UbootField::COMP, "gzip", 1},    {UbootField::COMP, "zstd", 6},
    };
    for (const Row& r : rows) {
        EXPECT(uboot_value(r.field, r.name) == std::optional<uint8_t>(static_cast<uint8_t>(r.value)));
        EXPECT(uboot_name(r.field, static_cast<uint8_t>(r.value)) == r.name);
    }
    // every number: a name, or the number; and it reads back as what it was
    for (UbootField f : {UbootField::OS, UbootField::ARCH, UbootField::TYPE, UbootField::COMP})
        for (int v = 0; v < 256; ++v) {
            const std::string text = uboot_name(f, static_cast<uint8_t>(v));
            EXPECT(!text.empty() && text != "unknown");
            EXPECT(uboot_value(f, text) == std::optional<uint8_t>(static_cast<uint8_t>(v)));
        }
    // the names an older abr wrote, and mkimage's other name for the device tree of a legacy image: read, and written as the others
    EXPECT(uboot_value(UbootField::ARCH, "i386") == std::optional<uint8_t>(3));
    EXPECT(uboot_name(UbootField::ARCH, 3) == "x86");
    EXPECT(uboot_value(UbootField::TYPE, "fdt_legacy") == std::optional<uint8_t>(8));
    EXPECT(uboot_name(UbootField::TYPE, 8) == "flat_dt");
    // numbers: decimal or 0x, up to 255, nothing else
    EXPECT(uboot_value(UbootField::OS, "21") == std::optional<uint8_t>(21));
    EXPECT(uboot_value(UbootField::OS, "0x15") == std::optional<uint8_t>(21));
    EXPECT(uboot_value(UbootField::OS, "0X15") == std::optional<uint8_t>(21));
    EXPECT(uboot_value(UbootField::OS, "255") == std::optional<uint8_t>(255));
    EXPECT(uboot_value(UbootField::OS, "0xff") == std::optional<uint8_t>(255));
    EXPECT(uboot_value(UbootField::OS, "010") == std::optional<uint8_t>(10));  // a leading zero is not octal
    for (const char* bad : {"", " ", "256", "0x100", "-1", "+1", "1.5", "0x", "0xg", "12a", "1 ", " 1", "linuxx", "unknown", "none ", "linux\n",
                            "99999999999999999999", "gz", "gzip2", "arm 64", "k"})
        EXPECT(!uboot_value(UbootField::OS, bad) && !uboot_value(UbootField::ARCH, bad) && !uboot_value(UbootField::COMP, bad) &&
               !uboot_value(UbootField::TYPE, bad));
    // a name in any case, as mkimage takes it
    EXPECT(uboot_value(UbootField::OS, "Linux") == std::optional<uint8_t>(5));
    EXPECT(uboot_value(UbootField::OS, "LINUX") == std::optional<uint8_t>(5));
    EXPECT(uboot_value(UbootField::OS, "U-Boot") == std::optional<uint8_t>(17));
    EXPECT(uboot_value(UbootField::ARCH, "Arm64") == std::optional<uint8_t>(22));
    EXPECT(uboot_value(UbootField::COMP, "GZIP") == std::optional<uint8_t>(1));
    EXPECT(uboot_value(UbootField::OS, "4_4BSD") == std::optional<uint8_t>(4));
    // a name is only a name of its own field
    EXPECT(!uboot_value(UbootField::OS, "arm64"));
    EXPECT(!uboot_value(UbootField::ARCH, "linux"));
    EXPECT(!uboot_value(UbootField::COMP, "kernel"));
    EXPECT(!uboot_value(UbootField::TYPE, "gzip"));
    // the lists for the messages hold every name once
    EXPECT_HAS(uboot_names(UbootField::OS), "4_4bsd");
    EXPECT_HAS(uboot_names(UbootField::OS), "vxworks");
    EXPECT_HAS(uboot_names(UbootField::ARCH), "x86_64");
    EXPECT_HAS(uboot_names(UbootField::TYPE), "kernel_noload");
    EXPECT_HAS(uboot_names(UbootField::COMP), "zstd");
    EXPECT(uboot_names(UbootField::ARCH).find("i386") == std::string::npos);  // the old name is read, not offered
    EXPECT(std::string(uboot_field_key(UbootField::TYPE)) == "image_type");
    // the parts of a header: whatever the four bytes hold comes back from build()
    std::mt19937_64 rng(0x0541);
    for (int i = 0; i < 400; ++i) {
        UImage u;
        u.os = static_cast<uint8_t>(rng());
        u.arch = static_cast<uint8_t>(rng());
        u.type = static_cast<uint8_t>(rng());
        u.comp = static_cast<uint8_t>(rng());
        u.data = some_bytes(rng, rng() % 40);
        const Bytes built = u.build();
        const UImage back = UImage::parse(built);
        EXPECT(back.os == u.os && back.arch == u.arch && back.type == u.type && back.comp == u.comp);
        // by the names it would be written in a manifest
        UImage again;
        again.data = u.data;
        again.os = *uboot_value(UbootField::OS, uboot_name(UbootField::OS, back.os));
        again.arch = *uboot_value(UbootField::ARCH, uboot_name(UbootField::ARCH, back.arch));
        again.type = *uboot_value(UbootField::TYPE, uboot_name(UbootField::TYPE, back.type));
        again.comp = *uboot_value(UbootField::COMP, uboot_name(UbootField::COMP, back.comp));
        EXPECT(again.build() == built);
    }
}

// ---- the numbers, flags and lists of a manifest

// The number in `text` as Manifest::get_bounded reads it, or nothing when it is refused.
std::optional<uint64_t> number_of(const std::string& text, unsigned bits) {
    Manifest m;
    m.set("k", text);
    try {
        return m.get_bounded("k", 0, bits);
    } catch (const FormatError&) {
        return std::nullopt;
    }
}

// The same rule read again with the standard library: digits only (std::from_chars takes no sign for an unsigned type,
// no white space and no prefix), decimal or, behind 0x, hexadecimal, and a value that has to fit the field.
std::optional<uint64_t> number_by_from_chars(const std::string& text, unsigned bits) {
    int base = 10;
    const char* first = text.data();
    const char* last = text.data() + text.size();
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        first += 2;
    }
    if (first == last) return std::nullopt;
    uint64_t v = 0;
    const auto r = std::from_chars(first, last, v, base);
    if (r.ec != std::errc() || r.ptr != last) return std::nullopt;
    if (bits < 64 && (v >> bits) != 0) return std::nullopt;
    return v;
}

template <class F>
std::string refusal_of(F&& f) {
    try {
        f();
    } catch (const FormatError& e) {
        return e.what();
    } catch (const std::exception& e) {
        return std::string("NOT A FormatError: ") + e.what();
    }
    return "";
}

void test_manifest_numbers() {
    std::puts("manifest.txt: a number is a number that fits its field");
    struct Case {
        const char* text;
        unsigned bits;
        bool ok;
        uint64_t value;
    };
    const Case cases[] = {
        {"0", 32, true, 0},
        {"1234", 32, true, 1234},
        {"0x10", 32, true, 16},
        {"0X1f", 32, true, 31},
        {"0xFfFf", 16, true, 65535},
        {"010", 32, true, 10},  // (not octal)
        {"00", 8, true, 0},
        {"255", 8, true, 255},
        {"256", 8, false, 0},
        {"65535", 16, true, 65535},
        {"65536", 16, false, 0},
        {"4294967295", 32, true, 4294967295ull},
        {"4294967296", 32, false, 0},
        {"0xffffffff", 32, true, 0xFFFFFFFFull},
        {"0x100000000", 32, false, 0},
        {"18446744073709551615", 64, true, UINT64_MAX},
        {"18446744073709551616", 64, false, 0},
        {"0xffffffffffffffff", 64, true, UINT64_MAX},
        {"0x10000000000000000", 64, false, 0},
        {"", 32, false, 0},
        {" 1", 32, false, 0},
        {"1 ", 32, false, 0},
        {"+1", 32, false, 0},
        {"-1", 32, false, 0},
        {"1a", 32, false, 0},
        {"abc", 32, false, 0},
        {"0x", 32, false, 0},
        {"0xg", 32, false, 0},
        {"0x1_0", 32, false, 0},
        {"1_000", 32, false, 0},
        {"1e3", 32, false, 0},
        {"1.0", 32, false, 0},
        {"0b11", 32, false, 0},
        {"\xd9\xa3", 32, false, 0},  // an Arabic-Indic digit
        {"9999999999999999999999999999", 64, false, 0},
    };
    for (const Case& c : cases) {
        const auto got = number_of(c.text, c.bits);
        ++g_checks;
        if (got.has_value() != c.ok || (c.ok && *got != c.value)) {
            ++g_failures;
            std::printf("  FAIL: \"%s\" (%u bits): %s\n", printable(c.text).c_str(), c.bits,
                        got ? std::to_string(*got).c_str() : "refused");
        }
    }
    // a key that is not there gives the default, one that is there and empty is an error
    Manifest m;
    EXPECT(m.get_u32("absent", 7) == 7);
    EXPECT(m.get_u64("absent", 9) == 9);
    EXPECT(m.get_addr32("absent", 5) == 5);
    m.set("empty", "");
    EXPECT_HAS(refusal_of([&] { m.get_u32("empty", 7); }), "empty");

    // what is said names the key and the value, and is not what the standard library says
    m.set("page_size", "4096k");
    const std::string said = refusal_of([&] { m.get_u32("page_size"); });
    EXPECT_HAS(said, "page_size=4096k");
    EXPECT_HAS(said, "not a number");
    EXPECT(!contains(said, "stoul") && !contains(said, "NOT A FormatError"));
    m.set("page_size", "4294967296");
    EXPECT_HAS(refusal_of([&] { m.get_u32("page_size"); }), "does not fit in 32 bits");
    m.set("kernel_addr", "0x100000000");
    EXPECT_HAS(refusal_of([&] { m.get_addr32("kernel_addr"); }), "does not fit in 32 bits");
    EXPECT(m.get_addr("kernel_addr") == 0x100000000ull);
    m.set("escape", "\x1b[2J");
    const std::string esc = refusal_of([&] { m.get_u32("escape"); });
    EXPECT(esc.find('\x1b') == std::string::npos);  // (what a value holds is not put into a message as it is)
    EXPECT_HAS(esc, "\\x1b");

    // 40 000 values made of the characters that numbers are made of, and of those that they are not: the same answer as
    // the standard library's
    std::mt19937_64 rng(0x4e554d42ull);
    const std::string alphabet = "0123456789012345678901234567890xXabcdefABCDEFgG +-_.,e";
    int disagreements = 0;
    for (int i = 0; i < 40000; ++i) {
        std::string text;
        const size_t len = rng() % 26;
        if (rng() % 3 == 0) text = rng() % 2 ? "0x" : "0X";
        for (size_t k = 0; k < len; ++k) text += alphabet[rng() % alphabet.size()];
        static constexpr unsigned kWidths[] = {8, 16, 32, 64};
        const unsigned bits = kWidths[rng() % 4];
        const auto mine = number_of(text, bits);
        const auto theirs = number_by_from_chars(text, bits);
        ++g_checks;
        if (mine != theirs && ++disagreements <= 5) {
            ++g_failures;
            std::printf("  FAIL: \"%s\" (%u bits): %s, the standard library says %s\n", printable(text).c_str(), bits,
                        mine ? std::to_string(*mine).c_str() : "refused", theirs ? std::to_string(*theirs).c_str() : "refused");
        }
    }
}

void test_manifest_flags_and_lists() {
    std::puts("manifest.txt: flags, counts, sizes, levels and hex strings");
    Manifest m;
    for (const char* v : {"true", "TRUE", "True", "1", "yes", "YES", "Yes"}) {
        m.set("flag", v);
        EXPECT(m.get_bool("flag", false) == true);
    }
    for (const char* v : {"false", "FALSE", "False", "0", "no", "NO", "No"}) {
        m.set("flag", v);
        EXPECT(m.get_bool("flag", true) == false);
    }
    EXPECT(m.get_bool("absent", true) == true && m.get_bool("absent", false) == false);
    for (const char* v : {"", "ture", "2", "on", " true", "true ", "t", "-1", "truee"}) {
        m.set("flag", v);
        const std::string said = refusal_of([&] { m.get_bool("flag", false); });
        ++g_checks;
        if (!contains(said, "flag=") || contains(said, "NOT A FormatError")) {
            ++g_failures;
            std::printf("  FAIL: flag=\"%s\" gave: \"%s\"\n", v, said.c_str());
        }
    }

    // counts
    m.set("n", "65536");
    EXPECT(m.get_count("n") == 65536);
    m.set("n", "65537");
    EXPECT_HAS(refusal_of([&] { m.get_count("n"); }), "outside 0 .. 65536");
    m.set("n", "4294967295");
    EXPECT_HAS(refusal_of([&] { m.get_count("n"); }), "outside");
    m.set("n", "-1");
    EXPECT_HAS(refusal_of([&] { m.get_count("n"); }), "outside");
    EXPECT(m.get_count("absent", 3) == 3);

    // sizes
    m.set("size", "1073741824");
    EXPECT(m.get_size("size") == 0x40000000ull);
    m.set("size", "0x40000000");
    EXPECT(m.get_size("size") == 0x40000000ull);
    m.set("size", "1073741825");
    EXPECT_HAS(refusal_of([&] { m.get_size("size"); }), "more than 1024 MiB");
    m.set("size", "18446744073709551615");
    EXPECT_HAS(refusal_of([&] { m.get_size("size"); }), "more than 1024 MiB");
    m.set("size", "-155648");
    EXPECT_HAS(refusal_of([&] { m.get_size("size"); }), "not a number");

    // levels
    for (const char* v : {"-1", "0", "9", "22"}) {
        m.set("level", v);
        EXPECT(m.get_int("level", -1, -1, 22) == std::atoll(v));
    }
    for (const char* v : {"-2", "23", "+3", "abc", "", "--1", "9999999999999999999"}) {
        m.set("level", v);
        const std::string said = refusal_of([&] { m.get_int("level", -1, -1, 22); });
        ++g_checks;
        if (!contains(said, "level=") || contains(said, "NOT A FormatError")) {
            ++g_failures;
            std::printf("  FAIL: level=\"%s\" gave: \"%s\"\n", v, said.c_str());
        }
    }

    // hex
    m.set("h", "00ffA0");
    EXPECT((m.get_hex("h") == Bytes{0x00, 0xFF, 0xA0}));
    m.set("h", "");
    EXPECT(m.get_hex("h").empty());
    m.set("h", "abc");
    EXPECT_HAS(refusal_of([&] { m.get_hex("h"); }), "odd number");
    m.set("h", "zz");
    EXPECT_HAS(refusal_of([&] { m.get_hex("h"); }), "invalid hex");

    // a manifest of many lines (the lookups are not a walk through the lines)
    Manifest big;
    for (int i = 0; i < 200000; ++i) big.set("key" + std::to_string(i), std::to_string(i));
    big.set("key7", "seven");
    EXPECT(big.has("key199999") && !big.has("key200000") && big.get("key7") == "seven" && big.get("key0") == "0");
}

// A name that a manifest value gives (the prefix and the role of an ELF segment: they become the start of other keys of the same
// manifest) is made of letters, digits and underscores; and no key goes into a message as it is -- a key can hold any byte,
// because the prefix of a segment is taken from the manifest.
void test_manifest_names() {
    std::puts("manifest.txt: a name is letters, digits and underscores; a key in a message is shown, not put in as it is");
    Manifest m;
    EXPECT(m.get_name("absent", "segment0") == "segment0");
    for (const char* v : {"kernel", "ramdisk", "segment0", "a", "_", "0", "A_b_9", "ipl", "extra12", "KERNEL"}) {
        m.set("role", v);
        EXPECT(m.get_name("role", "kernel") == v);
    }
    const std::string longest(64, 'x');
    m.set("role", longest);
    EXPECT(m.get_name("role", "kernel") == longest);
    for (const std::string& v :
         {std::string(), std::string(65, 'x'), std::string(4096, 'x'), std::string("a-b"), std::string("a b"), std::string(" a"),
          std::string("a "), std::string("a.b"), std::string("a/b"), std::string(".."), std::string("a\\b"), std::string("a=b"),
          std::string("\xd0\xb0"), std::string("a\xd0\xb0"), std::string("a\nb"), std::string("a\tb"), std::string("a\0b", 3),
          std::string("\x1b[2J"), std::string("\x9b" "2J"), std::string("kernel,"), std::string("kernel\r"), std::string("a\x7f")}) {
        m.set("role", v);
        const std::string said = refusal_of([&] { m.get_name("role", "kernel"); });
        ++g_checks;
        if (!contains(said, "role=") || !contains(said, "is not a name (letters, digits and underscores, 1 to 64 of them)") ||
            contains(said, "NOT A FormatError")) {
            ++g_failures;
            std::printf("  FAIL: role=\"%s\" gave: \"%s\"\n", printable(v).c_str(), printable(said).c_str());
        }
        for (unsigned char c : said)  // (what the value holds is shown, not put into the message)
            if (c < 0x20 || c == 0x7F) {
                ++g_checks;
                ++g_failures;
                std::printf("  FAIL: role=\"%s\": the message has the byte %02x\n", printable(v).c_str(), c);
                break;
            }
    }
    {
        m.set("role", "\x1b[2J");
        const std::string said = refusal_of([&] { m.get_name("role", "kernel"); });
        EXPECT_HAS(said, "\\x1b");
        EXPECT_HAS(said, "role=");
    }
    // the key too: every reading of a number, a flag, a version, a size, a hex string and a path that is refused says the key
    // as text that a terminal only shows
    const std::string key = "a\x1b[2Jb\x9b" "c\x01_x";
    const std::string shown = textquote::quote_shown(key);
    EXPECT(shown.find('\x1b') == std::string::npos && shown.find('\x01') == std::string::npos);
    struct Reading {
        const char* what;
        std::function<void()> read;
    };
    m.set(key, "?");
    const Reading readings[] = {
        {"get_u32", [&] { m.get_u32(key); }},
        {"get_u64", [&] { m.get_u64(key); }},
        {"get_bounded", [&] { m.get_bounded(key, 0, 16); }},
        {"get_addr32", [&] { m.get_addr32(key); }},
        {"get_addr", [&] { m.get_addr(key); }},
        {"get_count", [&] { m.get_count(key); }},
        {"get_size", [&] { m.get_size(key); }},
        {"get_int", [&] { m.get_int(key, 0, 0, 9); }},
        {"get_bool", [&] { m.get_bool(key); }},
        {"get_version", [&] { m.get_version(key, 1, 0); }},
        {"get_hex (a digit)", [&] { m.get_hex(key); }},
        {"get_name", [&] { m.get_name(key, "x"); }},
    };
    for (const Reading& r : readings) {
        const std::string said = refusal_of(r.read);
        ++g_checks;
        bool plain = true;
        for (unsigned char c : said) plain = plain && c >= 0x20 && c != 0x7F && c != 0x9B;
        if (!contains(said, shown) || !plain || contains(said, "NOT A FormatError")) {
            ++g_failures;
            std::printf("  FAIL: %s: the key is not shown: \"%s\"\n", r.what, printable(said).c_str());
        }
    }
    m.set(key, "../x");
    {
        const std::string said = refusal_of([&] { m.get_path(key); });
        ++g_checks;
        if (!contains(said, shown) || contains(said, "\x1b") || contains(said, "NOT A FormatError")) {
            ++g_failures;
            std::printf("  FAIL: get_path: the key is not shown: \"%s\"\n", printable(said).c_str());
        }
    }
    m.set(key, "abc");  // (an odd number of digits)
    {
        const std::string said = refusal_of([&] { m.get_hex(key); });
        ++g_checks;
        if (!contains(said, shown) || contains(said, "\x1b") || contains(said, "NOT A FormatError")) {
            ++g_failures;
            std::printf("  FAIL: get_hex (odd): the key is not shown: \"%s\"\n", printable(said).c_str());
        }
    }
    // a key that is plain is said as it is
    m.set("page_size", "x");
    EXPECT_HAS(refusal_of([&] { m.get_u32("page_size"); }), "manifest.txt: page_size=x");
}

// A file that is a directory, a name that is none: said, and nothing is made.
void test_file_helpers() {
    std::puts("read_file and write_file: only files, and only names of files");
    TempDir dir;
    EXPECT_HAS(refusal_of([&] { read_file(dir.path); }), "is a directory");
    EXPECT_HAS(refusal_of([&] { read_file(dir.path / "missing"); }), "cannot open file for reading");
    write_text(dir.path / "f", "abc");
    EXPECT(read_file(dir.path / "f").size() == 3);
    EXPECT_HAS(refusal_of([&] { Manifest::load(dir.path); }), "is a directory");
    EXPECT_HAS(refusal_of([&] { Manifest::load(dir.path / "missing"); }), "cannot open file for reading");

    const Bytes data{1, 2, 3};
    EXPECT_HAS(refusal_of([&] { write_file(dir.path / "sub" / "", data); }), "not the name of a file");
    EXPECT(!fs::exists(dir.path / "sub"));  // (the directory that the name would have asked for is not made)
    EXPECT_HAS(refusal_of([&] { write_file(fs::path(), data); }), "not the name of a file");
    write_file(dir.path / "a" / "b" / "c.bin", data);
    EXPECT(read_file(dir.path / "a" / "b" / "c.bin") == data);
#ifndef _WIN32
    // a fifo is not opened (it would be waited for); a symbolic link to a file is a file
    std::error_code ec;
    fs::create_symlink(dir.path / "f", dir.path / "link", ec);
    if (!ec) EXPECT(read_file(dir.path / "link").size() == 3);
    fs::create_symlink(dir.path, dir.path / "dirlink", ec);
    if (!ec) EXPECT_HAS(refusal_of([&] { read_file(dir.path / "dirlink"); }), "is a directory");
    fs::create_symlink("/dev/null", dir.path / "devnull", ec);
    if (!ec) EXPECT_HAS(refusal_of([&] { read_file(dir.path / "devnull"); }), "not a regular file");
#endif
}


// What a key file says is wrong with it is shown, not put into the message: a PEM of someone else holds any byte, and a terminal
// would obey a control byte in an error message.
void test_base64_messages() {
    std::puts("base64: the character that is wrong is shown as it is when it is printable, else as \\xNN");
    int refused = 0;
    for (int c = 0; c < 256; ++c) {
        std::string text = "AAAA";
        text += static_cast<char>(c);
        text += "AAAA";
        const std::string said = refusal_of([&] { der::base64_decode(text); });
        const bool alphabet = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
        const bool skipped = c == ' ' || c == '\t' || c == '\r' || c == '\n';
        if (alphabet || skipped) {
            EXPECT(said.empty());
            continue;
        }
        ++refused;
        bool printable = true;
        for (unsigned char b : said) printable = printable && b >= 0x20 && b < 0x7F;
        EXPECT(printable);
        if (c == '=') {
            EXPECT_HAS(said, "data after padding");
        } else if (c >= 0x20 && c < 0x7F) {
            EXPECT_HAS(said, std::string("invalid character '") + static_cast<char>(c) + "'");
        } else {
            char shown[8];
            std::snprintf(shown, sizeof shown, "\\x%02x", c);
            EXPECT_HAS(said, std::string("invalid character '") + shown + "'");
        }
    }
    EXPECT(refused == 256 - 64 - 4);  // (the 64 digits of the alphabet, and the four white-space bytes that are skipped)
}


// ---- the dtb and the OSIP image: what a blob is, what an image is told by

// A "flattened device tree" of `size` bytes whose header says `total` (the rest of it zeros): not a tree, but all a split looks at.
Bytes fdt_of(uint32_t total, size_t size) {
    Bytes b(size, 0);
    const uint32_t words[2] = {kFdtMagic, total};
    for (size_t i = 0; i < 2; ++i)
        for (size_t k = 0; k < 4 && i * 4 + k < size; ++k) b[i * 4 + k] = static_cast<uint8_t>(words[i] >> (24 - 8 * k));
    return b;
}

Bytes concat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const Bytes& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}

// The blobs of a dtb file are the trees it starts with, each as long as its header says; what is behind the last one is
// not a blob (zero fill, a trailer): `consumed` says where it begins, and what is there is not looked at.
void test_dtb_blobs() {
    std::puts("dtb: blobs, and what is behind them");
    std::mt19937_64 rng(0xD7B);
    const Bytes a = fdt_of(192, 192), b = fdt_of(100, 100);
    {
        const Bytes data = concat({a, b, a});
        const FdtBlobs s = split_fdt_blobs(data);
        EXPECT(s.blobs.size() == 3);
        EXPECT(s.blobs.size() == 3 && s.blobs[0] == a && s.blobs[1] == b && s.blobs[2] == a);
        EXPECT(s.consumed == data.size());
        EXPECT(join_fdt_blobs(s.blobs) == data);
    }
    {
        const Bytes behind[] = {Bytes(500, 0), Bytes(300, 0xFF), some_bytes(rng, 300), fdt_of(5000, 30), Bytes{0xD0, 0x0D}};
        for (const Bytes& tail : behind) {
            const FdtBlobs s = split_fdt_blobs(concat({a, tail}));
            EXPECT(s.blobs.size() == 1 && s.blobs[0] == a);
            EXPECT(s.consumed == a.size());
        }
    }
    EXPECT(split_fdt_blobs(Bytes{}).blobs.empty());
    EXPECT(split_fdt_blobs(Bytes(100, 0)).blobs.empty());
    EXPECT(split_fdt_blobs(Bytes(100, 0)).consumed == 0);
    EXPECT(split_fdt_blobs(Bytes{0xD0, 0x0D}).blobs.empty());
    // refused: a first blob that is cut short, a totalsize that is less than a header or runs past the end of the file, anywhere
    EXPECT_HAS(refusal_of([&] { split_fdt_blobs(fdt_of(0, 20)); }), "this dtb is cut short");
    EXPECT_HAS(refusal_of([&] { split_fdt_blobs(fdt_of(8, 192)); }), "has a totalsize of 8 bytes, which is less than its header (40)");
    EXPECT_HAS(refusal_of([&] { split_fdt_blobs(fdt_of(0, 192)); }), "less than its header (40)");
    EXPECT_HAS(refusal_of([&] { split_fdt_blobs(fdt_of(39, 192)); }), "less than its header (40)");
    EXPECT_HAS(refusal_of([&] { split_fdt_blobs(fdt_of(193, 192)); }), "has a totalsize of 193 bytes, which is more than the 192 the file has left");
    EXPECT_HAS(refusal_of([&] { split_fdt_blobs(concat({a, fdt_of(4096, 100)})); }), "the FDT blob at offset 192 has a totalsize of 4096");
    EXPECT_HAS(refusal_of([&] { split_fdt_blobs(concat({a, b, fdt_of(39, 100)})); }), "the FDT blob at offset 292 has a totalsize of 39");
    EXPECT(refusal_of([&] { split_fdt_blobs(fdt_of(40, 192)); }).empty());  // (a header's worth is a blob)
    EXPECT(split_fdt_blobs(fdt_of(40, 192)).consumed == 40);

    // a blob that stands by itself
    EXPECT(refusal_of([&] { check_fdt_blob(a, "x"); }).empty());
    EXPECT(refusal_of([&] { check_fdt_blob(fdt_of(40, 40), "x"); }).empty());
    EXPECT_HAS(refusal_of([&] { check_fdt_blob(Bytes{}, "the file"); }), "the file is not a flattened device tree");
    EXPECT_HAS(refusal_of([&] { check_fdt_blob(Bytes{0xD0, 0x0D, 0xFE}, "the file"); }), "the file is not a flattened device tree");
    EXPECT_HAS(refusal_of([&] { check_fdt_blob(some_bytes(rng, 192), "the file"); }), "is not a flattened device tree");
    for (size_t i = 0; i < 4; ++i) {
        Bytes t = a;
        t[i] ^= 0x01;
        EXPECT_HAS(refusal_of([&] { check_fdt_blob(t, "blob"); }), "blob is not a flattened device tree");
    }
    EXPECT_HAS(refusal_of([&] { check_fdt_blob(Bytes(a.begin(), a.begin() + 39), "blob"); }), "blob is cut short");
    EXPECT_HAS(refusal_of([&] { check_fdt_blob(Bytes(a.begin(), a.begin() + 4), "blob"); }), "blob is cut short");
    {
        Bytes longer = a;
        longer.push_back(0);
        EXPECT_HAS(refusal_of([&] { check_fdt_blob(longer, "blob"); }), "blob is 193 bytes, but the totalsize in its header is 192");
        EXPECT_HAS(refusal_of([&] { check_fdt_blob(Bytes(a.begin(), a.end() - 1), "blob"); }), "blob is 191 bytes, but the totalsize in its header is 192");
    }
    // whatever split_fdt_blobs hands out stands as a blob, and the blobs join into the file they came from
    for (int i = 0; i < 100; ++i) {
        Bytes data;
        const size_t n = 1 + rng() % 4;
        for (size_t k = 0; k < n; ++k) {
            const size_t size = 40 + rng() % 400;
            data = concat({data, fdt_of(static_cast<uint32_t>(size), size)});
        }
        const size_t blobs_end = data.size();
        data = concat({data, some_bytes(rng, rng() % 200)});
        const FdtBlobs s = split_fdt_blobs(data);
        EXPECT(s.blobs.size() == n && s.consumed == blobs_end);
        for (const Bytes& blob : s.blobs) EXPECT(refusal_of([&] { check_fdt_blob(blob, "blob"); }).empty());
        EXPECT(concat({join_fdt_blobs(s.blobs), Bytes(data.begin() + static_cast<std::ptrdiff_t>(s.consumed), data.end())}) == data);
        EXPECT(s.gaps == std::vector<size_t>(n, 0) && fdt_gap_alignment(s) == 0);
    }
}

// Trees that are put at multiples of an alignment have zeros between them: a gap, when a tree follows the zeros. The gaps are told by
// alignment when one makes them all, and the file is joined again from the blobs and the gaps.
void test_dtb_gaps() {
    std::puts("dtb: zeros between the blobs");
    std::mt19937_64 rng(0xD7B6A9);
    const Bytes a = fdt_of(192, 192), b = fdt_of(100, 100);
    using Gaps = std::vector<size_t>;
    {
        const Bytes data = concat({b, Bytes(4, 0), a});  // 100 bytes, the next multiple of 8 is 104
        const FdtBlobs s = split_fdt_blobs(data);
        EXPECT(s.blobs.size() == 2 && s.blobs[0] == b && s.blobs[1] == a);
        EXPECT(s.gaps == Gaps({0, 4}));
        EXPECT(s.consumed == data.size());
        EXPECT(fdt_gap_alignment(s) == 8);
        EXPECT(join_fdt_blobs(s.blobs, s.gaps) == data);
        EXPECT(fdt_aligned_gaps(s.blobs, 8) == s.gaps);
        EXPECT(fdt_aligned_gaps(s.blobs, 4) == Gaps({0, 0}));  // (100 is a multiple of 4)
        EXPECT(fdt_aligned_gaps(s.blobs, 1) == Gaps({0, 0}));
        EXPECT(fdt_aligned_gaps(s.blobs, 128) == Gaps({0, 28}));
        EXPECT(join_fdt_blobs(s.blobs) == concat({b, a}));  // (no gaps given: the trees follow one another)
    }
    {
        const Bytes data = concat({b, Bytes(12, 0), a, b, Bytes(50, 0)});  // multiples of 16: 112, 304, 404
        const FdtBlobs s = split_fdt_blobs(data);
        EXPECT(s.blobs.size() == 3 && s.gaps == Gaps({0, 12, 0}));
        EXPECT(s.consumed == data.size() - 50);
        EXPECT(fdt_gap_alignment(s) == 16);
        EXPECT(fdt_aligned_gaps(s.blobs, 16) == s.gaps);
    }
    {
        const Bytes data = concat({a, Bytes(3904, 0), b});  // a page
        const FdtBlobs s = split_fdt_blobs(data);
        EXPECT(s.blobs.size() == 2 && s.gaps == Gaps({0, 3904}) && fdt_gap_alignment(s) == 4096);
        EXPECT(fdt_aligned_gaps(s.blobs, 4096) == s.gaps);
        // a bigger first tree moves the second to the next multiple
        const std::vector<Bytes> bigger = {fdt_of(4100, 4100), b};
        EXPECT(fdt_aligned_gaps(bigger, 4096) == Gaps({0, 4092}));
    }
    {
        // gaps that no alignment makes: 104 and 299 have no common multiple of 8
        const Bytes data = concat({b, Bytes(4, 0), a, Bytes(3, 0), b});
        const FdtBlobs s = split_fdt_blobs(data);
        EXPECT(s.blobs.size() == 3 && s.gaps == Gaps({0, 4, 3}));
        EXPECT(fdt_gap_alignment(s) == 0);
        EXPECT(join_fdt_blobs(s.blobs, s.gaps) == data);
        // a gap of 8 needs an alignment above 8 (16), and the second tree starts at 200, which is not a multiple of 16
        const FdtBlobs t = split_fdt_blobs(concat({a, Bytes(8, 0), b}));
        EXPECT(t.gaps == Gaps({0, 8}) && fdt_gap_alignment(t) == 0);
        // the same gap with a tree that starts at a multiple of 16 is made by 16
        const FdtBlobs u = split_fdt_blobs(concat({fdt_of(184, 184), Bytes(8, 0), b}));
        EXPECT(u.gaps == Gaps({0, 8}) && fdt_gap_alignment(u) == 16);
    }
    // zeros that no tree follows are not a gap; a tree that does not stand is not a blob behind zeros (and is not refused either)
    {
        const Bytes junk = some_bytes(rng, 300);
        const Bytes behind[] = {Bytes(16, 0), junk, concat({Bytes(16, 0), junk}), concat({Bytes(8, 0), fdt_of(4096, 100)}),
                                concat({Bytes(8, 0), fdt_of(8, 100)}), concat({Bytes(8, 0), fdt_of(40, 30)}),
                                concat({Bytes(8, 0), Bytes{0xD0, 0x0D, 0xFE, 0xED}}), concat({Bytes(8, 0), Bytes{0xD0, 0x0D}})};
        for (const Bytes& tail : behind) {
            const FdtBlobs s = split_fdt_blobs(concat({a, tail}));
            EXPECT(s.blobs.size() == 1 && s.blobs[0] == a && s.gaps == Gaps({0}) && s.consumed == a.size());
        }
        EXPECT_HAS(refusal_of([&] { split_fdt_blobs(concat({a, fdt_of(4096, 100)})); }), "the FDT blob at offset 192 has a totalsize of 4096");
    }
    {
        // a tree that is no more than a header stands behind a gap
        const FdtBlobs s = split_fdt_blobs(concat({a, Bytes(8, 0), fdt_of(40, 40), Bytes(60, 0)}));
        EXPECT(s.blobs.size() == 2 && s.gaps == Gaps({0, 8}) && s.consumed == 192 + 8 + 40);
        // a zero in the data of the tree is no gap: the blob is as long as its header says
        const FdtBlobs t = split_fdt_blobs(concat({fdt_of(64, 64), a}));
        EXPECT(t.blobs.size() == 2 && t.gaps == Gaps({0, 0}));
    }
    // join: one gap for each blob, or none
    EXPECT_HAS(refusal_of([&] { join_fdt_blobs({a, b}, {0}); }), "was given 1 gaps");
    EXPECT_HAS(refusal_of([&] { join_fdt_blobs({a, b}, {0, 1, 2}); }), "was given 3 gaps");
    EXPECT(refusal_of([&] { join_fdt_blobs({a, b}, {0, 1}); }).empty());
    EXPECT(join_fdt_blobs({}, {}).empty());
    EXPECT_HAS(refusal_of([&] { fdt_aligned_gaps({a, b}, 0); }), "alignment of the blobs of a dtb is 0");
    EXPECT(fdt_gap_alignment(FdtBlobs{}) == 0);
    // whatever is built at an alignment is split into the same trees and gaps, joins into the same file, and the alignment that is told
    // makes the same gaps again (it is not always the one the file was made with: the smallest that does it)
    const size_t aligns[] = {2, 4, 8, 16, 64, 4096};
    for (int i = 0; i < 300; ++i) {
        const size_t align = aligns[rng() % 6];
        std::vector<Bytes> blobs;
        const size_t n = 1 + rng() % 5;
        for (size_t k = 0; k < n; ++k) {
            const size_t size = 40 + rng() % 400;
            blobs.push_back(fdt_of(static_cast<uint32_t>(size), size));
        }
        const Gaps gaps = fdt_aligned_gaps(blobs, align);
        Bytes data = join_fdt_blobs(blobs, gaps);
        const size_t blobs_end = data.size();
        data = concat({data, rng() % 2 ? Bytes(rng() % 200, 0) : some_bytes(rng, rng() % 200)});
        const FdtBlobs s = split_fdt_blobs(data);
        EXPECT(s.blobs == blobs && s.gaps == gaps && s.consumed == blobs_end);
        EXPECT(join_fdt_blobs(s.blobs, s.gaps) == Bytes(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(blobs_end)));
        const size_t told = fdt_gap_alignment(s);
        const bool any = std::any_of(gaps.begin(), gaps.end(), [](size_t g) { return g != 0; });
        EXPECT((told != 0) == any);
        if (told) {
            EXPECT(told <= align && fdt_aligned_gaps(s.blobs, told) == s.gaps);
        }
    }
}

// The MTK sub-header in front of a kernel or a ramdisk. The plain one (magic, size, name, 0xFF) is made again from the name; any other is kept
// byte for byte, and what changes in it when the data changed is the size it declares.
void test_mtk_subheader() {
    std::puts("MTK sub-header: the plain one, and one that is kept as it was");
    using namespace abr::legacy;
    std::mt19937_64 rng(0x7BA);
    const Bytes payload = some_bytes(rng, 1000);
    const Bytes plain_image = add_mtk_header(payload, "KERNEL");
    EXPECT(plain_image.size() == 512 + 1000);
    EXPECT(plain_image[0] == 0x88 && plain_image[1] == 0x16 && plain_image[2] == 0x88 && plain_image[3] == 0x58);
    EXPECT(plain_image[4] == (1000 & 0xFF) && plain_image[5] == (1000 >> 8) && plain_image[100] == 0xFF && plain_image[511] == 0xFF);
    {
        Bytes out;
        const std::optional<MtkHeader> h = strip_mtk_header(plain_image, out);
        EXPECT(h.has_value());
        if (h) {
            EXPECT(h->plain && h->name == "KERNEL" && h->size == 1000 && h->extra == 0 && h->raw.size() == 512);
            EXPECT(out == payload);
            EXPECT(add_mtk_header(out, h->name) == plain_image);
            EXPECT(mtk_header_bytes(1000, "KERNEL") == h->raw);
        }
    }
    {
        Bytes out;
        EXPECT(!strip_mtk_header(payload, out) && out == payload);
        Bytes cut = plain_image;
        cut.resize(511);
        EXPECT(!strip_mtk_header(cut, out) && out == cut);
    }
    // every way a header can differ from the plain one: it is told, kept, and put back as it was
    const auto put32 = [](Bytes& b, size_t at, uint32_t v) {
        for (size_t i = 0; i < 4; ++i) b[at + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    struct Variant {
        const char* what;
        std::function<Bytes(Bytes)> make;  // the image with the header changed
        int64_t extra;                     // what the payload holds beyond the size the header declares
    };
    const std::vector<Variant> variants = {
        {"address and mode", [&](Bytes b) { put32(b, 40, 0x80008000); put32(b, 44, 0); return b; }, 0},
        {"the extension of part_hdr_t", [&](Bytes b) {
             put32(b, 40, 0x40080000); put32(b, 44, 0xFFFFFFFF); put32(b, 48, 0x58891689); put32(b, 52, 512); put32(b, 56, 1);
             put32(b, 60, 2); put32(b, 64, 1); put32(b, 68, 16); put32(b, 72, 0); put32(b, 76, 0);
             return b; }, 0},
        {"bytes behind the zero of the name", [&](Bytes b) { b[8 + 7] = 'o'; b[8 + 8] = 'l'; b[8 + 9] = 'd'; return b; }, 0},
        {"zeros where the plain header has 0xFF", [&](Bytes b) { std::fill(b.begin() + 100, b.begin() + 512, uint8_t{0}); return b; }, 0},
        {"one byte of the fill", [&](Bytes b) { b[300] = 0x5A; return b; }, 0},
        {"a size that is 10 bytes less than the data", [&](Bytes b) { put32(b, 4, 990); return b; }, 10},
        {"a size that is 10 bytes more than the data", [&](Bytes b) { put32(b, 4, 1010); return b; }, -10},
        {"a size that is 0", [&](Bytes b) { put32(b, 4, 0); return b; }, 1000},
    };
    for (const Variant& v : variants) {
        const Bytes image = v.make(plain_image);
        Bytes out;
        const std::optional<MtkHeader> h = strip_mtk_header(image, out);
        EXPECT(h.has_value());
        if (!h) continue;
        EXPECT(!h->plain);
        EXPECT(h->extra == v.extra);
        EXPECT(out == payload);
        EXPECT(h->raw == Bytes(image.begin(), image.begin() + 512));
        EXPECT(add_mtk_header(out, h->raw, h->extra) == image);  // what was unpacked comes back byte for byte
        // the data changed (another size): the header is the same, but for the size it declares, which keeps its distance from the data
        for (const size_t n : {size_t{0}, size_t{1}, size_t{999}, size_t{1001}, size_t{70000}}) {
            const int64_t declared = static_cast<int64_t>(n) - v.extra;
            if (declared < 0) {
                EXPECT_HAS(refusal_of([&] { add_mtk_header(some_bytes(rng, n), h->raw, h->extra); }), "cannot go in front of");
                continue;
            }
            const Bytes changed = add_mtk_header(some_bytes(rng, n), h->raw, h->extra);
            EXPECT(changed.size() == 512 + n);
            Bytes expected_head = h->raw;
            put32(expected_head, 4, static_cast<uint32_t>(declared));
            EXPECT(Bytes(changed.begin(), changed.begin() + 512) == expected_head);
        }
    }
    // bytes that are no header are refused, with what is wrong
    EXPECT_HAS(refusal_of([&] { add_mtk_header(payload, Bytes(511, 0xFF), 0); }), "an MTK header is 512 bytes; the one given is 511");
    EXPECT_HAS(refusal_of([&] { add_mtk_header(payload, Bytes(512, 0), 0); }), "do not start with its magic");
    EXPECT_HAS(refusal_of([&] { add_mtk_header(Bytes(10, 1), plain_image.size() >= 512 ? Bytes(plain_image.begin(), plain_image.begin() + 512) : Bytes{}, 100); }),
               "cannot go in front of 10 bytes");
}

// An OSIP image is told by its header ("$OS$" 00 00 01) or, when it has none, by its bootstub (FC FA BC 00): what build()
// writes has to be an image that parse() takes up again, whatever the pieces were.
void test_osip_tells() {
    std::puts("OSIP: what tells an image");
    using namespace abr::legacy;
    std::mt19937_64 rng(0x051B);
    OsipImage img;
    img.cmdline.assign(kOsipCmdlineSize, 0);
    const std::string cmd = "console=ttyS0 androidboot.hardware=unit";
    std::copy(cmd.begin(), cmd.end(), img.cmdline.begin());
    img.info_rest.assign(kOsipInfoSize - kOsipInfoFixedSize, 0);
    img.bootstub = some_bytes(rng, 4096);
    const uint8_t stub_magic[4] = {0xFC, 0xFA, 0xBC, 0x00};
    std::copy(stub_magic, stub_magic + 4, img.bootstub.begin());
    img.kernel = some_bytes(rng, 700);
    img.kernel[0] = 0xEB;  // (it follows the bootstub: not a letter there)
    img.kernel[1] = 0x3C;
    img.ramdisk = Bytes(300, 0);
    std::copy_n("070701", 6, img.ramdisk.begin());

    {  // no header
        const Bytes built = img.build();
        EXPECT(OsipImage::looks_like(built));
        const OsipImage p = OsipImage::parse(built);
        EXPECT(p.header.empty() && p.signature.empty() && p.cmdline == img.cmdline && p.bootstub == img.bootstub);
        EXPECT(p.kernel == img.kernel && p.ramdisk == img.ramdisk && p.consumed == built.size());
    }
    {  // the bootstub of an image without a header is what tells it: not one that starts otherwise
        for (size_t i = 0; i < 4; ++i) {
            OsipImage other = img;
            other.bootstub[i] ^= 0x01;
            EXPECT_HAS(refusal_of([&] { other.build(); }), "told by its bootstub, which starts with FC FA BC 00");
        }
        OsipImage other = img;
        other.bootstub.assign(8192, 0x5A);  // (an image that has a header does not need it to start any way)
        other.header.assign(kOsipHeaderSize, 0);
        std::copy_n("$OS$\0\0\1", 7, other.header.begin());
        EXPECT(refusal_of([&] { other.build(); }).empty());
    }
    {  // a header
        OsipImage with = img;
        with.header.assign(kOsipHeaderSize, 0);
        std::copy_n("$OS$\0\0\1", 7, with.header.begin());
        for (size_t i = 7; i < with.header.size(); ++i) with.header[i] = static_cast<uint8_t>(rng());
        const Bytes built = with.build();
        EXPECT(OsipImage::looks_like(built));
        const OsipImage p = OsipImage::parse(built);
        EXPECT(p.header == with.header && p.bootstub == with.bootstub && p.kernel == with.kernel && p.ramdisk == with.ramdisk);
        for (size_t i = 0; i < 7; ++i) {  // not one: any of the 7 bytes that tell it is something else
            OsipImage other = with;
            other.header[i] ^= 0x01;
            EXPECT_HAS(refusal_of([&] { other.build(); }), "the OSIP header does not start with \"$OS$\" 00 00 01");
        }
        OsipImage zeros = with;
        zeros.header.assign(kOsipHeaderSize, 0);
        EXPECT_HAS(refusal_of([&] { zeros.build(); }), "does not start with");
        OsipImage small = with;
        small.header.resize(100);
        EXPECT_HAS(refusal_of([&] { small.build(); }), "the OSIP header is 512 bytes, not 100");
    }
}


// ---- versions: "2.2" of a ChromeOS preamble, "A.B.C" and "YYYY-MM" of a boot header

// The rule of Manifest::get_version written again: two parts at the first dot, each of decimal digits only (at least one), and each
// a number that fits 32 bits.
std::optional<std::pair<uint32_t, uint32_t>> version_by_from_chars(const std::string& text) {
    const size_t dot = text.find('.');
    if (dot == std::string::npos) return std::nullopt;
    uint32_t parts[2] = {0, 0};
    const std::string_view texts[2] = {std::string_view(text).substr(0, dot), std::string_view(text).substr(dot + 1)};
    for (int i = 0; i < 2; ++i) {
        const std::string_view t = texts[i];
        if (t.empty() || t.find_first_not_of("0123456789") != std::string_view::npos) return std::nullopt;
        const auto r = std::from_chars(t.data(), t.data() + t.size(), parts[i], 10);
        if (r.ec != std::errc() || r.ptr != t.data() + t.size()) return std::nullopt;
    }
    return std::make_pair(parts[0], parts[1]);
}

void test_versions() {
    std::puts("manifest.txt: versions of a ChromeOS preamble, of an OS, of a patch level");
    {
        Manifest absent;
        const auto d = absent.get_version("v", 7, 9);
        EXPECT(d.first == 7 && d.second == 9);
    }
    const char* good[] = {"2.2", "2.0", "0.0", "02.02", "4294967295.4294967295", "10.20"};
    for (const char* text : good) {
        Manifest m;
        m.set("v", text);
        const auto want = version_by_from_chars(text);
        EXPECT(want.has_value());
        const auto got = m.get_version("v", 1, 1);
        EXPECT(want && got.first == want->first && got.second == want->second);
    }
    const char* bad[] = {"", "2", "2.", ".2", ".", "2.2.2", "-2.2", "+2.2", "2.x", "x.2", "0x2.2", "2.0x2", "a.b", "2..2", "2,2", "2.2e1", "1_0.2", "\xd9\xa2.\xd9\xa2"};
    for (const char* text : bad) {
        Manifest m;
        m.set("v", text);
        EXPECT_HAS(refusal_of([&] { m.get_version("v", 1, 1); }), "is not a version like 2.2");
    }
    for (const char* text : {"4294967296.0", "2.4294967296", "99999999999999999999.1", "1.99999999999999999999"}) {
        Manifest m;
        m.set("v", text);
        const std::string said = refusal_of([&] { m.get_version("v", 1, 1); });
        EXPECT(contains(said, "does not fit in 32 bits") || contains(said, "is too large"));
        EXPECT(contains(said, std::string("v=") + text));
    }
    {  // the value is shown as text, whatever it is
        Manifest m;
        m.set("v", std::string("\x08\x1b[2J"));
        const std::string said = refusal_of([&] { m.get_version("v", 1, 1); });
        bool printable = true;
        for (unsigned char c : said) printable = printable && c >= 0x20 && c < 0x7F;
        EXPECT(printable);
    }
    std::mt19937_64 rng(0x7E55);
    static const char kAlphabet[] = "0123456789..x-+ ,";
    for (int i = 0; i < 20000; ++i) {
        std::string text;
        const size_t n = rng() % 14;
        for (size_t k = 0; k < n; ++k) text.push_back(kAlphabet[rng() % (sizeof kAlphabet - 1)]);
        Manifest m;
        m.set("v", text);
        const auto want = version_by_from_chars(text);
        const std::string said = refusal_of([&] { m.get_version("v", 1, 1); });
        if (want) {
            EXPECT(said.empty());
            if (said.empty()) {
                const auto got = m.get_version("v", 1, 1);
                EXPECT(got.first == want->first && got.second == want->second);
            }
        } else {
            EXPECT(!said.empty() && !contains(said, "NOT A FormatError"));
        }
    }

    // os_version "A", "A.B", "A.B.C" (each 0..127) and os_patch_level "YYYY-MM" (a year 2000..2127 or 0, a month 0..15)
    auto os_of = [](const std::string& v, const std::string& p) { return refusal_of([&] { OsVersion::parse(v, p); }); };
    for (const char* text : {"", "0", "14", "14.0", "14.0.0", "127.127.127", "0.0.0", "007.01.2", "1.2.3"})
        EXPECT(os_of(text, "").empty());
    for (const char* text : {"14.0.0abc", "14.0.0.1", "128.0.0", "0.128.0", "0.0.128", "-1.0.0", "1..2", "1.2.", ".1", ".", "a", "0x10", "1000.0.0", "+1", "1,2", "1 2",
                             "1.2.3 ", "0128"}) {
        const std::string said = os_of(text, "");
        EXPECT_HAS(said, "manifest.txt: os_version=" + textquote::quote_shown(text) + " is not a version like 14.0.0");
    }
    for (const char* text : {"", "2024-05", "2024-5", "2000-01", "2127-12", "0000-05", "0000-00", "2024-15", "2024-00", "2001-1"})
        EXPECT(os_of("", text).empty());
    for (const char* text : {"2024-16", "1999-05", "2128-01", "24-05", "2024/05", "2024-", "2024-5x", "2024-005", "2024-0x5", "abcd-01", "-2024-05", "2024-05-01",
                             "2024_05", "0001-01", "2024", "20245-1", "2024--1", "2024-+1", "2024- 1"}) {
        EXPECT_HAS(os_of("", text), "manifest.txt: os_patch_level=" + textquote::quote_shown(text) + " is not a patch level like 2024-05");
    }
    {  // what a header holds
        const OsVersion o = OsVersion::parse("14.1.2", "2024-05");
        EXPECT(o.major == 14 && o.minor == 1 && o.patch == 2 && o.year == 2024 && o.month == 5);
        const OsVersion back = OsVersion::unpack(o.pack());
        EXPECT(back.major == 14 && back.minor == 1 && back.patch == 2 && back.year == 2024 && back.month == 5);
        EXPECT(back.to_string() == "14.1.2" && back.patch_level_string() == "2024-05");
        const OsVersion edge = OsVersion::parse("127.127.127", "2127-15");
        EXPECT(OsVersion::unpack(edge.pack()).to_string() == "127.127.127");
        EXPECT(OsVersion::unpack(edge.pack()).patch_level_string() == "2127-15");
        EXPECT(OsVersion::parse("", "").pack() == 0);
    }
    // every word of 32 bits that a header can hold is written as text that reads back as the same word
    for (int i = 0; i < 5000; ++i) {
        const uint32_t word = static_cast<uint32_t>(rng());
        const OsVersion o = OsVersion::unpack(word);
        const OsVersion again = OsVersion::parse(o.to_string(), o.patch_level_string());
        // (the word is all fields: 7 bits each of the three parts of the version and of the year, 4 of the month)
        EXPECT(again.pack() == word);
    }
}

}  // namespace

int run_manifest_tests() {
    test_quote_basics();
    test_quote_every_byte();
    test_quote_random();
    test_quote_shown();
    test_terminal_filter();
    test_manifest_roundtrip();
    test_manifest_reading();
    test_manifest_paths();
    test_text_field_tails();
    test_padding_helpers();
    test_boot_padding();
    test_vendor_boot_padding();
    test_uimage_consumed();
    test_uimage_names();
    test_manifest_numbers();
    test_manifest_flags_and_lists();
    test_manifest_names();
    test_file_helpers();
    test_base64_messages();
    test_dtb_blobs();
    test_dtb_gaps();
    test_mtk_subheader();
    test_osip_tells();
    test_versions();
    if (g_failures == 0) std::printf("manifest: ok (%d checks)\n", g_checks);
    else std::printf("manifest: %d failure(s)\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
