// SPDX-License-Identifier: GPL-3.0-or-later
//
// abr::compression -- codec detection + (de)compression for the blobs
// embedded in Android boot-family images (kernel, ramdisk, vendor
// ramdisk fragments, dtb, ...).
//
// Magic bytes for gzip/lz4/lz4-legacy/xz/bzip2 detection follow the same
// values used by Magisk's magiskboot (native/src/boot/format.rs) so files
// produced by this tool and by Magisk classify identically. zstd support
// is this project's own addition -- neither AOSP's mkbootimg nor current
// Magisk auto-detect it.
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "abr/byte_io.hpp"

namespace abr {

enum class Codec {
    NONE,
    GZIP,
    LZ4_LEGACY,  // Android GKI ramdisk format: magic + sequence of {u32 le size, block}
    LZ4,         // standard LZ4 frame format (liblz4 "frame" API)
    ZSTD,
    XZ,     // .xz container
    LZMA,   // legacy "LZMA alone" stream (no container), as used by 7-Zip's .lzma
    BZIP2,
    LZO,    // LZO1X (all three compressors of lzop) wrapped in the lzop container framing (see compression.cpp for why)
    // A zlib stream (RFC 1950: two header bytes, deflate, Adler-32) -- what MediaTek's logo.bin holds for each picture. It starts with
    // two bytes that any data may start with, so detect_codec() never says it is one: only a format that knows it is there (and a
    // manifest that says `<part>_compression=zlib`) uses it.
    ZLIB,
};

std::string_view codec_name(Codec c);
std::optional<Codec> codec_from_name(std::string_view name);

// Sniffs the codec from the leading bytes of `data`. Returns Codec::NONE
// if nothing recognizable is found (i.e. the data is treated as raw).
Codec detect_codec(const Bytes& data);

// The most a decoder lets a stream become: no kernel, ramdisk or device tree of the family comes near a gigabyte (the same as
// the largest image, kMaxImageSize), and a stream of a few kilobytes can ask for many times that -- a gzip of zeros is a
// thousandth of what it holds -- so what a damaged or a made-up one would take of the memory has to stop somewhere.
inline constexpr size_t kMaxDecompressedSize = 0x40000000;

// Decompresses `data` (which must actually be in `codec` format; use
// detect_codec() first if unsure). Codec::NONE returns `data` unchanged.
//
// A FormatError when the stream is damaged, and when the plain data would be more than `max_size` bytes: the decoders
// never hold more than that in memory (a decoder that works in a buffer of its own has one byte more, to tell "exactly
// max_size" from "more", and one that makes the buffer larger as it goes needs the old and the new at the same moment).
// Exactly `max_size` bytes is taken.
//
// `damage`, when given, is set (to a text for a person) for a stream that is taken all the same but is not whole: a gzip, zlib or lz4 frame
// stream that ends before its end marker (cut short -- what came out is what the stream holds up to there, and it may be all of the data
// when only the check value at the end is missing), an lz4-legacy stream whose last block is shorter than its size says (its plain data
// stops with the block before). It is left as it was for a stream that is whole, and for one with other bytes behind its end (a device tree
// put after a kernel, zeros): those are not part of the stream. The other codecs refuse a stream that is cut short.
//
// `consumed`, when given, is set to how many bytes at the start of `data` the stream is, its end mark included: what is behind them is not
// part of it (for a stream that is cut short: all of `data`; for an lz4-legacy stream, which has no end mark: up to the end of its last block;
// for zstd it asks for the first frame only, and that frame is what is decoded). A stream that something else is put behind -- one that is
// found in the middle of other data -- is measured this way.
Bytes decompress(Codec codec, const Bytes& data, size_t max_size = kMaxDecompressedSize, std::string* damage = nullptr,
                 size_t* consumed = nullptr);

// The settings of a "LZMA alone" stream that its first thirteen bytes tell (the properties byte, the dictionary size, the size of the plain data),
// and that a stream that is made again has to have for the decoder that reads it to be the same as the one that read the first.
struct LzmaAloneParams {
    uint8_t lc = 3, lp = 0, pb = 2;     // the literal context bits, the literal position bits, the position bits (the byte is (pb*5+lp)*9+lc)
    uint32_t dict_size = 8u << 20;      // the dictionary
    bool size_known = false;            // the header holds the size of the plain data, not "unknown" (all ones) with an end marker
};

// The settings of `stored`, when it is a "LZMA alone" stream (detect_codec() says Codec::LZMA): a valid properties byte, a dictionary size
// of 2^n or 2^n + 2^(n-1) from 4 KiB to 1.5 GiB, the size of the plain data unknown (all ones) or below 2^38, and the zero byte that a range
// coder begins with. These streams come from the LZMA SDK, 7-Zip and `lzma`, and from the modem and boot images of phones.
std::optional<LzmaAloneParams> lzma_alone_params(const Bytes& stored);

// The most memory that abr lets the encoder of liblzma ask for. What a dictionary takes is about ten times its size (a hash table, and two links for every byte of it), and a
// dictionary that a manifest names may be 1.5 GiB: the presets of xz take 674 MiB at the most (a dictionary of 64 MiB), and no tool that makes the streams of an image asks for more.
inline constexpr uint64_t kMaxLzmaEncoderMemory = uint64_t{2} << 30;

// The memory that the encoder of liblzma takes for these settings, in bytes; UINT64_MAX when liblzma takes none of them (the sum of lc and lp is more than 4, ...).
uint64_t lzma_alone_memory(const LzmaAloneParams& params);

// A "LZMA alone" stream of `data` with these settings (the size of the plain data is written as unknown and the stream ends with the end
// marker, whatever `size_known` says: liblzma does not write the other kind, and every decoder reads this one). FormatError, before a byte of memory is asked for, when the
// settings need more than kMaxLzmaEncoderMemory.
Bytes lzma_alone_compress(const Bytes& data, const LzmaAloneParams& params);

// Compresses `data` with `codec`. `level` is codec-specific; -1 selects
// a sensible per-codec default (lz4_legacy: HC level 12, what Android's
// `lz4 -l -12` uses). Codec::NONE returns `data` unchanged.
//
// May use several threads (abr/parallel.hpp): the independent 8 MiB blocks of
// an lz4_legacy stream, the 256 KiB blocks of an lzo stream, the workers of a zstd frame and of an lz4 frame. The output is the same for
// any number of threads.
//
// `on_progress`, when there is one, is told how many more bytes of `data` have been compressed -- the work as it is done, for a bar --
// by whichever thread did it; what it is told adds up to data.size() when compress() returns (gzip and lz4_legacy say it as they go, the
// other codecs when they are done).
Bytes compress(Codec codec, const Bytes& data, int level = -1, const std::function<void(size_t)>& on_progress = {});

// The level compress() uses when it is given none (-1): gzip 6, zlib 6, lz4_legacy 12 (HC, the densest), lz4 frame 0, zstd 3, xz 6, bzip2 9;
// lzo 9 (LZO1X-999, the densest, what the kernel's build makes with `lzop -9`; the levels are lzop's: 1 is LZO1X-1(15), 2 to 6 are LZO1X-1, 7 to 9 are
// LZO1X-999), -1 for the codecs that have no setting (lzma, none).
int default_level(Codec codec);

// The densest setting of a codec that the decoders in the wild still take (gzip 9, zstd 19 -- an 8 MiB
// window, what `zstd -19` writes --, xz 9, lz4 frame 12, lz4_legacy 12, bzip2 9); -1 where the codec has
// no setting. For when the usual one makes an edited image too big for its partition: the images of
// builds that care about size were compressed this way in the first place (lzo 9). A codec whose default_level()
// is already this one has nothing denser to try.
int dense_level(Codec codec);

// What is known of the setting a stream was made with, so that a component that is edited is compressed again the same way (the
// `<part>_level` of the manifest).
struct LevelGuess {
    int level = -1;     // the `level` of compress() that makes this stream (or its start): -1 when nothing is known
    std::string basis;  // how it is known, for a person: "the header says ...", "compress() at this level makes the same bytes"
};

// `stored` is a stream of `codec` (what detect_codec() said it is) and `plain` what it holds. bzip2 tells its level in its header; gzip
// tells whether it is the densest (9) or the fastest (1) setting; an lzop stream tells the method of its blocks and the level of the dense one
// (1, 3, or 7 to 9: the header says what lzop was asked); a zlib stream and an xz stream tell a group of levels (the xz one by the size
// of its dictionary), and the level in the group that makes the very bytes is the one; for the others, and for a gzip with no mark, the stream is made again
// at the levels in use -- all of it when it is small, the first blocks of it when the codec has blocks that stand on their own (lz4_legacy,
// zstd) -- and the first level that makes the bytes of the stream is the one. A stream that another program made in another way (GNU gzip's
// own deflate, an xz stream with its own check, an lz4 frame with its own block size) is not made again by abr: -1, and the manifest
// says no level (compress() then uses its usual one). Slow only where it has to be: a few seconds at most, on the thread that calls it.
LevelGuess detect_level(Codec codec, const Bytes& stored, const Bytes& plain);

}  // namespace abr
