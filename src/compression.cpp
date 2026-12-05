// SPDX-License-Identifier: GPL-3.0-or-later
#include "abr/compression.hpp"

#include <bzlib.h>
#include <lz4.h>
#include <lz4frame.h>
#include <lz4hc.h>
#include <lzma.h>
#include <zlib.h>
#include <zstd.h>

#include <lzo/lzo1x.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <vector>

#include "abr/parallel.hpp"

namespace abr {

namespace {

// Android's GKI ramdisk "lz4 legacy" block format works in fixed 8 MiB
// (uncompressed) chunks; see Magisk's LZ4_BLOCK_SIZE and the historical
// lz4demo legacy frame format it mirrors.
constexpr size_t kLz4LegacyBlockSize = 0x800000;

constexpr uint8_t kGzipMagic[] = {0x1f, 0x8b};
constexpr uint8_t kLz4LegacyMagic[] = {0x02, 0x21, 0x4c, 0x18};  // LE(0x184C2102)
constexpr uint8_t kLz4FrameMagic[] = {0x04, 0x22, 0x4d, 0x18};   // LE(0x184D2204)
constexpr uint8_t kZstdMagic[] = {0x28, 0xb5, 0x2f, 0xfd};       // LE(0xFD2FB528)
constexpr uint8_t kXzMagic[] = {0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00};
constexpr uint8_t kBzip2Magic[] = {0x42, 0x5a, 0x68};  // "BZh"
constexpr uint8_t kLzopMagic[] = {0x89, 0x4c, 0x5a, 0x4f, 0x00, 0x0d, 0x0a, 0x1a, 0x0a};

bool starts_with(const Bytes& d, const uint8_t* magic, size_t len) {
    return d.size() >= len && std::memcmp(d.data(), magic, len) == 0;
}

// A "LZMA alone" stream is spotted by its first fourteen bytes (lzma_alone_params(), compression.cpp below): the properties byte, the
// dictionary, the size of the plain data, and the zero byte of the range coder. magiskboot and AIK look at the first bytes only; the rest is
// what keeps data that merely begins with 0x5d from being taken for a stream.
bool looks_like_lzma_alone(const Bytes& d) { return lzma_alone_params(d).has_value(); }

[[noreturn]] void fail(const std::string& what) { throw FormatError(what); }

// ------------------------------------------- how much a decoder may produce --

// What a decoder says when the plain data would be more than `max` bytes (kMaxDecompressedSize, as a rule). The caller names the
// codec and the component; this says what is wrong.
[[noreturn]] void too_big(size_t max) {
    const size_t mib = size_t(1) << 20;
    fail("it would be more than " + (max % mib == 0 ? std::to_string(max / mib) + " MiB" : std::to_string(max) + " bytes") +
         " decompressed, and no component of the family is that big");
}

// A decoder that works in a buffer of its own (zlib, liblzma, bzip2) has room for one byte more than it may produce: a buffer that
// is filled up to its end holds more than `max` bytes (or exactly one more, which is as much), where `max` bytes leave a byte
// free -- and tell a plain data of exactly `max` bytes from one that is longer.
size_t room_for(size_t max) { return max < SIZE_MAX ? max + 1 : max; }

// The size to begin a buffer with that is doubled until it holds what comes, but is never larger than `room`: the first of
// room, room/2, room/4, ... (each rounded up) that holds `wanted`. So the last doubling goes from about half of `room` to `room`,
// and what is held at that moment is 1.5 times `room`, not up to twice (the old buffer of nearly `room` and a new one of `room`).
size_t first_buffer(size_t wanted, size_t room) {
    wanted = std::max<size_t>(wanted, 1);
    size_t n = room;
    while (n / 2 >= wanted) n = n / 2 + (n & 1);
    return n;
}

// The size after that one.
size_t next_buffer(size_t size, size_t room) { return size > room / 2 ? room : size * 2; }

// What a decoder that goes on as it reads (a stream, a block after block) adds to its output: no more than `max` bytes in all,
// and the buffer grown the way above (a vector would double it past `max`).
void append_up_to(Bytes& out, const uint8_t* p, size_t n, size_t max) {
    if (n > max - out.size()) too_big(max);
    if (out.capacity() - out.size() < n) out.reserve(std::max(out.size() + n, next_buffer(out.capacity(), max)));
    out.insert(out.end(), p, p + n);
}

// What a compressor tells of how far it has got, in bytes of its input; compress() tops it up to the whole input at the end, so that what
// a caller adds up is exact whichever codecs report on the way. Any thread may report.
class Reporter {
public:
    explicit Reporter(const std::function<void(size_t)>& fn) : fn_(fn) {}
    void operator()(size_t n) {
        sent_.fetch_add(n, std::memory_order_relaxed);
        if (fn_) fn_(n);
    }
    size_t sent() const { return sent_.load(std::memory_order_relaxed); }

private:
    const std::function<void(size_t)>& fn_;
    std::atomic<size_t> sent_{0};
};

// ---------------------------------------------------------------- gzip --

// The encoder: the input goes in in slices, so that there is something to say of how far it has got. What deflate writes does not
// depend on the slices as long as no flush is asked for (it waits for more input rather than go on with what it has) -- except at level 0,
// where the stored blocks are as long as what is at hand: that level is given all at once.
Bytes zlib_encode(const Bytes& in, int level, int window_bits, Reporter& report) {
    z_stream strm{};
    if (deflateInit2(&strm, level, Z_DEFLATED, window_bits, 8, Z_DEFAULT_STRATEGY) != Z_OK) fail("zlib init failed");
    Bytes out(std::max<size_t>(64, in.size() + 4096));
    size_t produced = 0, fed = 0;
    const size_t slice = level == 0 ? std::max<size_t>(in.size(), 1) : (size_t{1} << 20);
    for (;;) {
        const size_t take = std::min(slice, in.size() - fed);
        const bool last = fed + take == in.size();
        strm.next_in = const_cast<Bytef*>(in.data()) + fed;
        strm.avail_in = static_cast<uInt>(take);
        for (;;) {
            if (produced == out.size()) out.resize(out.size() * 2);
            strm.next_out = out.data() + produced;
            strm.avail_out = static_cast<uInt>(std::min<size_t>(out.size() - produced, 0x40000000));  // (a uInt is 32 bits)
            const int rc = deflate(&strm, last ? Z_FINISH : Z_NO_FLUSH);
            produced = static_cast<size_t>(strm.next_out - out.data());
            if (rc == Z_STREAM_END) {
                deflateEnd(&strm);
                out.resize(produced);
                report(take);
                return out;
            }
            if (rc != Z_OK && rc != Z_BUF_ERROR) {
                deflateEnd(&strm);
                fail(std::string("zlib deflate failed: ") + (strm.msg ? strm.msg : std::to_string(rc)));
            }
            if (!last && strm.avail_in == 0 && strm.avail_out != 0) break;  // the slice is taken
        }
        fed += take;
        report(take);
    }
}

// The decoder. `max_out` is the most it may produce. `damage`, when given, says that the stream ends before its end marker.
// `consumed`, when given, is how many bytes of `in` the stream took.
Bytes zlib_decode(const Bytes& in, int window_bits, size_t max_out, std::string* damage = nullptr, size_t* consumed = nullptr) {
    z_stream strm{};
    if (inflateInit2(&strm, window_bits) != Z_OK) fail("zlib init failed");

    const size_t room = room_for(max_out);
    Bytes out;
    out.resize(first_buffer(in.size() * 3 + 4096, room));
    strm.next_in = const_cast<Bytef*>(in.data());
    strm.avail_in = static_cast<uInt>(in.size());
    size_t produced = 0;

    for (;;) {
        if (produced == out.size()) {
            if (out.size() >= room) {  // the room is filled: more than max_out
                inflateEnd(&strm);
                too_big(max_out);
            }
            out.resize(next_buffer(out.size(), room));
        }
        strm.next_out = out.data() + produced;
        strm.avail_out = static_cast<uInt>(std::min<size_t>(out.size() - produced, 0x40000000));  // (a uInt is 32 bits)
        const int rc = inflate(&strm, Z_FINISH);
        produced = static_cast<size_t>(strm.next_out - out.data());
        if (rc == Z_STREAM_END) break;
        if (rc != Z_OK && rc != Z_BUF_ERROR) {
            inflateEnd(&strm);
            fail(std::string("zlib inflate failed: ") + (strm.msg ? strm.msg : std::to_string(rc)));
        }
        if (rc == Z_BUF_ERROR && strm.avail_out != 0 && strm.avail_in == 0) {
            // No forward progress possible and no more input: for a
            // truncated/corrupt stream this avoids spinning forever.
            if (damage)
                *damage = "the stream is cut short: its input ends before its end marker (" + std::to_string(produced) +
                          " bytes of plain data came out of it; when only the check value at the end is missing, that is all of them)";
            break;
        }
    }
    if (consumed) *consumed = static_cast<size_t>(strm.next_in - in.data());
    inflateEnd(&strm);
    if (produced > max_out) too_big(max_out);  // (a stream that ends with the room filled up to its last byte)
    out.resize(produced);
    return out;
}

Bytes gzip_compress(const Bytes& in, int level, Reporter& report) {
    if (level < 0) level = Z_DEFAULT_COMPRESSION;
    return zlib_encode(in, level, /*windowBits=*/15 + 16, report);
}
Bytes gzip_decompress(const Bytes& in, size_t max_out, std::string* damage = nullptr, size_t* consumed = nullptr) {
    return zlib_decode(in, /*windowBits=*/15 + 32 /* auto zlib/gzip */, max_out, damage, consumed);
}

// ------------------------------------------------------------ lz4 frame --

// LZ4 1.11 cuts a frame into jobs (1 MB, or a block when that is more) and compresses them on worker threads
// (LZ4F_preferences_t.nbWorkers; the static library is built with the support, cmake/vendor_deps.cmake). The frame depends on the data
// and on the settings, never on the number of workers (>= 1), nor on the scheduling, nor on whether the library has the support at all (it
// then does the jobs on the calling thread). So abr always asks for at least one worker, as it does with zstd: the output is the same on
// every machine, even with -j1. (Only against nbWorkers = 0 it differs, slightly, with the linked blocks that are the default: each job
// starts again with the last 64 KB before it as its dictionary.) A system liblz4 older than 1.11 has no such field: one thread then.
Bytes lz4_frame_compress(const Bytes& in, int level) {
    LZ4F_preferences_t prefs{};
    prefs.compressionLevel = (level < 0) ? 0 : level;
    prefs.frameInfo.contentSize = in.size();
#if LZ4_VERSION_NUMBER >= 11100
    // The calling thread fills and emits the jobs, and compresses one itself when no worker is on it: its place in the budget goes to
    // the workers, as with zstd (N extra threads from the budget = N + 1 workers).
    par::Lease lease(par::max_threads() - 1);
    prefs.nbWorkers = lease.threads() + 1;
#endif
    for (;;) {
        Bytes out(LZ4F_compressFrameBound(in.size(), &prefs));
        const size_t n = LZ4F_compressFrame(out.data(), out.size(), in.data(), in.size(), &prefs);
#if LZ4_VERSION_NUMBER >= 11100
        // The system would not give a worker thread (the frame cannot start without one): this thread, then.
        if (LZ4F_isError(n) && prefs.nbWorkers != 0) {
            prefs.nbWorkers = 0;
            continue;
        }
#endif
        if (LZ4F_isError(n)) fail(std::string("LZ4F_compressFrame failed: ") + LZ4F_getErrorName(n));
        out.resize(n);
        return out;
    }
}

Bytes lz4_frame_decompress(const Bytes& in, size_t max_out, std::string* damage = nullptr, size_t* consumed = nullptr) {
    LZ4F_decompressionContext_t ctx;
    if (LZ4F_isError(LZ4F_createDecompressionContext(&ctx, LZ4F_VERSION)))
        fail("LZ4F_createDecompressionContext failed");
    struct Guard {
        LZ4F_decompressionContext_t c;
        ~Guard() { LZ4F_freeDecompressionContext(c); }
    } guard{ctx};

    Bytes out;
    out.reserve(first_buffer(in.size() * 3 + 4096, max_out));
    size_t in_pos = 0;
    Bytes chunk(1 << 20);
    bool done = false;
    while (in_pos < in.size()) {
        size_t src_size = in.size() - in_pos;
        size_t dst_size = chunk.size();
        size_t rc = LZ4F_decompress(ctx, chunk.data(), &dst_size, in.data() + in_pos, &src_size,
                                     nullptr);
        if (LZ4F_isError(rc)) fail(std::string("LZ4F_decompress failed: ") + LZ4F_getErrorName(rc));
        append_up_to(out, chunk.data(), dst_size, max_out);
        in_pos += src_size;
        if (rc == 0) {  // frame fully decoded
            done = true;
            break;
        }
        if (src_size == 0 && dst_size == 0) break;  // no progress; avoid spinning
    }
    if (consumed) *consumed = in_pos;
    if (!done && damage)
        *damage = "the frame is cut short: its input ends before its end mark (" + std::to_string(out.size()) +
                  " bytes of plain data came out of it; when only the end mark or the checksum behind the last block is missing, that is all of them)";
    return out;
}

// ---------------------------------------------------------- lz4 legacy --

// The blocks are independent of one another, so they are compressed on all the
// threads we may use and joined in order: the bytes are the same whatever the
// thread count. Android builds its ramdisks with `lz4 -l -12` (the
// slowest, densest HC setting), which is the default here too -- a faster
// setting makes an edited ramdisk noticeably larger, enough to stop a tightly
// sized vendor_boot partition from fitting.
constexpr int kLz4LegacyDefaultLevel = 12;

// One block of the legacy format: what LZ4 makes of `len` bytes at `src` (HC from level 3, the fast mode below).
Bytes lz4_block(const uint8_t* src_bytes, size_t len, int level) {
    const int chunk = static_cast<int>(len);
    Bytes cbuf(static_cast<size_t>(LZ4_compressBound(chunk)));
    const char* src = reinterpret_cast<const char*>(src_bytes);
    char* dst = reinterpret_cast<char*>(cbuf.data());
    const int cap = static_cast<int>(cbuf.size());
    const int csize = level >= LZ4HC_CLEVEL_MIN ? LZ4_compress_HC(src, dst, chunk, cap, level) : LZ4_compress_default(src, dst, chunk, cap);
    if (csize <= 0) fail("LZ4 compression failed");
    cbuf.resize(static_cast<size_t>(csize));
    return cbuf;
}

Bytes lz4_legacy_compress(const Bytes& in, int level, Reporter& report) {
    if (level < 0) level = kLz4LegacyDefaultLevel;
    level = std::min(level, static_cast<int>(LZ4HC_CLEVEL_MAX));

    const size_t blocks = (in.size() + kLz4LegacyBlockSize - 1) / kLz4LegacyBlockSize;
    std::vector<Bytes> parts(blocks);
    par::for_each(blocks, [&](size_t i) {
        const size_t pos = i * kLz4LegacyBlockSize;
        const size_t chunk = std::min(kLz4LegacyBlockSize, in.size() - pos);
        parts[i] = lz4_block(in.data() + pos, chunk, level);
        report(chunk);
    });

    BinaryWriter w;
    w.bytes(kLz4LegacyMagic, sizeof(kLz4LegacyMagic));
    for (const Bytes& part : parts) {
        w.le32(static_cast<uint32_t>(part.size()));
        w.bytes(part.data(), part.size());
    }
    return w.take();
}

// The stream has no end mark: what it takes of `in` (`consumed`) is up to the end of its last block.
Bytes lz4_legacy_decompress(const Bytes& in, size_t max_out, std::string* damage = nullptr, size_t* consumed = nullptr) {
    BinaryReader r(in);
    if (!r.starts_with(reinterpret_cast<const char*>(kLz4LegacyMagic), 4))
        fail("not an lz4-legacy stream (bad magic)");
    r.skip(4);
    Bytes out;
    out.reserve(first_buffer(in.size() * 3 + 4096, max_out));
    Bytes scratch(kLz4LegacyBlockSize);
    if (consumed) *consumed = r.pos();
    while (r.remaining() > 0) {
        if (r.remaining() < 4) break;  // trailing pad, not a real block
        uint32_t block_size = r.le32();
        if (block_size == 0) break;
        if (block_size > r.remaining()) {
            // Not a block of the stream: what comes behind it (a device tree after a kernel says 0xedfe0dd0, a pad of 0xFF bytes says
            // 0xffffffff), unless the size is one that a block of the stream can have -- then the stream was cut short in its last block.
            if (block_size <= static_cast<uint32_t>(LZ4_compressBound(static_cast<int>(kLz4LegacyBlockSize)))) {
                if (damage)
                    *damage = "the last block is cut short: it says it is " + std::to_string(block_size) + " bytes and " + std::to_string(r.remaining()) +
                              " are left (" + std::to_string(out.size()) + " bytes of plain data came out of the blocks before it)";
                if (consumed) *consumed = in.size();  // (the stream goes on to the end of the data, and ends there)
            }
            break;
        }
        Bytes block = r.bytes(block_size);
        int n = LZ4_decompress_safe(reinterpret_cast<const char*>(block.data()),
                                     reinterpret_cast<char*>(scratch.data()),
                                     static_cast<int>(block.size()),
                                     static_cast<int>(scratch.size()));
        if (n < 0) fail("LZ4_decompress_safe failed on lz4-legacy block");
        append_up_to(out, scratch.data(), static_cast<size_t>(n), max_out);
        if (consumed) *consumed = r.pos();
    }
    return out;
}

// --------------------------------------------------------------- zstd --

// Compresses on worker threads: the zstd library splits the input into jobs of
// a size it derives from the level (not from the thread count), so for any
// number of workers >= 1 the frame is byte-for-byte the same -- it differs only
// from the single-threaded (nbWorkers = 0) one. Always asking for at least one
// worker is what keeps abr's output independent of the machine, even with -j1.
Bytes zstd_compress(const Bytes& in, int level) {
    if (level < 0) level = ZSTD_CLEVEL_DEFAULT;
    ZSTD_CCtx* cctx = ZSTD_createCCtx();
    if (!cctx) fail("ZSTD_createCCtx failed");
    struct Guard {
        ZSTD_CCtx* c;
        ~Guard() { ZSTD_freeCCtx(c); }
    } guard{cctx};

    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level);
    // The calling thread only waits while the workers compress, so its own place
    // in the budget goes to them: N extra threads from the budget = N + 1 workers.
    par::Lease lease(par::max_threads() - 1);
    const int workers = static_cast<int>(lease.threads()) + 1;
    const bool threaded = !ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_nbWorkers, workers));

    Bytes out(ZSTD_compressBound(in.size()));
    size_t n = ZSTD_compress2(cctx, out.data(), out.size(), in.data(), in.size());
    if (ZSTD_isError(n) && threaded) {
        // Typically the system would not give us threads: do it on this one.
        ZSTD_CCtx_setParameter(cctx, ZSTD_c_nbWorkers, 0);
        n = ZSTD_compress2(cctx, out.data(), out.size(), in.data(), in.size());
    }
    if (ZSTD_isError(n)) fail(std::string("ZSTD_compress failed: ") + ZSTD_getErrorName(n));
    out.resize(n);
    return out;
}

// `consumed`, when given, asks for the first frame only (what a stream is when something else is put behind it): that frame is what is
// decoded, and its size what is said. Without it, the data may be several frames one after the other, as zstd takes them.
Bytes zstd_decompress(const Bytes& in, size_t max_out, size_t* consumed = nullptr) {
    if (consumed) {
        const size_t frame = ZSTD_findFrameCompressedSize(in.data(), in.size());
        if (ZSTD_isError(frame)) fail(std::string("not a valid zstd frame: ") + ZSTD_getErrorName(frame));
        *consumed = frame;
        const Bytes first(in.begin(), in.begin() + static_cast<std::ptrdiff_t>(frame));
        return zstd_decompress(first, max_out, nullptr);
    }
    unsigned long long content_size = ZSTD_getFrameContentSize(in.data(), in.size());
    if (content_size == ZSTD_CONTENTSIZE_ERROR) fail("not a valid zstd frame");
    if (content_size == ZSTD_CONTENTSIZE_UNKNOWN) {
        // Streamed with unknown size (e.g. produced without contentSizeFlag):
        // fall back to the streaming API into a growable buffer.
        ZSTD_DStream* ds = ZSTD_createDStream();
        if (!ds) fail("ZSTD_createDStream failed");
        struct Guard { ZSTD_DStream* d; ~Guard() { ZSTD_freeDStream(d); } } guard{ds};
        ZSTD_initDStream(ds);
        ZSTD_inBuffer in_buf{in.data(), in.size(), 0};
        Bytes out;
        out.reserve(first_buffer(in.size() * 3 + 4096, max_out));
        Bytes chunk(1 << 20);
        size_t rc;
        do {
            ZSTD_outBuffer out_buf{chunk.data(), chunk.size(), 0};
            rc = ZSTD_decompressStream(ds, &out_buf, &in_buf);
            if (ZSTD_isError(rc)) fail(std::string("ZSTD_decompressStream failed: ") +
                                        ZSTD_getErrorName(rc));
            append_up_to(out, chunk.data(), out_buf.pos, max_out);
        } while (in_buf.pos < in_buf.size && rc != 0);
        return out;
    }
    // A frame that tells its size is believed no further than that: the buffer of that size is made (a made-up one asks for as many
    // gigabytes as its eight bytes of size can say) only if it is a size the data may have.
    if (content_size > max_out) too_big(max_out);
    Bytes out(static_cast<size_t>(content_size));
    size_t n = ZSTD_decompress(out.data(), out.size(), in.data(), in.size());
    if (ZSTD_isError(n)) fail(std::string("ZSTD_decompress failed: ") + ZSTD_getErrorName(n));
    out.resize(n);
    return out;
}

// ----------------------------------------------------------------- xz --

Bytes xz_compress(const Bytes& in, int level) {
    uint32_t preset = (level < 0) ? 6u : static_cast<uint32_t>(level);
    size_t bound = lzma_stream_buffer_bound(in.size());
    Bytes out(bound);
    size_t out_pos = 0;
    lzma_ret rc = lzma_easy_buffer_encode(preset, LZMA_CHECK_CRC32, nullptr, in.data(), in.size(),
                                           out.data(), &out_pos, out.size());
    if (rc == LZMA_MEM_ERROR || rc == LZMA_MEMLIMIT_ERROR)
        fail("xz preset " + std::to_string(preset) + " needs about " +
             std::to_string(lzma_easy_encoder_memusage(preset) >> 20) +
             " MiB of memory, which this system does not give; name a lower preset with <component>_level= in manifest.txt");
    if (rc != LZMA_OK) fail("lzma_easy_buffer_encode failed: rc=" + std::to_string(rc));
    out.resize(out_pos);
    return out;
}

Bytes xz_decompress(const Bytes& in, size_t max_out, size_t* consumed = nullptr) {
    const size_t room = room_for(max_out);
    Bytes out(first_buffer(std::max<size_t>(in.size() * 4, 4096), room));
    for (;;) {
        uint64_t memlimit = UINT64_MAX;
        size_t in_pos = 0, out_pos = 0;
        lzma_ret rc = lzma_stream_buffer_decode(&memlimit, 0, nullptr, in.data(), &in_pos,
                                                 in.size(), out.data(), &out_pos, out.size());
        if (rc == LZMA_OK) {
            if (out_pos > max_out) too_big(max_out);  // (a stream that ends with the room filled up to its last byte)
            if (consumed) *consumed = in_pos;
            out.resize(out_pos);
            return out;
        }
        if (rc == LZMA_BUF_ERROR) {  // output buffer too small; grow and retry
            if (out.size() >= room) too_big(max_out);
            out.resize(next_buffer(out.size(), room));
            continue;
        }
        fail("lzma_stream_buffer_decode failed: rc=" + std::to_string(rc));
    }
}

// -------------------------------------------------- lzma "alone" stream --

// `max_out` is the most a decoder may produce; an encoder (`encode`) is not limited. A decoder says in `consumed` (when given) how much
// of `in` the stream took.
Bytes lzma_stream_run(const Bytes& in, bool encode, size_t max_out = 0, const LzmaAloneParams* params = nullptr, size_t* consumed = nullptr) {
    lzma_stream strm = LZMA_STREAM_INIT;
    lzma_ret rc;
    if (encode) {
        lzma_options_lzma opt;
        if (lzma_lzma_preset(&opt, 6)) fail("lzma_lzma_preset failed");
        if (params) {
            opt.lc = params->lc;
            opt.lp = params->lp;
            opt.pb = params->pb;
            opt.dict_size = params->dict_size;
            // (liblzma asks for the memory of its dictionary when the encoder starts, before it has looked at a byte of the data)
            const uint64_t need = lzma_alone_memory(*params);
            if (need != UINT64_MAX && need > kMaxLzmaEncoderMemory)
                fail("a dictionary of " + std::to_string(params->dict_size >> 20) + " MiB takes about " + std::to_string(need >> 20) + " MiB of memory to compress with, and abr asks for no more than " +
                     std::to_string(kMaxLzmaEncoderMemory >> 20) + " MiB");
        }
        rc = lzma_alone_encoder(&strm, &opt);
    } else {
        rc = lzma_alone_decoder(&strm, UINT64_MAX);
    }
    if (rc != LZMA_OK) {
        lzma_end(&strm);
        if (rc == LZMA_MEM_ERROR) fail(std::string("lzma alone ") + (encode ? "encoder" : "decoder") + ": not enough memory" + (params ? " for a dictionary of " + std::to_string(params->dict_size >> 20) + " MiB" : ""));
        fail("lzma alone (en|de)coder init failed: rc=" + std::to_string(rc) + (params ? " (these settings are not ones liblzma writes)" : ""));
    }

    const size_t room = encode ? 0 : room_for(max_out);
    Bytes out;
    out.resize(encode ? std::max<size_t>(4096, in.size()) : first_buffer(std::max<size_t>(4096, in.size() * 3), room));
    strm.next_in = in.data();
    strm.avail_in = in.size();
    size_t produced = 0;
    for (;;) {
        if (produced == out.size()) {
            if (!encode && out.size() >= room) {  // the room is filled: more than max_out
                lzma_end(&strm);
                too_big(max_out);
            }
            out.resize(encode ? out.size() * 2 : next_buffer(out.size(), room));
        }
        strm.next_out = out.data() + produced;
        strm.avail_out = out.size() - produced;
        rc = lzma_code(&strm, LZMA_FINISH);
        produced = out.size() - strm.avail_out;
        if (rc == LZMA_STREAM_END) break;
        if (rc != LZMA_OK) {
            lzma_end(&strm);
            fail("lzma_code failed: rc=" + std::to_string(rc));
        }
    }
    if (consumed) *consumed = in.size() - strm.avail_in;
    lzma_end(&strm);
    if (!encode && produced > max_out) too_big(max_out);  // (a stream that ends with the room filled up to its last byte)
    out.resize(produced);
    return out;
}

}  // namespace

std::optional<LzmaAloneParams> lzma_alone_params(const Bytes& d) {
    if (d.size() <= 13) return std::nullopt;
    const unsigned props = d[0];
    if (props >= 9 * 5 * 5) return std::nullopt;  // (pb * 5 + lp) * 9 + lc, with lc up to 8 and lp and pb up to 4
    LzmaAloneParams p;
    p.lc = static_cast<uint8_t>(props % 9);
    p.lp = static_cast<uint8_t>(props / 9 % 5);
    p.pb = static_cast<uint8_t>(props / 45);
    p.dict_size = uint32_t{d[1]} | (uint32_t{d[2]} << 8) | (uint32_t{d[3]} << 16) | (uint32_t{d[4]} << 24);
    if (p.dict_size < 4096 || p.dict_size > 0x60000000u) return std::nullopt;
    uint32_t top = p.dict_size;
    while (top & (top - 1)) top &= top - 1;  // the highest bit
    if (p.dict_size != top && p.dict_size != top + top / 2) return std::nullopt;
    uint64_t size = 0;
    for (int i = 12; i >= 5; --i) size = (size << 8) | d[i];
    p.size_known = size != UINT64_MAX;
    if (p.size_known && size >= (uint64_t{1} << 38)) return std::nullopt;
    if (d[13] != 0) return std::nullopt;  // a range coder begins with a zero byte
    return p;
}

uint64_t lzma_alone_memory(const LzmaAloneParams& params) {
    lzma_options_lzma opt;
    if (lzma_lzma_preset(&opt, 6)) return UINT64_MAX;
    opt.lc = params.lc;
    opt.lp = params.lp;
    opt.pb = params.pb;
    opt.dict_size = params.dict_size;
    const lzma_filter filters[] = {{LZMA_FILTER_LZMA1, &opt}, {LZMA_VLI_UNKNOWN, nullptr}};
    return lzma_raw_encoder_memusage(filters);
}

Bytes lzma_alone_compress(const Bytes& data, const LzmaAloneParams& params) { return lzma_stream_run(data, /*encode=*/true, 0, &params); }

namespace {

// -------------------------------------------------------------- bzip2 --

Bytes bzip2_compress(const Bytes& in, int level) {
    if (level < 1 || level > 9) level = 9;
    unsigned int out_len = static_cast<unsigned int>(in.size() + in.size() / 100 + 600);
    Bytes out(out_len);
    // (The library takes a null pointer for its data as a wrong parameter, and that is what an empty vector may have: the
    // stream of nothing is a valid bzip2 stream, of fourteen bytes.)
    static const char nothing = 0;
    char* source = in.empty() ? const_cast<char*>(&nothing) : const_cast<char*>(reinterpret_cast<const char*>(in.data()));
    int rc = BZ2_bzBuffToBuffCompress(reinterpret_cast<char*>(out.data()), &out_len, source,
                                       static_cast<unsigned int>(in.size()), level, 0, 0);
    if (rc != BZ_OK) fail("BZ2_bzBuffToBuffCompress failed: rc=" + std::to_string(rc));
    out.resize(out_len);
    return out;
}

// The library's streaming interface, not its one-call function: that one starts again from the first byte when its buffer turns out to be too small,
// and cannot say where the stream ended in the input (`consumed`, for a stream that something else is put behind). The stream is decoded in rounds
// of at most 1 GiB of input and of output (the library counts in 32 bits).
Bytes bzip2_decompress(const Bytes& in, size_t max_out, size_t* consumed = nullptr) {
    bz_stream strm{};
    if (BZ2_bzDecompressInit(&strm, /*verbosity=*/0, /*small=*/0) != BZ_OK) fail("BZ2_bzDecompressInit failed");
    struct Guard {
        bz_stream* s;
        ~Guard() { BZ2_bzDecompressEnd(s); }
    } guard{&strm};

    constexpr size_t kRound = 0x40000000;
    const size_t room = room_for(max_out);
    Bytes out(first_buffer(std::max<size_t>(in.size() * 4, 4096), room));
    size_t produced = 0, taken = 0;
    for (;;) {
        if (produced == out.size()) {
            if (out.size() >= room) too_big(max_out);  // the room is filled: more than max_out
            out.resize(next_buffer(out.size(), room));
        }
        const auto give = static_cast<unsigned int>(std::min(in.size() - taken, kRound));
        const auto space = static_cast<unsigned int>(std::min(out.size() - produced, kRound));
        strm.next_in = const_cast<char*>(reinterpret_cast<const char*>(in.data())) + taken;
        strm.avail_in = give;
        strm.next_out = reinterpret_cast<char*>(out.data()) + produced;
        strm.avail_out = space;
        const int rc = BZ2_bzDecompress(&strm);
        const size_t read = give - strm.avail_in, wrote = space - strm.avail_out;
        taken += read;
        produced += wrote;
        if (rc == BZ_STREAM_END) break;
        if (rc != BZ_OK) fail("BZ2_bzDecompress failed: rc=" + std::to_string(rc));
        // BZ_OK with nothing read and nothing written: the input is used up and the stream is not at its end
        if (read == 0 && wrote == 0) fail("BZ2_bzDecompress failed: the stream is cut short (rc=" + std::to_string(BZ_UNEXPECTED_EOF) + ")");
    }
    if (produced > max_out) too_big(max_out);  // (a stream that ends with the room filled up to its last byte)
    if (consumed) *consumed = taken;
    out.resize(produced);
    return out;
}

// -------------------------------------------------------- lzo (lzop) --

// Raw LZO1X has no magic/header of its own -- it's just a compressed
// byte stream, with nothing to auto-detect or to tell a decompressor
// how big the blocks are. So it travels in the "lzop" file format, which is
// also what the Linux kernel's lib/decompress_unlzo.c (the code that actually
// unpacks an LZO-compressed kernel/ramdisk/initramfs on a device) parses.
// The encoder writes the same header and framing `lzop -c < file` does
// (version 1.04 layout, 256 KiB blocks, one Adler-32 per block of the
// *uncompressed* data) so the stream is accepted by the real `lzop` as well as
// by the kernel; the decoder is ported from decompress_unlzo.c's
// parse_header()/unlzo() (see third_party/lzo/README.md) and tolerates what
// else a real lzop file may carry.
//
// The levels are lzop's own, and each makes the blocks that `lzop -N` makes (the tests compare them with the real tool): 1 is LZO1X-1(15), the
// fastest; 3 is LZO1X-1, the default of lzop (`lzop -2` to `-6` all make the same stream); 7, 8 and 9 are LZO1X-999, the dense compressor, at
// that level, and each block goes through lzo1x_optimize() as lzop does it (the same size, and a stream that decompresses faster) -- what the kernel's
// build uses for Image.lzo and for the initramfs (`lzop -9`), a third smaller than the fast one on text and on code. The default here is 9, for the reason that lz4_legacy's is 12: a ramdisk or a kernel that is made again should not come out bigger
// than the one of the build, enough to stop a tightly sized partition from taking it. The decoder is the same for all of them, one format.
constexpr size_t kLzoBlockSize = 256 * 1024;  // kernel's LZO_BLOCK_SIZE; also its declared max
// The most a block of a stream made by another program may hold: lzop's MAX_BLOCK_SIZE (`lzop -b`). The kernel takes 256 KiB at most, and that is
// what abr writes; a stream with bigger blocks (a tool that was told so) is read all the same.
constexpr size_t kLzoMaxBlockSize = size_t{64} << 20;
constexpr int kLzoDefaultLevel = 9;

// The method bytes of the lzop header (lzop's M_LZO1X_*); the others (the NRV methods of lzop 0.x, zlib) are not LZO1X.
constexpr uint8_t kLzopMethod1x1 = 1;
constexpr uint8_t kLzopMethod1x1_15 = 2;
constexpr uint8_t kLzopMethod1x999 = 3;

// lzop header flags (lzop.h)
constexpr uint32_t kLzopAdler32D = 0x00000001;  // Adler-32 of each block's uncompressed data
constexpr uint32_t kLzopAdler32C = 0x00000002;  // ... of its compressed data
constexpr uint32_t kLzopStdin = 0x00000004;
constexpr uint32_t kLzopStdout = 0x00000008;
constexpr uint32_t kLzopCrc32D = 0x00000100;
constexpr uint32_t kLzopCrc32C = 0x00000200;
constexpr uint32_t kLzopHasFilter = 0x00000800;
constexpr uint32_t kLzopOsUnix = 0x03000000;

void lzo_init_once() {
    // A function-local static is initialised once, thread-safely (std::call_once
    // would pull in libstdc++ symbols the clang + mingw-w64 link does not have).
    static const int rc = lzo_init();
    if (rc != LZO_E_OK) fail("lzo_init failed: rc=" + std::to_string(rc));
}

// What the `level` of compress() stands for in an lzop stream: the method byte and the level byte of the header (what lzop writes for the
// same level), and the level in the canonical form (1, 3, 7, 8 or 9).
struct LzoSetting {
    uint8_t method;
    uint8_t header_level;
    int level;
    bool optimize;  // run lzo1x_optimize() on the packed block, as lzop does for the dense compressor (on the output of the fast ones it changes nothing)
};

LzoSetting lzo_setting(int level) {
    if (level < 0) level = kLzoDefaultLevel;
    if (level <= 1) return {kLzopMethod1x1_15, 1, 1, false};
    if (level <= 6) return {kLzopMethod1x1, 5, 3, false};  // lzop writes level 5 in the header for all of -2 to -6
    level = std::min(level, 9);
    return {kLzopMethod1x999, static_cast<uint8_t>(level), level, true};
}

// One block of `len` bytes at `src`, compressed as `set` says, into `out` (room for the worst case: len + len / 16 + 67); its size.
lzo_uint lzo_block(const LzoSetting& set, const uint8_t* src, size_t len, uint8_t* out) {
    lzo_uint n = 0;
    int rc = LZO_E_ERROR;
    switch (set.method) {
        case kLzopMethod1x1_15: {
            Bytes work(LZO1X_1_15_MEM_COMPRESS);
            rc = lzo1x_1_15_compress(src, len, out, &n, work.data());
            break;
        }
        case kLzopMethod1x1: {
            Bytes work(LZO1X_1_MEM_COMPRESS);
            rc = lzo1x_1_compress(src, len, out, &n, work.data());
            break;
        }
        default: {
            Bytes work(LZO1X_999_MEM_COMPRESS);
            rc = lzo1x_999_compress_level(src, len, out, &n, work.data(), nullptr, 0, nullptr, set.level);
            break;
        }
    }
    if (rc != LZO_E_OK) fail("LZO compression failed: rc=" + std::to_string(rc));
    if (set.optimize && n >= 3 && n < len) {
        // lzo1x_optimize() rewrites the packed block in place to one of the same size that decompresses faster; it decompresses it to do so, into
        // a buffer of the size of the plain data
        Bytes plain(len + 64);
        lzo_uint plain_len = len;
        rc = lzo1x_optimize(out, n, plain.data(), &plain_len, nullptr);
        if (rc != LZO_E_OK || plain_len != len) fail("LZO optimization failed: rc=" + std::to_string(rc));
    }
    return n;
}

// The blocks are independent of one another (as the format makes them), so they are compressed on all the threads we may use and joined in
// order: the bytes are the same whatever the thread count. The dense compressor is slow, a few MB a second on a core, which is what the threads are for.
Bytes lzo_compress(const Bytes& in, int level, Reporter& report) {
    lzo_init_once();
    const LzoSetting set = lzo_setting(level);
    BinaryWriter w;
    w.bytes(kLzopMagic, sizeof(kLzopMagic));
    w.be16(0x1040);       // version: lzop 1.04
    w.be16(LZO_VERSION);  // version of the LZO library that compressed it
    w.be16(0x0940);       // version needed to extract: the first with this header layout
    w.u8(set.method);
    w.u8(set.header_level);
    w.be32(kLzopOsUnix | kLzopAdler32D | kLzopStdin | kLzopStdout);  // what `lzop -c < file` sets
    w.be32(0x81a4);       // mode: regular file, 0644
    w.be32(0);            // mtime_low
    w.be32(0);            // mtime_high
    w.u8(0);              // filename_length (no filename)
    uint32_t hchk = static_cast<uint32_t>(
        adler32(1, w.data().data() + sizeof(kLzopMagic), w.size() - sizeof(kLzopMagic)));
    w.be32(hchk);          // header checksum (Adler-32, as the flags carry no F_H_CRC32)

    const size_t blocks = (in.size() + kLzoBlockSize - 1) / kLzoBlockSize;
    std::vector<Bytes> parts(blocks);  // each block as it goes into the stream: its three words and its data
    par::for_each(blocks, [&](size_t i) {
        const size_t pos = i * kLzoBlockSize;
        const size_t chunk = std::min(kLzoBlockSize, in.size() - pos);
        Bytes cbuf(chunk + chunk / 16 + 64 + 3);
        const size_t out_len = lzo_block(set, in.data() + pos, chunk, cbuf.data());
        BinaryWriter b;
        b.be32(static_cast<uint32_t>(chunk));  // dst_len: uncompressed size of this block
        const uint32_t check = static_cast<uint32_t>(adler32(1, in.data() + pos, static_cast<uInt>(chunk)));
        if (out_len < chunk) {
            b.be32(static_cast<uint32_t>(out_len));  // src_len: compressed size of this block
            b.be32(check);
            b.bytes(cbuf.data(), out_len);
        } else {
            // Incompressible: stored as it is, which a reader recognises by
            // src_len == dst_len. (A "compressed" block longer than the original
            // is what the kernel calls a corrupt file.)
            b.be32(static_cast<uint32_t>(chunk));
            b.be32(check);
            b.bytes(in.data() + pos, chunk);
        }
        parts[i] = b.take();
        report(chunk);
    });
    for (const Bytes& part : parts) w.bytes(part.data(), part.size());
    w.be32(0);  // dst_len == 0 marks end of stream
    return w.take();
}

Bytes lzo_decompress(const Bytes& in, size_t max_out, size_t* consumed = nullptr) {
    lzo_init_once();
    BinaryReader r(in);
    if (!r.starts_with(reinterpret_cast<const char*>(kLzopMagic), sizeof(kLzopMagic)))
        fail("not an lzop/LZO stream (bad magic)");
    r.skip(sizeof(kLzopMagic));
    uint16_t version = r.be16();
    r.skip(4);  // library_version(2) + version_needed(2)
    const uint8_t method = r.u8();
    if (method < kLzopMethod1x1 || method > kLzopMethod1x999)
        fail("the lzop stream is not LZO1X (its method byte is " + std::to_string(method) +
             "; abr reads the methods 1 to 3 of lzop: LZO1X-1, LZO1X-1(15) and LZO1X-999)");
    if (version >= 0x0940) r.skip(1);  // level
    uint32_t flags = r.be32();
    if (flags & kLzopHasFilter) r.skip(4);  // filter info, only present with HEADER_HAS_FILTER
    r.skip(4);                           // mode
    r.skip(4);                           // mtime_low
    if (version >= 0x0940) r.skip(4);    // mtime_high
    uint8_t fname_len = r.u8();
    r.skip(fname_len);
    r.skip(4);  // header checksum -- not validated, matching decompress_unlzo.c

    // Checksum words after each block's sizes: the uncompressed data's always
    // (when the flags ask for one), the compressed data's only when the block
    // was compressed. lzop writes just the first; the kernel skips exactly one.
    const size_t d_words = ((flags & kLzopAdler32D) ? 1 : 0) + ((flags & kLzopCrc32D) ? 1 : 0);
    const size_t c_words = ((flags & kLzopAdler32C) ? 1 : 0) + ((flags & kLzopCrc32C) ? 1 : 0);

    Bytes out;
    out.reserve(first_buffer(in.size() * 3 + 4096, max_out));
    Bytes scratch(kLzoBlockSize);
    for (;;) {
        uint32_t dst_len = r.be32();
        if (dst_len == 0) {  // end-of-stream marker
            if (consumed) *consumed = r.pos();
            break;
        }
        if (dst_len > kLzoMaxBlockSize) fail("lzo block's uncompressed size exceeds the max block size");
        if (scratch.size() < dst_len) scratch.resize(dst_len);  // (blocks of 256 KiB, unless the tool that made the stream was told otherwise)
        uint32_t src_len = r.be32();
        if (src_len > dst_len) fail("lzo block is longer compressed than uncompressed (corrupt stream)");
        r.skip(4 * d_words);                        // checksums -- not validated, as in decompress_unlzo.c
        if (src_len < dst_len) r.skip(4 * c_words);
        Bytes block = r.bytes(src_len);
        if (src_len == dst_len) {
            append_up_to(out, block.data(), block.size(), max_out);  // stored uncompressed
            continue;
        }
        lzo_uint out_len = dst_len;
        int rc = lzo1x_decompress_safe(block.data(), src_len, scratch.data(), &out_len, nullptr);
        if (rc != LZO_E_OK || out_len != dst_len)
            fail("lzo1x_decompress_safe failed: rc=" + std::to_string(rc));
        append_up_to(out, scratch.data(), out_len, max_out);
    }
    return out;
}

}  // namespace

std::string_view codec_name(Codec c) {
    switch (c) {
        case Codec::NONE: return "none";
        case Codec::GZIP: return "gzip";
        case Codec::LZ4_LEGACY: return "lz4_legacy";
        case Codec::LZ4: return "lz4";
        case Codec::ZSTD: return "zstd";
        case Codec::XZ: return "xz";
        case Codec::LZMA: return "lzma";
        case Codec::BZIP2: return "bzip2";
        case Codec::LZO: return "lzo";
        case Codec::ZLIB: return "zlib";
    }
    return "none";
}

std::optional<Codec> codec_from_name(std::string_view name) {
    if (name == "none") return Codec::NONE;
    if (name == "gzip") return Codec::GZIP;
    if (name == "lz4_legacy") return Codec::LZ4_LEGACY;
    if (name == "lz4") return Codec::LZ4;
    if (name == "zstd") return Codec::ZSTD;
    if (name == "xz") return Codec::XZ;
    if (name == "lzma") return Codec::LZMA;
    if (name == "bzip2") return Codec::BZIP2;
    if (name == "lzo") return Codec::LZO;
    if (name == "zlib") return Codec::ZLIB;
    return std::nullopt;
}

Codec detect_codec(const Bytes& d) {
    if (starts_with(d, kGzipMagic, sizeof(kGzipMagic))) return Codec::GZIP;
    if (starts_with(d, kLz4LegacyMagic, sizeof(kLz4LegacyMagic))) return Codec::LZ4_LEGACY;
    if (starts_with(d, kLz4FrameMagic, sizeof(kLz4FrameMagic))) return Codec::LZ4;
    if (starts_with(d, kZstdMagic, sizeof(kZstdMagic))) return Codec::ZSTD;
    if (starts_with(d, kXzMagic, sizeof(kXzMagic))) return Codec::XZ;
    if (starts_with(d, kBzip2Magic, sizeof(kBzip2Magic))) return Codec::BZIP2;
    if (starts_with(d, kLzopMagic, sizeof(kLzopMagic))) return Codec::LZO;
    if (looks_like_lzma_alone(d)) return Codec::LZMA;
    return Codec::NONE;
}

Bytes decompress(Codec codec, const Bytes& data, size_t max_size, std::string* damage, size_t* consumed) {
    switch (codec) {
        case Codec::NONE:
            if (consumed) *consumed = data.size();
            return data;
        case Codec::GZIP: return gzip_decompress(data, max_size, damage, consumed);
        case Codec::LZ4_LEGACY: return lz4_legacy_decompress(data, max_size, damage, consumed);
        case Codec::LZ4: return lz4_frame_decompress(data, max_size, damage, consumed);
        case Codec::ZSTD: return zstd_decompress(data, max_size, consumed);
        case Codec::XZ: return xz_decompress(data, max_size, consumed);
        case Codec::LZMA: return lzma_stream_run(data, /*encode=*/false, max_size, nullptr, consumed);
        case Codec::BZIP2: return bzip2_decompress(data, max_size, consumed);
        case Codec::LZO: return lzo_decompress(data, max_size, consumed);
        case Codec::ZLIB: return zlib_decode(data, /*windowBits=*/15, max_size, damage, consumed);
    }
    fail("unknown codec");
}

Bytes compress(Codec codec, const Bytes& data, int level, const std::function<void(size_t)>& on_progress) {
    Reporter report(on_progress);
    Bytes out;
    switch (codec) {
        case Codec::NONE: out = data; break;
        case Codec::GZIP: out = gzip_compress(data, level, report); break;
        case Codec::LZ4_LEGACY: out = lz4_legacy_compress(data, level, report); break;
        case Codec::LZ4: out = lz4_frame_compress(data, level); break;
        case Codec::ZSTD: out = zstd_compress(data, level); break;
        case Codec::XZ: out = xz_compress(data, level); break;
        case Codec::LZMA: out = lzma_stream_run(data, /*encode=*/true); break;
        case Codec::BZIP2: out = bzip2_compress(data, level); break;
        case Codec::LZO: out = lzo_compress(data, level, report); break;
        case Codec::ZLIB: out = zlib_encode(data, level < 0 ? Z_DEFAULT_COMPRESSION : std::min(level, 9), /*windowBits=*/15, report); break;
        default: fail("unknown codec");
    }
    if (report.sent() < data.size()) report(data.size() - report.sent());
    return out;
}

int default_level(Codec codec) {
    switch (codec) {
        case Codec::GZIP: return 6;  // zlib's Z_DEFAULT_COMPRESSION
        case Codec::ZLIB: return 6;
        case Codec::LZ4_LEGACY: return kLz4LegacyDefaultLevel;
        case Codec::LZ4: return 0;   // the fast mode
        case Codec::ZSTD: return ZSTD_CLEVEL_DEFAULT;
        case Codec::XZ: return 6;
        case Codec::BZIP2: return 9;
        case Codec::LZO: return kLzoDefaultLevel;  // LZO1X-999, the densest: what the kernel's build makes (`lzop -9`)
        default: return -1;          // lzma and none have no setting
    }
}

int dense_level(Codec codec) {
    switch (codec) {
        case Codec::GZIP: return 9;
        case Codec::ZLIB: return 9;
        case Codec::LZ4_LEGACY: return LZ4HC_CLEVEL_MAX;  // 12: also the usual one
        case Codec::LZ4: return 12;                       // LZ4HC_CLEVEL_MAX; the usual 0 is the fast mode
        case Codec::ZSTD: return 19;                      // windowLog 23 (8 MiB): anything that reads zstd reads it
        case Codec::XZ: return 9;
        case Codec::BZIP2: return 9;                      // also the usual one
        case Codec::LZO: return 9;                        // also the usual one
        default: return -1;                               // the others have no setting
    }
}

// ------------------------------------------------------------------------------------------------ the level of a stream --

namespace {

constexpr size_t kTrialLimit = size_t{16} << 20;  // the most plain data that is compressed whole to see what level made a stream

bool same_prefix(const Bytes& stream, const uint8_t* made, size_t n) { return stream.size() >= n && std::memcmp(stream.data(), made, n) == 0; }

// Where the deflate data of a gzip stream begins (behind the header and its optional fields); 0 when the header is cut short.
size_t gzip_data_start(const Bytes& s) {
    if (s.size() < 18 || s[0] != 0x1f || s[1] != 0x8b || s[2] != 8) return 0;
    const uint8_t flags = s[3];
    size_t pos = 10;
    if (flags & 0x04) {  // FEXTRA
        if (pos + 2 > s.size()) return 0;
        pos += 2 + (size_t{s[pos]} | (size_t{s[pos + 1]} << 8));
    }
    for (uint8_t bit : {uint8_t{0x08}, uint8_t{0x10}}) {  // FNAME, FCOMMENT: zero-terminated text
        if (!(flags & bit)) continue;
        while (pos < s.size() && s[pos] != 0) ++pos;
        ++pos;
    }
    if (flags & 0x02) pos += 2;  // FHCRC
    return pos < s.size() ? pos : 0;
}

LevelGuess gzip_level(const Bytes& stored, const Bytes& plain) {
    const size_t start = gzip_data_start(stored);
    if (!start) return {};
    const uint8_t xfl = stored[8];  // the extra flags: 2 for the densest setting, 4 for the fastest, 0 for the ones in between
    if (xfl == 2) return {9, "the gzip header says it is the densest setting"};
    if (xfl == 4) return {1, "the gzip header says it is the fastest setting"};
    if (plain.empty() || plain.size() > kTrialLimit) return {};
    // Nothing in the header: the usual level, and only if abr's deflate makes the very data of this stream at it.
    const std::function<void(size_t)> nobody;
    Reporter report(nobody);
    const Bytes again = gzip_compress(plain, 6, report);
    if (again.size() <= 10 || stored.size() - start < again.size() - 10) return {};
    if (std::memcmp(again.data() + 10, stored.data() + start, again.size() - 10) != 0) return {};
    return {6, "compress() at level 6 makes the same deflate data"};
}

LevelGuess lz4_legacy_level(const Bytes& stored, const Bytes& plain) {
    if (stored.size() < 12 || plain.empty()) return {};
    const uint32_t first = uint32_t{stored[4]} | (uint32_t{stored[5]} << 8) | (uint32_t{stored[6]} << 16) | (uint32_t{stored[7]} << 24);
    if (first == 0 || first > stored.size() - 8) return {};
    const size_t length = std::min(kLz4LegacyBlockSize, plain.size());  // the first block holds this much of the plain data
    // (LZ4's fast mode uses other tables for an input of less than 64 KiB, so the sample is more than that: it has to be made the way the
    // whole block is.)
    constexpr size_t kSample = size_t{128} << 10;
    static const int order[] = {12, 9, 11, 10, 8, 7, 6, 5, 4, 3, 1};
    for (const int level : order) {
        if (length > 2 * kSample) {
            // Cheap test first: what a block makes of its first 128 KiB does not depend on what comes after, up to the last bytes.
            const Bytes head = lz4_block(plain.data(), kSample, level);
            const size_t n = head.size() * 6 / 10;
            if (n >= 64 && (n > first || std::memcmp(head.data(), stored.data() + 8, n) != 0)) continue;
        }
        const Bytes block = lz4_block(plain.data(), length, level);
        if (block.size() != first || std::memcmp(block.data(), stored.data() + 8, first) != 0) continue;
        return {level, plain.size() > length ? "compress() at this level makes the same first block" : "compress() at this level makes the same block"};
    }
    return {};
}

// The first `sample` bytes of `plain` as a zstd encoder makes them: `workers` 0 is the encoder on one thread (what the zstd command line does
// without -T), 1 is what abr makes. Everything but the last block of the sample is what the whole stream has there: the encoder is told how
// long the stream is going to be (that decides the window and the tables), and the data is flushed, not ended.
bool zstd_start(const Bytes& plain, size_t sample, int level, int workers, bool checksum, bool content_size, Bytes& out) {
    ZSTD_CCtx* cctx = ZSTD_createCCtx();
    if (!cctx) return false;
    struct Guard {
        ZSTD_CCtx* c;
        ~Guard() { ZSTD_freeCCtx(c); }
    } guard{cctx};
    if (ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level))) return false;
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, checksum ? 1 : 0);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_contentSizeFlag, content_size ? 1 : 0);
    if (workers && ZSTD_isError(ZSTD_CCtx_setParameter(cctx, ZSTD_c_nbWorkers, workers))) return false;
    if (ZSTD_isError(ZSTD_CCtx_setPledgedSrcSize(cctx, plain.size()))) return false;
    out.assign(ZSTD_compressBound(sample) + 64, 0);
    ZSTD_inBuffer in{plain.data(), sample, 0};
    ZSTD_outBuffer o{out.data(), out.size(), 0};
    const ZSTD_EndDirective mode = sample == plain.size() ? ZSTD_e_end : ZSTD_e_flush;
    for (;;) {
        const size_t rc = ZSTD_compressStream2(cctx, &o, &in, mode);
        if (ZSTD_isError(rc)) return false;
        if (rc == 0 && in.pos == in.size) break;
        if (o.pos == o.size) return false;
    }
    out.resize(o.pos);
    return true;
}

LevelGuess zstd_level(const Bytes& stored, const Bytes& plain) {
    if (stored.size() < 6 || plain.empty()) return {};
    const uint8_t descriptor = stored[4];  // the frame header descriptor: content checksum (bit 2), single segment (5), content size (6-7)
    const bool checksum = (descriptor & 0x04) != 0;
    const bool content_size = (descriptor >> 6) != 0 || (descriptor & 0x20) != 0;
    constexpr size_t kSample = size_t{256} << 10;  // two blocks
    const size_t sample = std::min(plain.size(), kSample);
    static const int order[] = {3, 19, 22, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 21};
    Bytes made;
    for (const int level : order) {
        for (const int workers : {0, 1}) {
            if (workers == 1 && level != 3 && level != 19) continue;  // (what abr makes is made at the levels it picks itself, or the one it is told)
            if (!zstd_start(plain, sample, level, workers, checksum, content_size, made)) continue;
            if (!same_prefix(stored, made.data(), made.size())) continue;
            if (sample == plain.size()) return {level, "compress() at this level makes the same frame"};
            if (plain.size() <= (size_t{2} << 20)) {  // small enough to see the rest of it
                Bytes whole;
                if (zstd_start(plain, plain.size(), level, workers, checksum, content_size, whole) && same_prefix(stored, whole.data(), whole.size()))
                    return {level, "compress() at this level makes the same frame"};
            }
            return {level, "compress() at this level makes the same start of the frame (the first 256 KiB)"};
        }
    }
    return {};
}


// A zlib stream: two header bytes (the method, and FLEVEL in the top two bits of the second: 0 for the fastest settings, 1 for 2 to 5, 2 for the
// default 6, 3 for 7 to 9), the deflate data, the Adler-32. The group is in the header; the level in it is the one at which abr's deflate makes the
// very bytes of the stream.
LevelGuess zlib_level(const Bytes& stored, const Bytes& plain) {
    if (stored.size() < 6) return {};
    const unsigned cmf = stored[0], flg = stored[1];
    if ((cmf & 0x0f) != 8 || ((cmf << 8) | flg) % 31 != 0 || (flg & 0x20)) return {};  // no zlib header, or one with a preset dictionary
    const unsigned group = flg >> 6;
    static const int levels[4][4] = {{1, 0, -1, -1}, {5, 4, 3, 2}, {6, -1, -1, -1}, {9, 8, 7, -1}};
    if (!plain.empty() && plain.size() <= kTrialLimit) {
        const std::function<void(size_t)> nobody;
        Reporter report(nobody);
        for (const int level : levels[group]) {
            if (level < 0) continue;
            const Bytes again = zlib_encode(plain, level, 15, report);
            if (stored.size() >= again.size() && std::memcmp(again.data(), stored.data(), again.size()) == 0)
                return {level, "compress() at this level makes the same zlib stream"};
        }
    }
    switch (group) {
        case 0: return {1, "the zlib header says it is one of the fastest settings (level 1 is the usual of them)"};
        case 1: return {5, "the zlib header says it is one of the settings 2 to 5 (level 5 is the densest of them)"};
        case 2: return {6, "the zlib header says it is the default setting"};
        default: return {9, "the zlib header says it is one of the densest settings (7 to 9; level 9 is the usual of them)"};
    }
}

// The dictionary that the first block of an xz stream asks of its decoder (the LZMA2 filter's property byte, in the block header); 0 when the
// header does not say.
uint64_t xz_dict_size(const Bytes& s) {
    if (s.size() < 24 || std::memcmp(s.data(), kXzMagic, sizeof(kXzMagic)) != 0) return 0;
    const size_t pos = 12;  // the block header: its size byte, its flags, the sizes it may hold, the filters, the CRC
    if (s[pos] == 0) return 0;  // the index: no blocks
    const size_t end = pos + (size_t{s[pos]} + 1) * 4 - 4;
    if (end > s.size()) return 0;
    size_t q = pos + 2;
    const auto vli = [&](uint64_t& v) {
        v = 0;
        for (int i = 0; i < 9 && q < end; ++i) {
            const uint8_t b = s[q++];
            v |= static_cast<uint64_t>(b & 0x7f) << (7 * i);
            if (!(b & 0x80)) return true;
        }
        return false;
    };
    uint64_t skip = 0;
    if ((s[pos + 1] & 0x40) && !vli(skip)) return 0;  // the compressed size
    if ((s[pos + 1] & 0x80) && !vli(skip)) return 0;  // the uncompressed size
    for (unsigned n = (s[pos + 1] & 3) + 1; n > 0; --n) {
        uint64_t id = 0, props = 0;
        if (!vli(id) || !vli(props) || props > end - q) return 0;
        if (id == 0x21 && props == 1) {  // LZMA2
            const unsigned d = s[q];
            if (d > 40) return 0;
            return d == 40 ? 0xFFFFFFFFull : uint64_t{2 | (d & 1)} << (d / 2 + 11);
        }
        q += props;
    }
    return 0;
}

// An xz stream: the dictionary of its block says which presets could have made it (0: 256 KiB, 1: 1 MiB, 2: 2 MiB, 3 and 4: 4 MiB, 5 and 6: 8 MiB,
// 7: 16 MiB, 8: 32 MiB, 9: 64 MiB), and the one of them at which abr's encoder makes the very stream is the level. When none does (another encoder,
// another check, threads), the dictionary still names a level -- the densest of the pair -- and says so.
LevelGuess xz_level(const Bytes& stored, const Bytes& plain) {
    const uint64_t dict = xz_dict_size(stored);
    if (dict == 0) return {};
    static const struct {
        uint64_t dict;
        int levels[2];
    } presets[] = {{uint64_t{256} << 10, {0, -1}}, {uint64_t{1} << 20, {1, -1}}, {uint64_t{2} << 20, {2, -1}}, {uint64_t{4} << 20, {4, 3}},
                   {uint64_t{8} << 20, {6, 5}},    {uint64_t{16} << 20, {7, -1}}, {uint64_t{32} << 20, {8, -1}}, {uint64_t{64} << 20, {9, -1}}};
    for (const auto& p : presets) {
        if (dict != p.dict) continue;
        if (!plain.empty() && plain.size() <= kTrialLimit)
            for (const int level : p.levels) {
                if (level < 0) continue;
                const Bytes again = xz_compress(plain, level);
                if (stored.size() >= again.size() && std::memcmp(again.data(), stored.data(), again.size()) == 0)
                    return {level, "compress() at this level makes the same xz stream"};
            }
        return {p.levels[0], "the dictionary of the xz stream (" + std::to_string(dict >> 10) + " KiB) is that of this preset"};
    }
    return {};  // a dictionary that no preset has
}

// An lzop stream: the method byte of its header (1: LZO1X-1, 2: LZO1X-1(15), 3: LZO1X-999) and, from lzop 0.94 on, the level byte. The level of
// compress() that makes the same kind of blocks (lzo_setting()) is the answer. The stream is not made again to see: the header is what the tool
// that wrote it says it did, and a stream of another version of LZO (or of another tool) has other blocks at the same level all the same.
LevelGuess lzo_level(const Bytes& stored) {
    constexpr size_t at = sizeof(kLzopMagic);  // the version(2), the library version(2), the version needed(2), the method, the level
    if (stored.size() < at + 8 || !same_prefix(stored, kLzopMagic, sizeof(kLzopMagic))) return {};
    const unsigned version = (unsigned{stored[at]} << 8) | stored[at + 1];
    const uint8_t method = stored[at + 6];
    const int header_level = version >= 0x0940 ? stored[at + 7] : 0;
    switch (method) {
        case kLzopMethod1x1_15: return {1, "the lzop header says LZO1X-1(15), the fastest setting (lzop -1)"};
        case kLzopMethod1x1: return {3, "the lzop header says LZO1X-1 (lzop -2 to -6 make this stream; 3 is the default of lzop)"};
        case kLzopMethod1x999: {
            const int level = header_level == 0 ? 9 : std::clamp(header_level, 7, 9);
            return {level, "the lzop header says LZO1X-999" + (header_level == 0 ? std::string(" (no level in it: the densest, 9)") : " at level " + std::to_string(header_level))};
        }
        default: return {};
    }
}
}  // namespace

LevelGuess detect_level(Codec codec, const Bytes& stored, const Bytes& plain) {
    switch (codec) {
        case Codec::BZIP2:
            if (stored.size() >= 4 && stored[0] == 'B' && stored[1] == 'Z' && stored[2] == 'h' && stored[3] >= '1' && stored[3] <= '9')
                return {stored[3] - '0', "the bzip2 header says it (the block size, in hundreds of kilobytes)"};
            return {};
        case Codec::GZIP: return gzip_level(stored, plain);
        case Codec::ZLIB: return zlib_level(stored, plain);
        case Codec::XZ: return xz_level(stored, plain);
        case Codec::LZ4_LEGACY: return lz4_legacy_level(stored, plain);
        case Codec::ZSTD: return zstd_level(stored, plain);
        case Codec::LZO: return lzo_level(stored);
        default: return {};  // lzma (its settings are lzma_alone_params()) and lz4 frame: abr cannot tell
    }
}

}  // namespace abr
