cmake_minimum_required(VERSION 3.20)
project(bootimg_repacker LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE OFF)

# Some vendored third-party CMakeLists.txt files (zlib/lz4/zstd/xz all
# have a long history) still declare an old cmake_minimum_required.
# CMake >= 4.0 hard-errors on anything below 3.5 unless told otherwise.
# This is a no-op (unrecognized cache variable) on older CMake, so it's
# safe to set unconditionally rather than only under a version guard.
set(CMAKE_POLICY_VERSION_MINIMUM 3.5 CACHE STRING "" FORCE)

# ---------------------------------------------------------------------------
# C++ language level.
#
# abr is a C++26 project. CMake's own CXX_STANDARD cannot be used for that: a
# release only maps "26" to a compiler flag once it knows the compiler, and
# CMake 3.28 does not know GCC's -std=c++26 at all (GCC itself accepts it from
# version 14; GCC 13 and older reject both -std=c++26 and -std=c++2c). So the
# flag is probed here, which also works unchanged for the cross toolchains.
#
#   -DABR_CXX_STANDARD=26   (default) GCC >= 14, Clang >= 17 (Android NDK r27+
#                           is Clang 18), MSVC with /std:c++latest
#   -DABR_CXX_STANDARD=23   for a toolchain that cannot do 26 yet (GCC 13 ...);
#                           nothing in abr needs a C++26-only feature, and the
#                           test suite is the same.
#
# The vendored C libraries are untouched (the flag is C++-only).
# ---------------------------------------------------------------------------
set(ABR_CXX_STANDARD "26" CACHE STRING
    "C++ standard to build abr with: 26 (baseline) or 23 (for compilers that cannot do 26 yet)")
set_property(CACHE ABR_CXX_STANDARD PROPERTY STRINGS 26 23)

include(CheckCXXCompilerFlag)
if(MSVC)
  set(_abr_std_candidates "/std:c++latest")
elseif(ABR_CXX_STANDARD STREQUAL "26")
  set(_abr_std_candidates "-std=gnu++26" "-std=gnu++2c")
elseif(ABR_CXX_STANDARD STREQUAL "23")
  set(_abr_std_candidates "-std=gnu++23" "-std=gnu++2b")
else()
  message(FATAL_ERROR "ABR_CXX_STANDARD must be 26 or 23, not '${ABR_CXX_STANDARD}'")
endif()
set(ABR_CXX_STD_FLAG "")
foreach(_flag IN LISTS _abr_std_candidates)
  string(MAKE_C_IDENTIFIER "ABR_ACCEPTS_${_flag}" _var)
  check_cxx_compiler_flag("${_flag}" ${_var})
  if(${_var})
    set(ABR_CXX_STD_FLAG "${_flag}")
    break()
  endif()
endforeach()
if(NOT ABR_CXX_STD_FLAG)
  message(FATAL_ERROR
    "abr is built as C++${ABR_CXX_STANDARD}, and this compiler (${CMAKE_CXX_COMPILER_ID} "
    "${CMAKE_CXX_COMPILER_VERSION}) accepts none of: ${_abr_std_candidates}.\n"
    "Use GCC >= 14, Clang >= 17 (the Android NDK r27+ qualifies) or MSVC, e.g. "
    "-DCMAKE_CXX_COMPILER=g++-14 (Ubuntu 24.04: apt install g++-14); or, if only an older "
    "compiler is at hand, configure with -DABR_CXX_STANDARD=23.")
endif()
message(STATUS "abr: C++ language level ${ABR_CXX_STANDARD} via ${ABR_CXX_STD_FLAG}")
add_library(abr_cxx_std INTERFACE)
target_compile_options(abr_cxx_std INTERFACE "$<$<COMPILE_LANGUAGE:CXX>:${ABR_CXX_STD_FLAG}>")

option(ABR_BUILD_TESTS
       "Build abr_unit_tests, the driver tests/run_tests.sh uses to check the self-contained crypto (BigInt/RSA/DER/SHA), the thread helper, the cpio/ramdisk-directory code, the Sony SIN/ELF readers and the size limit of the decoders. Off for cross builds." ON)
# A build for the test suite to run against with the sanitizers of GCC/Clang: what a green suite does not show -- a read past
# the end of a damaged image, an overflow in a size that is checked too late, a signed overflow in an offset -- stops the run
# with a report. Only abr's own code is instrumented (the vendored libraries are not: their reports are not abr's to fix, and
# with -fno-sanitize-recover they would end the run); not for the shipping binaries, and not together with a static link.
#   cmake -S . -B build-asan -DABR_SANITIZE=address,undefined && cmake --build build-asan -j && tests/run_tests.sh build-asan/abr
set(ABR_SANITIZE "" CACHE STRING "Sanitizers to build abr's own code with, e.g. address,undefined (empty: none)")
add_library(abr_sanitize INTERFACE)
if(ABR_SANITIZE)
  if(MSVC OR WIN32)
    message(FATAL_ERROR "ABR_SANITIZE is for GCC/Clang on Linux")
  endif()
  if(ABR_STATIC_BINARY)
    message(FATAL_ERROR "ABR_SANITIZE cannot be combined with ABR_STATIC_BINARY (the sanitizer runtimes are not linked statically)")
  endif()
  target_compile_options(abr_sanitize INTERFACE -fsanitize=${ABR_SANITIZE} -fno-omit-frame-pointer)
  target_link_options(abr_sanitize INTERFACE -fsanitize=${ABR_SANITIZE})
  if(ABR_SANITIZE MATCHES "undefined")
    target_compile_options(abr_sanitize INTERFACE -fno-sanitize-recover=undefined)
  endif()
  message(STATUS "abr: built with -fsanitize=${ABR_SANITIZE}")
endif()

# ---------------------------------------------------------------------------
# Warnings.
#
# Clang is the compiler that abr is written for: its front end is the stricter of the two, and what it takes without a word GCC takes too.
# abr's own code (abr_core, abr, abr_unit_tests -- not the vendored libraries, whose warnings are not abr's to fix) is built with
# -Wall -Wextra -Wpedantic, and the tree is kept free of warnings under Clang 18 and newer and under GCC 14.
#   -DABR_WERROR=ON   makes a warning an error (what the CI builds with, so that one cannot be merged)
# ---------------------------------------------------------------------------
option(ABR_WERROR "Make a warning of abr's own code an error (the CI builds like that)" OFF)
add_library(abr_warnings INTERFACE)
if(MSVC)
  target_compile_options(abr_warnings INTERFACE "$<$<COMPILE_LANGUAGE:CXX>:/W4>")
  if(ABR_WERROR)
    target_compile_options(abr_warnings INTERFACE "$<$<COMPILE_LANGUAGE:CXX>:/WX>")
  endif()
else()
  target_compile_options(abr_warnings INTERFACE "$<$<COMPILE_LANGUAGE:CXX>:-Wall;-Wextra;-Wpedantic>")
  if(ABR_WERROR)
    target_compile_options(abr_warnings INTERFACE "$<$<COMPILE_LANGUAGE:CXX>:-Werror>")
  endif()
endif()

# ---------------------------------------------------------------------------
# Size of the executable.
#
# A build that is given no type gets no optimisation at all (and, with the Android NDK, debug information as well): the executable that comes out
# is several times the size it has to be. So Release is what an empty CMAKE_BUILD_TYPE means here, and the abr executable of a Release or
# MinSizeRel build is stripped when it is linked: the symbol table and the debug sections of abr and of every library in it are left out
# (`-s`; GNU ld, lld and gold all take it, for ELF and for the MinGW targets). What stays is what runs.
#
#   -DABR_STRIP=OFF            keeps them, for a debugger (a Debug or RelWithDebInfo build is never stripped either, and a build with
#                              ABR_SANITIZE is not: a report of a sanitizer names the functions through the symbol table)
#
# Every function and every datum of the sources of abr and of its libraries is also put in a section of its own and the linker drops the sections
# that nothing refers to (--gc-sections), so what a library has that abr does not call is not in the file.
# ---------------------------------------------------------------------------
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Release, MinSizeRel, RelWithDebInfo or Debug (Release when empty)" FORCE)
endif()
option(ABR_STRIP
       "Strip the symbols and the debug information from the abr executable when it is linked (Release and MinSizeRel builds without sanitizers). Turn OFF to keep them for a debugger." ON)
set(ABR_GNU_LINKER OFF)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE AND NOT MSVC)
  set(ABR_GNU_LINKER ON)
  add_compile_options(-ffunction-sections -fdata-sections)  # (for every target made from here on: the vendored libraries too)
endif()

option(ABR_VENDOR_DEPS
       "Build zlib/lz4/zstd/xz/bzip2 (fetched) and LZO (third_party/lzo) statically from source (the shipping default). Turn OFF to use system dev packages instead, for fast local iteration." ON)
option(ABR_DEPS_LATEST
       "Fetch the newest release that the repository of each library tags, instead of the version cmake/dependency_versions.cmake names (asks with git ls-remote at configure time)." OFF)
option(ABR_STATIC_BINARY
       "Link the abr executable statically (-static on Linux; -static-libgcc/-static-libstdc++ on Windows/Android, since bionic has no static libc to link against in the first place)." OFF)

include(FetchContent)

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/dependency_versions.cmake)

if(ABR_VENDOR_DEPS)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/vendor_deps.cmake)
else()
  find_package(ZLIB REQUIRED)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(LZ4 REQUIRED IMPORTED_TARGET liblz4)
  pkg_check_modules(ZSTD REQUIRED IMPORTED_TARGET libzstd)
  pkg_check_modules(LZMA REQUIRED IMPORTED_TARGET liblzma)
  pkg_check_modules(BZIP2 REQUIRED IMPORTED_TARGET bzip2)
  pkg_check_modules(LZO REQUIRED IMPORTED_TARGET lzo2)
  add_library(abr_zlib_iface INTERFACE)
  target_link_libraries(abr_zlib_iface INTERFACE ZLIB::ZLIB)
  add_library(abr_lz4_iface INTERFACE)
  target_link_libraries(abr_lz4_iface INTERFACE PkgConfig::LZ4)
  add_library(abr_zstd_iface INTERFACE)
  target_link_libraries(abr_zstd_iface INTERFACE PkgConfig::ZSTD)
  add_library(abr_lzma_iface INTERFACE)
  target_link_libraries(abr_lzma_iface INTERFACE PkgConfig::LZMA)
  add_library(abr_bz2_iface INTERFACE)
  target_link_libraries(abr_bz2_iface INTERFACE PkgConfig::BZIP2)
  add_library(abr_lzo_iface INTERFACE)
  target_link_libraries(abr_lzo_iface INTERFACE PkgConfig::LZO)
endif()

add_library(abr_core STATIC
  src/byte_io.cpp
  src/compression.cpp
  src/parallel.cpp
  src/progress.cpp
  src/console.cpp
  src/sha.cpp
  src/boot_image.cpp
  src/vendor_boot.cpp
  src/dtbo.cpp
  src/dtb.cpp
  src/dtfile.cpp
  src/kernel.cpp
  src/kallsyms.cpp
  src/kernelinfo.cpp
  src/kernelinfo_out.cpp
  src/rootinfo.cpp
  src/fdt.cpp
  src/dts.cpp
  src/fit.cpp
  src/qcdt.cpp
  src/aml.cpp
  src/vbmeta.cpp
  src/uimage.cpp
  src/manifest.cpp
  src/textquote.cpp
  src/envelope.cpp
  src/layout.cpp
  src/png.cpp
  src/mtkimg.cpp
  src/mtkgfh.cpp
  src/mbn.cpp
  src/splash.cpp
  src/cpio.cpp
  src/ramdisk_tree.cpp
  src/archive.cpp
  src/filetype.cpp
  src/identify.cpp
  src/bigint.cpp
  src/asn1.cpp
  src/rsa.cpp
  src/avb_keys.cpp
  src/avb_testkeys.cpp
  src/legacy/mtk.cpp
  src/legacy/dhtb.cpp
  src/legacy/amonet.cpp
  src/legacy/blob.cpp
  src/legacy/osip.cpp
  src/legacy/elf_boot.cpp
  src/legacy/krnl.cpp
  src/legacy/loki.cpp
  src/legacy/chromeos.cpp
  src/legacy/chromeos_devkeys.cpp
  src/legacy/sin.cpp
  src/legacy/avb1.cpp
  src/legacy/avb1_aosp_key.cpp
)
target_include_directories(abr_core PUBLIC include)
target_link_libraries(abr_core PUBLIC
  abr_cxx_std
  abr_warnings
  abr_sanitize
  abr_zlib_iface
  abr_lz4_iface
  abr_zstd_iface
  abr_lzma_iface
  abr_bz2_iface
  abr_lzo_iface
)

# Threads: abr runs independent work (decompressing / hashing / compressing the
# components of an image) on several cores, see include/abr/parallel.hpp.
# glibc >= 2.34, bionic and the macOS libc need no extra library; the MinGW
# runtime keeps std::thread in winpthread, which -- statically linked -- must be
# pulled in whole or its thread-exit (TLS destructor) hook is dropped.
if(WIN32 AND NOT MSVC)
  target_link_libraries(abr_core PUBLIC -Wl,--whole-archive winpthread -Wl,--no-whole-archive)
else()
  set(THREADS_PREFER_PTHREAD_FLAG ON)
  find_package(Threads REQUIRED)
  target_link_libraries(abr_core PUBLIC Threads::Threads)
  if(ABR_STATIC_BINARY AND UNIX AND NOT ANDROID AND NOT APPLE)
    # A static glibc older than 2.34 keeps pthread in libpthread.a, whose weak
    # references a plain -static link leaves unresolved (std::thread then fails
    # at run time with "Enable multithreading to use std::thread"). Newer glibc
    # and musl ship an empty libpthread.a, so pulling it in whole is harmless.
    find_library(ABR_STATIC_PTHREAD NAMES libpthread.a)
    if(ABR_STATIC_PTHREAD)
      target_link_libraries(abr_core PUBLIC -Wl,--whole-archive ${ABR_STATIC_PTHREAD} -Wl,--no-whole-archive)
    endif()
  endif()
endif()

# One place for what "static" means per platform.
function(abr_link_statically target)
  if(NOT ABR_STATIC_BINARY)
    return()
  endif()
  if(WIN32)
    target_link_options(${target} PRIVATE -static -static-libgcc -static-libstdc++)
  elseif(ANDROID)
    # Bionic itself is never statically linked (there is no static libc on
    # Android) -- ANDROID_STL=c++_static (set via the NDK toolchain file)
    # is what actually makes this "static" in the sense that matters:
    # no dependency on any .so beyond what every Android system provides.
    target_link_options(${target} PRIVATE -static-libstdc++)
  else()
    target_link_options(${target} PRIVATE -static)
  endif()
endfunction()

include(cmake/AbrVersion.cmake)
add_executable(abr src/main.cpp)
target_include_directories(abr PRIVATE "${CMAKE_BINARY_DIR}/generated")
target_link_libraries(abr PRIVATE abr_core)
abr_link_statically(abr)
if(ABR_GNU_LINKER)
  target_link_options(abr PRIVATE "$<$<CONFIG:Release,MinSizeRel,RelWithDebInfo>:LINKER:--gc-sections>")
  if(ABR_STRIP AND NOT ABR_SANITIZE)
    target_link_options(abr PRIVATE "$<$<CONFIG:Release,MinSizeRel>:LINKER:--strip-all>")
  endif()
endif()

if(ABR_BUILD_TESTS)
  add_executable(abr_unit_tests tests/unit/crypto_test.cpp tests/unit/par_test.cpp tests/unit/cpio_test.cpp
               tests/unit/legacy_test.cpp tests/unit/manifest_test.cpp tests/unit/compression_test.cpp tests/unit/fdt_test.cpp tests/unit/dts_test.cpp tests/unit/dtfile_test.cpp tests/unit/kernel_test.cpp tests/unit/fit_test.cpp tests/unit/console_test.cpp
               tests/unit/avb_keys_test.cpp tests/unit/layout_test.cpp tests/unit/level_test.cpp tests/unit/png_test.cpp tests/unit/mtkimg_test.cpp tests/unit/mtkgfh_test.cpp tests/unit/mbn_test.cpp tests/unit/splash_test.cpp tests/unit/qcdt_test.cpp tests/unit/aml_test.cpp tests/unit/kernelinfo_test.cpp tests/unit/archive_test.cpp tests/unit/rootinfo_test.cpp)
  target_link_libraries(abr_unit_tests PRIVATE abr_core)
  abr_link_statically(abr_unit_tests)
endif()

install(TARGETS abr RUNTIME DESTINATION bin)
