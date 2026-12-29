# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Elinsrc

cmake_minimum_required(VERSION 3.16)
project(mHTTP C)

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.cmake")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(MHTTP_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/mhttp_version.h.in"
    "${MHTTP_GENERATED_DIR}/mhttp_version.h"
    @ONLY
)

option(MHTTP_WITH_ZLIB "Enable gzip/deflate response decompression" ON)
option(MHTTP_WITH_BROTLI "Enable Brotli (br) response decompression" ON)
option(MHTTP_WITH_ZSTD "Enable Zstandard (zstd) response decompression" ON)
option(MHTTP_BUILD_CLI "Build the mHTTP command line tool" ON)

message(STATUS "mHTTP: zlib decompression: ${MHTTP_WITH_ZLIB}")
message(STATUS "mHTTP: brotli decompression: ${MHTTP_WITH_BROTLI}")
message(STATUS "mHTTP: zstd decompression: ${MHTTP_WITH_ZSTD}")
message(STATUS "mHTTP: build CLI: ${MHTTP_BUILD_CLI}")

set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(GEN_FILES ON CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

add_subdirectory(external/mbedtls)

# Requests may run in several threads, so Mbed TLS needs mutexes (see src/threading.c)
foreach(mh_mbed_target mbedcrypto mbedx509 mbedtls)
    if(TARGET ${mh_mbed_target})
        target_compile_definitions(${mh_mbed_target} PUBLIC
            "MBEDTLS_USER_CONFIG_FILE=\"${CMAKE_CURRENT_SOURCE_DIR}/src/mbedtls_config/mhttp_mbedtls_config.h\"")
    endif()
endforeach()
target_include_directories(mbedcrypto PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src/mbedtls_config")

add_library(mhttp
    src/platform.c
    src/util.c
    src/url.c
    src/conn.c
    src/tls.c
    src/ca.c
    src/cookie.c
    src/multipart.c
    src/sse.c
    src/ws.c
    src/http.c
    src/threading.c
    src/pool.c
    src/proxy.c
    src/mhttp.c
)

target_include_directories(mhttp
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${MHTTP_GENERATED_DIR}"
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(mhttp PRIVATE mbedtls mbedx509 mbedcrypto)

if(WIN32)
    target_link_libraries(mhttp PRIVATE ws2_32 crypt32)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(mhttp PRIVATE Threads::Threads)
endif()

if(MHTTP_WITH_ZLIB)
    add_subdirectory(external/zlib)

    if(TARGET zlibstatic)
        target_link_libraries(mhttp PRIVATE zlibstatic)
    elseif(TARGET zlib)
        target_link_libraries(mhttp PRIVATE zlib)
    endif()

    target_compile_definitions(mhttp PRIVATE MHTTP_WITH_ZLIB)
endif()

if(MHTTP_WITH_BROTLI)
    set(BROTLI_DISABLE_TESTS ON CACHE BOOL "" FORCE)
    set(BROTLI_BUNDLED_MODE ON CACHE BOOL "" FORCE)
    add_subdirectory(external/brotli)

    if(TARGET brotlidec-static)
        target_link_libraries(mhttp PRIVATE brotlidec-static)
    elseif(TARGET brotlidec)
        target_link_libraries(mhttp PRIVATE brotlidec)
    endif()

    target_include_directories(mhttp PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/external/brotli/c/include")
    target_compile_definitions(mhttp PRIVATE MHTTP_WITH_BROTLI)
endif()

if(MHTTP_WITH_ZSTD)
    set(ZSTD_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_SHARED OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_STATIC ON CACHE BOOL "" FORCE)
    set(ZSTD_MULTITHREAD_SUPPORT OFF CACHE BOOL "" FORCE)
    add_subdirectory(external/zstd/build/cmake)

    target_link_libraries(mhttp PRIVATE libzstd_static)
    target_include_directories(mhttp PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/external/zstd/lib")
    target_compile_definitions(mhttp PRIVATE MHTTP_WITH_ZSTD)
endif()

if(MHTTP_BUILD_CLI)
    add_executable(mhttp-cli
        cli/main.c
        cli/cli.c
        cli/fmt.c
        cli/outname.c
        cli/sighandler.c
        cli/term.c
        cli/transfer.c
    )

    target_link_libraries(mhttp-cli PRIVATE mhttp)
endif()