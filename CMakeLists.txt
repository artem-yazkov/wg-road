cmake_minimum_required(VERSION 3.20)

# Build the wg-road Rust workspace and C CLIs from the repository root.
# When configured as a subdirectory of a parent project the project is already
# defined by the parent project.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(wg_road C)
  set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

find_program(CARGO_EXECUTABLE cargo
  HINTS
    "$ENV{CARGO_HOME}/bin"
    "$ENV{HOME}/.cargo/bin"
    "/usr/local/cargo/bin"
    "/usr/bin"
)
find_package(Threads REQUIRED)

set(WG_ROAD_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")
# Common output directory for both Rust and C components.
set(WG_ROAD_BUILD_DIR "${WG_ROAD_ROOT}/build")
set(WG_ROAD_CARGO_TARGET_DIR "${WG_ROAD_BUILD_DIR}/cargo")
set(WG_ROAD_CARGO_RELEASE_DIR "${WG_ROAD_CARGO_TARGET_DIR}/release")

# The Rust workspace is driven through Cargo; CMake tracks the custom target so
# CMake builds both the Rust crates and the C CLIs into the same build directory.
# Cargo is optional at configure time so IDE CMake projects in containers
# without a Rust toolchain still load, index and build the C targets.
if(CARGO_EXECUTABLE)
  message(STATUS "Using Cargo: ${CARGO_EXECUTABLE}")
  add_custom_target(wg_road ALL
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${WG_ROAD_BUILD_DIR}"
    COMMAND "${CARGO_EXECUTABLE}" build --release --locked
            --target-dir "${WG_ROAD_CARGO_TARGET_DIR}"
            -p wg-road -p wg-road-cli -p test-conformance
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${WG_ROAD_CARGO_RELEASE_DIR}/libwg_road.so"
            "${WG_ROAD_BUILD_DIR}/wg-road.so"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${WG_ROAD_CARGO_RELEASE_DIR}/wg-road-cli"
            "${WG_ROAD_BUILD_DIR}/wg-road-cli"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${WG_ROAD_CARGO_RELEASE_DIR}/wg-road-srv"
            "${WG_ROAD_BUILD_DIR}/wg-road-srv"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${WG_ROAD_CARGO_RELEASE_DIR}/wg-road"
            "${WG_ROAD_BUILD_DIR}/wg-road"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${WG_ROAD_CARGO_RELEASE_DIR}/test-conformance"
            "${WG_ROAD_BUILD_DIR}/test-conformance"
    WORKING_DIRECTORY "${WG_ROAD_ROOT}"
    BYPRODUCTS
        "${WG_ROAD_BUILD_DIR}/wg-road.so"
        "${WG_ROAD_BUILD_DIR}/wg-road-cli"
        "${WG_ROAD_BUILD_DIR}/wg-road-srv"
        "${WG_ROAD_BUILD_DIR}/wg-road"
        "${WG_ROAD_BUILD_DIR}/test-conformance"
    COMMENT "Building Rust workspace (wg-road, wg-road-cli, test-conformance) into ${WG_ROAD_BUILD_DIR}"
    VERBATIM
  )
  set(WG_ROAD_BUILD_DEP wg_road)
else()
  message(STATUS "Cargo not found; Rust targets are skipped (C targets can link ${WG_ROAD_BUILD_DIR}/wg-road.so if present)")
  add_custom_target(wg_road
    COMMAND "${CMAKE_COMMAND}" -E echo "cargo not found; cannot build wg-road, wg-road-cli and test-conformance"
    COMMAND "${CMAKE_COMMAND}" -E false
    COMMENT "Rust build unavailable"
    VERBATIM
  )
  set(WG_ROAD_BUILD_DEP "")
endif()

# C CLIs link the Cargo-built shared library `wg-road.so` directly (no SONAME
# is embedded by rustc, so use the exact filename via -l: to record a relative
# DT_NEEDED entry resolved through RUNPATH).

# libmicrohttpd is used by the C REST server/client code. Use the vendored
# public header so IDE/clangd can always resolve <microhttpd.h> (remote build
# sandboxes may not expose host /usr/include), while still linking against the
# system libmicrohttpd library.
set(WG_MICROHTTPD_INCLUDE_DIR "${WG_ROAD_ROOT}/cli-c/third_party/microhttpd")
find_library(WG_MICROHTTPD_LIBRARY NAMES microhttpd)

function(add_wg_road_c_executable name output_name)
  add_executable(${name} ${ARGN})
  target_compile_options(${name} PRIVATE
      -std=gnu11
      -D_GNU_SOURCE
      -Wall
      -Wextra
  )
  target_include_directories(${name} PRIVATE
      "${WG_ROAD_ROOT}/cli-c/src"
      "${WG_ROAD_ROOT}/core-rs/include"
  )
  target_link_directories(${name} PRIVATE "${WG_ROAD_BUILD_DIR}")
  target_link_libraries(${name} PRIVATE
      "-l:wg-road.so"
      Threads::Threads
      ${CMAKE_DL_LIBS}
      m
  )
  if(NOT "${name}" STREQUAL "wg_c_api_test")
    target_include_directories(${name} PRIVATE "${WG_MICROHTTPD_INCLUDE_DIR}")
    target_sources(${name} PRIVATE "${WG_MICROHTTPD_INCLUDE_DIR}/microhttpd.h")
    if(WG_MICROHTTPD_LIBRARY)
      target_link_libraries(${name} PRIVATE "${WG_MICROHTTPD_LIBRARY}")
    else()
      target_link_libraries(${name} PRIVATE microhttpd)
    endif()
  endif()
  set_target_properties(${name} PROPERTIES
      OUTPUT_NAME "${output_name}"
      RUNTIME_OUTPUT_DIRECTORY "${WG_ROAD_BUILD_DIR}"
      C_STANDARD 11
      C_STANDARD_REQUIRED ON
      C_EXTENSIONS ON
      BUILD_RPATH "$ORIGIN;$ORIGIN/../lib/wg-road;${WG_ROAD_BUILD_DIR}"
  )
  if(WG_ROAD_BUILD_DEP)
    add_dependencies(${name} ${WG_ROAD_BUILD_DEP})
  endif()
endfunction()

add_wg_road_c_executable(wg_road_c_cli wg-road-c-cli
    "${WG_ROAD_ROOT}/cli-c/src/client.c"
    "${WG_ROAD_ROOT}/cli-c/src/common.c"
    "${WG_ROAD_ROOT}/cli-c/src/common.h"
)
add_wg_road_c_executable(wg_road_c_srv wg-road-c-srv
    "${WG_ROAD_ROOT}/cli-c/src/server.c"
    "${WG_ROAD_ROOT}/cli-c/src/common.c"
    "${WG_ROAD_ROOT}/cli-c/src/common.h"
)
add_wg_road_c_executable(wg_c_api_test test-c-api
    "${WG_ROAD_ROOT}/cli-c/test_api.c"
)

# Standalone C load generator (target + epoll client, no C API/libmicrohttpd).
add_executable(wg_loadgen_c "${WG_ROAD_ROOT}/cli-c/src/loadgen.c")
target_compile_options(wg_loadgen_c PRIVATE -std=gnu11 -D_GNU_SOURCE -Wall -Wextra)
target_include_directories(wg_loadgen_c PRIVATE "${WG_ROAD_ROOT}/cli-c/src")
set_target_properties(wg_loadgen_c PROPERTIES
    OUTPUT_NAME wg-loadgen
    RUNTIME_OUTPUT_DIRECTORY "${WG_ROAD_BUILD_DIR}"
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS ON
)

target_sources(wg_road_c_cli PRIVATE "${WG_ROAD_ROOT}/core-rs/include/wg_road.h")
target_sources(wg_road_c_srv PRIVATE "${WG_ROAD_ROOT}/core-rs/include/wg_road.h")
target_sources(wg_c_api_test PRIVATE "${WG_ROAD_ROOT}/core-rs/include/wg_road.h")
