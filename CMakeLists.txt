# SensusProbe - read-only storage-discovery tile app for Volvo Sensus IHU 3.2.
# Build: cross-toolchain from a local WEC7 SDK checkout (WEC7 cl.exe, Thumb-2).
#
#   cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="../wec7-sdk/cmake/windows.cmake" -DSENSUS_SDK_DIR="../wec7-sdk" -GNinja
#   cmake --build build
#
# The SDK repo must have been configured+built once (def->import-lib generation);
# we consume its CMake targets via add_subdirectory, nothing is vendored here.
cmake_minimum_required(VERSION 3.22)
project(SensusProbe VERSION 1.0 LANGUAGES C CXX)

if (NOT ${CMAKE_SYSTEM_NAME} STREQUAL "Sensus")
    message(FATAL_ERROR "Cross compile only: -DCMAKE_TOOLCHAIN_FILE=\"../wec7-sdk/cmake/windows.cmake\"")
endif()

set(SENSUS_SDK_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../wec7-sdk" CACHE PATH
    "local WEC7 SDK checkout (def->import-lib generation + samples/qt)")
if (NOT EXISTS "${SENSUS_SDK_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "WEC7 SDK not found at ${SENSUS_SDK_DIR} - pass -DSENSUS_SDK_DIR=<path>")
endif()

add_subdirectory("${SENSUS_SDK_DIR}" "${CMAKE_BINARY_DIR}/sensus-sdk")

# embedded in the report header; keep in lockstep with the VERSIONS.md ledger entry
set(SPROBE_SW_VERSION "dev" CACHE STRING "VBF sw_version of the build being made")

add_executable(SensusProbe
    src/main.cpp
    src/probe.c
    src/buf.c
    src/log.c
    src/report.c
    src/apisurface.c
    src/osinfo.c
    src/blockdev.c
    src/flash.c
    src/volumes.c
    src/modules.c
    src/registry.c
    src/procs.c
    src/packages.c
    src/graphics.c
    src/exporter.c
    src/store.c
    src/spstate.c
    src/logsieve.c
    src/forensics.c
src/nor.c
    src/cap32.c
    src/capture.c
)

string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
target_compile_options(SensusProbe PRIVATE /GR-)
target_compile_definitions(SensusProbe PRIVATE
    QT_NO_EXCEPTIONS
    SPROBE_SW_VERSION="${SPROBE_SW_VERSION}"
)
# store.c must see the SAME TCHAR width as the OS store manager (WCHAR) so the
# storemgr.h STOREINFO/PARTINFO layouts match at runtime (cbSize checks).
set_source_files_properties(src/store.c PROPERTIES COMPILE_DEFINITIONS "UNICODE=_UNICODE")
target_include_directories(SensusProbe PRIVATE src "${SENSUS_SDK_DIR}/samples/qt")

target_link_libraries(SensusProbe PRIVATE
    minicrt
    Sensus::QtHeaders
    Sensus::Qt5Core
    Sensus::Qt5Gui
    Sensus::QtVictoriaIF
    Sensus::GLES
    "${CE_SDK}/public/common/exp/lib/ARMV7/retail/corelib1.lib"
)
