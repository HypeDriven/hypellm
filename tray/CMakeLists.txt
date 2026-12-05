cmake_minimum_required(VERSION 3.21)
project(HypeLLMMonitor VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(CTest)

# The portable half: JSON reading, rate arithmetic, what the monitor shows,
# the Hype suite module's geometry (layout, snapping, Place packing, restore)
# and where this window opens. It builds and tests on any host, which is how
# the Linux checkout covers it. hype_suite.hpp/.cpp are the suite's shared
# module, byte-identical with HypeLimits' copy: never edit them here.
add_library(hypellm_monitor_core
    src/json.cpp
    src/model.cpp
    src/hype_suite.cpp
    src/window_place.cpp
)
target_include_directories(hypellm_monitor_core PUBLIC src)
target_compile_features(hypellm_monitor_core PUBLIC cxx_std_20)
if(WIN32)
    # hype_suite.cpp's window half.
    target_link_libraries(hypellm_monitor_core PUBLIC user32 gdi32 comctl32 dwmapi)
endif()

if(MSVC)
    target_compile_options(hypellm_monitor_core PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(hypellm_monitor_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

option(HYPELLM_MONITOR_BUILD_APP "Build the native desktop application" ON)
if(HYPELLM_MONITOR_BUILD_APP AND WIN32)
    add_executable(hypellm-monitor WIN32 src/native_windows.cpp)
    target_link_libraries(hypellm-monitor PRIVATE hypellm_monitor_core
        user32 gdi32 comctl32 shell32 advapi32 dwmapi winhttp uxtheme ole32)
    target_include_directories(hypellm-monitor PRIVATE src)
    target_compile_definitions(hypellm-monitor PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    if(MSVC)
        target_compile_options(hypellm-monitor PRIVATE /W4 /permissive- /utf-8)
        target_link_options(hypellm-monitor PRIVATE
            "/MANIFEST:EMBED"
            "/MANIFESTINPUT:${CMAKE_CURRENT_SOURCE_DIR}/resources/hypellm-monitor.manifest"
        )
    else()
        target_compile_options(hypellm-monitor PRIVATE -Wall -Wextra -Wpedantic -Wno-missing-field-initializers -municode)
        target_link_options(hypellm-monitor PRIVATE -municode -static)
        target_sources(hypellm-monitor PRIVATE resources/hypellm-monitor.rc)
    endif()
    install(TARGETS hypellm-monitor RUNTIME DESTINATION .)
elseif(HYPELLM_MONITOR_BUILD_APP)
    message(STATUS "The HypeLLM Monitor desktop target is Windows 11 only; building the portable core tests on this host.")
endif()

if(BUILD_TESTING)
    add_executable(hypellm_monitor_tests tests/test_core.cpp)
    target_link_libraries(hypellm_monitor_tests PRIVATE hypellm_monitor_core)
    add_test(NAME hypellm_monitor_core_tests COMMAND hypellm_monitor_tests)

    add_executable(hypellm_monitor_suite_tests tests/test_suite.cpp)
    target_link_libraries(hypellm_monitor_suite_tests PRIVATE hypellm_monitor_core)
    add_test(NAME hypellm_monitor_suite_tests COMMAND hypellm_monitor_suite_tests)

    # The suite's shared reference vectors sit beside its contract, outside this
    # repository. Absent, the test is reported as skipped rather than passed.
    if(DEFINED ENV{HYPE_SUITE_VECTORS})
        set(_hype_suite_vectors_default "$ENV{HYPE_SUITE_VECTORS}")
    else()
        set(_hype_suite_vectors_default "${CMAKE_CURRENT_SOURCE_DIR}/../../hype-suite-vectors.json")
    endif()
    set(HYPE_SUITE_VECTORS "${_hype_suite_vectors_default}" CACHE FILEPATH "Hype suite reference vectors")
    add_test(NAME hypellm_monitor_suite_vectors COMMAND hypellm_monitor_suite_tests --vectors "${HYPE_SUITE_VECTORS}")
    set_tests_properties(hypellm_monitor_suite_vectors PROPERTIES SKIP_RETURN_CODE 77)
endif()
