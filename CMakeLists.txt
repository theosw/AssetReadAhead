cmake_minimum_required(VERSION 3.21)
project(AssetReadAhead VERSION 1.0.0 LANGUAGES CXX)

option(ARA_BUILD_TESTS "Build automated C++ unit & stress verification tests" ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    # Static CRT (/MT) keeps the SKSE DLL completely self-contained with zero VC redistributable surprises.
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

function(ara_apply_compiler_flags target)
    if(MSVC)
        target_compile_options(${target} PRIVATE
            /W4 /WX /permissive- /Zc:preprocessor /Zi
            $<$<CONFIG:Release>:/O2>
        )
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_link_options(${target} PRIVATE
            /DEBUG
            /PDBALTPATH:$<TARGET_PDB_FILE_NAME:${target}>
            $<$<CONFIG:Release>:/OPT:REF /OPT:ICF>
        )
    endif()
endfunction()

# ---- Reusable static core library (linked directly by SKSE DLL and CTest suites) ----
add_library(ara_core STATIC
    src/core/kernel_iat.cpp
    src/core/player_locator.cpp
    src/core/list_store.cpp
    src/core/memory_plan.cpp
    src/core/read_ahead_engine.cpp
)
target_include_directories(ara_core PUBLIC src)
ara_apply_compiler_flags(ara_core)

# ---- Universal SKSE64 plugin DLL: AssetReadAhead.dll ----
add_library(AssetReadAhead SHARED
    src/entry.cpp
)
target_link_libraries(AssetReadAhead PRIVATE ara_core ole32 shell32)
ara_apply_compiler_flags(AssetReadAhead)

# ---- Automated unit & stress tests ----
if(ARA_BUILD_TESTS)
    enable_testing()

    add_executable(test_iat_and_locator tests/test_iat_and_locator.cpp)
    target_link_libraries(test_iat_and_locator PRIVATE ara_core)
    ara_apply_compiler_flags(test_iat_and_locator)
    add_test(NAME test_iat_and_locator COMMAND test_iat_and_locator)

    add_executable(test_list_and_plan tests/test_list_and_plan.cpp)
    target_link_libraries(test_list_and_plan PRIVATE ara_core)
    ara_apply_compiler_flags(test_list_and_plan)
    add_test(NAME test_list_and_plan COMMAND test_list_and_plan)

    add_executable(test_engine_and_stress tests/test_engine_and_stress.cpp)
    target_link_libraries(test_engine_and_stress PRIVATE ara_core)
    ara_apply_compiler_flags(test_engine_and_stress)
    add_test(NAME test_engine_and_stress COMMAND test_engine_and_stress)
endif()
