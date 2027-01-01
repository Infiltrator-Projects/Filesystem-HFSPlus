# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" FILESYSTEM_VERSION LIMIT_COUNT 1)
project(FilesystemHFSPlus VERSION ${FILESYSTEM_VERSION} LANGUAGES C)
include(CTest)
include(FetchContent)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(INFILTRATR_COMMON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(INFILTRATR_COMMON_BUILD_SHARED OFF CACHE BOOL "" FORCE)
FetchContent_Declare(infiltratr_common
  GIT_REPOSITORY https://github.com/Infiltrator-Projects/Libraries.git
  GIT_TAG 2ae380271b60df3b68f12fec36ec495ef4c0abb9)
FetchContent_MakeAvailable(infiltratr_common)
set_property(DIRECTORY "${infiltratr_common_SOURCE_DIR}" PROPERTY EXCLUDE_FROM_ALL TRUE)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/version.h"
  "#define LD_VERSION \"${PROJECT_VERSION}\"\n")

# Production ships just Common V2 and its real hosted on-disk geometry reader.
# Historical workers and V1 host callbacks are not part of the runtime ELF.
add_library(hfsplus-driver SHARED module/hfsplus_module.c native/hfsplus_catalog_v2.c)
set_target_properties(hfsplus-driver PROPERTIES
  PREFIX "" OUTPUT_NAME "HFSPLUS" SUFFIX ".so"
  C_VISIBILITY_PRESET hidden)
target_compile_features(hfsplus-driver PRIVATE c_std_11)
target_compile_options(hfsplus-driver PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_link_options(hfsplus-driver PRIVATE
  -Wl,-z,defs
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/module/v2-only.map")
target_include_directories(hfsplus-driver PRIVATE
  "${infiltratr_common_SOURCE_DIR}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/native")
# One standalone Common V2 ELF. Boot supplies a read-only host at run time.
target_sources(hfsplus-driver PRIVATE module/standalone.c)
set_source_files_properties(module/standalone.c PROPERTIES COMPILE_OPTIONS "-fno-lto")
set_target_properties(hfsplus-driver PROPERTIES NO_SONAME TRUE)
target_include_directories(hfsplus-driver PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
target_compile_options(hfsplus-driver PRIVATE -ffunction-sections -fdata-sections -fvisibility=hidden
  -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_link_options(hfsplus-driver PRIVATE
  -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
  -nostdlib -Wl,-Bsymbolic,-z,defs,-z,noexecstack,-z,relro,-z,now,-z,nopack-relative-relocs,-z,max-page-size=4096 -Wl,--gc-sections)
add_custom_command(TARGET hfsplus-driver POST_BUILD
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check-single-driver.sh" "$<TARGET_FILE:hfsplus-driver>"
  VERBATIM)


if(BUILD_TESTING)
  add_executable(hfsplus-real-media-test tests/test_real_media.c)
  target_include_directories(hfsplus-real-media-test PRIVATE
    "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(hfsplus-real-media-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(hfsplus-real-media-test PRIVATE
    hfsplus-driver InfiltratrCommon::Common)
  option(HFSPLUS_REAL_MEDIA_TESTS
    "Require independently created and populated HFS+ media in CTest" OFF)
  if(HFSPLUS_REAL_MEDIA_TESTS)
    find_program(HFSPLUS_MKFS mkfs.hfsplus REQUIRED)
    find_program(HFSPLUS_MOUNT hpmount REQUIRED)
    find_program(HFSPLUS_COPY hpcopy REQUIRED)
    find_program(HFSPLUS_UNMOUNT hpumount REQUIRED)
    add_test(NAME hfsplus-v2-independent-real-media
      COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/real-hfsplus-v2.sh"
      "$<TARGET_FILE:hfsplus-real-media-test>")
    set_tests_properties(hfsplus-v2-independent-real-media
      PROPERTIES TIMEOUT 120)
  endif()
  add_executable(hfsplus-native-format-test tests/test_format.c)
  target_link_libraries(hfsplus-native-format-test PRIVATE InfiltratrCommon::Common ${CMAKE_DL_LIBS})
  target_compile_options(hfsplus-native-format-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  find_program(HFSPLUS_FSCK NAMES fsck.hfsplus)
  if(HFSPLUS_FSCK)
    add_test(NAME hfsplus-native-format COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/format_oracle.sh"
        "$<TARGET_FILE:hfsplus-native-format-test>" "$<TARGET_FILE:hfsplus-driver>" "${HFSPLUS_FSCK}")
  else()
    add_test(NAME hfsplus-native-format COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/format_oracle.sh"
        "$<TARGET_FILE:hfsplus-native-format-test>" "$<TARGET_FILE:hfsplus-driver>")
  endif()
  add_executable(hfsplus-module-test tests/test_module.c)
  target_include_directories(hfsplus-module-test PRIVATE
    "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(hfsplus-module-test PRIVATE
    hfsplus-driver InfiltratrCommon::Common)
  add_test(NAME hfsplus-common-v2-probe-mount
    COMMAND hfsplus-module-test)
  add_test(NAME hfsplus-production-only-v2
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_v2_exports.sh"
      "$<TARGET_FILE:hfsplus-driver>")
  # The regression compiles the same native reader used in both V2 profiles.
  add_executable(hfsplus-duplicate-catalogue-test
    tests/test_duplicate_catalogue.c)
  target_include_directories(hfsplus-duplicate-catalogue-test PRIVATE
    "${infiltratr_common_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/native")
  target_compile_options(hfsplus-duplicate-catalogue-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME hfsplus-v2-duplicate-catalogue-corruption
    COMMAND hfsplus-duplicate-catalogue-test)
endif()
install(FILES "$<TARGET_FILE:hfsplus-driver>" DESTINATION /System/Libraries/Filesystems RENAME "HFS+.so")
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/docs/HFSPlus.pdf"
  DESTINATION /System/Resources/Manuals/Filesystems RENAME "HFS+.pdf")
