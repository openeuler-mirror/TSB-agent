cmake_minimum_required(VERSION 3.18)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(virtrust_blackbox_cpp LANGUAGES CXX)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT DEFINED AUTO_TEST_ROOT)
  get_filename_component(AUTO_TEST_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
endif()

set(default_prefix "$ENV{VIRTRUST_ARTIFACT_DIR}")
if(NOT default_prefix)
  get_filename_component(default_prefix "${AUTO_TEST_ROOT}/../virtrust/output/virtrust" ABSOLUTE)
endif()
set(VIRTRUST_ARTIFACT_DIR "${default_prefix}" CACHE PATH "Installed virtrust prefix")

foreach(file bin/libvirtrustd bin/virtrust-sh lib64/libvirtrust-shared.so include/virtrust/api/domain.h include/virtrust/link/migration_result.h)
  if(NOT EXISTS "${VIRTRUST_ARTIFACT_DIR}/${file}")
    message(FATAL_ERROR "Missing ${VIRTRUST_ARTIFACT_DIR}/${file}")
  endif()
endforeach()

find_path(RAPIDJSON_INCLUDE_DIR NAMES rapidjson/document.h)
if(NOT EXISTS "${RAPIDJSON_INCLUDE_DIR}/rapidjson/document.h")
  message(FATAL_ERROR "Missing rapidjson/document.h. Install rapidjson-devel or set -DRAPIDJSON_INCLUDE_DIR=<include-directory>.")
endif()

find_package(GTest CONFIG QUIET)
if(NOT GTest_FOUND)
  find_package(GTest MODULE QUIET)
endif()
if(NOT GTest_FOUND)
  if(GTEST_SRC_DIR AND EXISTS "${GTEST_SRC_DIR}/CMakeLists.txt")
    add_subdirectory("${GTEST_SRC_DIR}" googletest EXCLUDE_FROM_ALL)
  else()
    message(FATAL_ERROR "Install GoogleTest or provide -DGTEST_SRC_DIR=/path/to/googletest")
  endif()
endif()

add_library(artifact SHARED IMPORTED)
set_target_properties(artifact PROPERTIES
  IMPORTED_LOCATION "${VIRTRUST_ARTIFACT_DIR}/lib64/libvirtrust-shared.so"
  INTERFACE_INCLUDE_DIRECTORIES "${VIRTRUST_ARTIFACT_DIR}/include")

configure_file(common/settings.h.in "${CMAKE_BINARY_DIR}/settings.h" @ONLY)

set(CPP_COMMON_SOURCES
  common/main.cpp
  common/artifact_paths.cpp
  common/process_runner.cpp
  common/runtime_env_guard.cpp
  common/stub_control.cpp
  common/grpc_peer_stub.cpp
)

set(CPP_TEST_SOURCES
  tests/l0_cli_example_test.cpp
  tests/l0_daemon_lifecycle_test.cpp
  tests/l0_cli_api_validation_test.cpp
  tests/l1_ordinary_admission_test.cpp
  tests/l1_migration_admission_test.cpp
  tests/l1_migration_replay_test.cpp
  tests/l1_migration_result_test.cpp
  tests/l1_migration_retry_test.cpp
  tests/l1_migration_query_test.cpp
  tests/l1_trusted_vm_lifecycle_test.cpp
  tests/l2_real_env_e2e_test.cpp
)

add_executable(artifact_tests
  ${CPP_COMMON_SOURCES}
  ${CPP_TEST_SOURCES}
)
set_target_properties(artifact_tests PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
target_include_directories(artifact_tests PRIVATE
  "${CMAKE_BINARY_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}/common"
  "${RAPIDJSON_INCLUDE_DIR}")
if(TARGET GTest::gtest)
  target_link_libraries(artifact_tests PRIVATE GTest::gtest)
elseif(TARGET GTest::GTest)
  target_link_libraries(artifact_tests PRIVATE GTest::GTest)
else()
  target_link_libraries(artifact_tests PRIVATE gtest)
endif()

add_subdirectory(proto)

add_executable(test_api tools/api_probe.cpp)
target_link_libraries(test_api PRIVATE artifact)
set_target_properties(test_api PROPERTIES
  SKIP_BUILD_RPATH TRUE
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

add_subdirectory(stub_libs)
target_include_directories(artifact_tests PRIVATE "${LIBVIRT_INCLUDE_DIR}")
target_link_libraries(artifact_tests PRIVATE test_protocol)
add_dependencies(artifact_tests test_api stub_virt stub_interfac stub_guestfs fake_virt_install)
