find_path(LIBVIRT_INCLUDE_DIR NAMES libvirt/libvirt.h)
if(NOT EXISTS "${LIBVIRT_INCLUDE_DIR}/libvirt/libvirt.h")
  message(FATAL_ERROR "Missing libvirt/libvirt.h. Install libvirt-devel or set -DLIBVIRT_INCLUDE_DIR=<include-directory>.")
endif()
add_library(stub_control STATIC control.cpp)
set_target_properties(stub_control PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(stub_control PRIVATE "${LIBVIRT_INCLUDE_DIR}")
add_library(stub_virt SHARED fake_libvirt.cpp)
target_include_directories(stub_virt PRIVATE "${LIBVIRT_INCLUDE_DIR}")
set_target_properties(stub_virt PROPERTIES
  OUTPUT_NAME virt
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/stub_libs")
add_library(stub_interfac SHARED fake_tsb_interfac.cpp)
target_include_directories(stub_interfac PRIVATE "${LIBVIRT_INCLUDE_DIR}")
set_target_properties(stub_interfac PROPERTIES
  OUTPUT_NAME interfac
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/stub_libs")
add_library(stub_guestfs SHARED fake_libguestfs.cpp)
target_include_directories(stub_guestfs PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(stub_guestfs PROPERTIES
  OUTPUT_NAME guestfs
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/stub_libs")
target_link_options(stub_guestfs PRIVATE "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/guestfs.map")
set_property(TARGET stub_guestfs APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/guestfs.map")
add_executable(fake_virt_install fake_virt_install.cpp)
target_link_libraries(fake_virt_install PRIVATE stub_control)
set_target_properties(fake_virt_install PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/stub_libs")
foreach(library IN ITEMS virt interfac)
  target_link_libraries(stub_${library} PRIVATE stub_control)
  set(exports "${CMAKE_CURRENT_SOURCE_DIR}/${library}.map")
  target_link_options(stub_${library} PRIVATE "LINKER:--version-script=${exports}")
  set_property(TARGET stub_${library} APPEND PROPERTY LINK_DEPENDS "${exports}")
endforeach()
