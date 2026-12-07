find_program(PROTOC protoc REQUIRED)
find_program(GRPC_PLUGIN grpc_cpp_plugin REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(GRPC REQUIRED IMPORTED_TARGET grpc++ protobuf)
set(generated migrate.pb.cc migrate.grpc.pb.cc migrate.pb.h migrate.grpc.pb.h)
add_custom_command(OUTPUT ${generated}
  COMMAND "${PROTOC}" -I "${CMAKE_CURRENT_SOURCE_DIR}" --cpp_out=.
    --grpc_out=. "--plugin=protoc-gen-grpc=${GRPC_PLUGIN}" migrate.proto
  DEPENDS migrate.proto VERBATIM)
add_library(test_protocol STATIC ${generated})
target_include_directories(test_protocol PUBLIC "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(test_protocol PUBLIC PkgConfig::GRPC)
