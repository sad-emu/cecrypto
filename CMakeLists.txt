cmake_minimum_required(VERSION 3.10)
project(cecrypto VERSION 1.0.0 LANGUAGES C)

# Set C standard
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Compiler flags
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -pedantic)
endif()

# Library source files
set(CECRYPTO_SOURCES
    src/cecrypto.c
    src/utils.c
    src/polynomial.c
    src/polynomial_kyber.c
    src/module.c
    src/module_kyber.c
    src/ml_kem.c
    src/lite_der.c
    src/base64.c
<<<<<<< HEAD
    src/sha3.c
    src/mlkem.c
    src/pkcs.c
=======
    src/hash.c
>>>>>>> b3734bae590675aff014520cc9ae5fbc7328c4e7
    # Add more source files here as you develop
)

# Create both static and shared libraries
add_library(cecrypto_static STATIC ${CECRYPTO_SOURCES})
add_library(cecrypto SHARED ${CECRYPTO_SOURCES})

# Set output name for static library
set_target_properties(cecrypto_static PROPERTIES OUTPUT_NAME cecrypto)

# Include directories
target_include_directories(cecrypto_static
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_include_directories(cecrypto
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

# Version information for shared library
set_target_properties(cecrypto PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

# Option to build tests
option(BUILD_TESTS "Build tests" ON)
if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# Option to build examples
option(BUILD_EXAMPLES "Build examples" ON)
if(BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

# Installation
install(TARGETS cecrypto cecrypto_static
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
    RUNTIME DESTINATION bin
)

install(DIRECTORY include/cecrypto
    DESTINATION include
)

# Generate pkg-config file
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cecrypto.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/cecrypto.pc
    @ONLY
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/cecrypto.pc
    DESTINATION lib/pkgconfig
)
