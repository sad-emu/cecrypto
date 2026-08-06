# Test configuration

# Find or download a testing framework (optional)
# For simplicity, we'll create basic tests without a framework

add_executable(test_basic test_basic.c)
target_link_libraries(test_basic cecrypto_static)
target_include_directories(test_basic PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_basic COMMAND test_basic)

# Polynomial tests
add_executable(test_polynomial test_polynomial.c)
target_link_libraries(test_polynomial cecrypto_static)
target_include_directories(test_polynomial PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_polynomial COMMAND test_polynomial)

# Kyber polynomial tests
add_executable(test_polynomial_kyber test_polynomial_kyber.c)
target_link_libraries(test_polynomial_kyber cecrypto_static)
target_include_directories(test_polynomial_kyber PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_polynomial_kyber COMMAND test_polynomial_kyber)

# Module tests
add_executable(test_module test_module.c)
target_link_libraries(test_module cecrypto_static)
target_include_directories(test_module PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_module COMMAND test_module)

# Base64 tests
add_executable(test_base64 test_base64.c)
target_link_libraries(test_base64 cecrypto_static)
target_include_directories(test_base64 PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_base64 COMMAND test_base64)

# SHA3/SHAKE tests
add_executable(test_sha3 test_sha3.c)
target_link_libraries(test_sha3 cecrypto_static)
target_include_directories(test_sha3 PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_sha3 COMMAND test_sha3)

# ML-KEM tests
add_executable(test_mlkem test_mlkem.c)
target_link_libraries(test_mlkem cecrypto_static)
target_include_directories(test_mlkem PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_mlkem COMMAND test_mlkem)
