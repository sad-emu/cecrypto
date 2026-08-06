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

# Kyber module tests
add_executable(test_modulekyber test_modulekyber.c)
target_link_libraries(test_modulekyber cecrypto_static)
target_include_directories(test_modulekyber PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_modulekyber COMMAND test_modulekyber)

# Base64 tests
add_executable(test_base64 test_base64.c)
target_link_libraries(test_base64 cecrypto_static)
target_include_directories(test_base64 PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_base64 COMMAND test_base64)

<<<<<<< HEAD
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
=======
# Lite DER tests
add_executable(test_lite_der test_lite_der.c)
target_link_libraries(test_lite_der cecrypto_static)
target_include_directories(test_lite_der PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_lite_der COMMAND test_lite_der)

# Hash tests
add_executable(test_hash test_hash.c)
target_link_libraries(test_hash cecrypto_static)
target_include_directories(test_hash PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_hash COMMAND test_hash)

# ML-KEM tests
add_executable(test_ml_kem test_ml_kem.c)
target_link_libraries(test_ml_kem cecrypto_static)
target_include_directories(test_ml_kem PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_test(NAME test_ml_kem COMMAND test_ml_kem)
>>>>>>> b3734bae590675aff014520cc9ae5fbc7328c4e7
