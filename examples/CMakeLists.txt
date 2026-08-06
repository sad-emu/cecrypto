# Examples configuration

add_executable(example_basic example_basic.c)
target_link_libraries(example_basic cecrypto)
target_include_directories(example_basic PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_executable(example_polynomial example_polynomial.c)
target_link_libraries(example_polynomial cecrypto)
target_include_directories(example_polynomial PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_executable(example_polynomial_kyber example_polynomial_kyber.c)
target_link_libraries(example_polynomial_kyber cecrypto)
target_include_directories(example_polynomial_kyber PRIVATE ${CMAKE_SOURCE_DIR}/include)

add_executable(example_mlkem example_mlkem.c)
target_link_libraries(example_mlkem cecrypto)
target_include_directories(example_mlkem PRIVATE ${CMAKE_SOURCE_DIR}/include)

# Add more examples as needed
