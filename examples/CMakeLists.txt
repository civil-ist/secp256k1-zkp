function(add_example name)
  set(target_name ${name}_example)
  add_executable(${target_name} ${name}.c)
  target_include_directories(${target_name} PRIVATE
    ${PROJECT_SOURCE_DIR}/include
  )
  target_link_libraries(${target_name}
    secp256k1
    $<$<PLATFORM_ID:Windows>:bcrypt>
  )
  add_test(NAME secp256k1.example.${name} COMMAND ${target_name})
  set_tests_properties(secp256k1.example.${name} PROPERTIES
    LABELS secp256k1_example
  )
endfunction()

add_example(ecdsa)

if(SECP256K1_ENABLE_MODULE_ECDH)
  add_example(ecdh)
endif()

if(SECP256K1_ENABLE_MODULE_SCHNORRSIG)
  add_example(schnorr)
endif()

if(SECP256K1_ENABLE_MODULE_ELLSWIFT)
  add_example(ellswift)
endif()

if(SECP256K1_ENABLE_MODULE_MUSIG)
  add_example(musig)
endif()

if(SECP256K1_ENABLE_MODULE_FROST)
  add_example(frost)
endif()

if(SECP256K1_ENABLE_MODULE_CHILLDKG)
  add_example(chilldkg)
endif()

if(SECP256K1_ENABLE_MODULE_ICEBERG)
  add_example(iceberg)
endif()

if(SECP256K1_ENABLE_MODULE_FROST_ENROLLMENT)
  add_example(frost_enrollment)
endif()

if(SECP256K1_ENABLE_MODULE_CONFEDERATION)
  add_example(confederation)
  add_example(confederation_distributed)

  add_executable(confederation_lifecycle_example confederation_lifecycle.c)
  target_include_directories(confederation_lifecycle_example PRIVATE
    ${PROJECT_SOURCE_DIR}/include
  )
  get_directory_property(confederation_compile_definitions DIRECTORY ${PROJECT_SOURCE_DIR}/src COMPILE_DEFINITIONS)
  target_compile_definitions(confederation_lifecycle_example PRIVATE VERIFY ${confederation_compile_definitions})
  target_link_libraries(confederation_lifecycle_example
    secp256k1_precomputed
    secp256k1_asm
    $<$<PLATFORM_ID:Windows>:bcrypt>
  )
  add_test(NAME secp256k1.example.confederation_lifecycle COMMAND confederation_lifecycle_example)
  set_tests_properties(secp256k1.example.confederation_lifecycle PROPERTIES
    LABELS secp256k1_example
  )
endif()
