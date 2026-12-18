include(FetchContent)
FetchContent_Declare(
  googletest
  URL https://github.com/google/googletest/archive/refs/tags/v1.17.0.zip
)
FetchContent_MakeAvailable(googletest)

enable_testing()

include(GoogleTest)

add_custom_target(unit_tests)

macro(add_vrtd_test test_name test_source)
  add_executable(${test_name} ${test_source})
  target_link_libraries(${test_name} PRIVATE GTest::gtest_main GTest::gmock vrtd_core)
  set_target_properties(${test_name} PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED YES
  )
  gtest_discover_tests(${test_name})
  add_dependencies(unit_tests ${test_name})
endmacro()

add_vrtd_test(allocator_test allocator_test.cpp)
add_vrtd_test(array_test array_test.cpp)
add_vrtd_test(utils_test utils_test.cpp)
add_vrtd_test(hotplug_test hotplug_test.cpp)
add_vrtd_test(config_test config_test.cpp)
add_vrtd_test(auth_test auth_test.cpp)
add_vrtd_test(buffer_test buffer_test.cpp)
add_vrtd_test(v80_policy_test v80_policy_test.cpp)
add_vrtd_test(design_writer_test design_writer_test.cpp)
add_vrtd_test(device_test device_test.cpp)
add_vrtd_test(flash_worker_test flash_worker_test.cpp)
add_vrtd_test(reset_test reset_test.cpp)
add_vrtd_test(clock_test clock_test.cpp)
add_vrtd_test(shell_build_id_test shell_build_id_test.cpp)
add_vrtd_test(hbm_strip_test hbm_strip_test.cpp)
add_vrtd_test(request_test request_test.cpp)

# Plugins for plugin_test: a working one, one built for another plugin API
# version, and one that exports no vrtd_plugin_info.
foreach(variant "" _badver _noinfo)
  add_library(vrtd_test_plugin${variant} MODULE test_plugin.c)
  target_link_libraries(vrtd_test_plugin${variant} PRIVATE vrtd_plugin_api)
  set_target_properties(vrtd_test_plugin${variant} PROPERTIES
    PREFIX ""
    C_STANDARD 11
    C_EXTENSIONS YES
    C_VISIBILITY_PRESET hidden
  )
endforeach()
target_compile_definitions(vrtd_test_plugin_badver PRIVATE TEST_PLUGIN_API_VERSION=999)
target_compile_definitions(vrtd_test_plugin_noinfo PRIVATE TEST_PLUGIN_NO_INFO)

add_vrtd_test(plugin_test plugin_test.cpp)
add_dependencies(plugin_test vrtd_test_plugin vrtd_test_plugin_badver vrtd_test_plugin_noinfo)
target_compile_definitions(plugin_test PRIVATE
  TEST_PLUGIN_PATH="$<TARGET_FILE:vrtd_test_plugin>"
  TEST_PLUGIN_BADVER_PATH="$<TARGET_FILE:vrtd_test_plugin_badver>"
  TEST_PLUGIN_NOINFO_PATH="$<TARGET_FILE:vrtd_test_plugin_noinfo>"
)
