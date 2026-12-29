cmake_minimum_required(VERSION 3.22)
project(ClathrateExample LANGUAGES C CXX)

find_package(Clathrate CONFIG REQUIRED)
add_executable(clathrate_example main.c)
target_compile_features(clathrate_example PRIVATE c_std_11)
target_link_libraries(clathrate_example PRIVATE Clathrate::clathrate)

add_executable(clathrate_example_cpp main.cpp)
target_compile_features(clathrate_example_cpp PRIVATE cxx_std_17)
target_link_libraries(clathrate_example_cpp PRIVATE Clathrate::clathrate)

enable_testing()
add_test(NAME clathrate_example COMMAND clathrate_example)
add_test(NAME clathrate_example_cpp COMMAND clathrate_example_cpp)
set_tests_properties(clathrate_example clathrate_example_cpp PROPERTIES ENVIRONMENT_MODIFICATION
    "PATH=path_list_prepend:$<TARGET_FILE_DIR:Clathrate::clathrate>")
