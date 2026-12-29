cmake_minimum_required(VERSION 3.22)
project(ClathrateExample LANGUAGES C)

find_package(Clathrate CONFIG REQUIRED)
add_executable(clathrate_example main.c)
target_link_libraries(clathrate_example PRIVATE Clathrate::clathrate)

enable_testing()
add_test(NAME clathrate_example COMMAND clathrate_example)
set_tests_properties(clathrate_example PROPERTIES ENVIRONMENT_MODIFICATION
    "PATH=path_list_prepend:$<TARGET_FILE_DIR:Clathrate::clathrate>")
