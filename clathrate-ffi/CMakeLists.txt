cmake_minimum_required(VERSION 3.22)
project(Clathrate LANGUAGES C)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(CLATHRATE_ARTIFACT_DIR "" CACHE PATH "Directory containing the built Cargo C ABI artifacts")
if(NOT IS_DIRECTORY "${CLATHRATE_ARTIFACT_DIR}")
    message(FATAL_ERROR "Build clathrate-ffi with Cargo and set CLATHRATE_ARTIFACT_DIR")
endif()

set(import_library "")
set(runtime_dir "${CMAKE_INSTALL_LIBDIR}")
set(no_soname FALSE)
if(WIN32 AND MSVC)
    set(runtime "clathrate.dll")
    set(import_library "clathrate.dll.lib")
    set(runtime_dir "${CMAKE_INSTALL_BINDIR}")
elseif(APPLE)
    set(runtime "libclathrate.dylib")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(runtime "libclathrate.so")
    set(no_soname TRUE)
else()
    message(FATAL_ERROR "Unsupported Clathrate package target: ${CMAKE_SYSTEM_NAME}")
endif()

foreach(artifact IN ITEMS "${runtime}" "${import_library}")
    if(artifact AND NOT EXISTS "${CLATHRATE_ARTIFACT_DIR}/${artifact}")
        message(FATAL_ERROR "Missing Cargo artifact: ${CLATHRATE_ARTIFACT_DIR}/${artifact}")
    endif()
endforeach()

set(runtime_path "${CLATHRATE_ARTIFACT_DIR}/${runtime}")
if(APPLE)
    find_program(INSTALL_NAME_TOOL install_name_tool REQUIRED)
    find_program(CODESIGN codesign REQUIRED)
    set(runtime_path "${CMAKE_CURRENT_BINARY_DIR}/${runtime}")
    configure_file("${CLATHRATE_ARTIFACT_DIR}/${runtime}" "${runtime_path}" COPYONLY)
    execute_process(COMMAND "${INSTALL_NAME_TOOL}" -id "@rpath/${runtime}" "${runtime_path}"
        COMMAND_ERROR_IS_FATAL ANY)
    execute_process(COMMAND "${CODESIGN}" --force --sign - "${runtime_path}"
        COMMAND_ERROR_IS_FATAL ANY)
endif()

install(FILES "${runtime_path}" DESTINATION "${runtime_dir}")
if(import_library)
    install(FILES "${CLATHRATE_ARTIFACT_DIR}/${import_library}" DESTINATION "${CMAKE_INSTALL_LIBDIR}")
endif()
install(FILES include/clathrate.h DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
install(FILES ../LICENSE ../NOTICE ../THIRD_PARTY_NOTICES.md DESTINATION "${CMAKE_INSTALL_DATADIR}/Clathrate")

set(config_dir "${CMAKE_INSTALL_LIBDIR}/cmake/Clathrate")
configure_package_config_file(cmake/ClathrateConfig.cmake.in ClathrateConfig.cmake
    INSTALL_DESTINATION "${config_dir}"
    PATH_VARS runtime_dir CMAKE_INSTALL_LIBDIR CMAKE_INSTALL_INCLUDEDIR)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/ClathrateConfig.cmake" DESTINATION "${config_dir}")
