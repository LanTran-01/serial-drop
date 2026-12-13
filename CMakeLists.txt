cmake_minimum_required(VERSION 3.16)

project(uartdrop VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(UARTDROP_BUILD_TESTS "Build unit and integration tests" ON)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Core Widgets SerialPort)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Core Widgets SerialPort)

# Core protocol, serial I/O, and transfer engine library (shared by app and tests)
add_library(uartdrop_core STATIC
    src/protocol.h
    src/protocol.cpp
    src/serial_io.h
    src/serial_io.cpp
    src/transfer.h
    src/transfer.cpp
)

target_include_directories(uartdrop_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(uartdrop_core PUBLIC
    Qt${QT_VERSION_MAJOR}::Core
    Qt${QT_VERSION_MAJOR}::SerialPort
)

set(APP_SOURCES
    src/main.cpp
    src/cli.h
    src/cli.cpp
    src/mainwindow.h
    src/mainwindow.cpp
    src/mainwindow.ui
)

if(WIN32)
    if(MSVC)
        list(APPEND APP_SOURCES app.manifest)
    else()
        list(APPEND APP_SOURCES app.rc)
    endif()
endif()

if(${QT_VERSION_MAJOR} GREATER_EQUAL 6)
    qt_add_executable(uartdrop
        MANUAL_FINALIZATION
        ${APP_SOURCES}
    )
else()
    add_executable(uartdrop
        ${APP_SOURCES}
    )
endif()

target_link_libraries(uartdrop PRIVATE
    uartdrop_core
    Qt${QT_VERSION_MAJOR}::Widgets
)

set_target_properties(uartdrop PROPERTIES
    WIN32_EXECUTABLE TRUE
)

if(MSVC)
    target_compile_options(uartdrop_core PRIVATE /W4)
    target_compile_options(uartdrop PRIVATE /W4)
else()
    target_compile_options(uartdrop_core PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(uartdrop PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(QT_VERSION_MAJOR EQUAL 6)
    qt_finalize_executable(uartdrop)
endif()

if(UARTDROP_BUILD_TESTS)
    find_package(Qt${QT_VERSION_MAJOR} QUIET COMPONENTS Test)
    if(Qt${QT_VERSION_MAJOR}Test_FOUND)
        enable_testing()
        add_subdirectory(tests)
    else()
        message(STATUS "Qt${QT_VERSION_MAJOR}Test not found; skipping unit tests.")
    endif()
endif()
