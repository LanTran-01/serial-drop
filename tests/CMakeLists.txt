add_executable(test_uartdrop
    test_uartdrop.cpp
)

target_link_libraries(test_uartdrop PRIVATE
    uartdrop_core
    Qt${QT_VERSION_MAJOR}::Test
)

if(MSVC)
    target_compile_options(test_uartdrop PRIVATE /W4)
else()
    target_compile_options(test_uartdrop PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME test_uartdrop COMMAND test_uartdrop)
