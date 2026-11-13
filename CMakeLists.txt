cmake_minimum_required (VERSION 3.28)
project ("rose" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ROSE_BUILD_TESTS "Build tests" ON)

if (POLICY CMP0141)
  cmake_policy(SET CMP0141 NEW)
  set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<IF:$<AND:$<C_COMPILER_ID:MSVC>,$<CXX_COMPILER_ID:MSVC>>,$<$<CONFIG:Debug,RelWithDebInfo>:EditAndContinue>,$<$<CONFIG:Debug,RelWithDebInfo>:ProgramDatabase>>")
endif()


add_library(rosecore STATIC
    "src/Errors.cpp"
    "src/Console.cpp"
    "src/BigInt.cpp"
    "src/NumberUtils.cpp"
    "src/Sha256.cpp"
    "src/Random.cpp"
    "src/Primality.cpp"
    "src/Rsa.cpp"
    "src/KeyFiles.cpp"
    "src/ServerSession.cpp"
    "src/Channel.cpp"
)
target_include_directories(rosecore PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")

add_executable(rose "main.cpp")
target_link_libraries(rose PRIVATE rosecore)

if (UNIX)
    add_library(rosenet STATIC "src/Net.cpp" "src/Chat.cpp")
    target_link_libraries(rosenet PUBLIC rosecore)

    add_executable(rose_server "stand/server.cpp")
    target_link_libraries(rose_server PRIVATE rosenet)

    add_executable(rose_client "stand/client.cpp")
    target_link_libraries(rose_client PRIVATE rosenet)
endif()


if (ROSE_BUILD_TESTS)

    include(FetchContent)
    FetchContent_Declare(
      googletest
      GIT_REPOSITORY https://github.com/google/googletest.git
      GIT_TAG        v1.17.0
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    enable_testing()
    add_executable(rosetests "tests/test_rose.cpp")
    find_package(Threads REQUIRED)
    target_link_libraries(rosetests PRIVATE rosecore gtest_main Threads::Threads)

    include(GoogleTest)
    gtest_discover_tests(rosetests)

endif()
