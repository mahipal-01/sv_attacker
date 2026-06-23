cmake_minimum_required(VERSION 3.10)
project(sv_attacker_cpp)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Determine Npcap SDK location
if(NOT NPCAP_SDK_PATH)
    if(EXISTS "C:/npcap-sdk")
        set(NPCAP_SDK_PATH "C:/npcap-sdk")
    elseif(EXISTS "C:/Users/mahip/Downloads/npcap-sdk-1.16")
        set(NPCAP_SDK_PATH "C:/Users/mahip/Downloads/npcap-sdk-1.16")
    elseif(EXISTS "${CMAKE_PREFIX_PATH}/Include/pcap.h")
        set(NPCAP_SDK_PATH "${CMAKE_PREFIX_PATH}")
    else()
        message(FATAL_ERROR "Npcap SDK not found. Install from https://npcap.com/download/ or set NPCAP_SDK_PATH")
    endif()
endif()

message(STATUS "Using Npcap SDK: ${NPCAP_SDK_PATH}")

# Set include directories
set(PCAP_INCLUDE_DIR "${NPCAP_SDK_PATH}/Include")
if(NOT EXISTS "${PCAP_INCLUDE_DIR}/pcap.h")
    message(FATAL_ERROR "pcap.h not found at ${PCAP_INCLUDE_DIR}")
endif()

# Pick the Npcap import library that matches the target architecture. The SDK
# also ships 32-bit libs directly under Lib/, which must not be used for x64.
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(PCAP_LIB_DIR "${NPCAP_SDK_PATH}/Lib/x64")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "ARM64|arm64")
    set(PCAP_LIB_DIR "${NPCAP_SDK_PATH}/Lib/ARM64")
else()
    set(PCAP_LIB_DIR "${NPCAP_SDK_PATH}/Lib")
endif()

if(MINGW)
    find_library(PCAP_LIBRARY NAMES wpcap libwpcap
        PATHS "${PCAP_LIB_DIR}"
        NO_DEFAULT_PATH
    )
else()
    find_library(PCAP_LIBRARY NAMES wpcap
        PATHS "${PCAP_LIB_DIR}"
        NO_DEFAULT_PATH
    )
endif()

if(NOT PCAP_LIBRARY)
    message(FATAL_ERROR "wpcap library not found in ${PCAP_LIB_DIR}")
endif()
set(PCAP_LIBRARY "${PCAP_LIBRARY}" CACHE FILEPATH "Npcap wpcap import library" FORCE)

message(STATUS "Using Npcap library dir: ${PCAP_LIB_DIR}")
message(STATUS "Found Npcap library: ${PCAP_LIBRARY}")

# Add executables
add_executable(sv_attacker sv_attacker.cpp)
add_executable(dataset_generator dataset_generator.cpp)
add_executable(random_attacker random_attacker.cpp)

# Link libraries
target_include_directories(sv_attacker PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(sv_attacker PRIVATE ${PCAP_LIBRARY})
target_include_directories(dataset_generator PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(dataset_generator PRIVATE ${PCAP_LIBRARY})
target_include_directories(random_attacker PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(random_attacker PRIVATE ${PCAP_LIBRARY})

# Windows-specific links
if(WIN32)
    target_link_libraries(sv_attacker PRIVATE ws2_32)
    target_link_libraries(dataset_generator PRIVATE ws2_32)
    target_link_libraries(random_attacker PRIVATE ws2_32)
endif()

# MSVC-specific settings
if(MSVC)
    # Disable MSVC security warnings
    add_definitions(-D_CRT_SECURE_NO_WARNINGS)
    # Use static runtime
    foreach(flag_var CMAKE_CXX_FLAGS CMAKE_CXX_FLAGS_DEBUG CMAKE_CXX_FLAGS_RELEASE)
        if(${flag_var} MATCHES "/MD")
            string(REGEX REPLACE "/MD" "/MT" ${flag_var} "${${flag_var}}")
        endif()
    endforeach()
endif()
