@echo off
REM Build script for SV Attacker C++ on Windows

setlocal enabledelayedexpansion

REM Check if CMake is installed
where cmake >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] CMake not found. Please install CMake 3.10 or later.
    echo Download from: https://cmake.org/download/
    pause
    exit /b 1
)

REM Detect Npcap SDK location
set "NPCAP_PATH="
if exist "C:\npcap-sdk" (
    set "NPCAP_PATH=C:\npcap-sdk"
) else if exist "C:\Users\mahip\Downloads\npcap-sdk-1.16" (
    set "NPCAP_PATH=C:\Users\mahip\Downloads\npcap-sdk-1.16"
) else if exist "%ProgramFiles%\Npcap\Include" (
    set "NPCAP_PATH=%ProgramFiles%\Npcap"
) else (
    echo [ERROR] Npcap SDK not found!
    echo Checked:
    echo   - C:\npcap-sdk
    echo   - C:\Users\mahip\Downloads\npcap-sdk-1.16
    echo   - %ProgramFiles%\Npcap
    echo.
    echo Please download from: https://npcap.com/download/
    pause
    exit /b 1
)

echo [*] Using Npcap SDK at: !NPCAP_PATH!

REM Clean previous build
if exist build (
    echo [*] Cleaning previous build...
    rmdir /s /q build
)

REM Create build directory
echo [*] Creating build directory...
mkdir build
cd build

REM Configure with Visual Studio 2015 (we know this is installed)
echo [*] Configuring CMake with Visual Studio 2015...
cmake .. -G "Visual Studio 17 2022" -A x64 -DNPCAP_SDK_PATH="!NPCAP_PATH!"
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] CMake configuration failed!
    echo.
    echo Troubleshooting:
    echo   1. Ensure Visual Studio 2015 is installed
    echo   2. Ensure Npcap SDK is at: !NPCAP_PATH!
    echo   3. Delete the build folder and retry
    echo.
    cd ..
    rmdir /s /q build
    pause
    exit /b 1
)

REM Build
echo [*] Building project...
cmake --build . --config Release
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Build failed!
    echo.
    echo This often means:
    echo   - Visual Studio is not installed
    echo   - Npcap SDK path is wrong
    echo   - Delete build folder and retry
    echo.
    pause
    exit /b 1
)

echo.
echo [+] Build successful!
echo [*] Executable: Release\sv_attacker.exe
echo.
echo To run (as Administrator):
echo   .\Release\sv_attacker.exe --duration 30
echo   .\Release\sv_attacker.exe --list-interfaces
echo.
echo To clean and rebuild:
echo   rmdir /s build
echo   build.bat
echo.
pause
