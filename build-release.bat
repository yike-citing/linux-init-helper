@echo off
chcp 65001 >nul
where link.exe >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" (
        for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
            if exist "%%i\Common7\Tools\VsDevCmd.bat" (
                call "%%i\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64 -no_logo
            )
        )
    )
)
where link.exe >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    if exist "C:\BuildTools\Common7\Tools\VsDevCmd.bat" (
        call "C:\BuildTools\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64 -no_logo
    )
)
cd /d "%~dp0"
pnpm build
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
cargo build --release --features custom-protocol --manifest-path "%~dp0src-tauri\Cargo.toml"
if %ERRORLEVEL% NEQ 0 exit /b %ERRORLEVEL%
if not exist "%~dp0release" mkdir "%~dp0release"
copy /Y "%~dp0src-tauri\target\release\linux-init-tool.exe" "%~dp0release\linux初始化助手.exe" >nul
echo.
echo [完成] 单文件绿色可执行程序已输出至: %~dp0release\linux初始化助手.exe
if /I not "%~1"=="--no-pause" pause
