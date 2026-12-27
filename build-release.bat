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
echo [完成] linux初始化助手 v0.5.0 单文件绿色可执行程序已输出至:
echo        %~dp0release\linux初始化助手.exe
echo.
echo [U 盘便携零残留模式提示]
echo   在同级创建 data\ 目录即自动启用便携模式：
echo   - WebView2 缓存自动重定向至 data\webview2_cache（宿主 C 盘零残留）
echo   - 主机凭据与便携私钥加密托管于 data\vault.enc (AES-256-GCM)
echo   - 离线老机器可将 WebView2 Fixed Version 解压至同级 webview2\ 目录
echo   - 预置 Live ISO 支持 64KB 槽位补丁 (/linit-cfg.bin) 与 1.5MB ipxe-http.iso 网启
if /I not "%~1"=="--no-pause" pause
