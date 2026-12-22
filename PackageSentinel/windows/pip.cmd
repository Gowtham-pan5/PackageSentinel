@echo off
setlocal
if /I not "%~1"=="install" goto passthrough
if "%~2"=="" goto unsupported
if not "%~3"=="" goto unsupported
"%~dp0packagesentinel.exe" pip install "%~2"
exit /b %ERRORLEVEL%
:passthrough
py -m pip %*
exit /b %ERRORLEVEL%
:unsupported
echo PackageSentinel: this prototype supports only one named registry package per pip install request.
echo Local paths, editable installs, requirements files, and multi-package installs are blocked by this shim.
exit /b 65
