@echo off
setlocal
if /I "%~1"=="install" goto install
if /I "%~1"=="i" goto install
if /I "%~1"=="add" goto install
goto passthrough
:install
if "%~2"=="" goto unsupported
if not "%~3"=="" goto unsupported
"%~dp0packagesentinel.exe" npm install "%~2"
exit /b %ERRORLEVEL%
:passthrough
if exist "%ProgramFiles%\nodejs\node_modules\npm\bin\npm-cli.js" (
  node "%ProgramFiles%\nodejs\node_modules\npm\bin\npm-cli.js" %*
  exit /b %ERRORLEVEL%
)
echo PackageSentinel: could not locate the original npm-cli.js. Run npm directly only after disabling this experimental shim.
exit /b 66
:unsupported
echo PackageSentinel: this prototype supports only one explicit package name per npm install request.
echo npm install with package.json, package-lock.json, npm ci, workspaces, local paths, and multiple packages are blocked.
exit /b 65
