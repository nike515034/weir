@echo off
rem Builds weir.jar. Needs JDK 16 or newer on PATH.
setlocal
cd /d "%~dp0"
set B=%TEMP%\weir-build-%RANDOM%
mkdir "%B%" || exit /b 1
for %%f in (lib\flatlaf-*.jar) do set LIB=%%~ff
javac --release 16 -encoding UTF-8 -cp "%LIB%" -d "%B%" src\weir\*.java || goto fail
pushd "%B%" && jar xf "%LIB%" && del META-INF\MANIFEST.MF & del /s /q module-info.class >nul 2>&1 & popd
jar --create --file weir.jar --main-class weir.Main -C "%B%" . || goto fail
rmdir /s /q "%B%"
echo OK: %CD%\weir.jar
exit /b 0
:fail
rmdir /s /q "%B%"
exit /b 1
