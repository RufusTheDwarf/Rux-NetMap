@echo off
rem Makes the Windows packages of Rux-NetMap in the folder dist, with one command.
rem It needs Python 3.12 to 3.14 (64-bit) and, for the installer, Inno Setup 6.7. See docs\PACKAGING.md.
setlocal
cd /d "%~dp0"
set "PYTHON="
for %%V in (3.13 3.14 3.12) do if not defined PYTHON (
  py -%%V -c "import sys" >nul 2>nul && set "PYTHON=py -%%V"
)
if not defined PYTHON set "PYTHON=python"
%PYTHON% scripts\package.py %*
if errorlevel 1 exit /b 1
echo The packages are in "%~dp0dist".
