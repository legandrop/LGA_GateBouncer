@echo off
setlocal
rem Bump de version para publicar (modelo B): sube la version publicada a la que encabeza el
rem changelog y ofrece commit y push, recompilar la build de desarrollo y el paso final.
rem Lo corre Lega cuando decide publicar, nunca se corre solo.
rem Uso: bump_version.bat [--check] [--commit^|--no-commit] [--rebuild^|--no-rebuild] [--publish^|--no-publish]
rem
rem PIEZA CANONICA de LGA_Base_QT_C_Py (tools\bump\bump_version.bat): cada app la copia IDENTICA a
rem su raiz y no la edita. La logica esta en tools\bump_version.py y lo propio de la app en
rem tools\bump_version.json.
set "SCRIPT=%~dp0tools\bump_version.py"
if not exist "%SCRIPT%" (
    echo [bump_version] ERROR: No se encontro "%SCRIPT%".
    exit /b 1
)

rem Solo Python embebido, con ruta completa: el del repo o el de LGA_FileManagerS3 al lado. Nunca
rem "py", "python" ni "python3" del PATH: en Windows son el alias del Microsoft Store (abre la tienda
rem en la pantalla) o el Python de otra app. Cada candidato se PRUEBA corriendolo. Desde un worktree
rem fuera de C:\Portable "..\LGA_FileManagerS3" no existe: se prueban tambien el runtime del checkout
rem principal (padre de la .git comun) y el de LGA_FileManagerS3 a su lado.
set "PY="
set "MAIN_DIR="
for /f "delims=" %%G in ('git -C "%~dp0." rev-parse --path-format^=absolute --git-common-dir 2^>nul') do set "MAIN_DIR=%%G\.."
if defined MAIN_DIR set "MAIN_DIR=%MAIN_DIR:/=\%"
call :probar "%~dp0python_runtime\windows\python.exe"
call :probar "%~dp0..\LGA_FileManagerS3\python_runtime\windows\python.exe"
if defined MAIN_DIR call :probar "%MAIN_DIR%\python_runtime\windows\python.exe"
if defined MAIN_DIR call :probar "%MAIN_DIR%\..\LGA_FileManagerS3\python_runtime\windows\python.exe"

if not defined PY (
    echo [bump_version] ERROR: no encontre el Python embebido.
    echo   Se busca, en orden: python_runtime\windows\python.exe del repo y el de
    echo   LGA_FileManagerS3 al lado, en este checkout o en el principal.
    echo   No se usa ningun Python del sistema: clonar LGA_FileManagerS3 al lado.
    exit /b 1
)

"%PY%" "%SCRIPT%" %*
rem El codigo se compara contra 0 y se devuelve tal cual: con "if errorlevel 1" un crash del
rem interprete (codigo negativo) pasaba como exito.
set "EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %EXIT_CODE%

:probar
if defined PY goto :eof
"%~1" -c "pass" >nul 2>&1
rem Contra 0 y no "if errorlevel 1": un interprete que se cae sale con un codigo NEGATIVO
rem [0xC0000005, 0xC0000135] y "errorlevel 1" lo da por bueno. Fuera de un bloque, para que
rem %ERRORLEVEL% se lea despues de correr el candidato.
if not "%ERRORLEVEL%"=="0" goto :eof
set "PY=%~1"
goto :eof
