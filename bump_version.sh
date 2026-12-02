#!/bin/sh
# Bump de version para publicar (modelo B): sube la version publicada a la que encabeza el
# changelog y ofrece commit y push, recompilar la build de desarrollo y el paso final. Lo corre
# Lega cuando decide publicar, nunca se corre solo.
# Uso: ./bump_version.sh [--check] [--commit|--no-commit] [--rebuild|--no-rebuild] [--publish|--no-publish]
#
# PIEZA CANONICA de LGA_Base_QT_C_Py (tools/bump/bump_version.sh): cada app la copia IDENTICA a su
# raiz y no la edita. La logica esta en tools/bump_version.py y lo propio de la app en
# tools/bump_version.json.
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SCRIPT="$DIR/tools/bump_version.py"

if [ ! -f "$SCRIPT" ]; then
    echo "[bump_version] ERROR: No se encontro \"$SCRIPT\"."
    exit 1
fi

# Cada candidato se PRUEBA corriendolo: en Windows (Git Bash) "python" y "python3" del PATH son el
# alias del Microsoft Store. Desde un worktree fuera de la carpeta de los repos, "$DIR/.." no la es:
# se prueban tambien el runtime del checkout principal (padre de la .git comun) y el de
# LGA_FileManagerS3 a su lado.
MAIN_DIR=$(cd "$(git -C "$DIR" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)/.." 2>/dev/null && pwd)
PY=""
for c in "$DIR/python_runtime/windows/python.exe" \
         "$DIR/python_runtime/macos/python3/python3" \
         "$DIR/../LGA_FileManagerS3/python_runtime/windows/python.exe" \
         "$DIR/../LGA_FileManagerS3/python_runtime/macos/python3/python3" \
         "$MAIN_DIR/python_runtime/windows/python.exe" \
         "$MAIN_DIR/python_runtime/macos/python3/python3" \
         "$MAIN_DIR/../LGA_FileManagerS3/python_runtime/windows/python.exe" \
         "$MAIN_DIR/../LGA_FileManagerS3/python_runtime/macos/python3/python3"; do
    # `-f` ademas de `-x`: el python3 de macOS es un symlink que en un clon nuevo queda colgado, y
    # en un directorio `-x` da true.
    [ -f "$c" ] && [ -x "$c" ] || continue
    if "$c" -c "pass" >/dev/null 2>&1; then PY="$c"; break; fi
done
# Nunca `py`, `python` ni `python3` del PATH. Solo en macOS, como ultimo recurso, el de Apple con
# ruta completa (el codigo del bump es compatible con su Python 3.9).
if [ -z "$PY" ] && [ "$(uname -s 2>/dev/null)" = "Darwin" ] && [ -x /usr/bin/python3 ]; then
    if /usr/bin/python3 -c "pass" >/dev/null 2>&1; then PY=/usr/bin/python3; fi
fi

if [ -z "$PY" ]; then
    echo "[bump_version] ERROR: no encontre el Python embebido (el del repo o el de LGA_FileManagerS3 al lado)."
    exit 1
fi

exec "$PY" "$SCRIPT" "$@"
