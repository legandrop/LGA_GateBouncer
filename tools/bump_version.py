#!/usr/bin/env python3
"""Bump de version canonico de las apps LGA del modelo B (release manual).

PIEZA CANONICA de LGA_Base_QT_C_Py (`tools/bump/bump_version.py`). Cada app la copia IDENTICA a
`tools/bump_version.py`, junto con los wrappers `bump_version.bat` / `bump_version.sh` de la raiz.
Lo unico propio de cada app es `tools/bump_version.json`. Nunca se edita la copia de una app: se
cambia aca y se vuelve a copiar (`tools/bump/check_copies.py` compara las copias). Contrato:
seccion "Modelo B" de AGENTS.md de la Base; configuracion: docs/Doc_Bump_Version.md.

Lo corre Lega cuando decide publicar: nunca se corre solo ni en cada cambio. Los dos numeros
significan cosas distintas:
  - La fuente (`project(<Nombre> VERSION X.YY ...)` de CMakeLists.txt, o un archivo con el numero)
    es la ultima version PUBLICADA. Los derivados (VERSION y los que liste la configuracion) la copian.
  - El primer encabezado del changelog (`vX.YY:`) es la version EN DESARROLLO. Que vaya adelante es
    el estado normal.

El bump sube la fuente y los derivados a la version del changelog y, en este orden: commit (solo
los archivos del bump) -> push -> recompilar la build de desarrollo (siempre con --no-run) -> paso
final (instalador o deploy). Si la compilacion falla, no sigue al paso final y sale con 1.

Uso (por los wrappers):
    bump_version [--app NOMBRE] [--check] [--commit|--no-commit] [--rebuild|--no-rebuild]
                 [--publish|--no-publish]

  --check       No escribe nada: sale 0 si la fuente, los derivados, el changelog y el WhatsNew
                (si la app lo tiene) dicen la misma version y el bump esta commiteado; 1 si no.
  --commit      Commitea y pushea sin preguntar.  --no-commit: no commitea (ni sigue).
  --rebuild     Recompila sin preguntar.          --no-rebuild: no recompila ni pregunta.
  --publish     Corre el paso final sin preguntar. --no-publish: no lo ofrece.
                (Alias viejos que se siguen aceptando: --install, --installer, --publicar y sus --no-.)

Formato: la version nueva va con dos decimales (X.YY); la publicada acepta X.YY o X.YYY (la primera
de dos decimales sale encima de una de milesimos). Toda comparacion rellena el minor a la derecha a
tres cifras, como LgaVersionCompare: 1.01 vale 1.010 > 1.004. Nunca enteros crudos. Un minor de un
solo digito (1.1 = 1.100) se rechaza. Sin consola interactiva, toda pregunta se contesta que no.
Compatible con Python 3.9 (el /usr/bin/python3 de macOS es el ultimo recurso de los wrappers).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG_FILE = ROOT / "tools" / "bump_version.json"
# GitHub atribuye por email: con otra identidad el commit queda fuera de la cuenta de legandrop.
EXPECTED_EMAIL = "176236735+legandrop@users.noreply.github.com"

NEW_RE = re.compile(r"^[0-9]+\.[0-9]{2}$")
PUBLISHED_RE = re.compile(r"^[0-9]+\.[0-9]{2,3}$")
ANY_RE = r"[0-9]+(?:\.[0-9]+)+"
WHATS_NEW_RE = re.compile(r"^##\s+v?([0-9]+\.[0-9]+)\s*$", re.MULTILINE)

TAG = "[bump_version]"


class BumpError(Exception):
    pass


def say(text: str) -> None:
    print(f"{TAG} {text}", flush=True)


# ---- Versiones -------------------------------------------------------------------------------------

def key(version: str) -> tuple:
    """Minor rellenado a la derecha a tres cifras: 1.01 -> (1, 10), despues de 1.004 -> (1, 4)."""
    major, minor = version.split(".")
    return (int(major), int(minor.ljust(3, "0")))


def next_version(version: str) -> str:
    """El centesimo siguiente: 1.04 -> 1.05; desde una de milesimos 1.031 -> 1.04; 0.99 -> 1.00."""
    major, minor = key(version)
    n = major * 100 + minor // 10 + 1
    return f"{n // 100}.{n % 100:02d}"


def is_major_step(current: str, target: str) -> bool:
    """Pasar a la mayor siguiente desde el final de la serie (0.95 -> 1.00) no es un salto que haya que
    confirmar. Desde antes de la .90 (0.56 -> 1.00, un `v1.00:` escrito por error) si se pregunta."""
    t_major, t_minor = key(target)
    c_major, c_minor = key(current)
    return t_minor == 0 and t_major == c_major + 1 and c_minor >= 900


# ---- Archivos --------------------------------------------------------------------------------------

def read_raw(path: Path) -> str:
    # newline="" conserva los fin de linea del archivo; el BOM se conserva en el texto.
    with path.open("r", encoding="utf-8", newline="") as fh:
        return fh.read()


def write_raw(path: Path, content: str) -> None:
    with path.open("w", encoding="utf-8", newline="") as fh:
        fh.write(content)


def strip_bom(text: str) -> str:
    return text[1:] if text.startswith("﻿") else text


# ---- Configuracion ---------------------------------------------------------------------------------

class App:
    """Lo propio de una app, leido de tools/bump_version.json (ver docs/Doc_Bump_Version.md de la Base)."""

    def __init__(self, name: str, data: dict):
        self.name = name
        self.label = data.get("label", name)
        self.tag = data.get("tag", "bump_version")
        self.wrapper = data.get("wrapper", "bump_version")
        self.branch = data.get("branch", "main")
        self.changelog = data["changelog"]
        prefix = data.get("heading_prefix", "v")
        self.heading_prefix = prefix
        self.heading_re = re.compile(r"^\s*" + re.escape(prefix) + r"(" + ANY_RE + r")\s*:", re.MULTILINE)
        source = data["source"]
        if "cmake_project" in source:
            self.source_path = "CMakeLists.txt"
            self.source_re = re.compile(
                r"(project\(\s*" + re.escape(source["cmake_project"]) + r"\s+VERSION\s+)(" + ANY_RE + r")")
            self.source_label = f"project({source['cmake_project']} VERSION ...) de CMakeLists.txt"
        elif "file" in source:
            self.source_path = source["file"]
            self.source_re = None
            self.source_label = source["file"]
        else:
            raise BumpError("tools/bump_version.json: 'source' necesita 'cmake_project' o 'file'.")
        self.derived = data.get("derived", [])
        for item in self.derived:
            if item.get("type") not in ("version_file", "regex"):
                raise BumpError(f"tools/bump_version.json: derivado con tipo desconocido: {item}")
            if item["type"] == "regex" and "(?P<v>" not in item.get("pattern", ""):
                raise BumpError(f"tools/bump_version.json: el patron de {item['path']} necesita el grupo (?P<v>...).")
        self.after_write = data.get("after_write", [])
        self.whats_new = data.get("whats_new")
        self.commit_message = data.get("commit_message", "Version - Bump a v{version}")
        self.rebuild = data.get("rebuild", {})
        self.final = data.get("final", {})
        self.next_steps = data.get("next_steps", [])

    def bump_paths(self) -> list:
        """Lo unico que lleva el commit del bump: nunca un `git add -A` que arrastre trabajo en curso."""
        # Un derivado `local` es un archivo que no se versiona (un .iss que regenera el instalador): se
        # escribe, pero no va al commit ni lo mira --check.
        paths = [self.source_path] + [item["path"] for item in self.derived if not item.get("local")]
        for step in self.after_write:
            paths.extend(step.get("outputs", []))
        seen = []
        for path in paths:
            if path not in seen:
                seen.append(path)
        return seen


def load_app(requested) -> App:
    global TAG
    if not CONFIG_FILE.exists():
        raise BumpError(f"no existe {CONFIG_FILE.relative_to(ROOT)} (la configuracion del bump de esta app).")
    data = json.loads(strip_bom(read_raw(CONFIG_FILE)))
    if "apps" in data:
        name = requested or data.get("default_app")
        if name not in data["apps"]:
            raise BumpError(f"--app tiene que ser uno de: {', '.join(sorted(data['apps']))}.")
        app = App(name, data["apps"][name])
    else:
        if requested:
            raise BumpError("esta app no tiene varias apps en tools/bump_version.json: --app no aplica.")
        app = App("app", data)
    TAG = f"[{app.tag}]"
    return app


# ---- Lectura y escritura de la version ---------------------------------------------------------------

def read_changelog_version(app: App) -> str:
    path = ROOT / app.changelog
    if not path.exists():
        raise BumpError(f"no existe {app.changelog}.")
    match = app.heading_re.search(strip_bom(read_raw(path)))
    if not match:
        raise BumpError(f'no se encontro un encabezado "{app.heading_prefix}X.YY:" en {app.changelog}.')
    return match.group(1)


def read_source(app: App) -> str:
    path = ROOT / app.source_path
    if not path.exists():
        raise BumpError(f"no existe {app.source_path}.")
    text = strip_bom(read_raw(path))
    if app.source_re is None:
        return text.strip()
    match = app.source_re.search(text)
    if not match:
        raise BumpError(f"no se encontro {app.source_label}.")
    return match.group(2)


def read_derived(app: App, item: dict) -> str:
    """Version de un derivado; '' si el archivo o el patron faltan."""
    path = ROOT / item["path"]
    if not path.exists():
        return ""
    text = strip_bom(read_raw(path))
    if item["type"] == "version_file":
        return text.strip()
    match = re.search(item["pattern"], text, re.MULTILINE)
    return match.group("v") if match else ""


def read_whats_new(app: App) -> str:
    """Primera seccion con numero (`## vX.YY` o `## X.YY`; `## Unreleased` no cuenta)."""
    if not app.whats_new:
        return ""
    path = ROOT / app.whats_new
    if not path.exists():
        return "ninguna"
    match = WHATS_NEW_RE.search(strip_bom(read_raw(path)))
    return match.group(1) if match else "ninguna"


def replace_in_file(path: Path, pattern, version: str, group: str) -> bool:
    content = read_raw(path)

    def repl(m):
        return content[m.start():m.start(group)] + version + content[m.end(group):m.end()]

    updated, count = pattern.subn(repl, content, count=1)
    if count != 1:
        return False
    if updated != content:
        write_raw(path, updated)
    return True


def write_version_file(path: Path, version: str) -> None:
    old = read_raw(path) if path.exists() else ""
    bom = "﻿" if old.startswith("﻿") else ""
    newline = "\r\n" if "\r\n" in old else "\n"
    new = f"{bom}{version}{newline}"
    if new != old:
        write_raw(path, new)


def write_version(app: App, version: str) -> None:
    source = ROOT / app.source_path
    if app.source_re is None:
        write_version_file(source, version)
    elif not replace_in_file(source, app.source_re, version, 2):
        raise BumpError(f"no se pudo escribir la version en {app.source_label}.")
    for item in app.derived:
        path = ROOT / item["path"]
        required = item.get("required", True) and not item.get("local")
        if item["type"] == "version_file":
            write_version_file(path, version)
            continue
        if not path.exists():
            if required:
                raise BumpError(f"falta {item['path']}, derivado obligatorio de la version.")
            continue
        if not replace_in_file(path, re.compile(item["pattern"], re.MULTILINE), version, "v") and required:
            raise BumpError(f"no se encontro la version en {item['path']} (patron {item['pattern']}).")


# ---- Python para los scripts de after_write ----------------------------------------------------------

def python_candidates() -> list:
    """Solo interpretes embebidos, con ruta (nunca uno del PATH): el que corre esto, el del repo, el de
    ../LGA_FileManagerS3 y, desde un worktree, los mismos dos al lado del checkout principal."""
    roots = [ROOT, ROOT.parent / "LGA_FileManagerS3"]
    common = git("rev-parse", "--path-format=absolute", "--git-common-dir").stdout.strip()
    if common:
        main = Path(common).parent
        roots += [main, main.parent / "LGA_FileManagerS3"]
    out = [Path(sys.executable)]
    for base in roots:
        # Solo los de ESTA plataforma: el checkout de Windows trae los runtimes de Mac como archivos
        # sueltos (enlaces simbolicos guardados como texto), y lanzarlos da WinError 193.
        if sys.platform == "win32":
            out.append(base / "python_runtime" / "windows" / "python.exe")
            continue
        # Los runtimes de Mac de las apps tienen tres formas (FileManagerS3, PlateWorker, MediaTools).
        out.append(base / "python_runtime" / "macos" / "python3" / "python3")
        out.append(base / "python_runtime" / "macos" / "python3" / "bin" / "python3")
        out.append(base / "python_runtime" / "macos" / "bin" / "python3")
    return out


def python_with(module) -> str:
    if not module:
        return sys.executable
    tried = []
    for candidate in python_candidates():
        if not candidate.is_file() or str(candidate) in tried:
            continue
        tried.append(str(candidate))
        try:
            probe = subprocess.run([str(candidate), "-c", f"import {module}"], capture_output=True)
        except OSError:
            # Un archivo que no se puede ejecutar (otra plataforma, sin permiso) no es candidato.
            continue
        if probe.returncode == 0:
            return str(candidate)
    raise BumpError(f"ningun Python embebido tiene {module}. Probados: {', '.join(tried)}")


def run_after_write(app: App, version: str) -> None:
    for step in app.after_write:
        script = ROOT / step["script"]
        if not script.exists():
            raise BumpError(f"no existe {step['script']} (after_write de tools/bump_version.json).")
        args = [a.replace("{version}", version) for a in step.get("args", [])]
        say(f"Corriendo {step['script']} {' '.join(args)}")
        result = subprocess.run([python_with(step.get("needs")), str(script), *args], cwd=ROOT)
        if result.returncode != 0:
            raise BumpError(f"{step['script']} salio con {result.returncode}.")


# ---- Consola: una tecla, sin Enter -------------------------------------------------------------------

def stdin_is_console() -> bool:
    """True solo con una consola de verdad. En Windows NUL dice ser una (isatty da True), y
    msvcrt.getwch() lee la consola y no stdin: con stdin redirigido esperaria para siempre."""
    if not sys.stdin.isatty():
        return False
    if sys.platform != "win32":
        return True
    import ctypes
    import msvcrt  # type: ignore[import-not-found]

    mode = ctypes.c_ulong()
    handle = msvcrt.get_osfhandle(sys.stdin.fileno())
    return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))  # type: ignore[attr-defined]


def read_key() -> str:
    if sys.platform == "win32":
        import msvcrt  # type: ignore[import-not-found]

        k = msvcrt.getwch()
        # Las teclas especiales (flechas, Supr, F1...) llegan en dos partes: '\x00' o '\xe0' y un
        # codigo. Sin descartar el codigo, Supr ('\xe0' + 'S') contestaba que si.
        if k in ("\x00", "\xe0"):
            msvcrt.getwch()
            return ""
        return k
    import termios
    import tty

    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        return sys.stdin.read(1)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def ask(question: str) -> bool:
    """Y/N con una sola tecla, como `choice /C YN`. Una tecla que no es opcion no hace nada. Sin
    consola contesta que no."""
    if not stdin_is_console():
        print(f"{TAG} {question} [Y,N]? N (sin consola)", flush=True)
        return False
    print(f"{TAG} {question} [Y,N]? ", end="", flush=True)
    while True:
        k = read_key()
        if k in ("\x03", "\x04"):
            print()
            raise KeyboardInterrupt
        k = k.upper()
        if k in ("Y", "S"):
            print("Y")
            return True
        if k == "N":
            print("N")
            return False


# ---- Git -------------------------------------------------------------------------------------------

def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=False)


def git_net(*args: str) -> subprocess.CompletedProcess:
    """Red: 3 reintentos cada 5 s (el firewall de la PC bloquea el primer intento de cada programa
    o destino nuevo, hasta que Lega lo permite)."""
    result = git(*args)
    for attempt in range(1, 4):
        if result.returncode == 0:
            break
        say(f"git {args[0]} fallo (intento {attempt} de 4); reintento en 5 s")
        time.sleep(5)
        result = git(*args)
    return result


def committed(paths) -> bool:
    """Sin cambios respecto de HEAD: ni modificados, ni stageados, ni nuevos sin trackear (un VERSION
    que el bump crea por primera vez)."""
    status = git("status", "--porcelain", "--", *paths)
    if status.returncode != 0:
        raise BumpError(f"git status fallo: {status.stderr.strip()}")
    return not status.stdout.strip()


def preflight(app: App) -> None:
    """Antes de escribir nada, si se va a commitear: rama correcta y al dia con origin (si la otra
    maquina ya bumpeo y publico, aca falta un pull), changelog y WhatsNew commiteados (si no, se
    pushea una rama donde la version y el changelog no coinciden), archivos del bump sin otros
    cambios (el commit los lleva enteros) e identidad de legandrop."""
    branch = git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    if branch != app.branch:
        raise BumpError(f"la rama es '{branch}': el bump se hace en {app.branch}.")
    fetch = git_net("fetch", "-q", "origin", app.branch)
    if fetch.returncode != 0:
        raise BumpError(f"no se pudo leer origin/{app.branch}. {fetch.stderr.strip()}")
    if git("merge-base", "--is-ancestor", f"origin/{app.branch}", "HEAD").returncode != 0:
        raise BumpError(f"{app.branch} esta atras de origin/{app.branch}: hacer git pull antes del bump.")
    notes = [app.changelog] + ([app.whats_new] if app.whats_new else [])
    for path in notes:
        if (ROOT / path).exists() and git("ls-files", "--error-unmatch", path).returncode != 0:
            raise BumpError(f"{path} no esta commiteado.")
    if not committed(notes):
        raise BumpError(f"{' o '.join(notes)} tiene cambios sin commitear: commitearlos antes del bump.")
    paths = app.bump_paths()
    if not committed(paths):
        raise BumpError(f"{', '.join(paths)} tiene cambios sin commitear: commitearlos o descartarlos antes del "
                        f"bump (si son de un bump anterior sin commitear: git checkout -- {' '.join(paths)}).")
    email = git("config", "user.email").stdout.strip()
    if email != EXPECTED_EMAIL:
        raise BumpError(f"git user.email es '{email}' y se esperaba '{EXPECTED_EMAIL}'.")


# ---- Pasos -----------------------------------------------------------------------------------------

def check(app: App, target: str, source: str) -> int:
    errors = []
    if key(source) != key(target):
        errors.append(f"{app.source_path} esta en {source} y el changelog en {target}: falta el bump "
                      f"({app.wrapper}.bat / ./{app.wrapper}.sh).")
    for item in app.derived:
        if item.get("local"):
            continue
        value = read_derived(app, item)
        if not value and not item.get("required", True) and not (ROOT / item["path"]).exists():
            continue
        if not PUBLISHED_RE.match(value or "-") or key(value) != key(source):
            errors.append(f"{item['path']} dice {value or 'nada'} y {app.source_path} {source}.")
    if app.whats_new:
        top = read_whats_new(app)
        if top != target:
            errors.append(f"{app.whats_new} no tiene la seccion ## v{target} (la primera con numero es {top}); "
                          "si los items estan bajo ## Unreleased, pasarlos a esa seccion.")
    if not errors and not committed(app.bump_paths()):
        # Un bump hecho pero sin commitear no sirve para publicar: el tag apuntaria a otro estado.
        errors.append(f"el bump a {target} esta hecho pero sin commitear.")
    for error in errors:
        say(f"ERROR: {error}")
    if errors:
        return 1
    say(f"OK: todo en {target}.")
    return 0


def platform_key() -> str:
    return "win32" if sys.platform == "win32" else ("darwin" if sys.platform == "darwin" else "other")


def command_for(argv: list) -> list:
    """Un .bat corre con cmd /c y un .sh con bash; la ruta del script, absoluta desde la raiz."""
    script = ROOT / argv[0]
    if argv[0].lower().endswith((".bat", ".cmd")):
        return ["cmd", "/c", str(script), *argv[1:]]
    if argv[0].endswith(".sh"):
        return ["bash", str(script), *argv[1:]]
    if argv[0].lower().endswith(".ps1"):
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), *argv[1:]]
    return [str(script), *argv[1:]]


def rebuild_dev(app: App, mode: str) -> bool:
    """Recompila la build de desarrollo despues del push y antes del paso final. La version sale de una
    macro de CMake y llega al binario solo compilando: sin esto, la build de desarrollo sigue con el
    numero viejo y su updater avisa que no esta en la ultima version. Siempre con --no-run (lo exige la
    configuracion): sin el, la app se abriria justo antes del instalador.
    Devuelve False solo si se compilo y fallo: ahi no se sigue al paso final."""
    if mode == "no":
        return True
    builds = app.rebuild.get(platform_key(), [])
    if not builds:
        say("Esta plataforma no tiene build de desarrollo que recompilar: se omite.")
        return True
    present = [b for b in builds if (ROOT / b[0]).exists()]
    for b in builds:
        if b not in present:
            say(f"No se encontro {b[0]}: se omite esa recompilacion.")
    if not present:
        return True
    shown = " y ".join(" ".join(b) for b in present)
    if mode == "ask" and not ask(f"Recompilar la build de desarrollo ({shown})"):
        say(f"Recompilacion omitida: la build de desarrollo sigue con el numero anterior hasta correr {shown}.")
        return True
    for b in present:
        say(f"Recompilando la build de desarrollo: {' '.join(b)}")
        # Sin capturar la salida: la compilacion es larga y el progreso se ve en esta consola.
        result = subprocess.run(command_for(b), cwd=ROOT)
        if result.returncode != 0:
            say(f"ERROR: {' '.join(b)} salio con {result.returncode}: no se sigue al paso final. El bump ya "
                "esta pusheado; corregir la compilacion y seguir despues.")
            return False
    say("Build de desarrollo recompilada.")
    return True


def run_final(app: App, version: str, mode: str) -> int:
    if mode == "no":
        return 0
    final = app.final.get(platform_key())
    if not final:
        say("Esta plataforma no tiene paso final: se omite.")
        return 0
    argv = final["command"]
    shown = " ".join(argv)
    question = final.get("question", "Correr {command} para v{version}").replace("{command}", shown)
    question = question.replace("{version}", version)
    if not (ROOT / argv[0]).exists():
        say(f"No se encontro {argv[0]}: se omite el paso final.")
        return 0
    if mode == "ask" and not ask(question):
        say(f"Paso final omitido. Para hacerlo despues: {shown}")
        return 0
    say(f"Ejecutando {shown}")
    # Sin capturar la salida: el instalador y el deploy son interactivos y heredan esta consola.
    code = subprocess.run(command_for(argv), cwd=ROOT).returncode
    if code == 0:
        for line in final.get("after_ok", []):
            say(line.replace("{version}", version))
    return code


def commit_and_push(app: App, version: str, mode: str) -> bool:
    """Devuelve False si el usuario no quiso commitear (ahi se corta todo)."""
    status = git("status", "--porcelain", "--", *app.bump_paths())
    if status.returncode != 0:
        raise BumpError(f"git status fallo: {status.stderr.strip()}")
    changed = [line[3:].strip().strip('"') for line in status.stdout.splitlines() if line[3:].strip()]
    if not changed:
        say("No hay cambios de version para commitear.")
        return True
    say("Archivos del bump:")
    for path in changed:
        print(f"  {path}")
    # El push lleva tambien los commits locales que todavia no estan en origin: se listan antes.
    ahead = git("log", "--format=  %h %s", f"origin/{app.branch}..HEAD").stdout.rstrip()
    if ahead:
        say("El push lleva tambien estos commits locales que todavia no estan en origin:")
        print(ahead)
    if mode == "ask" and not ask(f"Commitear y pushear el bump a v{version}"):
        say("Commit omitido: los cambios quedan en el arbol.")
        return False
    if git("add", "--", *changed).returncode != 0:
        raise BumpError("git add fallo.")
    message = app.commit_message.replace("{version}", version)
    commit = git("commit", "-q", "-m", message, "--", *changed)
    if commit.returncode != 0:
        raise BumpError(f"fallo el commit; los cambios quedan stageados. {commit.stdout}{commit.stderr}".strip())
    print(git("log", "-1", f"--format={TAG} Commit %h: %s").stdout.strip(), flush=True)
    push = git_net("push", "-q", "origin", app.branch)
    if push.returncode != 0:
        raise BumpError("fallo el push; el commit queda local. Revisar credenciales y reintentar a mano. "
                        + push.stderr.strip())
    say("Pusheado.")
    return True


# ---- Main ------------------------------------------------------------------------------------------

def parse_args(argv):
    parser = argparse.ArgumentParser(description="Bump de version de una app LGA del modelo B.",
                                     allow_abbrev=False)
    parser.add_argument("--app")
    parser.add_argument("--check", action="store_true")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--commit", dest="commit_mode", action="store_const", const="yes")
    group.add_argument("--no-commit", dest="commit_mode", action="store_const", const="no")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--rebuild", dest="rebuild_mode", action="store_const", const="yes")
    group.add_argument("--no-rebuild", dest="rebuild_mode", action="store_const", const="no")
    group = parser.add_mutually_exclusive_group()
    # --install / --installer / --publicar: nombres que tenia el paso final en cada app antes del bump
    # canonico. Se aceptan para que ningun instalador ni release.conf viejo se rompa.
    group.add_argument("--publish", "--install", "--installer", "--publicar",
                       dest="final_mode", action="store_const", const="yes")
    group.add_argument("--no-publish", "--no-install", "--no-installer", "--no-publicar",
                       dest="final_mode", action="store_const", const="no")
    parser.set_defaults(commit_mode="ask", rebuild_mode="ask", final_mode="ask")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    app = load_app(args.app)
    target = read_changelog_version(app)
    source = read_source(app)
    extra = f" | WhatsNew: {read_whats_new(app)}" if app.whats_new else ""
    say(f"{app.label} | Publicada ({app.source_path}): {source} | En desarrollo (changelog): {target}{extra}")

    if not NEW_RE.match(target):
        raise BumpError(f"la version del changelog ({target}) no es X.YY: las versiones nuevas van con dos "
                        f"decimales. Renombrar el encabezado {app.heading_prefix}{target}: de {app.changelog}.")
    if not PUBLISHED_RE.match(source):
        raise BumpError(f"la version publicada ({source}) no es X.YY ni X.YYY. Revisarla a mano.")

    if args.check:
        return check(app, target, source)

    if args.commit_mode != "no":
        preflight(app)

    if key(target) < key(source):
        raise BumpError(f"el changelog ({target}) esta por debajo de la version publicada ({source}). Revisarlo a mano.")
    if app.whats_new and read_whats_new(app) != target:
        say(f"AVISO: {app.whats_new} no tiene la seccion ## v{target}: sin notas no se va a poder publicar.")

    if key(target) == key(source):
        say(f"{app.source_path} ya esta en {source}: no hay version nueva que subir.")
        say(f'Para publicar otra, el changelog tiene que abrir "{app.heading_prefix}{next_version(source)}:" '
            "con sus entradas.")
    else:
        expected = next_version(source)
        if target != expected and not is_major_step(source, target):
            say(f"AVISO: el changelog salta de {source} a {target} (lo esperable era {expected}).")
            if not ask(f"Subir igual a {target}"):
                raise BumpError("bump cancelado.")
        say(f"Bump: {source} -> {target}")
    write_version(app, target)
    if key(target) != key(source):
        run_after_write(app, target)

    if args.commit_mode == "no":
        say("Sin commit: los cambios quedan en el arbol.")
        return 0
    if not commit_and_push(app, target, args.commit_mode):
        return 0
    commit = git("rev-parse", "--short", "HEAD").stdout.strip()
    for line in app.next_steps:
        say(line.replace("{version}", target).replace("{commit}", commit))
    # La build de desarrollo, despues del push y antes del paso final: si no compila, no se sigue.
    if not rebuild_dev(app, args.rebuild_mode):
        return 1
    return run_final(app, target, args.final_mode)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BumpError as exc:
        say(f"ERROR: {exc}")
        raise SystemExit(1)
    except KeyboardInterrupt:
        print()
        say("Cancelado.")
        raise SystemExit(130)
