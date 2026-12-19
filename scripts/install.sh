#!/usr/bin/env bash
# FuxWiFi Termux installer: installs missing packages, copies the package into a
# self-contained directory and creates a launcher. It never removes root tools
# and never installs a system-wide sudo.
set -euo pipefail

INSTALL_DEPS=1
INSTALL_DIR=""
BIN_DIR=""

usage() {
    cat <<'EOF'
Usage: scripts/install.sh [options]

Options:
  --no-deps            Skip installing missing Termux packages
  --install-dir DIR    Install package under DIR (default: $PREFIX/share/fuxwifi)
  --bin-dir DIR        Place the launcher in DIR (default: $PREFIX/bin)
  -h, --help           Show this help

The installer only adds missing packages, keeps your existing root manager
(su, tsu or sudo), and never removes installed tools.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --no-deps)
            INSTALL_DEPS=0
            shift
            ;;
        --install-dir)
            [ $# -ge 2 ] || { echo "error: --install-dir needs a path" >&2; exit 2; }
            INSTALL_DIR="$2"
            shift 2
            ;;
        --bin-dir)
            [ $# -ge 2 ] || { echo "error: --bin-dir needs a path" >&2; exit 2; }
            BIN_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SOURCE_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
if [ ! -f "$SOURCE_ROOT/fuxwifi/__init__.py" ]; then
    echo "error: cannot find the fuxwifi package next to $SCRIPT_DIR" >&2
    exit 1
fi

IS_TERMUX=0
if [ -n "${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux/files/usr ]; then
    IS_TERMUX=1
    PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
else
    PREFIX="${PREFIX:-$HOME/.local}"
fi
INSTALL_DIR="${INSTALL_DIR:-$PREFIX/share/fuxwifi}"
BIN_DIR="${BIN_DIR:-$PREFIX/bin}"

warn() {
    printf 'warning: %s\n' "$*" >&2
}

pkg_available() {
    command -v pkg >/dev/null 2>&1
}

install_termux_pkg() {
    package="$1"
    if pkg_available; then
        if pkg install -y "$package"; then
            return 0
        fi
        warn "could not install package '$package'; install it manually with: pkg install $package"
        return 1
    fi
    warn "pkg not found; skipping '$package'. Install it manually if needed."
    return 1
}

if [ "$INSTALL_DEPS" -eq 1 ]; then
    if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
        install_termux_pkg python || true
    fi
    if ! command -v iw >/dev/null 2>&1; then
        install_termux_pkg iw || true
    fi
    if ! command -v wpa_supplicant >/dev/null 2>&1; then
        if pkg_available; then
            pkg install -y root-repo >/dev/null 2>&1 || warn "could not enable root-repo"
        fi
        install_termux_pkg wpa-supplicant || true
    fi
    if ! command -v pixiewps >/dev/null 2>&1; then
        if pkg_available; then
            pkg install -y root-repo >/dev/null 2>&1 || true
        fi
        install_termux_pkg pixiewps || true
    fi
fi

PYTHON_BIN=$(command -v python3 || command -v python || true)
if [ -z "$PYTHON_BIN" ]; then
    echo "error: Python 3.10+ is required. Run: pkg install python" >&2
    exit 1
fi
if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "error: Python 3.10+ is required; found $("$PYTHON_BIN" --version 2>&1)" >&2
    exit 1
fi

mkdir -p "$INSTALL_DIR" "$BIN_DIR"
STAMP=$$
STAGING="$INSTALL_DIR/.fuxwifi-staging-$STAMP"
BACKUP="$INSTALL_DIR/.fuxwifi-backup-$STAMP"

cleanup() {
    if [ -d "$STAGING" ]; then
        rm -rf -- "$STAGING"
    fi
    if [ -d "$BACKUP" ]; then
        rm -rf -- "$BACKUP"
    fi
}
trap cleanup EXIT

rm -rf -- "$STAGING" "$BACKUP"
mkdir -p "$STAGING/fuxwifi"
cp -R "$SOURCE_ROOT/fuxwifi/." "$STAGING/fuxwifi/"
find "$STAGING/fuxwifi" -type d -name '__pycache__' -prune -exec rm -rf -- {} +
find "$STAGING/fuxwifi" -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete
if [ -f "$SOURCE_ROOT/pyproject.toml" ]; then
    cp "$SOURCE_ROOT/pyproject.toml" "$STAGING/pyproject.toml"
fi
if ! "$PYTHON_BIN" -m compileall -q "$STAGING/fuxwifi"; then
    echo "error: staged package failed syntax verification" >&2
    exit 1
fi

if [ -e "$INSTALL_DIR/fuxwifi" ]; then
    mv "$INSTALL_DIR/fuxwifi" "$BACKUP"
fi
if ! mv "$STAGING/fuxwifi" "$INSTALL_DIR/fuxwifi"; then
    if [ -e "$BACKUP" ]; then
        mv "$BACKUP" "$INSTALL_DIR/fuxwifi"
    fi
    echo "error: could not move the new installation into place" >&2
    exit 1
fi
if [ -f "$STAGING/pyproject.toml" ]; then
    cp "$STAGING/pyproject.toml" "$INSTALL_DIR/pyproject.toml"
fi
rm -rf -- "$BACKUP"

"$PYTHON_BIN" - "$BIN_DIR/fuxwifi" "$INSTALL_DIR" <<'PY'
import sys
from pathlib import Path

launcher = Path(sys.argv[1])
install_dir = sys.argv[2]
script = (
    f"#!{sys.executable}\n"
    "import sys\n"
    f"sys.path.insert(0, {install_dir!r})\n"
    "from fuxwifi.cli import main\n"
    'if __name__ == "__main__":\n'
    "    raise SystemExit(main())\n"
)
launcher.write_text(script, encoding="utf-8")
launcher.chmod(0o755)
PY

if ! "$BIN_DIR/fuxwifi" --version; then
    echo "error: installed launcher did not start" >&2
    exit 1
fi

cat <<EOF

FuxWiFi installed.
  Package  $INSTALL_DIR/fuxwifi
  Command  $BIN_DIR/fuxwifi

Next steps:
  1. Make sure $BIN_DIR is on your PATH.
  2. Run: fuxwifi doctor
  3. Run: fuxwifi menu
EOF

if [ "$IS_TERMUX" -eq 0 ]; then
    echo
    echo "Note: WPS scanning and attacks require Android/Termux with root and a wireless interface."
fi
