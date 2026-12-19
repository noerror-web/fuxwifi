from __future__ import annotations

import base64
import compileall
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import __version__

REPO = "noerror-web/fuxwifi"
RELEASE_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
CONTENTS_URL = f"https://api.github.com/repos/{REPO}/contents/fuxwifi/__init__.py?ref=main"
ARCHIVE_URL = f"https://github.com/{REPO}/archive/refs/heads/main.tar.gz"
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
USER_AGENT = f"fuxwifi/{__version__}"


class UpdateError(RuntimeError):
    pass


@dataclass(frozen=True)
class UpdateInfo:
    current: str
    latest: str
    available: bool
    source: str
    release_url: str = ""


def parse_version(value: str) -> tuple[int, ...]:
    text = value.strip().lower().lstrip("v")
    text = re.split(r"[-+]", text, maxsplit=1)[0]
    parts = []
    for piece in text.split("."):
        if piece.isdigit():
            parts.append(int(piece))
        else:
            match = re.match(r"(\d+)", piece)
            parts.append(int(match.group(1)) if match else 0)
    return tuple(parts) or (0,)


def is_newer(latest: str, current: str) -> bool:
    latest_parts = list(parse_version(latest))
    current_parts = list(parse_version(current))
    width = max(len(latest_parts), len(current_parts))
    latest_parts.extend([0] * (width - len(latest_parts)))
    current_parts.extend([0] * (width - len(current_parts)))
    return tuple(latest_parts) > tuple(current_parts)


def _open_url(url: str, *, timeout: float = 30.0, headers: dict[str, str] | None = None):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
            **({"Accept": "application/vnd.github+json"} if "api.github.com" in url else {}),
            **(headers or {}),
        },
    )
    return urllib.request.urlopen(request, timeout=timeout)


def _fetch_json(url: str, opener: Callable[..., object] = _open_url) -> dict:
    try:
        with opener(url) as response:
            raw = response.read(2 * 1024 * 1024)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        raise UpdateError(f"Could not reach GitHub: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateError("GitHub returned an invalid response") from exc
    if not isinstance(data, dict):
        raise UpdateError("GitHub returned an unexpected response")
    return data


def _version_from_contents(data: dict) -> str:
    content = data.get("content")
    if not isinstance(content, str):
        raise UpdateError("Version file was missing from the GitHub response")
    try:
        text = base64.b64decode(content).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise UpdateError("Could not decode the version file") from exc
    match = re.search(r"__version__\s*=\s*['\"]([^'\"]+)['\"]", text)
    if not match:
        raise UpdateError("Could not find __version__ in the remote package")
    return match.group(1)


def check_for_update(
    current: str = __version__,
    *,
    opener: Callable[..., object] = _open_url,
) -> UpdateInfo:
    latest = ""
    source = ""
    release_url = f"https://github.com/{REPO}/releases"
    try:
        release = _fetch_json(RELEASE_URL, opener=opener)
        tag = release.get("tag_name")
        if isinstance(tag, str) and tag.strip():
            latest = tag.strip().lstrip("v")
            source = "release"
            if isinstance(release.get("html_url"), str):
                release_url = release["html_url"]
    except UpdateError:
        latest = ""
    if not latest:
        contents = _fetch_json(CONTENTS_URL, opener=opener)
        latest = _version_from_contents(contents)
        source = "main"
        release_url = f"https://github.com/{REPO}"
    return UpdateInfo(
        current=current,
        latest=latest,
        available=is_newer(latest, current),
        source=source,
        release_url=release_url,
    )


def _check_regular_member(member: tarfile.TarInfo, destination: Path) -> Path:
    if member.issym() or member.islnk() or member.isdev() or member.isfifo():
        raise UpdateError(f"Archive contains a disallowed entry: {member.name}")
    name = member.name
    if not name or name.startswith("/"):
        raise UpdateError(f"Archive contains an unsafe path: {member.name}")
    while name.startswith("./"):
        name = name[2:]
    if not name or name.startswith("/") or ".." in Path(name).parts:
        raise UpdateError(f"Archive contains an unsafe path: {member.name}")
    target = (destination / name).resolve()
    try:
        target.relative_to(destination.resolve())
    except ValueError as exc:
        raise UpdateError(f"Archive entry escapes the extraction directory: {member.name}") from exc
    return target


def safe_extract(archive_path: Path, destination: Path) -> Path:
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(archive_path, mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) > 5000:
                raise UpdateError("Archive contains too many files")
            total_bytes = 0
            for member in members:
                target = _check_regular_member(member, destination)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue
                total_bytes += max(0, member.size)
                if total_bytes > MAX_ARCHIVE_BYTES:
                    raise UpdateError("Archive expands beyond the 50 MB safety limit")
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise UpdateError(f"Could not read archive member: {member.name}")
                with source, open(target, "wb") as handle:
                    shutil.copyfileobj(source, handle)
                mode = member.mode & 0o777
                if mode:
                    os.chmod(target, mode | 0o600)
    except (tarfile.TarError, OSError) as exc:
        if isinstance(exc, UpdateError):
            raise
        raise UpdateError(f"Could not extract update archive: {exc}") from exc
    return destination


def find_project_root(directory: Path) -> Path:
    directory = Path(directory)
    direct = directory / "fuxwifi" / "__init__.py"
    if direct.is_file():
        return directory
    for child in sorted(directory.iterdir()):
        if child.is_dir() and (child / "fuxwifi" / "__init__.py").is_file():
            return child
    raise UpdateError("The downloaded archive does not contain the fuxwifi package")


def _read_package_version(root: Path) -> str:
    init_file = root / "fuxwifi" / "__init__.py"
    text = init_file.read_text(encoding="utf-8")
    match = re.search(r"__version__\s*=\s*['\"]([^'\"]+)['\"]", text)
    if not match:
        raise UpdateError("Downloaded package has no __version__")
    return match.group(1)


def _validate_package(root: Path) -> str:
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        raise UpdateError("Downloaded archive has no pyproject.toml")
    pyproject_text = pyproject.read_text(encoding="utf-8")
    if not re.search(r'(?m)^name\s*=\s*["\']fuxwifi["\']', pyproject_text):
        raise UpdateError("Downloaded archive is not the fuxwifi project")
    version = _read_package_version(root)
    if not compileall.compile_dir(str(root / "fuxwifi"), quiet=1, force=True):
        raise UpdateError("Downloaded package failed syntax verification")
    return version


def download_archive(destination: Path, *, opener: Callable[..., object] = _open_url) -> Path:
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        with opener(ARCHIVE_URL, timeout=60.0) as response, open(destination, "wb") as handle:
            total = 0
            while True:
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES:
                    raise UpdateError("Archive exceeds the 50 MB safety limit")
                handle.write(chunk)
    except UpdateError:
        raise
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        raise UpdateError(f"Could not download the update archive: {exc}") from exc
    if destination.stat().st_size == 0:
        raise UpdateError("Downloaded update archive is empty")
    return destination


def install_package(source_root: Path, install_dir: Path) -> None:
    install_dir = Path(install_dir)
    if (install_dir / ".git").exists():
        raise UpdateError(
            "This is a git checkout; update it with git pull instead of the built-in updater."
        )
    source_pkg = source_root / "fuxwifi"
    if not (source_pkg / "__init__.py").is_file():
        raise UpdateError("Source package is incomplete")
    install_dir.mkdir(parents=True, exist_ok=True)
    target_pkg = install_dir / "fuxwifi"
    stamp = str(os.getpid())
    staging = install_dir / f".fuxwifi-staging-{stamp}"
    backup = install_dir / f".fuxwifi-backup-{stamp}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    try:
        shutil.copytree(
            source_pkg,
            staging / "fuxwifi",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        for extra in ("pyproject.toml",):
            source_extra = source_root / extra
            if source_extra.is_file():
                shutil.copy2(source_extra, staging / extra)
        if not compileall.compile_dir(str(staging / "fuxwifi"), quiet=1, force=True):
            raise UpdateError("Staged update failed syntax verification")
        if target_pkg.exists():
            os.replace(target_pkg, backup)
        try:
            os.replace(staging / "fuxwifi", target_pkg)
            if (staging / "pyproject.toml").is_file():
                shutil.copy2(staging / "pyproject.toml", install_dir / "pyproject.toml")
        except Exception:
            if backup.exists() and not target_pkg.exists():
                os.replace(backup, target_pkg)
            raise
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        if backup.exists():
            shutil.rmtree(backup, ignore_errors=True)


def apply_update(
    *,
    current: str = __version__,
    install_dir: Path | None = None,
    force: bool = False,
    opener: Callable[..., object] = _open_url,
) -> tuple[UpdateInfo, bool]:
    info = check_for_update(current, opener=opener)
    if not info.available and not force:
        return info, False
    install_dir = Path(install_dir or Path(__file__).resolve().parent.parent)
    with tempfile.TemporaryDirectory(prefix="fuxwifi-update-") as temp_dir:
        temp_path = Path(temp_dir)
        archive = download_archive(temp_path / "update.tar.gz", opener=opener)
        extracted = safe_extract(archive, temp_path / "extracted")
        root = find_project_root(extracted)
        version = _validate_package(root)
        if not force and not is_newer(version, current):
            return info, False
        install_package(root, install_dir)
    return UpdateInfo(
        current=current,
        latest=info.latest,
        available=True,
        source=info.source,
        release_url=info.release_url,
    ), True
