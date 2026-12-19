import base64
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fuxwifi import update


class FakeResponse:
    def __init__(self, payload: bytes):
        self.payload = payload

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            data, self.payload = self.payload, b""
            return data
        data, self.payload = self.payload[:size], self.payload[size:]
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def make_tar(path: Path, files: dict[str, bytes], *, symlink: str | None = None, traversal: bool = False) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(content))
        if traversal:
            info = tarfile.TarInfo("../evil.txt")
            info.size = 3
            archive.addfile(info, io.BytesIO(b"bad"))
        if symlink:
            info = tarfile.TarInfo("fuxwifi/link")
            info.type = tarfile.SYMTYPE
            info.linkname = symlink
            archive.addfile(info)


def project_files(version: str = "2.1.0") -> dict[str, bytes]:
    return {
        "fuxwifi-2.1.0/pyproject.toml": b'[project]\nname = "fuxwifi"\nversion = "2.1.0"\n',
        "fuxwifi-2.1.0/fuxwifi/__init__.py": f'__version__ = "{version}"\n'.encode(),
        "fuxwifi-2.1.0/fuxwifi/__main__.py": b"print('ok')\n",
    }


class UpdateTest(unittest.TestCase):
    def test_version_helpers(self):
        self.assertEqual(update.parse_version("v2.1.0"), (2, 1, 0))
        self.assertEqual(update.parse_version("2.0"), (2, 0))
        self.assertTrue(update.is_newer("2.1.0", "2.0.0"))
        self.assertTrue(update.is_newer("2.0.10", "2.0.9"))
        self.assertFalse(update.is_newer("2.0.0", "2.0.0"))
        self.assertFalse(update.is_newer("1.9.9", "2.0.0"))
        self.assertFalse(update.is_newer("garbage", "2.0.0"))

    def test_check_for_update_release(self):
        release = {"tag_name": "v2.3.0", "html_url": "https://example.test/release"}
        opener = lambda *a, **k: FakeResponse(json.dumps(release).encode())
        info = update.check_for_update("2.0.0", opener=opener)
        self.assertEqual(info.latest, "2.3.0")
        self.assertTrue(info.available)
        self.assertEqual(info.source, "release")
        self.assertEqual(info.release_url, "https://example.test/release")

    def test_check_for_update_contents_fallback(self):
        version_text = '__version__ = "2.4.0"\n'
        contents = {"content": base64.b64encode(version_text.encode()).decode()}
        calls = []

        def opener(url, *a, **k):
            calls.append(url)
            if "releases" in url:
                return FakeResponse(b"{}")
            return FakeResponse(json.dumps(contents).encode())

        info = update.check_for_update("2.0.0", opener=opener)
        self.assertEqual(len(calls), 2)
        self.assertEqual(info.latest, "2.4.0")
        self.assertEqual(info.source, "main")
        self.assertTrue(info.available)

    def test_safe_extract_accepts_regular_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "update.tar.gz"
            make_tar(archive, project_files())
            extracted = update.safe_extract(archive, root / "out")
            self.assertTrue((extracted / "fuxwifi-2.1.0" / "fuxwifi" / "__init__.py").is_file())
            project = update.find_project_root(extracted)
            self.assertEqual(project.name, "fuxwifi-2.1.0")

    def test_safe_extract_rejects_traversal_and_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            traversal = root / "traversal.tar.gz"
            make_tar(traversal, {"ok.txt": b"ok"}, traversal=True)
            with self.assertRaises(update.UpdateError):
                update.safe_extract(traversal, root / "out1")
            symlink = root / "symlink.tar.gz"
            make_tar(symlink, {"ok.txt": b"ok"}, symlink="/etc/passwd")
            with self.assertRaises(update.UpdateError):
                update.safe_extract(symlink, root / "out2")

    def test_install_package_atomic_replace_and_rollback_on_bad_source(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            install_dir = root / "install"
            (install_dir / "fuxwifi").mkdir(parents=True)
            (install_dir / "fuxwifi" / "__init__.py").write_text('__version__ = "2.0.0"\n')

            extracted = update.safe_extract(
                self._archive(root, project_files("2.1.0")), root / "extracted"
            )
            project = update.find_project_root(extracted)
            update.install_package(project, install_dir)
            self.assertIn('2.1.0', (install_dir / "fuxwifi" / "__init__.py").read_text())

            bad_extracted = update.safe_extract(
                self._archive(root, project_files("2.2.0")), root / "bad-extracted"
            )
            bad_project = update.find_project_root(bad_extracted)
            (bad_project / "fuxwifi" / "broken.py").write_text("def broken(:\n")
            with self.assertRaises(update.UpdateError):
                update.install_package(bad_project, install_dir)
            self.assertIn('2.1.0', (install_dir / "fuxwifi" / "__init__.py").read_text())

    def _archive(self, root: Path, files: dict[str, bytes]) -> Path:
        archive = root / f"archive-{len(list(root.glob('archive-*')))}.tar.gz"
        make_tar(archive, files)
        return archive

    def test_apply_update_downloads_verifies_and_installs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = self._archive(root, project_files("2.1.0"))
            install_dir = root / "install"
            (install_dir / "fuxwifi").mkdir(parents=True)
            (install_dir / "fuxwifi" / "__init__.py").write_text('__version__ = "2.0.0"\n')

            def fake_check(current="2.0.0", *, opener=None):
                return update.UpdateInfo(
                    current=current,
                    latest="2.1.0",
                    available=True,
                    source="release",
                    release_url="https://example.test",
                )

            def fake_download(destination, *, opener=None):
                return archive

            with patch.object(update, "check_for_update", side_effect=fake_check), patch.object(
                update, "download_archive", side_effect=fake_download
            ):
                info, applied = update.apply_update(
                    current="2.0.0", install_dir=install_dir
                )
            self.assertTrue(applied)
            self.assertEqual(info.latest, "2.1.0")
            self.assertIn('2.1.0', (install_dir / "fuxwifi" / "__init__.py").read_text())


if __name__ == "__main__":
    unittest.main()
