"""Build the offline source ZIP from the files needed by the Linux launcher."""

from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parent.parent
APP_FOLDER = "linux-forensic-examiner"
ROOT_FILES = (
    "LICENSE", "README.md", "INSTALLATION.md", "main.py", "pyproject.toml",
    "requirements.txt", "launch.sh", "Run_Linux_Forensics_Suite.desktop",
)
SOURCE_DIRS = {
    "app": {".py"},
    "config": {".py"},
    "modules": {".py"},
    "ui": {".py"},
    "assets": {".png", ".svg", ".jpg", ".jpeg", ".ico"},
    "scripts": {".py", ".sh"},
    "packaging": {".desktop"},
    "docs/screenshots": {".png"},
}


def main() -> None:
    files = [ROOT / name for name in ROOT_FILES]
    for directory, extensions in SOURCE_DIRS.items():
        files.extend(
            path for path in (ROOT / directory).rglob("*")
            if path.is_file() and path.suffix in extensions and "__pycache__" not in path.parts
        )
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    output = dist / f"{APP_FOLDER}-source.zip"
    with TemporaryDirectory(dir=dist) as scratch:
        staged = Path(scratch) / output.name
        with ZipFile(staged, "w", compression=ZIP_DEFLATED, compresslevel=9) as archive:
            for path in sorted(files):
                relative = path.relative_to(ROOT)
                if path.is_symlink() or path.resolve() != path:
                    raise ValueError(f"Release source contains a linked file: {relative}")
                name = f"{APP_FOLDER}/{relative.as_posix()}"
                info = ZipInfo(name)
                info.create_system = 3
                mode = 0o100755 if path.suffix in {".sh", ".desktop"} else 0o100644
                info.external_attr = mode << 16
                archive.writestr(info, path.read_bytes(), compress_type=ZIP_DEFLATED, compresslevel=9)
        staged.replace(output)
    print(output)


if __name__ == "__main__":
    main()
