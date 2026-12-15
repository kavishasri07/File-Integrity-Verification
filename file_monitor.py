import os
from collections.abc import Iterator
from pathlib import Path

from config import MAX_SCAN_FILES


def validate_target(raw_path: str) -> tuple[Path, str]:
    if not raw_path or not raw_path.strip():
        raise ValueError("Enter a file or folder path.")
    path = Path(raw_path.strip()).expanduser()
    # Check before resolving because resolve() follows symbolic links.
    if path.is_symlink():
        raise ValueError("Symbolic links cannot be monitored.")
    try:
        path = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Path cannot be accessed: {exc}") from exc
    if not (path.is_file() or path.is_dir()):
        raise ValueError("Choose an existing file or folder.")
    return path, "folder" if path.is_dir() else "file"


def scan_target(path: str | Path, kind: str) -> Iterator[Path]:
    """Yield accessible files without following symlinks or buffering a folder listing."""
    root = Path(path)
    if root.is_symlink():
        return
    if kind == "file":
        if root.is_file():
            yield root
        return

    count = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [name for name in dirs if not (Path(current) / name).is_symlink()]
        for name in files:
            candidate = Path(current) / name
            if candidate.is_symlink():
                continue
            count += 1
            if count > MAX_SCAN_FILES:
                raise ValueError(f"Folder contains more than {MAX_SCAN_FILES} files; narrow the selected folder.")
            yield candidate
