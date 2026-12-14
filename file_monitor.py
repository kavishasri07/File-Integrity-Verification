import os
from pathlib import Path

from config import MAX_SCAN_FILES


def validate_target(raw_path: str) -> tuple[Path, str]:
    if not raw_path or not raw_path.strip():
        raise ValueError("Enter a file or folder path.")
    path = Path(raw_path.strip()).expanduser()
    # Check the selected path itself before resolving it: resolve() follows links.
    if path.is_symlink():
        raise ValueError("Symbolic links cannot be monitored.")
    try:
        path = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Path cannot be accessed: {exc}") from exc
    if not (path.is_file() or path.is_dir()):
        raise ValueError("Choose an existing file or folder.")
    return path, "folder" if path.is_dir() else "file"


def scan_target(path: str | Path, kind: str) -> list[Path]:
    root = Path(path)
    if root.is_symlink():
        return []
    if kind == "file":
        return [root] if root.is_file() else []
    found: list[Path] = []
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if not (Path(current) / d).is_symlink()]
        for name in files:
            candidate = Path(current) / name
            if candidate.is_symlink():
                continue
            found.append(candidate)
            if len(found) > MAX_SCAN_FILES:
                raise ValueError(f"Folder contains more than {MAX_SCAN_FILES} files; narrow the selected folder.")
    return found
