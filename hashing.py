import hashlib
from pathlib import Path
from typing import BinaryIO

from config import CHUNK_SIZE


def sha256_stream(stream: BinaryIO) -> tuple[str, int]:
    """Hash a binary stream and count bytes using bounded memory."""
    digest = hashlib.sha256()
    size = 0
    while chunk := stream.read(CHUNK_SIZE):
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def sha256_file_info(path: str | Path) -> tuple[str, int]:
    """Return a file's SHA-256 digest and bytes read in one bounded-memory pass."""
    with Path(path).open("rb") as stream:
        return sha256_stream(stream)


def sha256_file(path: str | Path) -> str:
    """Return a SHA-256 digest, reading at most CHUNK_SIZE bytes at once."""
    return sha256_file_info(path)[0]
