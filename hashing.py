import hashlib
from pathlib import Path

from config import CHUNK_SIZE


def sha256_file(path: str | Path) -> str:
    """Return a SHA-256 digest, reading at most CHUNK_SIZE bytes at once."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while chunk := stream.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()
