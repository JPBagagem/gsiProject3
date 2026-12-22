"""Keep results between runs, in the cache folder that run.sh also uses."""

import os
import sys
import tempfile
from pathlib import Path


def cache_file(kind: str, key: str) -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "ctpr" / kind / key


def read(file: Path) -> bytes | None:
    try:
        return file.read_bytes()
    except OSError:
        return None


def save(file: Path, body: bytes) -> None:
    """Write the file. A cache that cannot be written only costs time, so it is not an error."""
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        # Renamed when complete, so that a stopped run leaves no partial file under the final name.
        with tempfile.NamedTemporaryFile(dir=file.parent, delete=False) as partial:
            partial.write(body)
        os.replace(partial.name, file)
    except OSError as error:
        print(f"Could not write the cache: {error}", file=sys.stderr)
