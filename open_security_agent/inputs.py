"""Read bounded regular files from a declared input directory on POSIX."""
import os
import stat
from pathlib import PurePosixPath

from .finding import MAX_BYTES


def read_scoped(root, name):
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("Scoped file access requires POSIX; use inline report input through MCP")
    path = PurePosixPath(name)
    if path.is_absolute() or not path.parts or ".." in path.parts or "\\" in name:
        raise ValueError("Use a relative path inside the declared input root")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    directory = os.open(root, flags)
    try:
        for part in path.parts[:-1]:
            nested = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = nested
        fd = os.open(path.parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                raise ValueError("Input must be a regular file of at most 8 MiB")
            raw = source.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("Input exceeds 8 MiB")
            return raw
    finally:
        os.close(directory)
