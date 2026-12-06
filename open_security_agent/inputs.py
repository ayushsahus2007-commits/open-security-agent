"""Read bounded regular files from a declared input directory without following links."""
import os
import stat
from pathlib import PurePosixPath

from .finding import MAX_BYTES

WINDOWS_DEVICES = frozenset({"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                             *(f"LPT{i}" for i in range(1, 10))})
LINK_TAGS = frozenset(getattr(stat, name) for name in ("IO_REPARSE_TAG_SYMLINK", "IO_REPARSE_TAG_MOUNT_POINT")
                      if hasattr(stat, name))


def is_link(path):
    """True for a symbolic link and, on Windows, for a directory junction."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) in LINK_TAGS


def bounded(source, limit):
    info = os.fstat(source.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError(f"Input must be a regular file of at most {limit} bytes")
    raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"Input exceeds {limit} bytes")
    return raw


def read_bounded(path, *, limit=MAX_BYTES):
    """Read one operator-named file with a size cap. Devices, pipes and directories are refused."""
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ValueError(f"Input must be a regular file of at most {limit} bytes")
    with open(path, "rb") as source:
        return bounded(source, limit)


def read_scoped(root, name, *, limit=MAX_BYTES):
    path = PurePosixPath(name)
    if path.is_absolute() or not path.parts or ".." in path.parts or "\\" in name:
        raise ValueError("Use a relative path inside the declared input root")
    if os.name == "posix" and hasattr(os, "O_NOFOLLOW"):
        return _read_posix(root, path, limit)
    if os.name == "nt":
        return _read_windows(root, path, limit)
    raise ValueError("Scoped file access is unavailable on this platform; use inline report input through MCP")


def _read_posix(root, path, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    directory = os.open(root, flags)
    try:
        for part in path.parts[:-1]:
            nested = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = nested
        fd = os.open(path.parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as source:
            return bounded(source, limit)
    finally:
        os.close(directory)


def _read_windows(root, path, limit):
    # Windows has no openat or O_NOFOLLOW. Each component is checked for a symbolic link or
    # junction before the open, and the opened file must still resolve inside the root.
    # A local process that swaps a directory between the check and the open can win that
    # race, so declare a root that untrusted local processes cannot write to.
    for part in path.parts:
        if ":" in part or part != part.rstrip(". ") or part.split(".")[0].upper() in WINDOWS_DEVICES:
            raise ValueError("Use a relative path inside the declared input root")
    cursor = os.fspath(root)
    if is_link(cursor) or not os.path.isdir(cursor):
        raise ValueError("The declared input root must be a real directory")
    for part in path.parts:
        cursor = os.path.join(cursor, part)
        if is_link(cursor):
            raise ValueError("Scoped input must not pass through a link or junction")
    base = os.path.realpath(os.fspath(root))
    if os.path.commonpath([base, os.path.realpath(cursor)]) != base:
        raise ValueError("Use a relative path inside the declared input root")
    with open(cursor, "rb") as source:
        return bounded(source, limit)
