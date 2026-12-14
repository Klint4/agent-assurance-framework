"""Bounded, fail-closed local file and JSON reading, and complete-write output helpers for the CLI.

Error messages are static strings; they never contain supplied data or paths.

Contract: ``path`` is chosen by a trusted local operator. ``O_NOFOLLOW`` and the
descriptor-based check close the race between checking and opening the final path
component only. Symlinked ancestor directories, in-place modification of the file while it
is read, and side effects of opening a device node or other special file are outside this
guarantee; ``O_NONBLOCK`` avoids blocking on a FIFO open but is not a general no-hang proof.
"""
import json
import os
import stat


class InputError(ValueError):
    """Unsafe or malformed input. The message is always a fixed string."""


def read_regular_file(path, limit, error=InputError):
    """Return the contents of a regular file of at most ``limit`` bytes, without following a
    final symlink. At most ``limit + 1`` bytes are read; the extra byte detects oversize input.

    The opened descriptor, not the path, is verified. This function owns the descriptor
    for its whole lifetime: the buffered reader never closes it (``closefd=False``) and a
    single ``finally`` closes it exactly once on every path.
    """
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise error("secure file reads are unsupported on this platform")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
            raise error("input must be a regular file of at most %d KiB" % (limit // 1024))
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(limit + 1)
    finally:
        os.close(fd)
    if len(raw) > limit:
        raise error("input exceeds size limit")
    return raw


def write_descriptor(fd, text):
    """Write ``text`` as UTF-8 to descriptor ``fd`` completely, looping over partial writes.

    Used only by the standalone CLI for its own stdout/stderr (descriptors 1 and 2). No
    Python buffer is involved, so a failed write cannot resurface when the interpreter
    flushes its streams at exit. Would-block, a closed pipe, an invalid descriptor or any
    other OSError is a failure. Returns False on any shortfall; never raises for I/O errors.
    """
    view = memoryview(text.encode("utf-8"))
    try:
        while view:
            count = os.write(fd, view)
            if count <= 0:
                return False
            view = view[count:]
    except OSError:
        return False
    return True


def write_stream(stream, text):
    """Write ``text`` completely through a caller-supplied text stream's own ``write()``.

    Used when ``main()`` is called by an embedding program: the caller's stream, encoding and
    newline handling are honoured. Writes are looped on the returned counts; a count that is
    not an integer between 1 and the length offered is a failure. If the stream keeps text
    buffered after a failure, that text is the caller's (the interpreter may report it at
    exit). Returns False on any shortfall; never raises for I/O errors.
    """
    if stream is None:
        return False
    try:
        remaining = text
        while remaining:
            count = stream.write(remaining)
            if type(count) is not int or not 0 < count <= len(remaining):
                return False
            remaining = remaining[count:]
        stream.flush()
    except (OSError, ValueError):
        return False
    return True


def loads_strict(raw, error=InputError):
    """Parse JSON rejecting duplicate object keys, non-finite constants and all floats.

    Neither input schema contains a floating-point value, so any number with a fraction or
    exponent (including ``1e9999``, which Python would decode to infinity) is rejected.
    """
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise error("duplicate JSON keys")
            obj[key] = value
        return obj

    def reject_constant(_value):
        raise error("non-finite JSON constants are forbidden")

    def reject_float(_value):
        raise error("floating-point numbers are not accepted")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant,
                      parse_float=reject_float)
