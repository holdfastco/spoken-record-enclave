"""What the server wrote outside its memory-backed folder since a moment: every file whose time of change is after it,
and every folder whose own time of change is, since a temporary file written and then removed leaves no file behind
but changes its folder. Names only, never contents.

The server takes the list from the end of loading, and returns it with every part it transcribes, sealed, so that each
reply carries its own proof that nothing was written while parts were transcribed. Its own module, so that it is
tested without the server's encryption library."""

import os

UNWATCHED = ("/proc", "/sys", "/dev")  # not files on a disk; the memory-backed folder, /dev/shm, is under /dev


def changed_since(times, root="/", skip=UNWATCHED):
    """For each moment in times (None for one not yet reached), the sorted names changed after it, from one walk."""
    found = [[] for _ in times]
    skip = tuple(os.path.join(root, s.lstrip("/")) for s in skip)

    def note(name, mtime):
        for i, t in enumerate(times):
            if t is not None and mtime > t:
                found[i].append(name)

    for here, dirs, files in os.walk(root, topdown=True):
        dirs[:] = [d for d in dirs if not os.path.join(here, d).startswith(skip)]
        try:
            note(here.rstrip("/") + "/", os.lstat(here).st_mtime)
        except OSError:
            pass
        for name in files:
            path = os.path.join(here, name)
            try:
                note(path, os.lstat(path).st_mtime)
            except OSError:
                pass
    return [sorted(f) for f in found]


def changed(since, root="/", skip=UNWATCHED):
    return changed_since([since], root, skip)[0]
