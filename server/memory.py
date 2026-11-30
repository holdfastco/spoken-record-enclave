"""The server's memory, read by the server itself, since the enclave lets nobody in and Google's memory monitoring is
allowed on the debug image alone. Three figures, read each second, the highest of each kept:

  process_mib   the server's own peak resident memory, VmHWM in /proc/self/status, which the kernel keeps itself;
  folder_mib    what is in use in the memory-backed folder (/dev/shm, the image's TMPDIR), by statvfs;
  machine_mib   the machine's memory in use, MemTotal less MemAvailable in /proc/meminfo, which in an enclave running
                one container is the machine's own.

The folder's size, as the server sees it, is given too. Numbers only; a line of them goes to the log each minute, which
only the debug image sends out. Its own module, so that it is tested with made-up files."""

import os

MIB = 1024 * 1024


def _kib_field(path, field):
    with open(path) as f:
        for line in f:
            if line.startswith(field + ":"):
                return int(line.split()[1])
    raise ValueError(f"no {field} in {path}")


def process_mib(status="/proc/self/status"):
    return _kib_field(status, "VmHWM") / 1024


def machine_mib(meminfo="/proc/meminfo"):
    return (_kib_field(meminfo, "MemTotal") - _kib_field(meminfo, "MemAvailable")) / 1024


def folder(path="/dev/shm"):
    """(in use, size) of the memory-backed folder, in MiB."""
    s = os.statvfs(path)
    return (s.f_blocks - s.f_bfree) * s.f_frsize / MIB, s.f_blocks * s.f_frsize / MIB


class Peaks:
    """The highest of each figure since the process started, and the last reading; a figure that cannot be read is
    left as None and counted, never guessed."""

    def __init__(self, status="/proc/self/status", meminfo="/proc/meminfo", shm="/dev/shm"):
        self.paths = (status, meminfo, shm)
        self.peak = {"process_mib": None, "folder_mib": None, "machine_mib": None}
        self.last = dict(self.peak)
        self.folder_size_mib = None
        self.unread = 0
        self.samples = 0

    def sample(self):
        status, meminfo, shm = self.paths
        now = {}
        for name, read in (("process_mib", lambda: process_mib(status)), ("machine_mib", lambda: machine_mib(meminfo)),
                           ("folder_mib", lambda: folder(shm)[0])):
            try:
                now[name] = round(read(), 1)
            except (OSError, ValueError):
                now[name] = None
                self.unread += 1
        try:
            self.folder_size_mib = round(folder(shm)[1], 1)
        except OSError:
            pass
        for k, v in now.items():
            if v is not None and (self.peak[k] is None or v > self.peak[k]):
                self.peak[k] = v
        self.last = now
        self.samples += 1
        return now

    def report(self):
        return {"peak": dict(self.peak), "last": dict(self.last), "folder_size_mib": self.folder_size_mib,
                "samples": self.samples, "unread": self.unread}
