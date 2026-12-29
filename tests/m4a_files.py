"""Files of the kind the app sends, made in memory for the tests: the boxes Apple's AVAudioFile writes, in its order, around
frames a test gives. A test changes one thing by naming it."""

import struct


def box(name, *content):
    body = b"".join(content)
    return struct.pack(">I4s", 8 + len(body), name) + body


def full(name, *content):
    return box(name, bytes(4), *content)


def numbers(*values):
    return struct.pack(f">{len(values)}I", *values)


def descriptor(tag, content):
    return bytes([tag, 0x80, 0x80, 0x80, len(content)]) + content


def esds(configuration=b"\x14\x08", kind=0x40):
    decoder = bytes([kind, 0x14, 0, 0x18, 0]) + numbers(42176, 32000) + descriptor(5, configuration)
    return full(b"esds", descriptor(3, bytes(3) + descriptor(4, decoder) + descriptor(6, b"\x02")))


def sample_entry(name=b"mp4a", channels=2, rate=16000, version=0, inside=None):
    fields = bytes(6) + struct.pack(">HH6xHHHHI", 1, version, channels, 16, 0, 0, rate << 16)
    return box(name, fields, esds() if inside is None else inside)


def note_text(start, end, samples=0):
    return f" 00000000 {start:08X} {end:08X} {samples:016X}{' 00000000' * 8}".encode()


def note_item(text, name=b"iTunSMPB", mean=b"com.apple.iTunes"):
    return box(b"----", full(b"mean", mean), full(b"name", name), box(b"data", numbers(1, 0), text))


def udta(*items):
    handler = full(b"hdlr", bytes(4), b"mdirappl", bytes(10))
    return box(b"udta", full(b"meta", handler, box(b"ilst", *items)))


def make(frames, start=2112, end=0, mdat_first=False, per_chunk=8, **change):
    """A file of these frames. `change` gives another box in place of the one of that name, or None for no such box:
    stsd, stts, stsz, stsc, stco (from the chunks' starts, a function), udta, mdat; or more bytes: in_stbl, in_moov,
    at_top."""
    n = len(frames)
    chunks = [frames[i:i + per_chunk] for i in range(0, n, per_chunk)]
    runs = [(1, len(chunks[0]), 1)] if chunks else []
    if len(chunks) > 1 and len(chunks[-1]) != len(chunks[0]):
        runs.append((len(chunks), len(chunks[-1]), 1))
    mdat = change.get("mdat", box(b"mdat", b"".join(frames)))
    kept = lambda name, made: b"" if name in change and change[name] is None else change.get(name, made)  # noqa: E731

    def moov(first):
        starts, at = [], first
        for chunk in chunks:
            starts.append(at)
            at += sum(map(len, chunk))
        stco = change["stco"](starts) if "stco" in change else full(b"stco", numbers(len(starts), *starts))
        stbl = box(b"stbl",
                   kept("stsd", full(b"stsd", numbers(1), sample_entry())),
                   kept("stts", full(b"stts", numbers(1, n, 1024))),
                   kept("stsc", full(b"stsc", numbers(len(runs), *[x for run in runs for x in run]))),
                   kept("stsz", full(b"stsz", numbers(0, n, *map(len, frames)))),
                   stco, change.get("in_stbl", b""))
        minf = box(b"minf", full(b"smhd", bytes(4)), box(b"dinf", full(b"dref", numbers(1), full(b"url "))), stbl)
        mdia = box(b"mdia", full(b"mdhd", numbers(0, 0, 16000, n * 1024, 0)), full(b"hdlr", bytes(4), b"soun", bytes(14)), minf)
        return box(b"moov", full(b"mvhd", bytes(96)), box(b"trak", full(b"tkhd", bytes(80)), mdia),
                   change.get("in_moov", b""),
                   kept("udta", udta(note_item(note_text(start, end, n * 1024 - start - end)))))

    ftyp = box(b"ftyp", b"M4A ", bytes(4), b"M4A mp42isom")
    more = change.get("at_top", b"")
    if mdat_first:
        return ftyp + mdat + moov(len(ftyp) + 8) + more
    free = box(b"free", bytes(64))
    first = len(ftyp) + len(moov(8)) + len(free) + 8
    return ftyp + moov(first) + free + mdat + more
