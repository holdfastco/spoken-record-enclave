"""The .m4a the app sends, read by hand: its AAC frames, and the samples to leave out at its start and its end.

The app writes one kind of file, with Apple's AVAudioFile: one track of AAC-LC, 16 kHz, one channel, 1,024 samples to a
frame, 600 seconds at most. This reads that kind and no other. A file is boxes inside boxes, each a length of 4 bytes, a
name of 4 and its content; the ones read here are

    moov / trak / mdia / minf / stbl / stsd / mp4a / esds   what the sound is, and the decoder's configuration
                                     / stts                 how many frames, by their length in time
                                     / stsz                 how many frames, and each one's bytes
                                     / stsc, stco           how the frames lie in chunks, and where each chunk starts
    moov / udta / meta / ilst / ----                        the encoder's note of the silence it added, iTunSMPB
    mdat                                                    the frames

A box of any other name is passed over, an edit list among them, so that a box a later system adds changes nothing.
Every count is held against its box's length and against the most frames a track may have before an entry is read, and
every frame lies inside mdat. What does not hold is NotRead; more frames than a track of LONGEST_SECONDS has is TooLong.

Like diariser_state.py, this imports struct and re and nothing else."""

import re
import struct

RATE = 16000
FRAME = 1024                    # samples in a frame
LONGEST_SECONDS = 720
START_MOST = 3 * FRAME          # the samples the note may leave out at the start; Apple's encoder adds 2,112
END_MOST = FRAME                # and at the end, where the encoder fills its last frame
FRAMES_MOST = -(-(LONGEST_SECONDS * RATE + START_MOST + END_MOST) // FRAME)     # 11,254
FRAME_BYTES_MOST = 1024         # AAC's own limit for one channel is 768
BOXES_MOST = 256
CONFIGURATION = b"\x14\x08"     # AAC-LC, 16 kHz, one channel, 1,024 samples to a frame

READ = frozenset({b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stsd", b"mp4a", b"esds", b"stts", b"stsz", b"stsc",
                  b"stco", b"udta", b"meta", b"ilst", b"mdat"})
FRAGMENTS = frozenset({b"moof", b"mvex"})
NOTE = re.compile(rb" [0-9A-Fa-f]{8} ([0-9A-Fa-f]{8}) ([0-9A-Fa-f]{8}) [0-9A-Fa-f]{16}(?: [0-9A-Fa-f]{8}){8}\x00?")


class NotRead(Exception):
    """Not a file of the kind above."""


class TooLong(Exception):
    """More frames than a track of LONGEST_SECONDS has."""


def _need(holds, what):
    if not holds:
        raise NotRead(what)


class _Reader:
    def __init__(self, data):
        self.data = data
        self.boxes = 0

    def number(self, at):
        return struct.unpack_from(">I", self.data, at)[0]

    def inside(self, start, end):
        """Each box from start to end, in order: (its name, its content's start, its content's end). They fill it whole."""
        at = start
        while at < end:
            _need(end - at >= 8, "bytes left over")
            size, name = struct.unpack_from(">I4s", self.data, at)
            _need(8 <= size <= end - at, "a box's length")
            self.boxes += 1
            _need(self.boxes <= BOXES_MOST, "too many boxes")
            _need(name not in FRAGMENTS, "a file in fragments")
            yield name, at + 8, at + size
            at += size

    def boxes_of(self, span, skip=0):
        """The boxes read here, by name, inside a box's content after `skip` bytes of fixed fields: one of each at most."""
        start, end = span
        _need(end - start >= skip, "a box shorter than its fields")
        found = {}
        for name, a, b in self.inside(start + skip, end):
            if name in READ:
                _need(name not in found, "a second box of one name")
                found[name] = (a, b)
        return found

    def down(self, found, *names):
        """The content of the last of `names`, each inside the one before."""
        for name in names[:-1]:
            found = self.boxes_of(self.one(found, name))
        return self.one(found, names[-1])

    @staticmethod
    def one(found, name):
        _need(name in found, "a box is missing")
        return found[name]

    def table(self, span, entry, fields=4):
        """(the count, the first entry's place) of a table whose entries fill its box: 4 bytes of version and flags,
        `fields` - 4 more, the count, then the entries, `entry` bytes each. The count is no more than a track's frames."""
        start, end = span
        first = start + 4 + fields
        _need(end >= first, "a box shorter than its fields")
        count = self.number(first - 4)
        _need(end - first == count * entry, "a table that does not fill its box")
        if count > FRAMES_MOST:
            raise TooLong
        _need(count >= 1, "an empty table")
        return count, first

    # ---- what the sound is ----

    def descriptor(self, at, end, tag):
        """The content of the descriptor of this tag that starts at `at`: (its start, its end)."""
        _need(at < end and self.data[at] == tag, "a descriptor is missing")
        at += 1
        length = 0
        for _ in range(4):
            _need(at < end, "a descriptor's length")
            byte = self.data[at]
            at += 1
            length = length << 7 | byte & 0x7F
            if not byte & 0x80:
                break
        else:
            raise NotRead("a descriptor's length")
        _need(length <= end - at, "a descriptor's length")
        return at, at + length

    def sound(self, span):
        """The one sample description is the app's: AAC, one channel, 16 kHz, CONFIGURATION."""
        start, end = span
        _need(end - start >= 8 and self.number(start + 4) == 1, "not one sample description")
        entries = list(self.inside(start + 8, end))
        _need(len(entries) == 1 and entries[0][0] == b"mp4a", "not one entry of AAC")
        a, b = entries[0][1:]
        _need(b - a >= 28, "a box shorter than its fields")
        version, channels, rate = struct.unpack_from(">H6xH6xI", self.data, a + 8)
        _need(version == 0, "a sample entry of another version")
        _need(channels in (1, 2), "a count of channels")      # Apple writes 2 whatever the sound; CONFIGURATION says 1
        _need(rate == RATE << 16, "not 16 kHz")
        a, b = self.one(self.boxes_of((a, b), skip=28), b"esds")
        a, b = self.descriptor(a + 4, b, 3)
        _need(b - a >= 3 and self.data[a + 2] == 0, "a stream's descriptor")
        a, b = self.descriptor(a + 3, b, 4)
        _need(b - a >= 13 and self.data[a] == 0x40, "a decoder's descriptor")
        a, b = self.descriptor(a + 13, b, 5)
        _need(self.data[a:b] == CONFIGURATION, "another configuration")

    # ---- the frames ----

    def sizes(self, span):
        """Each frame's bytes, from its table, or from the one size that serves them all."""
        start, end = span
        _need(end - start >= 12, "a box shorter than its fields")
        same = self.number(start + 4)
        if same:
            count = self.number(start + 8)
            _need(end - start == 12, "a table that does not fill its box")
            if count > FRAMES_MOST:
                raise TooLong
            _need(count >= 1, "an empty table")
            sizes = (same,) * count
        else:
            count, first = self.table(span, 4, fields=8)
            sizes = struct.unpack_from(f">{count}I", self.data, first)
        _need(all(1 <= size <= FRAME_BYTES_MOST for size in sizes), "a frame's length")
        return sizes

    def timed(self, span):
        """How many frames the times table holds."""
        count, first = self.table(span, 8)
        return sum(struct.unpack_from(">I", self.data, first + 8 * i)[0] for i in range(count))

    def chunks(self, stsc, stco, frames):
        """[(where a chunk starts, how many frames it holds)], their frames `frames` in all."""
        count, first = self.table(stco, 4)
        starts = struct.unpack_from(f">{count}I", self.data, first)
        runs, first = self.table(stsc, 12)
        rows = [struct.unpack_from(">III", self.data, first + 12 * i) for i in range(runs)]
        _need(rows[0][0] == 1, "the first run")
        nexts = [row[0] for row in rows[1:]] + [count + 1]
        total = 0
        for (chunk, each, described), following in zip(rows, nexts):
            _need(chunk < following, "the runs' order")
            _need(each >= 1 and described == 1, "a run")
            total += each * (following - chunk)
        _need(total == frames, "the frames the chunks hold")
        held = []
        for (chunk, each, _), following in zip(rows, nexts):
            held += [each] * (following - chunk)
        return list(zip(starts, held))

    def cut(self, mdat, sizes, chunks):
        """The frames' own bytes, in order, each inside mdat and all together no longer than it."""
        start, end = mdat
        _need(sum(sizes) <= end - start, "more bytes than there are")
        out, i = [], 0
        for at, held in chunks:
            _need(at >= start, "a chunk outside the frames' box")
            for size in sizes[i:i + held]:
                _need(at + size <= end, "a frame outside the frames' box")
                out.append(self.data[at:at + size])
                at += size
            i += held
        return out

    # ---- the note ----

    def note(self, moov):
        """(samples to leave out at the start, at the end), or (0, 0) with no note, or one not of the form Apple writes."""
        if b"udta" not in moov:
            return 0, 0
        udta = self.boxes_of(moov[b"udta"])
        if b"meta" not in udta:
            return 0, 0
        meta = self.boxes_of(udta[b"meta"], skip=4)
        if b"ilst" not in meta:
            return 0, 0
        text = None
        for name, a, b in self.inside(*meta[b"ilst"]):
            if name != b"----":
                continue
            item = [(kind, self.data[c:d]) for kind, c, d in self.inside(a, b)]
            held = dict(item)
            if held.get(b"mean", b"")[4:] == b"com.apple.iTunes" and held.get(b"name", b"")[4:] == b"iTunSMPB":
                _need(text is None and len(held) == len(item), "a second note")
                text = held.get(b"data", b"")[8:]
        read = NOTE.fullmatch(text) if text is not None else None
        if read is None:
            return 0, 0
        start, end = int(read[1], 16), int(read[2], 16)
        return (start, end) if start <= START_MOST and end <= END_MOST else (0, 0)


def read(data):
    """(the AAC frames in order, the samples to leave out at the start, and at the end) of a file's bytes, or NotRead or
    TooLong."""
    data = bytes(data)
    r = _Reader(data)
    top = r.boxes_of((0, len(data)))
    moov = r.boxes_of(r.one(top, b"moov"))
    stbl = r.boxes_of(r.down(moov, b"trak", b"mdia", b"minf", b"stbl"))
    r.sound(r.one(stbl, b"stsd"))
    sizes = r.sizes(r.one(stbl, b"stsz"))
    _need(r.timed(r.one(stbl, b"stts")) == len(sizes), "two counts of frames")
    chunks = r.chunks(r.one(stbl, b"stsc"), r.one(stbl, b"stco"), len(sizes))
    start, end = r.note(moov)
    return r.cut(r.one(top, b"mdat"), sizes, chunks), start, end
