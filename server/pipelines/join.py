"""Joins Parakeet's words and Nemotron's turns into one track's segments, holding no model:

  a word goes to the speaker whose turn holds the word's middle, or to the nearest turn if none does; words of one
  speaker that follow each other with gaps of 0.5 seconds or less make one segment, from the first word's start to
  the last word's end.
"""

GAP = 0.5

PIPELINES = {
    # pipeline: (the model with the words, the diariser)
    "parakeet-nemotron": ("parakeet", "nemotron"),
}


def assign(words, turns):
    """Each word with the speaker whose turn holds its middle, or the nearest turn's."""
    out = []
    for w in words:
        mid = (w["start"] + w["end"]) / 2
        holding = [t for t in turns if t["start"] <= mid <= t["end"]]
        if holding:
            speaker = min(holding, key=lambda t: t["end"] - t["start"])["speaker"]
        elif turns:
            speaker = min(turns, key=lambda t: max(t["start"] - mid, mid - t["end"], 0))["speaker"]
        else:
            speaker = ""
        out.append({**w, "speaker": str(speaker)})
    return out


def group(words):
    segments = []
    for w in sorted(words, key=lambda w: (w["start"], w["end"])):
        s = segments[-1] if segments else None
        if s and s["rawLabel"] == w["speaker"] and w["start"] - s["end"] <= GAP:
            s["end"] = max(s["end"], w["end"])
            s["text"] += " " + w["word"]
        else:
            segments.append({"start": w["start"], "end": w["end"], "text": w["word"], "rawLabel": w["speaker"]})
    return segments
