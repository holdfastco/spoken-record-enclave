"""Parakeet TDT 0.6B v3 (nvidia/parakeet-tdt-0.6b-v3, CC-BY-4.0): words with times.

As its card shows, with local attention, which a track of any length takes: change_attention_model("rel_pos_local_attn",
[256, 256]); timestamps=True; the language detected by the model itself.

A track longer than a piece is given in pieces of at most SR_PIECE_MINUTES, each cut at the quietest point of its last
30 seconds (common/cut.py), its words timed by its piece's start. The image sets 15 minutes, since on c3-standard-4
pieces of 30 minutes did not fit the machine's memory; a part's track of 600 seconds is always one piece."""

import os

from common import cut as C
from common import weights as W

REPO = "nvidia/parakeet-tdt-0.6b-v3"
PIECE = float(os.environ.get("SR_PIECE_MINUTES") or 30) * 60.0   # pieces of at most this
WHOLE = PIECE + 120.0                                            # a track up to this long is transcribed whole
SEARCH = 30.0        # each cut at the quietest point of the piece's last this many seconds


def load(weights, device):
    import nemo.collections.asr as nemo_asr
    dev = W.torch_device(device)
    model = nemo_asr.models.ASRModel.restore_from(W.one(weights, REPO, "*.nemo"), map_location=dev)
    model.change_attention_model(self_attention_model="rel_pos_local_attn", att_context_size=[256, 256])
    model.change_subsampling_conv_chunking_factor(1)  # 1 is NeMo's own "auto": chunks the subsampling to save memory
    model.eval()
    return {"model": model, "device": dev}


def spans_of(audio):
    """[(start, end)] in seconds: the whole track, or its pieces where it is longer than WHOLE."""
    length = len(audio) / C.RATE
    return [(0.0, length)] if length <= WHOLE else C.pieces(audio, PIECE, SEARCH)


def in_pieces(transcribe, audio):
    """The track's words and text through transcribe(piece) -> the model's hypothesis, piece by piece."""
    words, texts, spans = [], [], spans_of(audio)
    for start, end in spans:
        hyp = transcribe(C.clip(audio, start, end))
        words += [{"word": w["word"], "start": start + float(w["start"]), "end": start + float(w["end"])}
                  for w in hyp.timestamp["word"]]
        texts.append(hyp.text)
    return {"words": words, "text": " ".join(texts), "piece_minutes": PIECE / 60,
            "pieces": [{"start": s, "end": e} for s, e in spans]}


def run(h, audio, language, **_):
    import torch

    def transcribe(piece):
        with torch.inference_mode():
            return h["model"].transcribe([piece], batch_size=1, timestamps=True, verbose=False)[0]
    return in_pieces(transcribe, audio)
