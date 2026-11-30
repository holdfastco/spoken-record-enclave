"""Nemotron 3 Diarization (nvidia/Nemotron-3-Diarization, OpenMDW-1.1), on NeMo's speech library at the commit
requirements.in names, since its release 3.0.0 has no 'rope' attention: who spoke when.

The card's settings for a long file, one track at a time: chunk_len 340, chunk_right_context 40, fifo_len 40,
spkcache_update_period 300, then _check_streaming_parameters(); diarize(audio=[...], batch_size=1). Its segments
come as "begin end speaker_N" strings, speaker by speaker; they are returned in order of time."""

from common import weights as W

REPO = "nvidia/Nemotron-3-Diarization"


def load(weights, device):
    from nemo.collections.asr.models import SortformerEncLabelModel
    dev = W.torch_device(device)
    model = SortformerEncLabelModel.restore_from(restore_path=W.one(weights, REPO, "*.nemo"), map_location=dev,
                                                 strict=False)
    model.eval()
    m = model.sortformer_modules
    m.chunk_len = 340
    m.chunk_right_context = 40
    m.fifo_len = 40
    m.spkcache_update_period = 300
    model._check_streaming_parameters()
    return {"model": model}


def run(h, audio, language, **_):
    import torch
    with torch.inference_mode():
        segments = h["model"].diarize(audio=[audio], batch_size=1, sample_rate=16000)
    turns = []
    for line in segments[0]:
        begin, end, speaker = str(line).split()[:3]
        turns.append({"start": float(begin), "end": float(end), "speaker": speaker})
    return {"turns": sorted(turns, key=lambda t: (t["start"], t["end"]))}
