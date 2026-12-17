"""Nemotron 3 Diarization (nvidia/Nemotron-3-Diarization, OpenMDW-1.1), on NeMo's speech library at the commit
requirements.in names, since its release 3.0.0 has no 'rope' attention: who spoke when.

The card's settings for a long file, one track at a time: chunk_len 340, chunk_right_context 40, fifo_len 40,
spkcache_update_period 300, then _check_streaming_parameters(); diarize(audio=[...], batch_size=1). Its segments
come as "begin end speaker_N" strings, speaker by speaker; they are returned in order of time.

A track's state is carried from one part to the next (STORY-0266). diarize() runs NeMo's forward_streaming, which starts
a fresh streaming state and calls forward_streaming_step chunk by chunk. For the length of one call to run, the model's
forward_streaming is replaced by the same loop over forward_streaming_step, NeMo's own at that commit for a model that is
not training, which starts from the state handed in, or from a fresh one, and keeps the state it ends with; everything
else diarize() does, the features, the masks and the turns, is NeMo's own. The state is a local of the call: the
function that holds it is taken off the model in a finally, so the model, this module and the handle hold no state
before or after, and nothing of one person's part reaches another's. EXPERIMENT-0011's step 0 measured the loop from a
fresh state giving diarize()'s turns exactly on all 13 of its tracks, so a part sent with no state takes the same path."""

import math

import diariser_state as DS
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


def state_in(parts, model):
    """A StreamingSortformerState from the parts diariser_state.read gave, on the model's device."""
    import numpy as np
    import torch
    from nemo.collections.asr.modules.sortformer_modules import StreamingSortformerState

    def floats(data, *shape):
        return torch.from_numpy(np.frombuffer(data, dtype="<f4").astype(np.float32).reshape(shape)).to(model.device)

    f = parts["fifo_frames"]
    s = StreamingSortformerState()
    s.spkcache = floats(parts["cache"], 1, DS.CACHE_FRAMES, DS.DIM)
    s.spkcache_preds = floats(parts["cache_preds"], 1, DS.CACHE_FRAMES, DS.SPEAKERS)
    s.spkcache_compressed = True
    s.fifo = floats(parts["fifo"], 1, f, DS.DIM)
    s.fifo_preds = floats(parts["fifo_preds"], 1, f, DS.SPEAKERS)
    s.mean_sil_emb = floats(parts["mean"], 1, DS.DIM)
    s.n_sil_frames = torch.tensor([parts["silent_frames"]], dtype=torch.long, device=model.device)
    return s


def state_out(s):
    """The state's bytes of diariser_state's version 1, or None if the state is not in the one form that was measured:
    the cache compressed and of 264 frames, the buffer 0 to 40 frames, the fields NeMo's synchronous streaming leaves
    empty still empty, and every array of its shape and number type."""
    import torch

    def array(t, *shape):
        if not isinstance(t, torch.Tensor) or t.dtype != torch.float32 or tuple(t.shape) != shape:
            return None
        return t.detach().cpu().contiguous().numpy().astype("<f4").tobytes()

    compressed = s.spkcache_compressed
    if isinstance(compressed, torch.Tensor):
        compressed = compressed.numel() == 1 and bool(compressed.item())
    if compressed is not True or any(x is not None for x in (s.spkcache_lengths, s.fifo_lengths, s.spk_perm)):
        return None
    if not isinstance(s.fifo, torch.Tensor) or s.fifo.dim() != 3 or not 0 <= s.fifo.shape[1] <= DS.FIFO_MAX:
        return None
    f = s.fifo.shape[1]
    parts = [array(s.spkcache, 1, DS.CACHE_FRAMES, DS.DIM), array(s.spkcache_preds, 1, DS.CACHE_FRAMES, DS.SPEAKERS),
             array(s.fifo, 1, f, DS.DIM), array(s.fifo_preds, 1, f, DS.SPEAKERS), array(s.mean_sil_emb, 1, DS.DIM)]
    n = s.n_sil_frames
    if any(p is None for p in parts) or not isinstance(n, torch.Tensor) or n.dtype != torch.long or tuple(n.shape) != (1,):
        return None
    try:
        return DS.write(int(n.item()), *parts)
    except (DS.Refused, ValueError):
        return None


def run(h, audio, language, state=None, **_):
    """The turns of one track, from the state handed in, the parts diariser_state.read gave, or from a fresh state.
    Returns {"turns", "carried": whether the loop started from the state handed in, "state": the state at the track's
    end as diariser_state's bytes, or None when it is not in the form that was measured}. A state handed in to a call
    in which diarize() runs the loop more than once raises, since the state would begin more than one run."""
    import torch
    model = h["model"]
    call = {"runs": 0, "end": None, "carried": False}

    def forward_streaming(processed_signal, processed_signal_length, return_logits=False):
        if return_logits:
            raise ValueError("return_logits is not used by diarize()")
        call["runs"] += 1
        if state is not None and call["runs"] > 1:
            raise RuntimeError("the loop ran more than once in a call with a state handed in")
        sm = model.sortformer_modules
        if state is not None:
            streaming_state = state_in(state, model)
            call["carried"] = True
        else:
            streaming_state = sm.init_streaming_state(batch_size=processed_signal.shape[0],
                                                      async_streaming=model.async_streaming, device=model.device)
        batch_size, _, sig_length = processed_signal.shape
        offset = torch.zeros((batch_size,), dtype=torch.long, device=model.device)
        tail = hasattr(model.encoder, "causal_tail_len") and hasattr(model.encoder, "causal_tail_block_size")
        if tail:
            model.encoder.causal_tail_len = 0
            model.encoder.causal_tail_block_size = 1
        try:
            total_preds = torch.zeros((batch_size, 0, sm.n_spk), device=model.device)
            for _, chunk, lengths, left, right in sm.streaming_feat_loader(
                    feat_seq=processed_signal, feat_seq_length=processed_signal_length, feat_seq_offset=offset):
                streaming_state, total_preds = model.forward_streaming_step(
                    processed_signal=chunk, processed_signal_length=lengths, streaming_state=streaming_state,
                    total_preds=total_preds, left_offset=left, right_offset=right)
        finally:
            if tail:
                model.encoder.causal_tail_len = 0
                model.encoder.causal_tail_block_size = 1
        call["end"] = streaming_state
        return total_preds[:, :math.ceil(sig_length / model.output_subsampling_factor)]

    had_own = "forward_streaming" in model.__dict__
    before = model.__dict__.get("forward_streaming")
    model.__dict__["forward_streaming"] = forward_streaming
    try:
        with torch.inference_mode():
            segments = model.diarize(audio=[audio], batch_size=1, sample_rate=16000)
    finally:
        if had_own:
            model.__dict__["forward_streaming"] = before
        else:
            del model.__dict__["forward_streaming"]
    turns = []
    for line in segments[0]:
        begin, end, speaker = str(line).split()[:3]
        turns.append({"start": float(begin), "end": float(end), "speaker": speaker})
    # A state is handed out only if the loop ran exactly once in the call, on this one track.
    out = state_out(call["end"]) if call["runs"] == 1 else None
    # Carried only if the loop started from the state handed in: a call in which the loop never ran is answered fresh.
    carried = call["carried"]
    call.clear()
    return {"turns": sorted(turns, key=lambda t: (t["start"], t["end"])), "carried": carried, "state": out}
