"""Where a model's weights are in the image: <weights>/<owner>--<name>/, each repository at the commit weights.lock
pins. The image runs with HF_HUB_OFFLINE=1 and TRANSFORMERS_OFFLINE=1, so a library that reaches for anything more
fails at once and is seen."""

import glob
import os


def folder(weights, repo):
    path = os.path.join(weights, repo.replace("/", "--"))
    if not os.path.isdir(path):
        raise FileNotFoundError(f"no weights for {repo} under {weights}")
    return path


def one(weights, repo, pattern):
    found = sorted(glob.glob(os.path.join(folder(weights, repo), "**", pattern), recursive=True))
    if not found:
        raise FileNotFoundError(f"no {pattern} in {repo}'s weights")
    return found[0]


def torch_device(device):
    import torch
    return torch.device("cuda" if device == "cuda" and torch.cuda.is_available() else "cpu")
