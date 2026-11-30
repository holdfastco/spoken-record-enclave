# Spoken Record's transcription server for Google's Confidential Space: Parakeet TDT 0.6B v3 and Nemotron 3 Diarization
# on processors, with their weights inside the image, so that the image's digest speaks for the models as well as the
# code. Built by build.sh with BuildKit, on three machines, to one digest.
#
# - The base is named by digest, and no system package is installed.
# - Every Python package comes from requirements.lock, with hashes, and no bytecode is written, since bytecode carries
#   the time it was made. PyTorch is its processor-only build.
# - The weights are copied after each file's SHA-256 is checked against weights.lock, in a stage of their own, and the
#   image takes them from that stage, so that an image with a file the lock does not hold cannot be built.
# - The launch policy is in the labels, and so under the digest: no command or argument may be set from outside, no
#   environment variable may be set from outside (no allow_env_override label allows any), no folder may be mounted
#   (no allow_mount_destinations label allows any), and the log and the memory figures leave the machine only on
#   Confidential Space's debug image.
# - On c3-standard-4 Parakeet runs in pieces of at most 15 minutes, since pieces of 30 did not fit the machine's
#   memory: SR_PIECE_MINUTES=15, under the digest like the rest.
# - TMPDIR is the memory-backed folder, set last so that the build's own temporary files go to /tmp and are removed in
#   the same step.
# The build's context is laid out by build.sh: this file, requirements.lock, weights.lock, weights/ and server/.
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df AS base
ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_COMPILE=1 \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_DATASETS_OFFLINE=1
COPY requirements.lock /tmp/requirements.lock
# setuptools and wheel first, from the lock, so that nemo-toolkit's source is built without build isolation and
# nothing unhashed is fetched to build it.
RUN awk '/^(setuptools|wheel)==/ {p = 1; print; next} p && /^ +--hash/ {print; next} {p = 0}' \
      /tmp/requirements.lock > /tmp/build.lock \
 && pip install --no-compile --no-deps --require-hashes -r /tmp/build.lock \
 && pip install --no-compile --no-deps --require-hashes --no-build-isolation \
      --extra-index-url https://download.pytorch.org/whl/cpu -r /tmp/requirements.lock \
 && pip freeze > /requirements.frozen \
 && rm -rf /tmp/* /root/.cache

FROM base AS weights
COPY weights.lock /weights.lock
COPY weights /weights
RUN cd /weights \
 && grep -v '^#' /weights.lock | sha256sum --check --strict --quiet \
 && test "$(find . -type f | wc -l)" = "$(grep -vc '^#' /weights.lock)"

FROM base
COPY --from=weights /weights /weights
COPY server /app/server
ENV SR_PIPELINE=parakeet-nemotron SR_WEIGHTS=/weights SR_DEVICE=cpu SR_PIECE_MINUTES=15 \
    PYTHONPATH=/app/server/pipelines TMPDIR=/dev/shm
LABEL "tee.launch_policy.allow_cmd_override"="false" \
      "tee.launch_policy.log_redirect"="debugonly" \
      "tee.launch_policy.monitoring_memory_allow"="debugonly"
WORKDIR /app/server
EXPOSE 8443/tcp 8081/tcp
CMD ["python", "/app/server/server.py"]
