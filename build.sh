#!/bin/bash
# Builds the enclave's image from this commit to its one digest, so that anyone with the source can build it again and
# compare the digest with the one the list of accepted images names.
#
#   ./build.sh            builds, and pushes nothing: the image is written as an OCI archive, build/image.tar
#   ./build.sh --push     builds and pushes it to build.env's REGISTRY, with the registry's access token in
#                         REGISTRY_TOKEN, as the image repository's workflow does on its main branch
#
# What holds the digest fixed: the committed server/ alone, taken by git archive, never the working tree; the weights
# fetched and checked against weights.lock; every file of the context 644 and every folder 755, whatever the machine's
# own settings; BuildKit at build.env's version, by digest, refusing any other; no cache; every time in the image set
# to the commit's own time, SOURCE_DATE_EPOCH, with rewrite-timestamp; and no attestation of the build's provenance,
# which would carry its time. It writes build/build-digest.csv, one row: the machine, the commit, the digest, the
# layers' digests and sizes, and what the build was made from, each by its SHA-256.
set -euo pipefail
cd "$(dirname "$0")"
. ./build.env
push=no
case "${1:-}" in
  --push) push=yes ;;
  "") ;;
  *) echo "usage: ./build.sh [--push]" >&2; exit 2 ;;
esac
fail() { echo "build.sh: $*" >&2; exit 1; }
[ "$push" = no ] || [ -n "${REGISTRY_TOKEN:-}" ] || fail "--push needs the registry's token in REGISTRY_TOKEN"
git diff --quiet HEAD -- server Dockerfile requirements.lock weights.lock build.env || fail "the tree differs from its commit"

commit="$(git rev-parse HEAD)"
epoch="$(git log -1 --format=%ct HEAD)"
work="$PWD/build"
ctx="$work/context"
rm -rf "$work"
mkdir -p "$ctx"

# The context: the committed files, and the weights checked against the lock.
git archive HEAD Dockerfile requirements.lock weights.lock server | tar -x -C "$ctx"
if [ -d weights ]; then cp -R weights "$ctx/weights"; fi
./fetch-weights.sh "$ctx/weights"
find "$ctx" -type d -exec chmod 755 {} +
find "$ctx" -type f -exec chmod 644 {} +
(cd "$ctx" && find . -type f | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f"; done) > "$work/context-list.txt"

# Another BuildKit would assemble the image by other rules, whatever its digest says.
docker run --rm --entrypoint buildctl "$BUILDKIT_IMAGE" --version > "$work/buildctl-version.txt"
[ "$(awk '{print $3}' "$work/buildctl-version.txt")" = "$BUILDKIT_VERSION" ] \
  || fail "BuildKit reports '$(cat "$work/buildctl-version.txt")', not $BUILDKIT_VERSION"

# The registry's credential, in a folder only this user reads, removed when the build ends; never printed.
cfg="$(mktemp -d)"
trap 'rm -rf "$cfg"' EXIT
chmod 700 "$cfg"
host="${REGISTRY%%/*}"
# What the manifest's digest rests on, named on both outputs, so that a build that pushes and one that writes an
# archive make the same manifest: OCI media types, every layer gzip at level 6, compressed again whatever a layer was,
# and every time rewritten to SOURCE_DATE_EPOCH.
same="oci-mediatypes=true,compression=gzip,compression-level=6,force-compression=true,rewrite-timestamp=true"
if [ "$push" = yes ]; then
  ( set +x; umask 077; printf '{"auths":{"%s":{"auth":"%s"}}}' "$host" \
      "$(printf 'oauth2accesstoken:%s' "$REGISTRY_TOKEN" | base64 -w0)" > "$cfg/config.json" )
  output="type=image,name=$REGISTRY/$IMAGE_NAME:$commit,push=true,$same"
else
  printf '{}' > "$cfg/config.json"
  output="type=oci,dest=/out/image.tar,$same"
fi
built_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
docker run --rm --privileged -v "$ctx:/ctx:ro" -v "$cfg:/root/.docker:ro" -v "$work:/out" \
  --entrypoint buildctl-daemonless.sh "$BUILDKIT_IMAGE" build \
  --frontend dockerfile.v0 --local context=/ctx --local dockerfile=/ctx --no-cache --progress plain \
  --opt "build-arg:SOURCE_DATE_EPOCH=$epoch" \
  --output "$output" \
  --metadata-file /out/build-metadata.json > "$work/build.log" 2>&1 || { tail -40 "$work/build.log"; fail "the build failed"; }

# The digest, and the manifest's layers: from the registry when pushed, from the archive when not.
digest="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$work/build-metadata.json")"
if [ "$push" = yes ]; then
  repository="${REGISTRY#*/}"
  curl -sf -H "Authorization: Bearer $REGISTRY_TOKEN" \
    -H "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
    "https://$host/v2/$repository/$IMAGE_NAME/manifests/$digest" > "$work/manifest.json"
else
  tar -xOf "$work/image.tar" "blobs/sha256/${digest#sha256:}" > "$work/manifest.json"
fi
RUNNER="${RUNNER_NAME:-$(hostname)}" COMMIT="$commit" DIGEST="$digest" EPOCH="$epoch" BUILT_AT="$built_at" \
BUILDKIT="$BUILDKIT_IMAGE" PUSHED="$push" python3 - "$work" <<'PY'
import csv, hashlib, json, os, sys
work = sys.argv[1]
e = os.environ
def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()
m = json.load(open(os.path.join(work, "manifest.json")))
row = {"runner": e["RUNNER"], "commit": e["COMMIT"], "digest": e["DIGEST"], "pushed": e["PUSHED"],
       "manifest_media_type": m.get("mediaType", ""), "layers": len(m["layers"]),
       "layer_digests": " ".join(l["digest"] for l in m["layers"]),
       "compressed_bytes": sum(l["size"] for l in m["layers"]),
       "buildkit_image": e["BUILDKIT"], "buildctl_version": " ".join(open(os.path.join(work, "buildctl-version.txt")).read().split()[1:3]),
       "source_date_epoch": e["EPOCH"], "dockerfile_sha256": sha("Dockerfile"), "requirements_lock_sha256": sha("requirements.lock"),
       "weights_lock_sha256": sha("weights.lock"), "context_list_sha256": sha(os.path.join(work, "context-list.txt")),
       "built_at": e["BUILT_AT"]}
with open(os.path.join(work, "build-digest.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(row))
    w.writeheader()
    w.writerow(row)
print(f"built {row['digest']} from {row['commit']} on {row['runner']}, {row['layers']} layers")
PY
