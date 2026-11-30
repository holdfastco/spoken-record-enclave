# Spoken Record transcription enclave

The source of the image that transcribes Spoken Record recordings in the cloud, inside Google Confidential Space.
Anyone can build it and confirm that the image's digest matches the one Spoken Record accepts.

## The guarantee

Before a Mac sends any audio, it verifies a token signed by Google that attests three things: the machine is a sealed
confidential machine, the digest of the image it runs, and that the connection ends inside that machine. The Mac
accepts only a digest on Spoken Record's signed list of accepted images. It then encrypts the audio to that machine alone, and the machine encrypts the
transcript back to that Mac alone. The image keeps nothing: audio and words exist only in memory, its log holds codes,
times and counts, and it opens no connection except its launcher's local socket.

No one, Spoken Record included, can see inside a running machine. This is not end-to-end encryption: the enclave
decrypts a recording in order to transcribe it.

## Verify

On Linux with Docker, git and Python 3, and 20 GB of free disk:

```
git clone https://github.com/holdfastco/spoken-record-enclave
cd spoken-record-enclave
git checkout <commit from RELEASES.md>
./build.sh
```

The build is reproducible. Compare `build/build-digest.csv` with the digest in [RELEASES.md](RELEASES.md) and with the
signed list of accepted images.

## Trust boundary

Verification relies on Google's attestation service and signing key, Google's Confidential Space image and launcher,
the certificate authorities that serve Google's keys, and the key that signs Spoken Record's list of accepted images,
whose holder decides which digests are accepted.
Google's firewall limits the machine's status port, which carries only ticket identifiers and seconds, to the queue.

[docs/protocol.md](docs/protocol.md) defines the interface. [docs/codes.md](docs/codes.md) lists every error and log code.

## Licences

This source may be read and built to verify the digest; no other right is granted. See [LICENSE](LICENSE). The model
weights are NVIDIA's, under their own licences.
