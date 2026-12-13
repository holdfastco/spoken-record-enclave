# The protocol, from the machine's side

What a Mac and the transcription queue say to a machine running this image, and what it answers. Every refusal and
every log line is in [codes.md](codes.md); the messages of each kind, made by this repository's code, are in
[fixtures/](fixtures/), each key named by the label whose SHA-256 is its raw 32 bytes, or, for an X-Wing key, its 32-byte
seed, which X-Wing's specification expands and CryptoKit's `XWingMLKEM768X25519.PrivateKey(seedRepresentation:)` takes.
`request-cryptokit.json` is a part laid out and sealed by Apple's CryptoKit, which this repository's tests open.

## The sealing

Every sealed message, a part and its reply, is RFC 9180 HPKE, base mode, one message, with no associated data, under
X-Wing, the hybrid of ML-KEM-768 and X25519 (HPKE KEM 0x647A), HKDF-SHA256 and AES-256-GCM: in CryptoKit
`HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256`. The body is `enc || ciphertext`: the 1,120-byte encapsulated
key, then the ciphertext with its 16-byte tag. An X-Wing public key is 1,216 bytes: its ML-KEM-768 encapsulation key,
1,184 bytes, then its X25519 public key, 32 bytes, as CryptoKit's `rawRepresentation` gives it. Until release 3 the
sealing was X25519 with ChaCha20-Poly1305 and the part's layout version 1; neither is accepted now.

## The ports

| Port | Open to | Serves |
|---|---|---|
| 8443, TLS 1.3 | the internet | `POST /attest`, `POST /transcribe`; any other request 404 `request.not_found` |
| 8081, plain HTTP | the queue's subnet alone, by Google's firewall | `GET /ready`; any other request 404 `request.not_found` |

At most 16 connections at once on 8443; one beyond is closed at once. Each connection has 30 seconds, all told, for
its handshake, its request line and its headers, however slowly they are sent, and 120 seconds to send its body.
Every answer, a method not served or a request line that cannot be read among them, is `{"code"}`, and closes its
connection.

## The TLS key

The server makes an ECDSA P-256 key and a self-signed certificate when it starts, and never writes them to a folder.
There is no certificate authority: a Mac trusts the connection because the token the server answers `/attest` with
names its key. The key's hash, the third nonce, is the base64url SHA-256, without padding, of its public point in its
uncompressed X9.62 form, 65 bytes, as Apple's Security framework gives it for the certificate's key. A Mac keeps the
key the connection showed and refuses a connection, for `/transcribe` too, that shows another.

## The ticket

Every request on 8443 carries `X-Spoken-Record-Ticket: base64url(payload) "." base64url(signature)`, unpadded, the
signature Ed25519 over the payload's exact bytes, made by the queue. The payload is a JSON object of exactly these seven
fields:

| Field | What |
|---|---|
| `v` | 1 |
| `kid` | the key's id: the first 8 bytes of the SHA-256 of its raw 32-byte public key, in hex |
| `tid` | the ticket's random identifier |
| `machine` | the instance id of the one machine it is for, as Google gives it |
| `rec` | the recording's random identifier |
| `part` | the part's number |
| `exp` | when it expires, in Unix seconds, three minutes after the queue gives it |

The image's [ticket-keys.json](../server/ticket-keys.json) holds, for each Google project, at most two public keys.
A machine reads its project and its instance id from its launcher's token at start, and accepts only the keys filed
under its own project and only tickets naming its own instance. It allows 5 seconds past `exp`, and refuses an `exp`
more than 15 minutes ahead. A ticket may attest once and begin one transcription.

## POST /attest

Request: the ticket; `Content-Type: application/json`; body `{"nonce": "<43 characters of base64url>"}`.

The server makes a new X-Wing key pair for this ticket's job, and asks its launcher for a token of type OIDC, audience
`spokenrecord-enclave`, with exactly three nonces in this order:

1. the caller's nonce;
2. the base64url SHA-256 of the job's raw 1,216-byte X-Wing public key, which is also the job's id;
3. the TLS key's hash, above.

Answer 200: `{"token": "<the launcher's token>", "public_key": "<the job's raw 1,216-byte public key, base64url>"}`. The ticket
is marked as having attested only then, once the token is had and the job's key is kept: a refusal of `/attest`,
`server.not_loaded`, `attest.bad_nonce` or `attest.no_token` among them, leaves the ticket to ask again until it
expires, and `attest.no_token` destroys the key it made. A Mac checks
the token against Google's keys before it sends anything: its audience, its three nonces in order, the image's digest
among those of the signed list of accepted images, and the rest of its claims. A job's key whose ticket expires
unused is destroyed.

## POST /transcribe

Request: the same ticket; `X-Job: <the job's id>`; `Content-Length`, at most 8 MiB; the body `enc || ciphertext`,
sealed as [the sealing](#the-sealing) says to the job's public key with the info string `spokenrecord-enclave request v2`.

The plaintext, version 2:

| Bytes | What |
|---|---|
| 1 | the layout's version, 2 |
| 1,216 | the Mac's own X-Wing public key, which the reply is sealed to |
| 2 | the language, in ASCII: one of `bg cs da de el en es et fi fr hr hu it lt lv mt nl pl pt ro ru sk sl sv uk` |
| 1 | the count of tracks, 1 or 2 |
| per track: 1 | its source: 0 the microphone, 1 the system's audio; each at most once |
| per track: 4 | its length, big-endian |
| per track: n | its `.m4a`, at most 720 seconds |

The checks run in this order: the ticket's; the job (`transcribe.no_job`); busy (`transcribe.busy`); the length
(`transcribe.no_length`, `transcribe.too_large`, answered before any of the body is read). From the moment they pass,
before a byte of the body is read, the part is in hand and `/ready` says busy. A refusal after the job is found
destroys the job's key; the body is opened once, and the key is destroyed when it is.

Answer 200, `Content-Type: application/octet-stream`: `enc || ciphertext` sealed to the Mac's key with the info string
`spokenrecord-enclave reply v2`, whose plaintext is JSON:

```json
{"v": 1,
 "tracks": [{"source": "microphone", "seconds": 600.0,
             "segments": [{"start": 0.32, "end": 2.88, "text": "...", "rawLabel": "speaker_0"}]}],
 "changed_since_loaded": []}
```

`changed_since_loaded` names the files changed outside the memory-backed folder since the models were loaded, at most
50, names only: it is empty unless something was written while parts were transcribed. In the clear:

| Header | What |
|---|---|
| `X-Track-Seconds` | each track's seconds as transcribed, `microphone=600.000;system=598.240` |
| `X-Server-Seconds` | from the body read to the reply ready |
| `X-Server-Parts` | that time's parts by name, `open=…;decode=…;parakeet=…;nemotron=…;join=…;walk=…;seal=…` |

## GET /ready

On 8081 alone: `{"loaded": <bool>, "busy": <bool>, "finished": [{"ticket": "<tid>", "seconds": <the part's tracks'
seconds as transcribed>}]}`, each ticket finished in the last 15 minutes, and nothing else, 200 always.

## The fixtures

| File | Holds |
|---|---|
| `ticket.json` | a ticket, its payload, its key's id and public key |
| `request-one-track.json`, `request-two-tracks.json` | a sealed part, its plaintext, the tracks, and the job's and the Mac's keys' labels |
| `reply.json` | a sealed reply, its plaintext, and the Mac's key's label |
| `token-claims.json` | a token's claims, invented values, with the three nonces in their order |

`tests/test_fixtures.py` opens each with this repository's code; `tests/make_fixtures.py` made them.
