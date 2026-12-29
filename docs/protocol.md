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
| 8081, plain HTTP | the queue's subnet alone, by Google's firewall | `GET /ready`, `GET /sealed`, `POST /sealed/stored`; any other request 404 `request.not_found` |

At most 16 connections at once on 8443; one beyond is closed at once. Each connection has 30 seconds, all told, for
its handshake, its request line and its headers, however slowly they are sent, and 300 seconds to send its body.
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

The image's [ticket-keys.json](../server/ticket-keys.json) holds, for each Google project, at most two public keys: today
one for `spokenrecord-staging` and one for `spokenrecord-production`, each the public half of its queue's ticket key.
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

Answer 200: `{"token": "<the launcher's token>", "public_key": "<the job's raw 1,216-byte public key, base64url>",
"layouts": [2, 3], "answers": ["now", "later"]}`, `layouts` the layouts of a part this image takes, and `answers` the ways
it answers a part. An answer without `layouts`, release 3's, means `[2]`, and one without `answers` means `["now"]`. A Mac
reads it only once the token has passed its check, on the connection the token names, and seals with the highest layout
both it and the machine take. The ticket
is marked as having attested only then, once the token is had and the job's key is kept: a refusal of `/attest`,
`server.not_loaded`, `attest.bad_nonce` or `attest.no_token` among them, leaves the ticket to ask again until it
expires, and `attest.no_token` destroys the key it made. A Mac checks
the token against Google's keys before it sends anything: its audience, its three nonces in order, the image's digest
among those of the signed list of accepted images, and the rest of its claims. A job's key whose ticket expires
unused is destroyed.

## POST /transcribe

Request: the same ticket; `X-Job: <the job's id>`; `X-Answer: later` for [a later answer](#a-later-answer), and any other
value, or none, for an answer on this connection; `Content-Length`, at most 8 MiB; the body `enc || ciphertext`, sealed
as [the sealing](#the-sealing) says to the job's public key with the info string `spokenrecord-enclave request v2`.
The info strings name the sealing, not the layout: a part of either layout is sealed and answered under the same two.

The plaintext, version 2 or version 3:

| Bytes | What |
|---|---|
| 1 | the layout's version, 2 or 3 |
| 1,216 | the Mac's own X-Wing public key, which the reply is sealed to |
| 2 | the language, in ASCII: one of `bg cs da de el en es et fi fr hr hu it lt lv mt nl pl pt ro ru sk sl sv uk` |
| 1 | the count of tracks, 1 or 2 |
| per track: 1 | its source: 0 the microphone, 1 the system's audio; each at most once |
| per track: 4 | its length, big-endian |
| per track: n | its `.m4a`, of the one kind the app writes: AAC-LC, 16 kHz, one channel, at most 720 seconds |
| per track, version 3 alone: 4 | its state's length, big-endian, 0 for none |
| per track, version 3 alone: m | its state: the diariser's state the track's previous part left, as the reply gave it |
| per track, version 3 alone: 1 | 1 if the Mac wants this track's state at the part's end sent back, 0 if not; any other value is `transcribe.bad_part` |

Each track is whole before the next begins. A Mac asks for a track's state back only when the track has a part still to
send after this one.

**The diariser's state**, version 1, is a fixed run of bytes, 551,178 with an empty buffer and 2,080 more for each frame
in it, 634,378 at most; `server/diariser_state.py` gives its layout and reads it with `struct` and `math` alone. It is
Nemotron's streaming state at the end of a track's part: the numbers it keeps about the voices it has heard on the
track, and nothing else. A Mac keeps it and never reads inside it. Each track's state goes to that track's diarisation
alone. A state the reader refuses, or one the diariser fails on, never refuses its part: the track is diarised from a
fresh state, and the reply says why. Nothing of a state outlives the part's transcription on the machine.

The checks run in this order: the ticket's; the job (`transcribe.no_job`); busy (`transcribe.busy`); the length
(`transcribe.no_length`, `transcribe.too_large`, answered before any of the body is read); and, for a later answer,
whether one more can wait (`later.full`) and whether one waits under this ticket's id (`ticket.used`). From the moment they pass,
before a byte of the body is read, the part is in hand and `/ready` says busy. A refusal after the job is found
destroys the job's key; the body is opened once, and the key is destroyed when it is.

Answer 200, `Content-Type: application/octet-stream`: `enc || ciphertext` sealed to the Mac's key with the info string
`spokenrecord-enclave reply v2`, whose plaintext is JSON. A part of version 2 is answered `"v": 1`:

```json
{"v": 1,
 "tracks": [{"source": "microphone", "seconds": 600.0,
             "segments": [{"start": 0.32, "end": 2.88, "text": "...", "rawLabel": "speaker_0"}]}],
 "changed_since_loaded": []}
```

A part of version 3 is answered `"v": 2`, each track with three more fields:

| Field | What |
|---|---|
| `voices` | `carried` if the track was diarised from the state the part carried for it; `fresh` if from a fresh state |
| `stateRefused` | null, or, when the part carried a state for the track that was not used, its code: `state.bad_length`, `state.bad_version`, `state.bad_number` or `state.failed` ([codes.md](codes.md)); `voices` is then `fresh` |
| `state` | the state at the track's end, base64url; null when the Mac did not ask for it, or when the diariser's state was not in the one form version 1 was measured in, which is a track heard for under about 21 seconds |

`changed_since_loaded` names the files changed outside the memory-backed folder since the models were loaded, at most
50, names only: it is empty unless something was written while parts were transcribed. In the clear:

| Header | What |
|---|---|
| `X-Track-Seconds` | each track's seconds as transcribed, `microphone=600.000;system=598.240` |
| `X-Server-Seconds` | from the body read to the reply ready |
| `X-Server-Parts` | that time's parts by name, `open=…;decode=…;parakeet=…;nemotron=…;join=…;walk=…;seal=…` |

## A later answer

With `X-Answer: later` the server reads the whole body, opens it and decodes every track. Up to there each refusal is
answered as it is without the header. Then it answers 202 `{"code": "transcribe.in_hand"}`, closes the connection, and
transcribes. A connection that breaks before the 202 is read changes nothing for a part whose body is in.

A part that asks for a track's state back is refused 400 `transcribe.later_with_state`, before a track is decoded, so an
answer that waits holds no state.

The reply's JSON is the same as without the header. Spaces follow it, up to 262,144 bytes, and it is then sealed to the
same key under the same info string. So every answer that waits is 263,280 bytes, and what it opens to is still JSON. A
reply over that size fails its ticket, `later.too_large`. An answer waits in memory alone until the queue says that it is
stored, or the machine ends. At most 32 wait: one more is refused 503 `later.full` before its body is read.

## GET /ready

On 8081 alone, 200 always, these six fields and nothing else:

| Field | What |
|---|---|
| `loaded` | whether the models are loaded |
| `busy` | whether a part is in hand |
| `finished` | `[{"ticket": "<tid>", "seconds": <the part's tracks' seconds as transcribed>}]`, each ticket finished in the last 15 minutes |
| `later` | `["<tid>"]`, the tickets answered 202 whose part is still worked on |
| `held` | `["<tid>"]`, the tickets whose sealed answer waits |
| `failed` | `[{"ticket": "<tid>", "code": "<code>"}]`, the tickets answered 202 that failed in the last 15 minutes, each with its code ([codes.md](codes.md)) |

From its 202 a ticket is in exactly one of `later`, `held` and `failed`, until its answer is stored or its 15 minutes as
failed are over. It joins `finished` at the moment it joins `held`.

## GET /sealed and POST /sealed/stored

On 8081 alone, each with `X-Spoken-Record-Ticket-Id: <tid>`, the id exactly as the ticket has it. `/sealed` answers 200,
`application/octet-stream`, with that ticket's sealed answer, and goes on holding it. `/sealed/stored`, sent once the
queue has stored the answer, removes it and answers 200 `{}`. For an id whose answer does not wait here, each answers 404
`later.not_held`.

## The fixtures

| File | Holds |
|---|---|
| `ticket.json` | a ticket, its payload, its key's id and public key |
| `request-one-track.json`, `request-two-tracks.json` | a sealed part of version 2, its plaintext, the tracks, and the job's and the Mac's keys' labels |
| `request-states.json` | a sealed part of version 3, two tracks with a state for the microphone's and none for the system audio's, each asked back, and the same |
| `reply.json` | a sealed reply of `"v": 1`, its plaintext, and the Mac's key's label |
| `reply-states.json` | a sealed reply of `"v": 2`, one track carried with a state and one fresh with its state refused, and the same |
| `token-claims.json` | a token's claims, invented values, with the three nonces in their order |

`tests/test_fixtures.py` opens each with this repository's code; `tests/make_fixtures.py` made them. The tracks and the
states in them are invented bytes, not audio and not a state the reader takes.
