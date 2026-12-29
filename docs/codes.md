# The server's codes

Every refusal is answered `{"code": "<code>"}` and nothing else. Every log line is one JSON object, the
time `at` and the event's name `event` with numbers alone: never a word, a name, an address, a ticket or a byte of
audio; an exception is named by its class alone. The log leaves the machine only on Confidential Space's debug image.
`tests/test_codes.py` holds this page to the code.

## Refusals

| Status | Code | When |
|---|---|---|
| 401 | `ticket.missing` | no `X-Spoken-Record-Ticket` header |
| 401 | `ticket.malformed` | not two base64url parts of a JSON payload of the seven fields |
| 401 | `ticket.unknown_key` | no key with the ticket's `kid` under this machine's project |
| 401 | `ticket.bad_signature` | the signature does not verify |
| 403 | `ticket.other_machine` | the ticket names another instance |
| 403 | `ticket.expired` | `exp` is more than 5 seconds past |
| 403 | `ticket.too_far_ahead` | `exp` is more than 15 minutes ahead |
| 409 | `ticket.used` | the ticket has already attested (on `/attest`) or begun a transcription (on `/transcribe`), or it asks for a later answer and one under its id still waits |
| 503 | `server.no_identity` | the launcher gave no token at start; every request on 8443 |
| 503 | `server.not_loaded` | `/attest` before the models are loaded; nothing is made |
| 400 | `attest.bad_nonce` | the body is not `{"nonce": 43 characters of base64url}` |
| 503 | `attest.no_token` | the launcher gave no token; the job's key is destroyed and the ticket is not marked, so it may ask again until it expires |
| 403 | `transcribe.no_job` | no job's key waits for this ticket, or `X-Job` is not its job's |
| 503 | `transcribe.busy` | a part is in hand; the first goes on untouched |
| 411 | `transcribe.no_length` | no `Content-Length` |
| 413 | `transcribe.too_large` | a body over 8 MiB, answered before any of it is read |
| 503 | `later.full` | a later answer is asked for while 32 wait, answered before any of the body is read |
| 400 | `transcribe.not_opened` | the body does not open with the job's key |
| 400 | `transcribe.bad_part` | the opened part is not the layout of version 2 or 3, carries a Mac's key that is not an X-Wing public key or whose X25519 half is of low order, 32 zero bytes among them, repeats a source, names a language the model does not take, has a state's length that runs past its end, or asks for a state back with a byte other than 0 or 1 |
| 400 | `transcribe.later_with_state` | a later answer is asked for, and a track's state is asked back; nothing is decoded |
| 400 | `transcribe.not_audio` | a track does not decode |
| 400 | `transcribe.too_long` | a track is over 720 seconds |
| 500 | `transcribe.failed` | the transcription itself failed; its class is logged |
| 404 | `later.not_held` | on port 8081, `/sealed` or `/sealed/stored` with the id of a ticket whose answer does not wait here, or with no id |
| 404 | `request.not_found` | any other method or path, and a request line or header that cannot be read, on either port |

Every refusal on `/transcribe` after the job's key is found destroys that key. No refusal of `/attest` marks its
ticket: a ticket is marked as having attested only when the launcher's token is had and the job's key is kept.

## A part answered later

A part whose request says `X-Answer: later` has one answer on its connection, which is no refusal. What then ends the
part is told on port 8081 alone: a ticket that failed is in `/ready`'s `failed` for 15 minutes, never in its `finished`.

| Where | Code | When |
|---|---|---|
| 202 on `/transcribe` | `transcribe.in_hand` | every track is decoded, and the machine has the part; the connection is then closed |
| `failed` in `/ready` | `transcribe.failed` | the transcription itself failed; its class is logged, unless what ended it ended the thread too |
| `failed` in `/ready` | `later.too_large` | the reply is over 262,144 bytes before it is sealed, the one size of every answer that waits |

## A state not used

A part of version 3 carries, for each track, the diariser's state the track's previous part left (`server/diariser_state.py`).
A state that is not used never refuses its part: the track is diarised from a fresh state, the reply's `voices` for it is
`fresh`, its `stateRefused` is one of these codes, and the server logs `state_refused` with the code.

| Code | When |
|---|---|
| `state.bad_length` | fewer than 10 bytes, more than 634,378, or not exactly 551,178 bytes and 2,080 for each frame its buffer states |
| `state.bad_version` | its first byte is not the state's version, 1 |
| `state.bad_number` | its buffer states more than 40 frames, its count of silent frames is over 2,147,483,647, a number is not finite, or a prediction is outside 0 to 1 |
| `state.failed` | the reader took it and the diariser failed on it; the track was diarised again from a fresh state |

## Log lines

| Event | Numbers | When |
|---|---|---|
| `process_started` | `version` | the process starts |
| `identity_read` | | the launcher's token named the project and the instance |
| `no_identity` | | the launcher gave no token at start |
| `launcher_token_failed` | `status` (0 when the socket did not answer), and `error`, an exception's class, when the socket failed | the launcher gave no token |
| `tls_ready` | | the TLS key and its certificate are made and loaded |
| `model_loaded` | `seconds_since_start` | each model is loaded |
| `ready` | `seconds_since_start`, `changed_while_loading` | the models are loaded and the machine reports loaded |
| `attested` | `attests` | a job's key is made and the token answered |
| `attest_refused` | `code` | `/attest` refused, by its code |
| `transcribe_refused` | `code` | `/transcribe` refused, by its code |
| `transcribed` | `tracks`, `track_seconds`, `seconds`, `changed_since_loaded`, `layout`, and of its tracks `states_carried`, `states_refused` and `states_out`, how many were diarised from the state they carried, had their state refused, and had a state put in the reply | a part is answered, or its later answer waits |
| `later_taken` | `held`, the answers that wait | a part to be answered later is decoded, and the 202 is about to be sent |
| `later_failed` | `code`, a code of "A part answered later" | a part to be answered later failed after its 202 |
| `later_stored` | `held`, the answers that still wait | the queue has stored a waiting answer, and it is removed |
| `state_refused` | `code`, a code of "A state not used", and `error`, an exception's class, for `state.failed` | a track's state was not used, and the track was diarised from a fresh state |
| `state_not_written` | | a track's state was asked back and the diariser handed none out, since its state was not in the one form version 1 was measured in |
| `request_failed` | `error`, an exception's class | a request or a connection failed outside the refusals |
| `memory` | each figure's peak and last reading | each minute |
