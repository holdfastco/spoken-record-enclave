# The server's codes

Every refusal on port 8443 is answered `{"code": "<code>"}` and nothing else. Every log line is one JSON object, the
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
| 409 | `ticket.used` | the ticket has already attested (on `/attest`) or begun a transcription (on `/transcribe`) |
| 503 | `server.no_identity` | the launcher gave no token at start; every request on 8443 |
| 503 | `server.not_loaded` | `/attest` before the models are loaded; nothing is made |
| 400 | `attest.bad_nonce` | the body is not `{"nonce": 43 characters of base64url}` |
| 503 | `attest.no_token` | the launcher gave no token; the job's key is destroyed and the ticket is not marked, so it may ask again until it expires |
| 403 | `transcribe.no_job` | no job's key waits for this ticket, or `X-Job` is not its job's |
| 503 | `transcribe.busy` | a part is in hand; the first goes on untouched |
| 411 | `transcribe.no_length` | no `Content-Length` |
| 413 | `transcribe.too_large` | a body over 8 MiB, answered before any of it is read |
| 400 | `transcribe.not_opened` | the body does not open with the job's key |
| 400 | `transcribe.bad_part` | the opened part is not the layout of version 2, carries a Mac's key that is not an X-Wing public key, repeats a source, or names a language the model does not take |
| 400 | `transcribe.not_audio` | a track does not decode |
| 400 | `transcribe.too_long` | a track is over 720 seconds |
| 500 | `transcribe.failed` | the transcription itself failed; its class is logged |
| 404 | `request.not_found` | any other method or path, and a request line or header that cannot be read, on either port |

Every refusal on `/transcribe` after the job's key is found destroys that key. No refusal of `/attest` marks its
ticket: a ticket is marked as having attested only when the launcher's token is had and the job's key is kept.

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
| `transcribed` | `tracks`, `track_seconds`, `seconds`, `changed_since_loaded` | a part is answered |
| `request_failed` | `error`, an exception's class | a request or a connection failed outside the refusals |
| `memory` | each figure's peak and last reading | each minute |
