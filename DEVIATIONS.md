# Deviations and clarifications

`protocol/PROTOCOL.md` is the daemon's contract and this repository does not
edit it. This file records where implementing it needed more than the
contract says, where the contract is silent or reads two ways, and what the
helper does there. Each entry gives the reading taken (the most conservative
one), and wording the engine could adopt so the contract says it. Source
references are to this repository and to the pinned modules (`diago-v0.42.2`,
`sipgo-v1.7.4`).

## A. Where a time or an order the contract states needs a reading

### A1. The order of `error` and the hang-up it causes

- **Contract:** `error` is fatal: "the helper ends its call if it has one (as
  end of stdin does) and exits `1`", and the helper "exits `1` within **2 s**
  of sending an `error` event". A hang-up waits up to **5 s** for its answer.
- **The tension:** a hang-up "as end of stdin does" may take 5 s, which does
  not fit inside the 2 s; and the contract does not say whether `error`
  comes before the hang-up or after it, or whether `ended` follows.
- **What the helper does:** it sends `error` first, then hangs up with a 1.5 s
  bound on the carrier's answer, and exits 1 at the latest 1.8 s after the
  error, whatever the call has done (`session.ErrorBudget`, `ErrorExit`).
  Nothing follows `error`: no `ended` or `failed`, no `audio`, no `log`.
- **Proposed wording:** "Fatal: the helper sends `error`, then ends its call
  if it has one (`BYE` or `CANCEL`, waiting for the carrier's answer for at
  most 1.5 s), and exits `1` within **2 s** of the `error`. Nothing follows
  `error`."

### A2. Audio stops when the helper starts ending the call

- **Contract:** "From `answered` until the call ends it sends exactly one
  `audio` event every 20 ms".
- **What the helper does:** the call's clock stops the moment the helper
  starts ending the call (its `BYE` for `hangup`, `max_call_ms` or end of
  stdin; the carrier's `BYE`; the connection lost), not at `ended`, which may
  come up to 5 s later. RTP to the carrier stops at the same moment. No
  `audio` event follows the start of the hang-up.
- **Proposed wording:** "...until the call ends (the moment either side hangs
  up, or the connection is lost) it sends exactly one `audio` event every
  20 ms".

### A3. `acknowledged` for a call that was not answered

- **Contract:** "`acknowledged` is `true` when the carrier confirmed the end:
  ... for `local` and `limit`, when the helper's hang-up (`BYE`, or `CANCEL`
  for a call not yet answered) got its answer within **5 s**".
- **What the helper does:**
  - A `CANCEL` is sent only after a provisional answer (RFC 3261 9.1 forbids
    it before one). A hang-up before any provisional answer waits for one
    within the 5 s, sends the `CANCEL` when it comes, and otherwise gives up:
    `ended` `local`, `acknowledged` `false`, at 5 s.
  - `acknowledged` is `true` once the `CANCEL` got a final response, or once
    the INVITE got any final non-2xx answer (`487`, or a refusal that crossed
    the `CANCEL`); either way the call never came up. A non-2xx final answer
    that arrives during the hang-up ends the call as `ended` `local`, not as
    `failed`.
  - A 2xx that crosses the `CANCEL` is acknowledged and ended with `BYE`;
    `acknowledged` is then the `BYE`'s answer, `answered` is never sent, and
    `duration_ms` is 0.
- **Proposed wording:** "for `local` and `limit`, when the helper's hang-up
  got its answer within **5 s**: for a call not yet answered, its `CANCEL`'s
  final response or the request's own final answer (a `CANCEL` waits for a
  provisional answer, and none within the 5 s is `false`); for an answer that
  crossed the `CANCEL`, the `BYE`'s. Such an answer is never reported as
  `answered`."

### A4. `no_media` counts any packet, from `answered` or the last one

- **Contract:** "The call is answered and no audio packet has arrived from
  the carrier for **5 s**. Sent once per call at most."
- **What the helper does:** any RTP packet that passes SRTP authentication
  counts as media, PCMU, telephone-event and comfort noise alike, so a
  carrier sending comfort noise through a silence is not reported. The 5 s
  run from `answered`, then from the last packet, so audio that stops
  mid-call is reported too, once.
- **Proposed wording:** "...and no RTP packet (of any payload type) has
  arrived from the carrier for **5 s**, since `answered` or since the last
  one."

## B. Where the contract is silent

### B1. Strict decoding

The contract names "a line that is not a JSON object, an unknown `op` or
`event`, an unknown field, or a field of the wrong type". The helper also
refuses, with `bad_request`: a missing field; a duplicate key; a key that
differs only in case; invalid UTF-8; a JSON number that is not a plain
integer where an integer is expected (`5061.0`, `5e3`); `null` for an
optional field (`stun`, `roots_pem`: absent, never `null`); and input that
ends inside a line (no `\n` before end of stdin). A line is at most 65,536
bytes not counting its `\n`. After the first refused line the helper reads no
more.

*Proposed wording:* add "a missing or duplicate field, a non-integer number
where an integer is expected, `null` for an absent optional field, invalid
UTF-8, and a last line with no `\n`" to the list, and "a line is at most
64 KiB, not counting its `\n`".

### B2. Values the helper refuses

Beyond the stated ranges (`max_call_ms` 1 to 7,200,000, `id` 1 to 64 bytes,
`key` one of 16), `bad_request` when: a `host` is not an IPv4 literal or a
DNS name (an IPv6 literal included: B11); a `port` is not 1 to 65535;
`roots_pem` holds no `CERTIFICATE` block, a block that does not parse, or
anything else but whitespace; `destination` or `caller_number` is not
`+` and 2 to 15 digits, the first not 0; `username` is not 1 to 128
characters of `A-Za-z0-9` and `-_.!~*'()&=+$,` (what a SIP URI's user part
carries unescaped); `password` is not 1 to 1,024 bytes; `pcmu` is not
canonical base64 of exactly 160 bytes. Error messages name the field and
never quote its value; an unknown op's name is not echoed.

*Proposed wording:* "Values outside these forms are `bad_request`: ..." with
the list above.

### B3. Ops in states the contract does not name

- `clear` after `dial` and before `answered` is accepted and does nothing
  (`audio` and `key` there are `bad_request`, as stated).
- After a `hangup` (or end of stdin, or `max_call_ms`) and before `ended`:
  `audio`, `clear` and `hangup` are ignored; `key` gets `key_failed`
  `call_ended`; whether `audio` and `key` are out of order is still decided by
  `answered` (on a call never answered they are `bad_request`).
- End of stdin before `dial` is `failed` `unreachable`, `sent` `false`,
  detail `stdin ended before dial`, exit 0 (a `hangup` op before `dial` is
  `bad_request`, as "anything else before it" says).

*Proposed wording:* "`clear` before `answered` does nothing. After a hang-up,
`audio`, `clear` and `hangup` are ignored and `key` is `key_failed`
`call_ended`. End of stdin before `dial` is `failed` `unreachable` with `sent`
`false`."

### B4. Every answer the helper cannot carry is `srtp_not_agreed`

- **Contract:** "a carrier that does not agree to that [encrypted audio]
  makes the call `failed` with reason `srtp_not_agreed`". `failed` says "The
  request made no call", and `status` is "an integer `300`–`699`, or `null`".
- **What the helper does:** a 2xx whose SDP it cannot carry is acknowledged,
  ended with `BYE` within 5 s, and reported `failed` `srtp_not_agreed`, `sent`
  `true`, `status` `null` (the 2xx's own status is outside 300 to 699), the
  detail naming what was missing. That covers: no SDP; a profile other than
  `RTP/SAVP`; no `AES_CM_128_HMAC_SHA1_80` key; a key with an MKI or an SRTP
  session parameter (a lifetime is accepted and dropped); a crypto tag the
  offer did not make; no PCMU; port 0; more than one media stream; no IPv4
  media address. The call did come up for that moment; `answered` is never
  sent.
- **Proposed wording:** "`srtp_not_agreed` (the carrier answered, but not
  with encrypted PCMU audio the helper can carry: the helper acknowledges and
  ends that answer within 5 s; `status` is `null`)". A reason of its own,
  `media_not_agreed`, would name the PCMU and address cases better.

### B5. `unauthorized` is any second challenge

Any 401 or 407 to the answered INVITE is `unauthorized`, including one marked
`stale=true`: the helper answers a challenge once, as the contract says. A
challenge it cannot answer (an algorithm or `qop` the digest library does not
know, no challenge header) is `rejected` with that status, and the detail
says why.

*Proposed wording:* "`unauthorized` (... it challenged the answered challenge
again, stale or not)".

### B6. Failure details

`detail` is the reason phrase, then `; Reason: <value>` for each `Reason`
header and `; Warning: <value>` for each `Warning` header, made one line of
valid UTF-8 and cut at 512 bytes at a character boundary. Besides the
password and any `Authorization` value, the helper removes from every text it
sends (detail, log, error) the username, and the destination and caller
numbers in E.164, digits-only and last-ten-digit forms, as `<redacted>`.

*Proposed wording:* "...its reason phrase, then `; Reason: ` and
`; Warning: ` with each such header's value ... Never a credential or a
number."

### B7. Bounds the contract does not state

- Resolving the carrier's name, connecting and the TLS handshake together
  have 10 s; past that, `failed` `unreachable`, `the carrier's address did not
  answer`.
- Timer B is per INVITE: the answered INVITE gets its own 32 s.
- The 3 s of `stun` include resolving its name. Inside them the Binding
  request is one transaction, sent at 0, 0.5 s and 1.5 s (RFC 5389's
  retransmission); only an XOR-MAPPED-ADDRESS IPv4 answer counts. It is sent
  from a socket of its own on the interface that reaches the carrier, and
  only the address is used: the SDP's connection and origin lines name it,
  the port is the audio socket's own.

*Proposed wording:* "Reaching the carrier (its name, the connection and the
TLS handshake) has 10 s, past which the call is `failed` as `unreachable`.
`stun` is one Binding request, retransmitted within its 3 s, and only its
address is used."

### B8. Signals, stdout, and exit status 2

- SIGTERM, SIGINT and SIGHUP end the call as end of stdin does.
- A write to stdout that fails (the daemon gone) ends the call as end of
  stdin does, and the helper exits 1 with no `error`, having nowhere to send
  one. A daemon that reads no events while 1,500 (30 s of audio) are queued
  is treated the same way.
- Exit status 2 is a usage error, and also what the Go runtime uses for a
  fatal error it cannot recover from (out of memory; a panic in a goroutine
  the helper did not start, of which this design starts none). Both are
  crashes to the daemon, as the contract says.

*Proposed wording:* "A signal to terminate is end of stdin. If stdout fails,
the helper ends its call and exits `1` with no `error`."

### B9. Session refreshes and other requests inside the call

A re-INVITE or UPDATE inside the answered call is answered `200 OK` with the
helper's own SDP, unchanged (an UPDATE with no SDP gets none), and logged
once as `info`. A change the carrier's offer makes to the media (address,
key, codecs) is not applied. The INVITE advertises no session timer
(`Supported: timer` is not sent), so the helper never needs to refresh.
`OPTIONS` is answered `200 OK`, other methods `405`, and a request for
another dialog `481`.

*Proposed wording:* "A session refresh (re-INVITE or UPDATE) is answered with
the helper's own SDP and logged once; the media does not change."

### B10. The heard audio

- Frames that arrive ahead of the clock wait for their tick, at most 10
  (200 ms); an older one makes way for a newer, said once in a `log`.
- A PCMU packet of 320 or 480 bytes is heard as two or three frames; any
  other size is dropped and said once in a `log`.
- What reached the audio socket before the 2xx (early media) is discarded
  when the 2xx arrives.

*Proposed wording, in **Audio**:* "Frames from the carrier wait at most
200 ms for their tick; ... Early media is discarded."

### B11. IPv4 only

The helper resolves names to IPv4 addresses only, binds IPv4 sockets, and
refuses an IPv6 literal `host`. The STUN answer must be IPv4.

*Proposed wording:* "The helper speaks IPv4 only: `host` is an IPv4 address
or a name with an A record."

### B12. Keys on the wire

A key is a 100 ms tone (five event packets, the first with the marker bit),
its end packet sent three times, then at least 40 ms of audio before the next
key: one key every 200 ms. Volume is −10 dBm0. While a key is sent its event
packets take the place of audio packets, so the RTP stream stays continuous,
and queued frames wait for the key to finish. `key_sent` follows the third end
packet.

*Proposed wording:* "Each key is a 100 ms event ... `key_sent` when its end
has been sent three times."

### B13. No RTCP

The helper sends RTP and no RTCP, and reads none; the RTCP socket is bound,
as the SDP implies, and left alone. Continuous RTP is what keeps the
carrier's media timeout away.

*Proposed wording:* "The helper sends no RTCP."

### B14. Diagnostics the helper sends as `log`

- `info` once on a session refresh.
- `warn` once each: the play queue full, heard frames dropped, odd-sized
  PCMU packets, the clock skipping after a stall of more than 1 s, RTP that
  cannot be sent, an answer whose direction is not `sendrecv`.

The daemon logs these and never matches on them.
