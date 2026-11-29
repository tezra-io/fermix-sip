# Deviations and clarifications

`protocol/PROTOCOL.md` is the daemon's contract and this repository does not
edit it. The helper deviates from it nowhere. This file records the choices it
makes where the contract, as revised, is still silent, or where two of its
rules meet; each gives what the helper does and wording the engine could adopt
so the contract says it. Everything this file listed before the revision that
the contract now states (the order of `error` and its hang-up, when audio
stops, the hang-up of a call not yet answered, `no_media`, stale and
uncomputable challenges, the decoding rules, the value forms, `detail` and its
redaction, the bounds, signals, the stdout failure, exit status 2) is gone from
here; the helper does what the contract says.

## 1. `audio` and `key` on a call never answered that is ending

The contract says `audio` "before `answered` ... is a `bad_request`; once the
call is ending it is dropped", and the same of `key` with `key_failed`
`call_ended`. A call hung up before it was answered is both. The helper takes
`answered` as deciding: on a call never answered, `audio` and `key` are
`bad_request` even once it is ending, since the daemon only sends audio in
answer to `audio` events and none came; once an answered call is ending they
are dropped and answered with `key_failed`.

*Proposed wording:* "Before `answered` (whether or not the call is ending) it
is a `bad_request`; once an answered call is ending it is dropped."

## 2. The order of an answer's problems

An answer can fail more than one way. The helper names the first it finds: a
usable audio stream (an SDP, one audio stream, a port), then its encryption
(the RTP/SAVP profile, then its key line: the suite, the offer's tag, a 30-byte
key, no MKI and no SRTP session parameter), then PCMU and an IPv4 address. A plain
RTP/AVP answer with no PCMU is `srtp_not_agreed`; an RTP/SAVP answer with a
good key and no PCMU is `media_not_agreed`. An RTP profile other than RTP/SAVP
(RTP/AVP, a DTLS profile) is the encryption's; a profile that is not RTP is
`media_not_agreed`.

*Proposed wording:* "When an answer fails more than one way, the reason is the
first of: no usable audio stream (`media_not_agreed`), its encryption
(`srtp_not_agreed`), no PCMU or no IPv4 address (`media_not_agreed`)."

## 3. The address lookup

`stun` is one Binding request, sent at once and again at 0.5 s and 1.5 s (RFC
5389's retransmission of one transaction), inside its 3 s. Only an
XOR-MAPPED-ADDRESS IPv4 answer from the server's address counts. It is sent
from a socket of its own on the interface that reaches the carrier, and only
the address is used: the SDP's connection and origin lines name it, its port
is the audio socket's own (the carrier learns the real one from the audio).

*Proposed wording:* "`stun` is one Binding request, retransmitted within its
3 s; only the address it names is used, in the SDP's `c=` and `o=` lines."

## 4. Session refreshes and other requests inside the call

A re-INVITE or UPDATE inside the answered call is answered `200 OK` with the
helper's own SDP, unchanged (an UPDATE that carries no SDP gets none), and
logged once as `info`. A change the carrier's offer makes to the media
(address, key, codecs) is not applied. The INVITE advertises no session timer
(`Supported: timer` is not sent), so the helper never refreshes. `OPTIONS` is
answered `200 OK`, any other method `405`, a request for another dialog `481`.
A 2xx from a second branch of a forked call (another To tag) is acknowledged
and ended with `BYE` at once, with no event.

*Proposed wording:* "A session refresh (re-INVITE or UPDATE) is answered with
the helper's own SDP and logged once; the media does not change."

## 5. Smaller choices the contract leaves open

- **Names.** A DNS-name `host` is letters, digits and hyphens in labels of 1
  to 63 bytes, at most 253 bytes, a trailing dot allowed, not all digits. It is
  resolved to IPv4 addresses only (A records), through the system's resolver;
  a name with only IPv6 addresses does not resolve.
- **Numbers.** An E.164 number is `+` and 2 to 15 digits, the first not 0.
- **The Contact.** The username's bytes are written as they are when they are
  letters, digits or `-_.!~*'()&=+$,`, and as `%HH` otherwise (`;`, `?` and
  `/` included, which SIP allows unescaped but some parsers split on). In the
  digest header the username and the carrier's realm, nonce and opaque are SIP
  quoted-strings, `"`, `\` and control characters written as quoted-pairs.
- **Redaction.** The username (as it is and as the Contact escapes it), the
  password and both numbers are replaced whatever their length, so a username
  of one or two letters also replaces those letters in other words of a
  detail.
- **Heard packets.** A PCMU packet of a whole number of 20 ms frames (320
  bytes, 480 bytes...) is heard frame by frame; any other size is dropped and
  said once in a `log`.
- **Keys on the wire.** A key is a 100 ms event (five packets, the first
  marked), its end packet sent three times, then at least 40 ms of audio:
  one every 200 ms. Its packets take the place of audio packets, so the
  stream stays continuous, and queued frames wait. `key_sent` follows the
  third end packet.
