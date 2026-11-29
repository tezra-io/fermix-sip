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

## 5. What "replaced wherever the carrier quotes them" covers

The contract says the username and both numbers are replaced wherever the
carrier quotes them, and that the password never appears. One redactor
(`protocol.Redactor`) does it, and every `detail`, `log` and `error` text
passes through it in the session; the SIP layer has none of its own.

- **By meaning, not by spelling.** The values are the password, the username,
  each number with and without its `+`, and each number's last ten digits.
  A value is found wherever a text spells it with each of its bytes, chosen
  independently, as it is, as `%XX` in either case (so lowercase or uppercase
  hex, a byte escaped that needs none or left bare that SIP would escape), as
  a SIP quoted-pair (a backslash before it), or, for a space, as `+`. Control
  characters count as spaces, as the helper's texts carry them. A malformed
  escape (`%`, `%4`, `%ZZ`) is only text. The redaction is done before the
  512-byte cut, so a value straddling it goes whole.
- **Whatever its length.** A credential of one or two bytes is replaced
  wherever it is spelled too, inside other words included, so such a
  credential garbles the details it touches. This is deliberate: the rule is
  absolute, a word boundary is exactly where an escape blurs (`%20` before a
  value is a boundary its `0` is not), and a carrier's credentials are long.
- **The marker.** A span is replaced with `<redacted>`, unless a credential
  could be spelled with the marker and the text beside it (it holds `<` or
  `>`, or lies within `redacted`); the marker is then the first symbol from
  U+25A0 on that no credential holds. Neither marker has a `%`, `\` or `+`,
  so none takes part in an escape.
- **Very long texts.** A text over 64 KiB (no SIP message is) is cut there
  before it is read, and a value begun and not finished at the cut is
  replaced as far as it goes. Reading is linear in the text for any ordinary
  value; a value of one character repeated, against a text of that character,
  costs under a second at the 64 KiB bound.

*Proposed wording:* "...replaced wherever the carrier quotes them, in any
spelling (as is, percent-encoded in either case, as SIP quoted-pairs, a space
as `+`), whatever their length".

## 6. Smaller choices the contract leaves open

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
- **Heard packets.** A PCMU packet of a whole number of 20 ms frames (320
  bytes, 480 bytes...) is heard frame by frame; any other size is dropped and
  said once in a `log`.
- **Keys on the wire.** A key is a 100 ms event (five packets, the first
  marked), its end packet sent three times, then at least 40 ms of audio:
  one every 200 ms. Its packets take the place of audio packets, so the
  stream stays continuous, and queued frames wait. `key_sent` follows the
  third end packet.
