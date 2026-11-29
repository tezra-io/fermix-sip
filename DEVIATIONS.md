# Deviations and clarifications

`protocol/PROTOCOL.md` is the daemon's contract and this repository does not
edit it. The helper deviates from it nowhere, and since the contract's third
revision it states every reading this file used to propose. What is left are
choices the contract leaves open, recorded so the engine can adopt or change
them.

## 1. Requests inside the call besides a session refresh

A session refresh is answered with the audio the call already has, as the
contract says; an UPDATE that carries no SDP is answered with none. The INVITE
advertises no session timer (`Supported: timer` is not sent), so the helper
never refreshes a session itself. `OPTIONS` is answered `200 OK`, any other
method `405`, a request for another dialog `481`. A 2xx from a second branch of
a forked call (another To tag) is acknowledged and ended with `BYE` at once,
with no event.

## 2. Redaction, beyond "in whatever spelling"

One redactor (`protocol.Redactor`) removes the values from every `detail`,
`log` and `error` text, in the session; the SIP layer has none of its own.

- **What it reads.** The password, the username, each number with and without
  its `+`, and each number's last ten digits. Each byte of a value, chosen
  independently, may be as it is, `%XX` in either case, a quoted-pair (a
  backslash before it), or, for a space, `+`. Control characters count as
  spaces. A malformed escape (`%`, `%4`, `%ZZ`) is only text. The redaction
  comes before the 512-byte cut, so a value straddling it goes whole.
- **Whatever its length.** A credential of one or two bytes is replaced
  wherever it is spelled, inside other words included, so it garbles the
  details it touches: the rule is absolute, a word boundary is exactly where an
  escape blurs (`%20` before a value is a boundary its `0` is not), and a
  carrier's credentials are long.
- **The marker.** `<redacted>`, unless a credential could be spelled with it
  and the text beside it (it holds `<` or `>`, or lies within `redacted`); then
  the first symbol from U+25A0 on that no credential holds. Neither has a `%`,
  `\` or `+`, so no marker takes part in an escape.
- **Very long texts.** A text over 64 KiB (no SIP message is) is cut there
  before it is read, and a value begun and not finished at the cut is replaced
  as far as it goes. A value of one character repeated, against 64 KiB of that
  character, costs under a second; any ordinary value is linear in the text.

## 3. Smaller choices

- **Names.** A DNS-name `host` is letters, digits and hyphens in labels of 1
  to 63 bytes, at most 253 bytes, a trailing dot allowed, not all digits. It is
  resolved to IPv4 addresses only (A records), through the system's resolver;
  a name with only IPv6 addresses does not resolve.
- **Numbers.** An E.164 number is `+` and 2 to 15 digits, the first not 0.
- **The Call-ID.** 32 lowercase hex digits from the system's random source.
- **The Contact.** The username's bytes are written as they are when they are
  letters, digits or `-_.!~*'()&=+$,`, and as `%HH` otherwise (`;`, `?` and
  `/` included, which SIP allows unescaped but some parsers split on). In the
  digest header the username and the carrier's realm, nonce and opaque are SIP
  quoted-strings, `"`, `\` and control characters written as quoted-pairs.
- **The address lookup.** The binding request is sent again at 0.5 s and
  1.5 s, and only an XOR-MAPPED-ADDRESS IPv4 answer from the server's address
  counts. It goes from a socket of its own on the interface that reaches the
  carrier; the SDP's origin line names the address too.
- **Heard packets.** A PCMU packet of a whole number of 20 ms frames (320
  bytes, 480 bytes...) is heard frame by frame; any other size is dropped and
  said once in a `log`.
- **Keys on the wire.** A key is a 100 ms event (five packets, the first
  marked), its end packet sent three times, then at least 40 ms of audio: one
  every 200 ms. Its packets take the place of audio packets, so the stream
  stays continuous, and queued frames wait. `key_sent` follows the third end
  packet.
