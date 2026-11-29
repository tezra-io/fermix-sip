# fermix-sip

The [Fermix](https://github.com/tezra-io/fermix) daemon's phone: the program
that is the telephone on a phone call Fermix dials itself. The daemon spawns
`fermix-sip` for exactly one outbound call and speaks NDJSON with it over
stdin/stdout. The helper opens one TLS connection to the carrier's signalling
address, sends one INVITE for the destination with the owner's number as
caller, answers the carrier's digest challenge once with the connection's
username and password, carries the call's audio as encrypted G.711 both ways
with one frame each way every 20 ms, sends keypad keys as RFC 4733 events,
and hangs up.

| | |
|---|---|
| Wire | NDJSON on stdio, `protocol_version` 1 |
| Libraries | [diago](https://github.com/emiago/diago) `v0.42.2` (its `media` package: SDES-SRTP offer and answer, sockets) and [sipgo](https://github.com/emiago/sipgo) `v1.7.4` (its `sip` package: message types and parser) |
| Signalling | SIP over TLS 1.2+, one connection, verified for the host the daemon names; no REGISTER, ever |
| Media | PCMU, ptime 20, RTP/SAVP with exactly `AES_CM_128_HMAC_SHA1_80`, RFC 4733 telephone-event on the answer's payload type, symmetric RTP from the moment the call is answered |

## What it is not

- **Not a phone that rings.** It never sends `REGISTER`, so the number never
  receives a call through it, and it opens no listener: every connection it
  makes is outward, to the carrier's signalling address, the
  address-discovery server the daemon names, and the media address the
  carrier names in its answer.
- **Not a decision maker.** The daemon decides that a call is placed, how
  long it may ring and last, which keys are pressed, what the called party
  hears, and when it ends. The helper carries out one call and reports what
  the carrier said, in the carrier's own words.
- **Not a place for secrets.** The username and password arrive in `dial`,
  for that one call, and are never written anywhere: no event, log message,
  failure detail or stderr line carries a credential, an `Authorization`
  value, a number or audio; where the carrier quotes the username, the password
  or a number in any spelling (as it is, percent-encoded in either case,
  as SIP quoted-pairs, a space as `+`), one redactor replaces it. The
  libraries' own logging is sent nowhere.
- **Not narrower than the daemon's settings.** Any username of 1 to 256 bytes
  and password of 1 to 4,096 bytes without CR, LF or NUL is carried: the
  username escaped in the Contact's user part, both as they are in the digest,
  whose header is quoted as SIP quotes.
- **Not unencrypted, ever.** An answer that does not agree to SRTP ends the
  call as `srtp_not_agreed`, and one the helper cannot carry otherwise (no
  PCMU, no IPv4 address, no usable audio stream) as `media_not_agreed`, each
  after the answer is acknowledged and ended; there is no plain-RTP path.

## The protocol is not ours

`protocol/` is the daemon's export of the wire contract, vendored verbatim:
`PROTOCOL.md` plus byte-exact `fixtures/*`. **Do not edit anything under
`protocol/`.** Fermix defines the wire; this repo implements it. The engine
does not export it yet, so `PROTOCOL_SOURCE` holds the literal text
`unreleased`; once the engine exports the protocol, it becomes the full id of
the fermix commit `protocol/` was vendored from, and a release refuses
anything else.

`internal/protocol` holds the codec to those files: every fixture decodes and
re-encodes to the same bytes, trailing newline included; every op and event
the contract's tables name has a fixture; `protocol_version` is parsed back
out of `PROTOCOL.md`; and this build's `hello` is `hello.json` but for
`helper_version`. A pull request that changes `protocol/` or
`PROTOCOL_SOURCE` fails CI unless `protocol/` is byte for byte the export at
the commit `PROTOCOL_SOURCE` names.

The helper deviates from the contract nowhere. The choices it makes where the
contract is silent are recorded in [`DEVIATIONS.md`](DEVIATIONS.md).

## Build and test

```sh
go build ./...
go test ./...
go test -race ./...
gofmt -l .                 # prints nothing
go vet ./...
staticcheck ./...          # honnef.co/go/tools, the version ci.yml pins
```

The suite is hermetic and offline once modules are fetched. The end-to-end
tests build the real binary (with `-race` when the tests run with it), start
it with an empty environment as the daemon does, and dial a stand-in carrier
on 127.0.0.1 whose certificate comes from a CA generated for the test; one
test runs it through `/usr/bin/env -i` and dials `localhost` by name.

| Suite | What it pins |
|---|---|
| `internal/protocol` | the vendored contract byte for byte; every malformed frame (not JSON, not an object, unknown op, unknown, missing or duplicate field, wrong type, over-long and truncated lines, invalid UTF-8); every value range, the credentials rule included; the `failed` rules; `trying`'s `call_id` as 1 to 255 bytes of printable ASCII with no space; errors never quote a value; the redactor: every secret in every spelling (either hex case, over- and under-escaped, `+` for a space, quoted-pairs, across the 512-byte cut), 6,000 random values in random spellings, and a fuzz target (`go test -fuzz=FuzzRedactor ./internal/protocol`) |
| `internal/session` | every op in every state (out of order is `bad_request`); end of stdin before `dial` (exit 0, no event); the error path (hang up within 1.5 s, exit within 2 s); every key's one outcome before the final event; stdout failing or stalling; `max_call_ms`; a panic is `error internal` |
| `internal/audio` | the play queue (100 frames, the oldest makes way, one log); the clock scheduled by absolute time; RFC 4733 key packets; `no_media` once after 5 s; `key_failed` for every key not sent |
| `internal/stun` | one Binding request, retransmitted within the 3 s; strangers and other transactions ignored; malformed answers refused |
| `internal/sipcall` | the SDP answer held to encrypted PCMU, each refusal's reason; every generated Call-ID printable ASCII with no space; the key-line rewrite (lifetime dropped, MKI refused); INVITE, ACK, CANCEL and BYE headers; the route set; the digest answer; an unusual username escaped and quoted |
| `e2e` | the binary over real pipes against the stand-in, which refuses a first INVITE that does not name the connection: a call with audio both ways in order, keys on a non-default payload type, `clear`, CANCEL while ringing and while trying, an answer crossing its CANCEL, hang-up with no provisional answer (within 5 s), remote hang-up, every `failed` reason, `no_media`, `max_call_ms` ringing and answered, end of stdin ringing and answered, SIGTERM, a lost connection, an ignored BYE, a session refresh, corrupted SRTP packets, a wrong `roots_pem`, the system trust store, STUN, every credential the rule allows (a 256-byte username of quotes, spaces, `@`, `%`, control and non-ASCII characters, a 4,096-byte password), a carrier quoting the username and the numbers, in its own escaping too, end of stdin and signals before `dial` (exit 0, no event), `--version`, other arguments, bad frames; and that no credential or number reaches stdout or stderr |

### The engine's end-to-end test

`examples/stand_in` is the same stand-in carrier as a process, for the
engine's opt-in end-to-end test. It prints one JSON line naming its address,
its throwaway CA (for `dial`'s `server.roots_pem`) and the invented
credentials it expects, and, when its stdin ends, one JSON line of what it
saw (INVITEs, the username in the first one's Contact, CANCEL, BYE, frames and
keys received). An example, so the release never carries it:

```sh
go build -o fermix-sip ./cmd/fermix-sip
go build -o stand_in ./examples/stand_in
./stand_in -ring -echo
```

### A first real call

`cmd/fermix-sip-probe` places ONE real call through a built helper, by hand.
It reads the carrier connection's username and password from the terminal
with echo off (never from arguments, the environment or a file), dials
`sip.telnyx.com:5061` with `stun.telnyx.com:3478` unless told otherwise, and
prints every event with a monotonic timestamp, audio summarized once a second
as a frame count and a peak level. Once answered it plays a 440 Hz tone for a
second and then plays back what it hears one second later, so two-way audio
and latency can be judged by ear. Keys: `0`-`9`, `*`, `#`, `A`-`D` send that
key; `h`, `q` or Ctrl-C hang up; `k` kills the helper outright, to see what
the carrier does with a call whose helper vanished. It is never part of a
release asset.

```sh
go build -o fermix-sip ./cmd/fermix-sip
go build -o fermix-sip-probe ./cmd/fermix-sip-probe
./fermix-sip-probe -to +1XXXXXXXXXX -from +1YYYYYYYYYY
```

### Targets

Releases are built for four targets, all from `release.yml`, with
`CGO_ENABLED=0`:

| Target | Built on | Asset |
|---|---|---|
| `darwin/arm64` | macOS arm64 | `fermix-sip-macos-aarch64` |
| `darwin/amd64` | macOS arm64, cross-compiled | `fermix-sip-macos-x86_64` |
| `linux/arm64` | Linux arm64 | `fermix-sip-linux-aarch64` |
| `linux/amd64` | Linux x86_64 | `fermix-sip-linux-x86_64` |

Each macOS binary is thin, for its one architecture. The Linux binaries are
fully static ELF files with no `PT_INTERP`, so one binary runs on every
distribution; CI checks both on every change.

## How the engine uses it

- **Bundled, never downloaded at run time.** The engine's release build
  fetches the bare `fermix-sip-<asset>` binaries of one pinned tag, checks each
  against the `.sha256` sidecar and the cosign signature, and puts the helper
  in every release tree, with `fermix-sip-THIRD-PARTY-NOTICES.txt` beside it.
- **Pinned, not ranged.** The engine pins a tag, each target's sha256, and the
  signing identity
  `https://github.com/tezra-io/fermix-sip/.github/workflows/release.yml@refs/tags/<tag>`.
  The daemon also checks `hello`: `protocol_version` must be its own.
- **Spawned bare.** The daemon starts the helper with no arguments and an
  empty environment, in its own process group (through the `disclaim` exec
  shim on macOS), reads `hello` within 10 s, sends `dial`, and treats any exit
  other than the contract's as a crash. With an empty environment the helper
  still resolves names (the system resolver on macOS; `/etc/resolv.conf` and
  `/etc/hosts` on Linux) and verifies certificates against the system trust
  store.

## Third-party notices

The four binaries compile in the Go standard library and 26 modules (diago,
sipgo and their dependencies: pion's RTP, SRTP and SDP packages among them).
[`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt) carries every one: this
repo's licence, the Go standard library's `LICENSE` and `PATENTS`, then each
module with its version, licence expression, repository, the module proxy
archive and `go.sum` hash of its source, and every licence file it ships.
Every tarball holds it, and each release publishes it once as
`fermix-sip-THIRD-PARTY-NOTICES.txt`, signed like the binaries.

It is generated, never edited by hand, with the Go that `ci.yml` pins
(`GO_VERSION`):

```sh
go run ./notices
```

| File | What it holds |
|---|---|
| `notices/main.go` | the generator: the modules the four targets compile in (`go list -deps` per target), each one's licence files from the module cache |
| `notices/licenses.txt` | each module's licence expression, read by hand; `standard-text` marks a module whose licence file is the template with no holder named |
| `notices/go-1.26.1-LICENSE`, `notices/go-1.26.1-PATENTS` | the Go distribution's own files, verbatim (some installs do not keep them under `GOROOT`) |

- **Fails loud.** The generator refuses another Go than `ci.yml` pins, a
  module `licenses.txt` does not name, a line for a module no longer compiled
  in, a module with no licence file, and a licence template with no holder
  unless marked `standard-text` (one module, pion/rtp, is).
- **Refused when stale.** CI regenerates the file on every change and fails if
  it differs from the committed one, and so does the release.
- **One MPL-2.0 module.** diago is MPL-2.0. MPL-2.0 §3.2(a) asks that a
  binary's Source Code Form be made available and its recipients told how to
  get it. The binaries carry it unmodified, so its Source Code Form is the
  module proxy archive at the version and `go.sum` hash its notice names.

## Releasing

`fermix-sip` and `fermix` are a paired change, as `fermix-iroh` and `fermix`
are.

1. Bump `internal/version`'s `Helper`, update `CHANGELOG.md`, and, if the wire
   moved, re-vendor `protocol/` from the engine in the same change: copy the
   export at a commit on a fermix branch and put that commit's full id in
   `PROTOCOL_SOURCE`.
2. Tag `vX.Y.Z` on `main`. `release.yml` refuses a `PROTOCOL_SOURCE` that is
   not a commit, a missing or stale `THIRD-PARTY-NOTICES.txt`, and a Go other
   than `ci.yml`'s; builds the four targets; signs and notarizes both macOS
   binaries with the Developer ID certificate (the seven `MACOS_*`/`APPLE_*`
   secrets are mandatory; the run fails without them); takes from each build
   job exactly the files it is expected to make; writes a `.sha256` beside
   every artifact, signs every artifact with cosign (keyless), and waits in
   the `release` environment for the owner's approval before it publishes
   anything. The macOS legs first wait in the `release-signing` environment,
   because the signing secrets are reachable only there.
3. Pin the tag, the sha256 values of the binaries and of
   `fermix-sip-THIRD-PARTY-NOTICES.txt` from `SHA256SUMS`, and the signing
   identity in the engine by a normal PR. Never hand-write a checksum.
4. **Never re-run a published tag's release.** A rebuilt binary does not hash
   the same, so every engine pinning that tag would refuse it. Cut a new
   version.

### Repository setup the release needs

- **`release-signing` environment**: a required reviewer (the owner),
  deployments limited to tags matching `v*`, and the seven
  `MACOS_*`/`APPLE_*` secrets as *environment* secrets, never repository or
  organization secrets.
- **`release` environment**: a required reviewer, limited to `v*` tags; it
  gates publication.
- **A tag ruleset** restricting creation, update and deletion of `v*` tags to
  the owner, as the engine's release tags are.
- `main` protected and changed only by pull request.

## Architecture

```
cmd/fermix-sip/        main: arguments, signals, the libraries' logs off, session.Run
internal/protocol/     the NDJSON codec: strict decoding, validation, encoding, text bounds, redaction
internal/session/      the state machine (pure) and its driver: ordering rules, timers, stdout queue
internal/call/         the seam: Params, the Call interface and the events a call reports
internal/sipcall/      the only package that knows SIP: connection, INVITE and its answers, dialog, media
internal/audio/        the call's media state, no I/O: play and heard queues, keys, no_media, the clock
internal/stun/         one RFC 5389 Binding request for the public IPv4 address
internal/standin/      the stand-in carrier for tests (never in the helper)
internal/version/      helper_version
examples/stand_in/     the stand-in carrier as a process, for the engine's test
cmd/fermix-sip-probe/  the manual first-call probe (never released)
notices/               THIRD-PARTY-NOTICES.txt's generator and its licence table
e2e/                   the binary over real pipes against the stand-in
```

`internal/sipcall` uses sipgo's message types and parser and diago's media
session, and runs its own transactions and dialog over the one connection it
opened. That is deliberate: each of these was found in the libraries'
sources and issue trackers, and each would bite a one-call client that must
exit within known times.

| Library caveat | What the helper does |
|---|---|
| sipgo #361/#362: an in-dialog request to an IP Contact opens a fresh TLS connection whose certificate check fails | The helper dials once (`ServerName` pinned to the host the daemon named) and writes every request and response to that connection, whatever the Request-URI or Contact names; it has no way to open a second one (`conn.go`) |
| sipgo #409: CANCEL before any provisional answer blocks for Timer B (about 32 s); a 2xx crossing the CANCEL may never be ACKed or BYEd | The CANCEL waits for a provisional answer only within the hang-up's 5 s; a 2xx that crosses it is ACKed and ended with BYE (`call.go`, `on2xx`) |
| sipgo's `ErrDialogResponse` as a pointer in one place and a value in another | sipgo's dialog layer is not used, so no such error reaches the helper; responses are matched by branch and CSeq (`call.go`, `onResponse`) |
| sipgo's `WaitAnswer` gives up after 10 responses and answers a challenge twice (its stale-nonce retry); its transport layer falls back to an SRV lookup when a name has no address | The helper reads its INVITE's responses itself with no such limit, answers one challenge once (`answerChallenge`), and resolves A records itself, once (`conn.go`, `resolve`) |
| diago's `waitAnswer` ACKs and BYEs on its own, with the caller's context, when an answer's SDP fails | The helper checks the answer before the library sees it and ends the call itself, within 5 s (`sdp.go`, `checkAnswer`) |
| diago clears the local SRTP context when an answer has no key, sending plain RTP | Only an answer that is RTP/SAVP with an `AES_CM_128_HMAC_SHA1_80` key reaches the library; anything else is `srtp_not_agreed` (the encryption) or `media_not_agreed` |
| icholy/digest writes its header's quoted values with Go's quoting, which turns a tab or a control character in a username into an escape SIP reads as other letters | The library computes the response; the helper writes the header itself as SIP quoted-strings (`messages.go`, `credentialsValue`) |
| diago parses `inline:` up to the end of the field, so a key lifetime (`|2^31`) breaks it | The key line is rewritten to the bare key; an MKI or an SRTP session parameter is refused (`cryptoForLibrary`) |
| diago #160: one packet failing SRTP authentication ends the audio read for the whole call | The helper reads with `MediaSession.ReadRTP` in its own loop and drops that packet only (`media.go`, `receive`) |
| diago's RTP reader returns telephone-event and comfort-noise payloads, and holds a literal `panic` | Its packet reader is not used; the helper filters by payload type itself, and only PCMU is heard |
| diago's RTP writer needs exactly 160 bytes and blocks on its own 20 ms ticker | Its writer is not used; the helper's clock writes one packet per tick through `MediaSession.WriteRTP` |
| diago has no UPDATE handler and no session timers | The helper answers re-INVITE and UPDATE with the call's own SDP, advertises no session timer, and never needs to refresh |
| a panic in a goroutine Go cannot recover from another | Every goroutine that runs library code is the helper's own and recovers into `error internal`, the call ended; the libraries' background goroutines (RTCP monitor, transport and transaction layers) are never started |

One code path per behaviour: there is no runtime switch, no environment
override and no degraded mode. The tests differ from production only in the
server address and the `roots_pem` they pass.

## License

MIT, see [LICENSE](LICENSE). What the binaries are built from, and under which
licences, is in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
