package protocol

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// Text makes s fit a log message, error message or failure detail, with
// no call's secrets to remove: what a nil Redactor's Text does.
func Text(s string) string {
	var none *Redactor
	return none.Text(s)
}

// maxRedactInput bounds the text the redactor reads; a longer one is cut
// first, and a value cut there is removed as far as it goes.
const maxRedactInput = 64 * 1024

// defaultMarker replaces each span that spells a secret.
const defaultMarker = "<redacted>"

// Redactor removes a call's secrets from every text the helper sends (a
// failure's detail, a log message, an error message): the password, the
// username, and the called and calling numbers with and without their "+"
// (and their last ten digits). It reads a text the ways a carrier may write
// a value: each byte as it is, as %XX in either case, as a SIP quoted-pair
// (a backslash before it), or, for a space, as "+", with any choice per
// byte; control characters count as spaces, as the text carries them. A
// value is removed wherever it is spelled so, whatever its length.
type Redactor struct {
	secrets []string
	marker  string
}

// NewRedactor redacts the given dial's credentials and numbers.
func NewRedactor(d Dial) *Redactor {
	r := &Redactor{}
	seen := map[string]bool{}
	add := func(s string) {
		s = spaced(s)
		if s != "" && !seen[s] {
			seen[s] = true
			r.secrets = append(r.secrets, s)
		}
	}
	add(d.Password)
	add(d.Username)
	for _, number := range []string{d.Destination, d.CallerNumber} {
		add(number)
		digits := strings.TrimPrefix(number, "+")
		add(digits)
		if len(digits) > 10 {
			add(digits[len(digits)-10:])
		}
	}
	r.marker = chooseMarker(r.secrets)
	return r
}

// Text makes s fit a log message, error message or failure detail: one
// line of valid UTF-8, control characters as spaces, every spelling of the
// call's secrets replaced, at most MaxText bytes cut at a character
// boundary. A nil Redactor removes nothing.
func (r *Redactor) Text(s string) string {
	cut := len(s) > maxRedactInput
	if cut {
		s = s[:maxRedactInput]
	}
	s = spaced(strings.ToValidUTF8(s, "�"))
	if r != nil {
		s = r.redact(s, cut)
	}
	return clip(strings.TrimSpace(s), MaxText)
}

// spaced writes control characters as spaces.
func spaced(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

type span struct{ start, end int }

// redact replaces the union of every span that spells a secret. When the
// text was cut, a secret begun and not finished at its end goes too.
func (r *Redactor) redact(s string, cut bool) string {
	var spans []span
	for _, secret := range r.secrets {
		spans = spellingSpans(s, secret, cut, spans)
	}
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var b strings.Builder
	at, open := 0, spans[0]
	flush := func() {
		b.WriteString(s[at:open.start])
		b.WriteString(r.marker)
		at = open.end
	}
	for _, sp := range spans[1:] {
		if sp.start <= open.end {
			open.end = max(open.end, sp.end)
			continue
		}
		flush()
		open = sp
	}
	flush()
	b.WriteString(s[at:])
	return b.String()
}

// frontier is the matches in progress that reach one text position: for
// each count of a secret's bytes matched, the earliest start.
type frontier struct {
	start []int
	seen  []uint32
	gen   uint32
	live  []int
}

func newFrontier(n int) *frontier {
	return &frontier{start: make([]int, n+1), seen: make([]uint32, n+1), gen: 1}
}

func (f *frontier) add(matched, start int) {
	if f.seen[matched] != f.gen {
		f.seen[matched], f.start[matched] = f.gen, start
		f.live = append(f.live, matched)
		return
	}
	f.start[matched] = min(f.start[matched], start)
}

func (f *frontier) reset() {
	f.gen++
	f.live = f.live[:0]
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func spacedByte(c byte) byte {
	if c < 0x20 || c == 0x7f {
		return ' '
	}
	return c
}

// spellingSpans appends every span of text that spells secret, each of its
// bytes as it is, as %XX (either case), as a quoted-pair, or a space as
// '+'. Every reading is followed at once (a token is one to three bytes
// long, so four frontiers cover the positions ahead); each position keeps,
// per count of bytes matched, the earliest start, so the spans found cover
// every match. A malformed escape is only text. When partial, a match
// still in progress at the end of text is a span too.
func spellingSpans(text, secret string, partial bool, spans []span) []span {
	n := len(secret)
	var ring [4]*frontier
	for k := range ring {
		ring[k] = newFrontier(n)
	}
	for p := 0; p <= len(text); p++ {
		cur := ring[p%4]
		cur.add(0, p)
		if cur.seen[n] == cur.gen {
			spans = append(spans, span{cur.start[n], p})
		}
		if p == len(text) {
			if partial {
				for _, matched := range cur.live {
					if matched > 0 && matched < n {
						spans = append(spans, span{cur.start[matched], p})
					}
				}
			}
			break
		}
		c := text[p]
		for _, matched := range cur.live {
			if matched == n {
				continue
			}
			want, start := secret[matched], cur.start[matched]
			if c == want || (c == '+' && want == ' ') {
				ring[(p+1)%4].add(matched+1, start)
			}
			if c == '\\' && p+1 < len(text) && spacedByte(text[p+1]) == want {
				ring[(p+2)%4].add(matched+1, start)
			}
			if c == '%' && p+2 < len(text) {
				hi, ok1 := hexDigit(text[p+1])
				lo, ok2 := hexDigit(text[p+2])
				if ok1 && ok2 && spacedByte(hi<<4|lo) == want {
					ring[(p+3)%4].add(matched+1, start)
				}
			}
		}
		cur.reset()
	}
	return spans
}

// chooseMarker is defaultMarker unless a secret could be spelled with it
// and the text beside it; then it is the first symbol from U+25A0 on that
// no secret holds. Neither has a "%", "\" or "+", so a marker is never part
// of an escape.
func chooseMarker(secrets []string) string {
	if markerSafe(defaultMarker, secrets) {
		return defaultMarker
	}
	// The secrets hold fewer distinct characters than this range does.
	for r := rune(0x25A0); r < 0xD800; r++ {
		if m := string(r); markerSafe(m, secrets) {
			return m
		}
	}
	panic("protocol: every marker symbol is in the call's secrets")
}

// markerSafe reports whether no secret can overlap m: lie within it, hold
// it, begin with its end or end with its beginning.
func markerSafe(m string, secrets []string) bool {
	for _, s := range secrets {
		if strings.Contains(m, s) || strings.Contains(s, m) {
			return false
		}
		for k := 1; k < len(m) && k <= len(s); k++ {
			if s[:k] == m[len(m)-k:] || s[len(s)-k:] == m[:k] {
				return false
			}
		}
	}
	return true
}
