package protocol

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"unicode/utf8"
)

// The test's own decoders, independent of the redactor: each reads a text
// one way a carrier may have written a value.

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func hexVal(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// decodeAll reads %XX as its byte, \x as x, and, when plus, '+' as a space,
// greedily left to right.
func decodeAll(s string, percent, pairs, plus bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case percent && c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(hexVal(s[i+1])<<4 | hexVal(s[i+2]))
			i += 2
		case pairs && c == '\\' && i+1 < len(s):
			b.WriteByte(s[i+1])
			i++
		case plus && c == '+':
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// controlsAsSpaces is the test's own reading of control characters.
func controlsAsSpaces(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// leak reports whether out, read any of the ways a carrier writes a value,
// still holds value. Control characters read as spaces, as the helper's
// texts carry them.
func leak(out, value string) bool {
	want := controlsAsSpaces(value)
	for _, percent := range []bool{false, true} {
		for _, pairs := range []bool{false, true} {
			for _, plus := range []bool{false, true} {
				if strings.Contains(controlsAsSpaces(decodeAll(out, percent, pairs, plus)), want) {
					return true
				}
			}
		}
	}
	return false
}

// Spellings of a value, one choice per byte.
func spell(v string, choose func(i int, c byte) string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		b.WriteString(choose(i, v[i]))
	}
	return b.String()
}

func alnum(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9')
}

var spellings = map[string]func(v string) string{
	"raw":          func(v string) string { return v },
	"upper hex":    func(v string) string { return spell(v, func(_ int, c byte) string { return fmt.Sprintf("%%%02X", c) }) },
	"lower hex":    func(v string) string { return spell(v, func(_ int, c byte) string { return fmt.Sprintf("%%%02x", c) }) },
	"mixed hex":    func(v string) string { return spell(v, mixedHex) },
	"over-escaped": func(v string) string { return spell(v, func(_ int, c byte) string { return fmt.Sprintf("%%%02x", c) }) },
	"under-escaped": func(v string) string {
		return spell(v, func(i int, c byte) string {
			if i%2 == 0 || alnum(c) {
				return string(c)
			}
			return fmt.Sprintf("%%%02x", c)
		})
	},
	"escaped specials only": func(v string) string {
		return spell(v, func(_ int, c byte) string {
			if alnum(c) {
				return string(c)
			}
			return fmt.Sprintf("%%%02x", c)
		})
	},
	"plus for space": func(v string) string {
		return spell(v, func(_ int, c byte) string {
			if c == ' ' {
				return "+"
			}
			return string(c)
		})
	},
	"%20 for space": func(v string) string { return strings.ReplaceAll(v, " ", "%20") },
	"quoted-string": func(v string) string {
		return `"` + spell(v, func(_ int, c byte) string {
			if c == '"' || c == '\\' || c < 0x20 || c == 0x7f {
				return `\` + string(c)
			}
			return string(c)
		}) + `"`
	},
	"all quoted-pairs": func(v string) string { return spell(v, func(_ int, c byte) string { return `\` + string(c) }) },
}

func mixedHex(i int, c byte) string {
	h := fmt.Sprintf("%02X", c)
	if i%2 == 1 {
		h = strings.ToLower(h[:1]) + h[1:]
	} else {
		h = h[:1] + strings.ToLower(h[1:])
	}
	return "%" + h
}

var (
	oddUser = "an \"odd\" user\\name\t@sip;x?y/z%é ü+plus"
	oddPass = "invented pass%20word \"q\" \\ é+"
	oddDial = Dial{Destination: "+12125550100", CallerNumber: "+14155550100", Username: oddUser, Password: oddPass}
)

func dialSecrets(d Dial) []string {
	return []string{d.Username, d.Password, d.Destination, d.CallerNumber,
		strings.TrimPrefix(d.Destination, "+"), strings.TrimPrefix(d.CallerNumber, "+")}
}

func checkClean(t *testing.T, d Dial, out, label string) {
	t.Helper()
	if len(out) > MaxText || !utf8.ValidString(out) {
		t.Fatalf("%s: %d bytes, valid UTF-8 %v", label, len(out), utf8.ValidString(out))
	}
	for _, v := range dialSecrets(d) {
		if leak(out, v) {
			t.Fatalf("%s: %q survives in %q", label, v, out)
		}
	}
}

// Every sensitive value, in every spelling, in every place a text puts it.
func TestRedactsEveryValueInEverySpelling(t *testing.T) {
	r := NewRedactor(oddDial)
	filler := strings.Repeat("Q", MaxText-7) // the value straddles the 512-byte bound
	contexts := map[string]func(s string) string{
		"alone":           func(s string) string { return s },
		"in a phrase":     func(s string) string { return "403 Forbidden for " + s + "; Reason: Q.850;cause=21" },
		"between letters": func(s string) string { return "x" + s + "y" },
		"twice":           func(s string) string { return s + " and " + s },
		"across 512":      func(s string) string { return filler + s + " the rest" },
		"in a sip uri":    func(s string) string { return "<sip:" + s + "@192.0.2.10;transport=tls>" },
	}
	for _, v := range dialSecrets(oddDial) {
		for sName, sp := range spellings {
			for cName, ctx := range contexts {
				label := fmt.Sprintf("%q/%s/%s", v, sName, cName)
				checkClean(t, oddDial, r.Text(ctx(sp(v))), label)
			}
		}
	}
	// A number with its "+" percent-encoded and its digits bare.
	checkClean(t, oddDial, r.Text("To %2B12125550100 from %2b14155550100"), "encoded plus")
}

// Text the call's secrets are not in is kept, malformed escapes included.
func TestKeepsOtherTextAndMalformedEscapes(t *testing.T) {
	r := NewRedactor(oddDial)
	in := `100% sure %4 %ZZ %G1 trailing \ and + signs`
	if got := r.Text(in); got != in {
		t.Fatalf("got %q", got)
	}
	for _, s := range []string{"%", "%4", "%%", `\`, "+", "%2", "\x00%", strings.Repeat("%", 600)} {
		if out := r.Text(s); !utf8.ValidString(out) || len(out) > MaxText {
			t.Fatalf("%q: %q", s, out)
		}
	}
	if got := Text("a\r\nb\tc"); got != "a  b c" {
		t.Fatalf("Text: %q", got)
	}
	var none *Redactor
	if none.Text("stand-in x") != "stand-in x" {
		t.Fatal("a nil redactor changed text")
	}
}

// A credential of one or two bytes is redacted wherever it appears too
// (DEVIATIONS.md says why).
func TestShortCredentialsAreRedactedEverywhere(t *testing.T) {
	d := Dial{Destination: "+12125550100", CallerNumber: "+14155550100", Username: "a", Password: "pw"}
	out := NewRedactor(d).Text("Caller pw and a%61 \\a")
	checkClean(t, d, out, "short")
}

// The marker never spells a credential: one that could be made of
// "<redacted>" and the text beside it gets another marker.
func TestTheMarkerNeverSpellsACredential(t *testing.T) {
	for _, user := range []string{"act", "red", "d> x", "x <re", "redacted", "<redacted>", "a<redacted>b", "e"} {
		d := Dial{Destination: "+12125550100", CallerNumber: "+14155550100", Username: user, Password: "invented"}
		r := NewRedactor(d)
		for _, in := range []string{"for " + user + " now", user + user, "x" + user, user + " rejected"} {
			checkClean(t, d, r.Text(in), fmt.Sprintf("%q in %q", user, in))
		}
	}
}

var alphabet = []string{"a", "b", "Z", "0", "7", " ", "%", "\\", "+", "\"", "<", ">", "\t", ";", "@", "é", "中", "~", "'", "2", "F"}

func randomValue(rng *rand.Rand, min, max int) string {
	n := min + rng.Intn(max-min+1)
	var b strings.Builder
	for b.Len() < n {
		b.WriteString(alphabet[rng.Intn(len(alphabet))])
	}
	return b.String()
}

// randomSpelling writes v with an independent choice per byte: as it is, as
// %XX in a random case, as a quoted-pair, or a space as '+'.
func randomSpelling(rng *rand.Rand, v string) string {
	return spell(v, func(_ int, c byte) string {
		switch rng.Intn(5) {
		case 0:
			return fmt.Sprintf("%%%02X", c)
		case 1:
			return fmt.Sprintf("%%%02x", c)
		case 2:
			return `\` + string(c)
		case 3:
			if c == ' ' {
				return "+"
			}
		}
		return string(c)
	})
}

func randomFiller(rng *rand.Rand) string {
	parts := []string{"Forbidden ", "%", "%4", "%ZZ", "%2", "\\", "+", " for ", "x", "1", "<", ">", "é", ";", "\t"}
	var b strings.Builder
	for i := rng.Intn(12); i > 0; i-- {
		b.WriteString(parts[rng.Intn(len(parts))])
	}
	return b.String()
}

// For random values and random spellings, no decoded output holds a value.
func TestRandomValuesInRandomSpellingsNeverSurvive(t *testing.T) {
	for seed := int64(1); seed <= 3; seed++ {
		rng := rand.New(rand.NewSource(seed))
		for i := 0; i < 2000; i++ {
			d := Dial{Destination: "+12125550100", CallerNumber: "+14155550100",
				Username: randomValue(rng, 3, 24), Password: randomValue(rng, 3, 40)}
			r := NewRedactor(d)
			var in strings.Builder
			in.WriteString(randomFiller(rng))
			for k := rng.Intn(3) + 1; k > 0; k-- {
				secret := []string{d.Username, d.Password, d.Destination, d.CallerNumber[1:]}[rng.Intn(4)]
				in.WriteString(randomSpelling(rng, secret))
				in.WriteString(randomFiller(rng))
			}
			if rng.Intn(4) == 0 {
				pad := strings.Repeat("P", MaxText-rng.Intn(20))
				in.Reset()
				in.WriteString(pad + randomSpelling(rng, d.Username))
			}
			checkClean(t, d, r.Text(in.String()), fmt.Sprintf("seed %d case %d: %q", seed, i, in.String()))
		}
	}
}

// go test -fuzz=FuzzRedactor ./internal/protocol searches further.
func FuzzRedactor(f *testing.F) {
	for _, s := range []string{"", "%", "%4", "%ZZ", "\\", "+12125550100", "%2b12125550100", "an%20%22odd%22", `"an \"odd\" user"`} {
		f.Add(s, uint8(0))
	}
	f.Fuzz(func(t *testing.T, text string, choice uint8) {
		d := oddDial
		r := NewRedactor(d)
		v := dialSecrets(d)[int(choice)%len(dialSecrets(d))]
		rng := rand.New(rand.NewSource(int64(choice)))
		in := text + randomSpelling(rng, v) + text
		out := r.Text(in)
		if !utf8.ValidString(out) || len(out) > MaxText {
			t.Fatalf("%q", out)
		}
		for _, s := range dialSecrets(d) {
			if leak(out, s) {
				t.Fatalf("%q survives in %q", s, out)
			}
		}
	})
}
