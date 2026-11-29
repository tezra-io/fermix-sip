package protocol

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// Text makes s fit a log message, error message or failure detail: one line
// of valid UTF-8, control characters as spaces, at most MaxText bytes, cut
// at a character boundary.
func Text(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	return clip(s, MaxText)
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

// Redactor removes a call's secrets from text the helper sends: the
// password and username, and the called and calling numbers in the forms a
// carrier may write them.
type Redactor struct{ secrets []string }

// NewRedactor redacts the given dial's credentials and numbers.
func NewRedactor(d Dial) *Redactor {
	r := &Redactor{}
	r.add(d.Password)
	r.add(d.Username)
	for _, number := range []string{d.Destination, d.CallerNumber} {
		r.add(number)
		digits := strings.TrimPrefix(number, "+")
		r.add(digits)
		if len(digits) > 10 {
			r.add(digits[len(digits)-10:])
		}
	}
	// Longest first, so a number is replaced whole before its shorter forms.
	sort.SliceStable(r.secrets, func(i, j int) bool { return len(r.secrets[i]) > len(r.secrets[j]) })
	return r
}

func (r *Redactor) add(secret string) {
	if len(secret) >= 3 {
		r.secrets = append(r.secrets, secret)
	}
}

// Redact replaces every secret in s. A nil Redactor redacts nothing.
func (r *Redactor) Redact(s string) string {
	if r == nil {
		return s
	}
	for _, secret := range r.secrets {
		s = strings.ReplaceAll(s, secret, "<redacted>")
	}
	return s
}
