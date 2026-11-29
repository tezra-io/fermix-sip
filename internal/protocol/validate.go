package protocol

import (
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"regexp"
	"strings"
)

var (
	e164Pattern = regexp.MustCompile(`^\+[1-9][0-9]{1,14}$`)
	hostLabel   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// Keys are the keypad keys a key op may name.
const Keys = "0123456789*#ABCD"

// MaxUsername and MaxPassword bound the credentials, in bytes.
const (
	MaxUsername = 256
	MaxPassword = 4096
)

// MaxKeyID bounds a key op's id, in bytes.
const MaxKeyID = 64

// IsE164 reports whether s is an E.164 number: "+", then 2 to 15 digits, the
// first not 0.
func IsE164(s string) bool { return e164Pattern.MatchString(s) }

// IsHost reports whether s is an IPv4 literal or a DNS name. The helper
// speaks IPv4 only, so an IPv6 literal is not a host here.
func IsHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Is4()
	}
	name := strings.TrimSuffix(s, ".")
	if name == "" {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	// A name of digits and dots alone would be a malformed IPv4 literal.
	return strings.Trim(name, "0123456789.") != ""
}

// IsCredential reports whether s is 1 to max bytes with no CR, LF or NUL:
// the rule the daemon's settings save a username and password under, so
// every value it accepts is accepted here.
func IsCredential(s string, max int) bool {
	return len(s) >= 1 && len(s) <= max && !strings.ContainsAny(s, "\r\n\x00")
}

// IsKey reports whether s is exactly one keypad key.
func IsKey(s string) bool { return len(s) == 1 && strings.Contains(Keys, s) }

// ParseRoots reads the certificates of a roots_pem: PEM text with at least
// one CERTIFICATE block and nothing else but whitespace.
func ParseRoots(text string) (*x509.CertPool, bool) {
	pool := x509.NewCertPool()
	rest := []byte(text)
	count := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, false
	}
	return pool, true
}

func validPort(p int64) bool { return p >= 1 && p <= 65535 }
