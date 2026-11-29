package protocol

import (
	"encoding/base64"
	"strconv"
	"unicode/utf8"
)

// EncodeEvent writes ev as one compact JSON line, "\n" included, with its
// fields in the order the contract's examples give them.
func EncodeEvent(ev Event) []byte {
	w := newObject()
	w.str("event", ev.eventName())
	switch ev := ev.(type) {
	case Hello:
		w.int("protocol_version", int64(ev.ProtocolVersion))
		w.str("helper_version", ev.HelperVersion)
	case Trying:
		w.str("call_id", ev.CallID)
	case Heard:
		w.str("pcmu", base64.StdEncoding.EncodeToString(ev.PCMU))
	case KeySent:
		w.str("id", ev.ID)
	case KeyFailed:
		w.str("id", ev.ID)
		w.str("reason", ev.Reason)
	case Failed:
		w.boolean("sent", ev.Sent)
		if ev.Status == nil {
			w.null("status")
		} else {
			w.int("status", int64(*ev.Status))
		}
		w.str("reason", ev.Reason)
		w.str("detail", ev.Detail)
	case Ended:
		w.str("by", ev.By)
		w.boolean("acknowledged", ev.Acknowledged)
		w.int("duration_ms", ev.DurationMs)
	case Log:
		w.str("level", ev.Level)
		w.str("message", ev.Message)
	case Error:
		w.str("code", ev.Code)
		w.str("message", ev.Message)
	}
	return w.line()
}

// EncodeOp writes op as one compact JSON line, "\n" included. The helper
// never sends ops; this is for its tests, the stand-in tooling and the probe.
func EncodeOp(op Op) []byte {
	w := newObject()
	w.str("op", op.opName())
	switch op := op.(type) {
	case Dial:
		w.object("server", func(s *objectWriter) {
			s.str("host", op.Server.Host)
			s.int("port", int64(op.Server.Port))
			if op.Server.RootsPEM != nil {
				s.str("roots_pem", *op.Server.RootsPEM)
			}
		})
		if op.Stun != nil {
			w.object("stun", func(s *objectWriter) {
				s.str("host", op.Stun.Host)
				s.int("port", int64(op.Stun.Port))
			})
		}
		w.str("destination", op.Destination)
		w.str("caller_number", op.CallerNumber)
		w.str("username", op.Username)
		w.str("password", op.Password)
		w.int("max_call_ms", op.MaxCallMs)
	case Play:
		w.str("pcmu", base64.StdEncoding.EncodeToString(op.PCMU))
	case Key:
		w.str("id", op.ID)
		w.str("key", op.Key)
	}
	return w.line()
}

// objectWriter appends one JSON object's fields in call order.
type objectWriter struct {
	buf    []byte
	fields int
}

func newObject() *objectWriter {
	return &objectWriter{buf: append(make([]byte, 0, 256), '{')}
}

func (w *objectWriter) key(k string) {
	if w.fields > 0 {
		w.buf = append(w.buf, ',')
	}
	w.fields++
	w.buf = appendString(w.buf, k)
	w.buf = append(w.buf, ':')
}

func (w *objectWriter) str(k, v string) {
	w.key(k)
	w.buf = appendString(w.buf, v)
}

func (w *objectWriter) int(k string, v int64) {
	w.key(k)
	w.buf = strconv.AppendInt(w.buf, v, 10)
}

func (w *objectWriter) boolean(k string, v bool) {
	w.key(k)
	w.buf = strconv.AppendBool(w.buf, v)
}

func (w *objectWriter) null(k string) {
	w.key(k)
	w.buf = append(w.buf, "null"...)
}

func (w *objectWriter) object(k string, fill func(*objectWriter)) {
	w.key(k)
	child := newObject()
	fill(child)
	w.buf = append(w.buf, child.buf...)
	w.buf = append(w.buf, '}')
}

func (w *objectWriter) line() []byte {
	return append(w.buf, '}', '\n')
}

const hexDigits = "0123456789abcdef"

// appendString writes s as a JSON string: '"' and '\' escaped, control
// characters escaped, everything else (non-ASCII and '/' included) as is.
// Invalid UTF-8 becomes U+FFFD, so every line is UTF-8.
func appendString(buf []byte, s string) []byte {
	buf = append(buf, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size == 1 {
				buf = append(buf, "�"...)
			} else {
				buf = append(buf, s[i:i+size]...)
			}
			i += size
			continue
		}
		switch {
		case c == '"':
			buf = append(buf, '\\', '"')
		case c == '\\':
			buf = append(buf, '\\', '\\')
		case c == '\n':
			buf = append(buf, '\\', 'n')
		case c == '\r':
			buf = append(buf, '\\', 'r')
		case c == '\t':
			buf = append(buf, '\\', 't')
		case c < 0x20 || c == 0x7f:
			buf = append(buf, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
		default:
			buf = append(buf, c)
		}
		i++
	}
	return append(buf, '"')
}
