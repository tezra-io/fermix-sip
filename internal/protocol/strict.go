package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"unicode/utf8"
)

// FrameError is a line the codec refuses. Its message never quotes a value
// from the line, only the names of fields and frames, sanitized.
type FrameError struct{ Msg string }

func (e *FrameError) Error() string { return e.Msg }

func frameErr(format string, args ...any) error {
	return &FrameError{Msg: fmt.Sprintf(format, args...)}
}

var integerToken = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// object is one JSON object whose fields are read exactly once each: a
// duplicate key, an unknown key left unread, or a value of the wrong JSON
// type is refused.
type object struct {
	what   string
	fields map[string]json.RawMessage
	read   map[string]bool
}

// parseLine checks that line is UTF-8 and exactly one JSON object.
func parseLine(line []byte) (*object, error) {
	if !utf8.Valid(line) {
		return nil, frameErr("a line that is not UTF-8")
	}
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, frameErr("a line that is not a JSON object")
	}
	return parseObject(trimmed, "frame")
}

func parseObject(raw []byte, what string) (*object, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, frameErr("%s is not a JSON object", what)
	}
	o := &object{what: what, fields: map[string]json.RawMessage{}, read: map[string]bool{}}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, frameErr("%s is not valid JSON", what)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, frameErr("%s is not valid JSON", what)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, frameErr("%s is not valid JSON", what)
		}
		if _, dup := o.fields[key]; dup {
			return nil, frameErr("duplicate field %s in %s", fieldName(key), what)
		}
		o.fields[key] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, frameErr("%s is not valid JSON", what)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, frameErr("%s is followed by more data", what)
	}
	return o, nil
}

// fieldName quotes a field or frame name from the wire for an error
// message: printable ASCII only, at most 32 bytes.
func fieldName(name string) string {
	out := make([]byte, 0, len(name))
	for i := 0; i < len(name) && len(out) < 32; i++ {
		if c := name[i]; c >= 0x20 && c < 0x7f && c != '"' && c != '\\' {
			out = append(out, c)
		} else {
			out = append(out, '?')
		}
	}
	return strconv.Quote(string(out))
}

func (o *object) take(key string) (json.RawMessage, bool) {
	raw, ok := o.fields[key]
	if ok {
		o.read[key] = true
	}
	return raw, ok
}

func (o *object) has(key string) bool {
	_, ok := o.fields[key]
	return ok
}

func (o *object) missing(key string) error {
	return frameErr("%s has no %s", o.what, fieldName(key))
}

func (o *object) wrongType(key, want string) error {
	return frameErr("%s's %s is not %s", o.what, fieldName(key), want)
}

func (o *object) str(key string) (string, error) {
	raw, ok := o.take(key)
	if !ok {
		return "", o.missing(key)
	}
	if len(raw) == 0 || raw[0] != '"' {
		return "", o.wrongType(key, "a string")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", o.wrongType(key, "a string")
	}
	return s, nil
}

func (o *object) integer(key string) (int64, error) {
	raw, ok := o.take(key)
	if !ok {
		return 0, o.missing(key)
	}
	return o.parseInteger(key, raw)
}

func (o *object) parseInteger(key string, raw json.RawMessage) (int64, error) {
	if !integerToken.Match(raw) {
		return 0, o.wrongType(key, "an integer")
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return 0, o.wrongType(key, "an integer")
	}
	return n, nil
}

// nullableInteger reads an integer or null; nil is null.
func (o *object) nullableInteger(key string) (*int64, error) {
	raw, ok := o.take(key)
	if !ok {
		return nil, o.missing(key)
	}
	if string(raw) == "null" {
		return nil, nil
	}
	n, err := o.parseInteger(key, raw)
	if err != nil {
		return nil, o.wrongType(key, "an integer or null")
	}
	return &n, nil
}

func (o *object) boolean(key string) (bool, error) {
	raw, ok := o.take(key)
	if !ok {
		return false, o.missing(key)
	}
	switch string(raw) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, o.wrongType(key, "a boolean")
}

func (o *object) child(key, what string) (*object, error) {
	raw, ok := o.take(key)
	if !ok {
		return nil, o.missing(key)
	}
	if len(raw) == 0 || raw[0] != '{' {
		return nil, o.wrongType(key, "an object")
	}
	return parseObject(raw, what)
}

// done refuses any field nothing read.
func (o *object) done() error {
	var unknown []string
	for key := range o.fields {
		if !o.read[key] {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return frameErr("unknown field %s in %s", fieldName(unknown[0]), o.what)
}
