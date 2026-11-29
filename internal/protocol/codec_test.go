package protocol

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

const validDial = `{"op":"dial","server":{"host":"sip.example.net","port":5061},"destination":"+12125550100","caller_number":"+14155550100","username":"stand-in","password":"invented-password","max_call_ms":60000}`

func TestMalformedLinesAreRefused(t *testing.T) {
	cases := map[string]string{
		"not json":                `hello`,
		"not an object":           `["op","clear"]`,
		"a string":                `"clear"`,
		"empty":                   ``,
		"no op":                   `{"id":"k1"}`,
		"unknown op":              `{"op":"register"}`,
		"op of wrong type":        `{"op":1}`,
		"unknown field":           `{"op":"clear","extra":1}`,
		"event field on an op":    `{"op":"hangup","event":"ended"}`,
		"duplicate key":           `{"op":"clear","op":"clear"}`,
		"case-folded key":         `{"OP":"clear"}`,
		"trailing data":           `{"op":"clear"}{"op":"clear"}`,
		"trailing garbage":        `{"op":"clear"} x`,
		"invalid utf8":            "{\"op\":\"key\",\"id\":\"\xff\",\"key\":\"5\"}",
		"key missing id":          `{"op":"key","key":"5"}`,
		"key id wrong type":       `{"op":"key","id":5,"key":"5"}`,
		"audio not base64":        `{"op":"audio","pcmu":"!!!"}`,
		"audio not strict base64": `{"op":"audio","pcmu":"/x=="}`,
		"audio pcmu null":         `{"op":"audio","pcmu":null}`,
		"dial port a float":       strings.Replace(validDial, `"port":5061`, `"port":5061.0`, 1),
		"dial port exponent":      strings.Replace(validDial, `"port":5061`, `"port":5e3`, 1),
		"dial port a string":      strings.Replace(validDial, `"port":5061`, `"port":"5061"`, 1),
		"dial stun null":          strings.Replace(validDial, `"destination"`, `"stun":null,"destination"`, 1),
		"dial roots null":         strings.Replace(validDial, `"port":5061}`, `"port":5061,"roots_pem":null}`, 1),
		"dial server extra field": strings.Replace(validDial, `"port":5061}`, `"port":5061,"transport":"tls"}`, 1),
		"dial stun extra field":   strings.Replace(validDial, `"destination"`, `"stun":{"host":"stun.example.net","port":3478,"x":1},"destination"`, 1),
		"dial missing password":   strings.Replace(validDial, `"password":"invented-password",`, ``, 1),
		"dial max_call_ms huge":   strings.Replace(validDial, `"max_call_ms":60000`, `"max_call_ms":99999999999999999999`, 1),
		"dial server not object":  strings.Replace(validDial, `{"host":"sip.example.net","port":5061}`, `"sip.example.net:5061"`, 1),
		"hangup with a field":     `{"op":"hangup","now":true}`,
		"clear with a null field": `{"op":"clear","x":null}`,
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			op, err := DecodeOp([]byte(line))
			if err == nil {
				t.Fatalf("decoded %#v", op)
			}
			var fe *FrameError
			if !errors.As(err, &fe) {
				t.Fatalf("not a FrameError: %v", err)
			}
		})
	}
}

func TestErrorMessagesNeverQuoteValues(t *testing.T) {
	secret := "invented-password"
	lines := []string{
		strings.Replace(validDial, `"max_call_ms":60000`, `"max_call_ms":"`+secret+`"`, 1),
		strings.Replace(validDial, `"password":"invented-password"`, `"password":7`, 1),
		`{"op":"` + secret + `"}`,
	}
	for _, line := range lines {
		_, err := DecodeOp([]byte(line))
		if err == nil {
			t.Fatalf("decoded %q", line)
		}
		if strings.Contains(err.Error(), "invented") {
			t.Fatalf("error quotes a value: %v", err)
		}
	}
	// An unknown field's name is echoed, but bounded and sanitized.
	_, err := DecodeOp([]byte(`{"op":"clear","` + strings.Repeat("x", 200) + `\n":1}`))
	if err == nil || len(err.Error()) > 120 || strings.Contains(err.Error(), "\n") {
		t.Fatalf("unknown-field error not bounded: %v", err)
	}
}

func TestDialValidation(t *testing.T) {
	base, err := DecodeOp([]byte(validDial))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(base); err != nil {
		t.Fatalf("valid dial refused: %v", err)
	}
	mutate := func(f func(d *Dial)) Dial {
		d := base.(Dial)
		f(&d)
		return d
	}
	bad := map[string]Dial{
		"host empty":          mutate(func(d *Dial) { d.Server.Host = "" }),
		"host ipv6":           mutate(func(d *Dial) { d.Server.Host = "::1" }),
		"host with port":      mutate(func(d *Dial) { d.Server.Host = "sip.example.net:5061" }),
		"host bad label":      mutate(func(d *Dial) { d.Server.Host = "-sip.example.net" }),
		"host digits":         mutate(func(d *Dial) { d.Server.Host = "300.1.1.1" }),
		"port zero":           mutate(func(d *Dial) { d.Server.Port = 0 }),
		"port high":           mutate(func(d *Dial) { d.Server.Port = 65536 }),
		"roots not pem":       mutate(func(d *Dial) { s := "not pem"; d.Server.RootsPEM = &s }),
		"roots empty":         mutate(func(d *Dial) { s := ""; d.Server.RootsPEM = &s }),
		"stun host":           mutate(func(d *Dial) { d.Stun = &Endpoint{Host: "bad host", Port: 3478} }),
		"stun port":           mutate(func(d *Dial) { d.Stun = &Endpoint{Host: "stun.example.net", Port: 0} }),
		"destination no plus": mutate(func(d *Dial) { d.Destination = "12125550100" }),
		"destination long":    mutate(func(d *Dial) { d.Destination = "+1234567890123456" }),
		"destination zero":    mutate(func(d *Dial) { d.Destination = "+0212555" }),
		"caller letters":      mutate(func(d *Dial) { d.CallerNumber = "+1415ABC0100" }),
		"username empty":      mutate(func(d *Dial) { d.Username = "" }),
		"username long":       mutate(func(d *Dial) { d.Username = strings.Repeat("a", MaxUsername+1) }),
		"username CR":         mutate(func(d *Dial) { d.Username = "a\rb" }),
		"username LF":         mutate(func(d *Dial) { d.Username = "a\nb" }),
		"username NUL":        mutate(func(d *Dial) { d.Username = "a\x00b" }),
		"password empty":      mutate(func(d *Dial) { d.Password = "" }),
		"password long":       mutate(func(d *Dial) { d.Password = strings.Repeat("p", MaxPassword+1) }),
		"password LF":         mutate(func(d *Dial) { d.Password = "pass\nword" }),
		"password NUL":        mutate(func(d *Dial) { d.Password = "\x00" }),
		"max_call_ms zero":    mutate(func(d *Dial) { d.MaxCallMs = 0 }),
		"max_call_ms high":    mutate(func(d *Dial) { d.MaxCallMs = MaxCallMs + 1 }),
	}
	for name, d := range bad {
		if err := Validate(d); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
	good := map[string]Dial{
		"ipv4 host":       mutate(func(d *Dial) { d.Server.Host = "127.0.0.1" }),
		"localhost":       mutate(func(d *Dial) { d.Server.Host = "localhost" }),
		"max_call_ms max": mutate(func(d *Dial) { d.MaxCallMs = MaxCallMs }),
		"max_call_ms one": mutate(func(d *Dial) { d.MaxCallMs = 1 }),
		"stun":            mutate(func(d *Dial) { d.Stun = &Endpoint{Host: "stun.example.net", Port: 3478} }),
		// Every username and password the credentials rule allows.
		"username odd":     mutate(func(d *Dial) { d.Username = "an \"odd\" user\\name\t@sip;x?y/z%é\x01" }),
		"username longest": mutate(func(d *Dial) { d.Username = strings.Repeat("é", MaxUsername/2) }),
		"username one":     mutate(func(d *Dial) { d.Username = "u" }),
		"password longest": mutate(func(d *Dial) { d.Password = strings.Repeat("\"\\ \t", MaxPassword/4) }),
	}
	for name, d := range good {
		if err := Validate(d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPlayAndKeyValidation(t *testing.T) {
	if Validate(Play{PCMU: make([]byte, 159)}) == nil || Validate(Play{PCMU: make([]byte, 161)}) == nil {
		t.Fatal("a frame that is not 160 bytes validated")
	}
	if err := Validate(Play{PCMU: make([]byte, 160)}); err != nil {
		t.Fatal(err)
	}
	for _, k := range strings.Split(Keys, "") {
		if err := Validate(Key{ID: "k", Key: k}); err != nil {
			t.Fatalf("key %q: %v", k, err)
		}
	}
	for _, k := range []string{"", "E", "a", "55", " "} {
		if Validate(Key{ID: "k", Key: k}) == nil {
			t.Fatalf("key %q validated", k)
		}
	}
	if Validate(Key{ID: "", Key: "1"}) == nil || Validate(Key{ID: strings.Repeat("i", 65), Key: "1"}) == nil {
		t.Fatal("a bad key id validated")
	}
}

func TestLineReader(t *testing.T) {
	exact := strings.Repeat("a", MaxLine)
	r := NewLineReader(strings.NewReader("one\n" + exact + "\n" + exact + "b\n"))
	if line, err := r.Next(); err != nil || string(line) != "one" {
		t.Fatalf("first: %q %v", line, err)
	}
	if line, err := r.Next(); err != nil || len(line) != MaxLine {
		t.Fatalf("a line of exactly MaxLine: %d %v", len(line), err)
	}
	if _, err := r.Next(); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("an over-long line: %v", err)
	}
	r = NewLineReader(strings.NewReader("ok\npartial"))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Next(); !errors.Is(err, ErrTruncated) {
		t.Fatalf("a truncated line: %v", err)
	}
	r = NewLineReader(strings.NewReader("ok\n"))
	r.Next()
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("clean end: %v", err)
	}
}

func TestEncodeEscapesOnlyWhatJSONNeeds(t *testing.T) {
	got := EncodeEvent(Log{Level: LevelWarn, Message: "a \"b\" \\ c/d <e> & é \x01\n"})
	want := `{"event":"log","level":"warn","message":"a \"b\" \\ c/d <e> & é \u0001\n"}` + "\n"
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	ev, err := DecodeEvent(bytes.TrimSuffix(got, []byte("\n")))
	if err != nil || ev.(Log).Message != "a \"b\" \\ c/d <e> & é \x01\n" {
		t.Fatalf("round trip: %#v %v", ev, err)
	}
	if !bytes.Contains(EncodeEvent(Log{Message: "\xff"}), []byte("�")) {
		t.Fatal("invalid UTF-8 was not replaced")
	}
}

func TestEventValidation(t *testing.T) {
	status := func(s int) *int { return &s }
	bad := []Event{
		Hello{ProtocolVersion: 2, HelperVersion: "x"},
		Trying{CallID: strings.Repeat("c", 256)},
		Trying{CallID: ""},
		Trying{CallID: "a b"},
		Trying{CallID: "caf\u00e9"},
		Trying{CallID: "id\x01"},
		Trying{CallID: "id\x7f"},
		Failed{Sent: true, Status: status(408), Reason: ReasonNoAnswerFromCarrier},
		Failed{Sent: true, Status: status(500), Reason: ReasonConnectionLost},
		Heard{PCMU: make([]byte, 10)},
		KeyFailed{ID: "k", Reason: "busy"},
		Failed{Sent: true, Status: status(200), Reason: ReasonRejected},
		Failed{Sent: true, Reason: ReasonRejected},
		Failed{Sent: true, Reason: ReasonUnreachable},
		Failed{Sent: false, Status: status(503), Reason: ReasonUnreachable},
		Failed{Sent: false, Status: status(403), Reason: ReasonRejected},
		Failed{Sent: false, Reason: ReasonConnectionLost},
		Failed{Sent: true, Status: status(488), Reason: ReasonSRTPNotAgreed},
		Failed{Sent: true, Status: status(488), Reason: ReasonMediaNotAgreed},
		Failed{Reason: "nope"},
		Failed{Reason: ReasonConnectionLost, Sent: true, Detail: strings.Repeat("d", 513)},
		Ended{By: ByRemote},
		Ended{By: ByConnectionLost, Acknowledged: true},
		Ended{By: "someone", Acknowledged: true},
		Log{Level: "debug"},
		Error{Code: "oops"},
	}
	for _, ev := range bad {
		if ValidateEvent(ev) == nil {
			t.Errorf("validated %#v", ev)
		}
	}
	good := []Event{
		Failed{Sent: true, Reason: ReasonMediaNotAgreed, Detail: "the carrier's answer offers no PCMU audio"},
		Failed{Sent: true, Reason: ReasonSRTPNotAgreed},
		Failed{Sent: true, Status: status(407), Reason: ReasonUnauthorized},
		Failed{Sent: false, Reason: ReasonUnreachable, Detail: ""},
		Failed{Sent: true, Reason: ReasonNoAnswerFromCarrier},
		Failed{Sent: true, Reason: ReasonConnectionLost},
		Trying{CallID: strings.Repeat("~", 255)},
		Trying{CallID: "3c1f0a4e7b2d4c1e9a5f6b7c8d9e0f1a@!#$"},
		Error{Code: CodeInternal},
	}
	for _, ev := range good {
		if err := ValidateEvent(ev); err != nil {
			t.Errorf("%#v: %v", ev, err)
		}
	}
}

func TestTextAndRedaction(t *testing.T) {
	if got := Text("a\r\nb\tc"); got != "a  b c" {
		t.Fatalf("Text: %q", got)
	}
	long := strings.Repeat("é", 400)
	if got := Text(long); len(got) > MaxText || !strings.HasPrefix(long, got) {
		t.Fatalf("Text clipped badly: %d", len(got))
	}
	r := NewRedactor(Dial{Destination: "+12125550100", CallerNumber: "+14155550100", Username: "stand-in", Password: "invented-stand-in-password"})
	in := "403 +12125550100 12125550100 (212) 2125550100 from 14155550100 user stand-in pw invented-stand-in-password"
	out := r.Text(in)
	for _, leak := range []string{"2125550100", "4155550100", "stand-in", "invented"} {
		if strings.Contains(out, leak) {
			t.Fatalf("%q leaks %q", out, leak)
		}
	}
	// A short username, and its escaped form, are removed too.
	r = NewRedactor(Dial{Destination: "+12125550100", CallerNumber: "+14155550100", Username: "a b", Password: "pw"})
	if out := r.Text("403 for a b (sip:a%20b@x) pw"); strings.Contains(out, "a b") || strings.Contains(out, "a%20b") || strings.Contains(out, "pw") {
		t.Fatalf("leaked: %q", out)
	}
}
