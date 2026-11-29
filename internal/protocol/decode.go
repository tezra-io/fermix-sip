package protocol

import (
	"encoding/base64"
)

var pcmuEncoding = base64.StdEncoding.Strict()

// DecodeOp reads one line from the daemon into an op. It checks the frame's
// shape: a JSON object with a known op, exactly that op's fields, each of
// its JSON type. Validate checks the values.
func DecodeOp(line []byte) (Op, error) {
	o, err := parseLine(line)
	if err != nil {
		return nil, err
	}
	if !o.has("op") {
		return nil, frameErr("a frame with no \"op\"")
	}
	name, err := o.str("op")
	if err != nil {
		return nil, err
	}
	o.what = fieldName(name)
	var op Op
	switch name {
	case "dial":
		op, err = decodeDial(o)
	case "audio":
		op, err = decodePlay(o)
	case "clear":
		op = Clear{}
	case "key":
		op, err = decodeKey(o)
	case "hangup":
		op = Hangup{}
	default:
		return nil, frameErr("an unknown op")
	}
	if err != nil {
		return nil, err
	}
	if err := o.done(); err != nil {
		return nil, err
	}
	return op, nil
}

func decodeDial(o *object) (Op, error) {
	var d Dial
	server, err := o.child("server", "dial's \"server\"")
	if err != nil {
		return nil, err
	}
	if d.Server.Host, err = server.str("host"); err != nil {
		return nil, err
	}
	port, err := server.integer("port")
	if err != nil {
		return nil, err
	}
	d.Server.Port = int(clampPort(port))
	if server.has("roots_pem") {
		roots, err := server.str("roots_pem")
		if err != nil {
			return nil, err
		}
		d.Server.RootsPEM = &roots
	}
	if err := server.done(); err != nil {
		return nil, err
	}
	if o.has("stun") {
		stun, err := o.child("stun", "dial's \"stun\"")
		if err != nil {
			return nil, err
		}
		var ep Endpoint
		if ep.Host, err = stun.str("host"); err != nil {
			return nil, err
		}
		stunPort, err := stun.integer("port")
		if err != nil {
			return nil, err
		}
		ep.Port = int(clampPort(stunPort))
		if err := stun.done(); err != nil {
			return nil, err
		}
		d.Stun = &ep
	}
	if d.Destination, err = o.str("destination"); err != nil {
		return nil, err
	}
	if d.CallerNumber, err = o.str("caller_number"); err != nil {
		return nil, err
	}
	if d.Username, err = o.str("username"); err != nil {
		return nil, err
	}
	if d.Password, err = o.str("password"); err != nil {
		return nil, err
	}
	if d.MaxCallMs, err = o.integer("max_call_ms"); err != nil {
		return nil, err
	}
	return d, nil
}

// clampPort keeps an out-of-range port out of range after the conversion to
// int, so Validate still refuses it on every platform.
func clampPort(p int64) int64 {
	if p < 0 || p > 1<<20 {
		return -1
	}
	return p
}

func decodePlay(o *object) (Op, error) {
	text, err := o.str("pcmu")
	if err != nil {
		return nil, err
	}
	frame, err := pcmuEncoding.DecodeString(text)
	if err != nil {
		return nil, frameErr("audio's \"pcmu\" is not base64")
	}
	return Play{PCMU: frame}, nil
}

func decodeKey(o *object) (Op, error) {
	var k Key
	var err error
	if k.ID, err = o.str("id"); err != nil {
		return nil, err
	}
	if k.Key, err = o.str("key"); err != nil {
		return nil, err
	}
	return k, nil
}

// Validate checks an op's values: the ranges and formats the contract
// states, and the ones this helper needs (DEVIATIONS.md).
func Validate(op Op) error {
	switch op := op.(type) {
	case Dial:
		return validateDial(op)
	case Play:
		if len(op.PCMU) != FrameBytes {
			return frameErr("audio's \"pcmu\" is not 160 bytes")
		}
	case Key:
		if len(op.ID) == 0 || len(op.ID) > MaxKeyID {
			return frameErr("key's \"id\" is not 1 to 64 bytes")
		}
		if !IsKey(op.Key) {
			return frameErr("key's \"key\" is not one of 0-9, *, #, A-D")
		}
	}
	return nil
}

func validateDial(d Dial) error {
	if !IsHost(d.Server.Host) {
		return frameErr("dial's server host is not an IPv4 address or a DNS name")
	}
	if !validPort(int64(d.Server.Port)) {
		return frameErr("dial's server port is not 1 to 65535")
	}
	if d.Server.RootsPEM != nil {
		if _, ok := ParseRoots(*d.Server.RootsPEM); !ok {
			return frameErr("dial's server roots_pem holds no certificate, or more than certificates")
		}
	}
	if d.Stun != nil {
		if !IsHost(d.Stun.Host) {
			return frameErr("dial's stun host is not an IPv4 address or a DNS name")
		}
		if !validPort(int64(d.Stun.Port)) {
			return frameErr("dial's stun port is not 1 to 65535")
		}
	}
	if !IsE164(d.Destination) {
		return frameErr("dial's destination is not an E.164 number")
	}
	if !IsE164(d.CallerNumber) {
		return frameErr("dial's caller_number is not an E.164 number")
	}
	if !IsCredential(d.Username, MaxUsername) {
		return frameErr("dial's username is not 1 to 256 bytes without CR, LF or NUL")
	}
	if !IsCredential(d.Password, MaxPassword) {
		return frameErr("dial's password is not 1 to 4096 bytes without CR, LF or NUL")
	}
	if d.MaxCallMs < 1 || d.MaxCallMs > MaxCallMs {
		return frameErr("dial's max_call_ms is not 1 to 7200000")
	}
	return nil
}
