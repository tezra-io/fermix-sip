package protocol

// DecodeEvent reads one line from the helper into an event. It checks the
// frame's shape, as DecodeOp does; ValidateEvent checks the values. The
// helper never reads events; this is for its tests, the stand-in tooling and
// the probe.
func DecodeEvent(line []byte) (Event, error) {
	o, err := parseLine(line)
	if err != nil {
		return nil, err
	}
	if !o.has("event") {
		return nil, frameErr("a frame with no \"event\"")
	}
	name, err := o.str("event")
	if err != nil {
		return nil, err
	}
	o.what = fieldName(name)
	ev, err := decodeEventBody(o, name)
	if err != nil {
		return nil, err
	}
	if err := o.done(); err != nil {
		return nil, err
	}
	return ev, nil
}

func decodeEventBody(o *object, name string) (Event, error) {
	switch name {
	case "hello":
		v, err := o.integer("protocol_version")
		if err != nil {
			return nil, err
		}
		helper, err := o.str("helper_version")
		return Hello{ProtocolVersion: int(v), HelperVersion: helper}, err
	case "trying":
		id, err := o.str("call_id")
		return Trying{CallID: id}, err
	case "ringing":
		return Ringing{}, nil
	case "answered":
		return Answered{}, nil
	case "audio":
		text, err := o.str("pcmu")
		if err != nil {
			return nil, err
		}
		frame, err := pcmuEncoding.DecodeString(text)
		if err != nil {
			return nil, frameErr("audio's \"pcmu\" is not base64")
		}
		return Heard{PCMU: frame}, nil
	case "key_sent":
		id, err := o.str("id")
		return KeySent{ID: id}, err
	case "key_failed":
		return decodeKeyFailed(o)
	case "no_media":
		return NoMedia{}, nil
	case "failed":
		return decodeFailed(o)
	case "ended":
		return decodeEnded(o)
	case "log":
		level, err := o.str("level")
		if err != nil {
			return nil, err
		}
		msg, err := o.str("message")
		return Log{Level: level, Message: msg}, err
	case "error":
		code, err := o.str("code")
		if err != nil {
			return nil, err
		}
		msg, err := o.str("message")
		return Error{Code: code, Message: msg}, err
	}
	return nil, frameErr("an unknown event")
}

func decodeKeyFailed(o *object) (Event, error) {
	id, err := o.str("id")
	if err != nil {
		return nil, err
	}
	reason, err := o.str("reason")
	return KeyFailed{ID: id, Reason: reason}, err
}

func decodeFailed(o *object) (Event, error) {
	var f Failed
	var err error
	if f.Sent, err = o.boolean("sent"); err != nil {
		return nil, err
	}
	status, err := o.nullableInteger("status")
	if err != nil {
		return nil, err
	}
	if status != nil {
		s := int(*status)
		f.Status = &s
	}
	if f.Reason, err = o.str("reason"); err != nil {
		return nil, err
	}
	if f.Detail, err = o.str("detail"); err != nil {
		return nil, err
	}
	return f, nil
}

func decodeEnded(o *object) (Event, error) {
	var e Ended
	var err error
	if e.By, err = o.str("by"); err != nil {
		return nil, err
	}
	if e.Acknowledged, err = o.boolean("acknowledged"); err != nil {
		return nil, err
	}
	if e.DurationMs, err = o.integer("duration_ms"); err != nil {
		return nil, err
	}
	return e, nil
}

// ValidateEvent checks an event's values against the contract.
func ValidateEvent(ev Event) error {
	switch ev := ev.(type) {
	case Hello:
		if ev.ProtocolVersion != Version || ev.HelperVersion == "" {
			return frameErr("hello names another protocol_version or no helper_version")
		}
	case Trying:
		if !isCallID(ev.CallID) {
			return frameErr("trying's call_id is not 1 to 255 bytes of printable ASCII with no space")
		}
	case Heard:
		if len(ev.PCMU) != FrameBytes {
			return frameErr("audio's \"pcmu\" is not 160 bytes")
		}
	case KeySent:
		if len(ev.ID) == 0 || len(ev.ID) > MaxKeyID {
			return frameErr("key_sent's id is not 1 to 64 bytes")
		}
	case KeyFailed:
		if len(ev.ID) == 0 || len(ev.ID) > MaxKeyID {
			return frameErr("key_failed's id is not 1 to 64 bytes")
		}
		if ev.Reason != KeyNotNegotiated && ev.Reason != KeyCallEnded {
			return frameErr("key_failed's reason is not one the contract names")
		}
	case Failed:
		return validateFailed(ev)
	case Ended:
		return validateEnded(ev)
	case Log:
		if ev.Level != LevelInfo && ev.Level != LevelWarn {
			return frameErr("log's level is not info or warn")
		}
		if len(ev.Message) > MaxText {
			return frameErr("log's message is longer than 512 bytes")
		}
	case Error:
		if ev.Code != CodeBadRequest && ev.Code != CodeInternal {
			return frameErr("error's code is not bad_request or internal")
		}
		if len(ev.Message) > MaxText {
			return frameErr("error's message is longer than 512 bytes")
		}
	}
	return nil
}

func validateFailed(f Failed) error {
	switch f.Reason {
	case ReasonUnreachable, ReasonRejected, ReasonUnauthorized, ReasonNoAnswerFromCarrier,
		ReasonSRTPNotAgreed, ReasonMediaNotAgreed, ReasonConnectionLost:
	default:
		return frameErr("failed's reason is not one the contract names")
	}
	// unreachable is sent false, and only it is.
	if (f.Reason == ReasonUnreachable) == f.Sent {
		return frameErr("failed's sent does not fit its reason")
	}
	switch f.Reason {
	case ReasonRejected:
		if f.Status == nil {
			return frameErr("failed rejected with no status")
		}
	case ReasonUnreachable, ReasonNoAnswerFromCarrier, ReasonSRTPNotAgreed, ReasonMediaNotAgreed, ReasonConnectionLost:
		if f.Status != nil {
			return frameErr("failed %s with a status", f.Reason)
		}
	}
	if f.Status != nil && (*f.Status < 300 || *f.Status > 699) {
		return frameErr("failed's status is not 300 to 699")
	}
	if len(f.Detail) > MaxText {
		return frameErr("failed's detail is longer than 512 bytes")
	}
	return nil
}

func validateEnded(e Ended) error {
	switch e.By {
	case ByRemote:
		if !e.Acknowledged {
			return frameErr("ended by remote that is not acknowledged")
		}
	case ByConnectionLost:
		if e.Acknowledged {
			return frameErr("ended by connection_lost that is acknowledged")
		}
	case ByLocal, ByLimit:
	default:
		return frameErr("ended's by is not one the contract names")
	}
	if e.DurationMs < 0 {
		return frameErr("ended's duration_ms is negative")
	}
	return nil
}

// isCallID reports whether s is 1 to MaxCallID bytes of printable ASCII
// with no space, as trying's call_id must be.
func isCallID(s string) bool {
	if len(s) < 1 || len(s) > MaxCallID {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
