// Command stand_in is a stand-in carrier for the engine's opt-in end-to-end
// test: the same scripted TLS SIP server on 127.0.0.1 the helper's own
// tests use (internal/standin), as a process.
//
// It writes one JSON line to stdout naming where it listens and the
// throwaway CA that issued its certificate, the dial's server and
// roots_pem:
//
//	{"host":"127.0.0.1","port":49152,"roots_pem":"-----BEGIN CERTIFICATE-----\n...","username":"stand-in","password":"..."}
//
// When its stdin ends it writes one JSON line of what it observed and exits
// 0. Any failure exits 1 with one line on stderr. It is an example, so no
// release carries it:
//
//	go build -o stand_in ./examples/stand_in
//	stand_in -ring -echo
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/tezra-io/fermix-sip/internal/standin"
)

type ready struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	RootsPEM string `json:"roots_pem"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type observed struct {
	Invites          int    `json:"invites"`
	FirstContactUser string `json:"first_invite_contact_user"`
	FirstHadAuth     bool   `json:"first_invite_had_credentials"`
	AuthOK           bool   `json:"auth_ok"`
	Answered         bool   `json:"answered"`
	Acks             int    `json:"acks_2xx"`
	Cancels          int    `json:"cancels"`
	Byes             int    `json:"byes"`
	ByeAnswer        int    `json:"bye_answer"`
	FramesHeard      int    `json:"frames_received"`
	SilentFrames     int    `json:"silent_frames_received"`
	KeyEvents        []int  `json:"key_events"`
	Packets          int    `json:"packets"`
	BadPackets       int    `json:"bad_packets"`
	FramesSent       int    `json:"frames_sent"`
	FirstOffer       string `json:"first_offer"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "stand_in:", err)
		os.Exit(1)
	}
}

func run() error {
	var s standin.Script
	flag.StringVar(&s.Username, "username", "stand-in", "the username the digest must prove (an invented value)")
	flag.StringVar(&s.Password, "password", "invented-stand-in-password", "the password the digest must prove (an invented value)")
	flag.BoolVar(&s.Ring, "ring", false, "send 180 Ringing")
	answer := flag.Bool("answer", true, "answer 200 OK")
	flag.DurationVar(&s.AnswerAfter, "answer-after", 0, "wait this long before answering")
	flag.IntVar(&s.Refuse, "refuse", 0, "refuse with this final status instead")
	flag.StringVar(&s.RefuseReason, "reason", "Forbidden", "the refusal's reason phrase")
	flag.BoolVar(&s.Silent, "silent", false, "answer nothing at all")
	flag.BoolVar(&s.Echo, "echo", false, "send back the audio that arrives")
	flag.BoolVar(&s.NoMedia, "no-media", false, "send no audio")
	flag.BoolVar(&s.IgnoreBye, "ignore-bye", false, "never answer the helper's BYE")
	flag.BoolVar(&s.NoTelephoneEvent, "no-telephone-event", false, "answer without telephone-event")
	flag.IntVar(&s.EventPT, "event-pt", 0, "answer telephone-event on this payload type")
	flag.BoolVar(&s.PlainRTP, "plain-rtp", false, "answer unencrypted RTP/AVP")
	flag.BoolVar(&s.NoPCMU, "no-pcmu", false, "answer PCMA only, with no PCMU")
	flag.DurationVar(&s.HangupAfter, "hangup-after", 0, "send BYE this long after answering")
	flag.DurationVar(&s.DropAfter, "drop-after", 0, "drop the connection this long after answering")
	flag.Parse()
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flag.Args())
	}
	s.Answer = *answer && s.Refuse == 0
	c, err := standin.Start(s)
	if err != nil {
		return err
	}
	defer c.Close()
	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	if err := out.Encode(ready{Host: "127.0.0.1", Port: c.Port(), RootsPEM: c.RootsPEM(), Username: s.Username, Password: s.Password}); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		return err
	}
	// Report once every connection the helper opened is closed again, so a
	// hang-up in flight lands first.
	c.Wait(5*time.Second, func(r *standin.Record) bool { return r.ConnClosed >= r.Connections })
	return out.Encode(summarize(c.Snapshot()))
}

func summarize(r standin.Record) observed {
	o := observed{
		Invites: len(r.Invites), AuthOK: r.AuthOK, Answered: r.Answered, Acks: r.Acks2xx,
		Cancels: r.Cancels, Byes: r.Byes, ByeAnswer: r.ByeAnswer, Packets: r.Packets,
		BadPackets: r.BadPackets, FramesSent: len(r.SentFrames), KeyEvents: []int{},
	}
	if len(r.Invites) > 0 {
		o.FirstContactUser = r.Invites[0].ContactUser
		o.FirstHadAuth = r.Invites[0].HasAuth
		o.FirstOffer = r.Invites[0].Offer
	}
	for _, f := range r.Frames {
		silent := true
		for _, b := range f {
			if b != 0xFF {
				silent = false
				break
			}
		}
		if silent {
			o.SilentFrames++
		} else {
			o.FramesHeard++
		}
	}
	for _, d := range r.DTMF {
		if d.Marker {
			o.KeyEvents = append(o.KeyEvents, int(d.Event))
		}
	}
	return o
}
