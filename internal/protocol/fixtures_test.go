package protocol

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/tezra-io/fermix-sip/internal/version"
)

const fixtureDir = "../../protocol/fixtures"

type fixture struct {
	name string
	data []byte
}

func loadFixtures(t *testing.T) []fixture {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(fixtureDir, "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no fixtures under %s: %v", fixtureDir, err)
	}
	sort.Strings(paths)
	out := make([]fixture, 0, len(paths))
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fixture{name: filepath.Base(p), data: data})
	}
	return out
}

// Every fixture is one line, decodes as an op or an event, and re-encodes to
// the same bytes, trailing newline included.
func TestFixturesRoundTripByteForByte(t *testing.T) {
	for _, f := range loadFixtures(t) {
		t.Run(f.name, func(t *testing.T) {
			if bytes.Count(f.data, []byte("\n")) != 1 || !bytes.HasSuffix(f.data, []byte("\n")) {
				t.Fatalf("fixture is not exactly one newline-terminated line")
			}
			line := f.data[:len(f.data)-1]
			var again []byte
			if bytes.HasPrefix(line, []byte(`{"op"`)) {
				op, err := DecodeOp(line)
				if err != nil {
					t.Fatalf("decode op: %v", err)
				}
				again = EncodeOp(op)
			} else {
				ev, err := DecodeEvent(line)
				if err != nil {
					t.Fatalf("decode event: %v", err)
				}
				if err := ValidateEvent(ev); err != nil {
					t.Fatalf("validate event: %v", err)
				}
				again = EncodeEvent(ev)
			}
			if !bytes.Equal(again, f.data) {
				t.Fatalf("re-encoded differs:\n got %q\nwant %q", again, f.data)
			}
		})
	}
}

// The ops in the fixtures validate, except the stand-in dial, whose
// roots_pem is invented text and holds no certificate.
func TestFixtureOpsValidate(t *testing.T) {
	for _, f := range loadFixtures(t) {
		if !bytes.HasPrefix(f.data, []byte(`{"op"`)) {
			continue
		}
		op, err := DecodeOp(bytes.TrimSuffix(f.data, []byte("\n")))
		if err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
		err = Validate(op)
		if f.name == "dial_stand_in.json" {
			if err == nil {
				t.Fatalf("%s: an invented roots_pem validated", f.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", f.name, err)
		}
	}
}

// Every op and event the contract's tables name has a fixture, and every
// fixture is one of them.
func TestEveryDocumentedFrameHasAFixture(t *testing.T) {
	doc, err := os.ReadFile("../../protocol/PROTOCOL.md")
	if err != nil {
		t.Fatal(err)
	}
	events := tableNames(t, string(doc), "## Events the helper sends", "## Ops the daemon sends")
	ops := tableNames(t, string(doc), "## Ops the daemon sends", "")
	seenEvents := map[string]bool{}
	seenOps := map[string]bool{}
	for _, f := range loadFixtures(t) {
		line := bytes.TrimSuffix(f.data, []byte("\n"))
		if op, err := DecodeOp(line); err == nil {
			seenOps[OpName(op)] = true
			continue
		}
		ev, err := DecodeEvent(line)
		if err != nil {
			t.Fatalf("%s is neither an op nor an event", f.name)
		}
		seenEvents[EventName(ev)] = true
	}
	for _, name := range events {
		if !seenEvents[name] {
			t.Errorf("event %q has no fixture", name)
		}
	}
	for _, name := range ops {
		if !seenOps[name] {
			t.Errorf("op %q has no fixture", name)
		}
	}
	if len(seenEvents) != len(events) || len(seenOps) != len(ops) {
		t.Errorf("fixtures name frames the tables do not: events %v ops %v", seenEvents, seenOps)
	}
}

var tableRow = regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\|")

func tableNames(t *testing.T, doc, from, to string) []string {
	t.Helper()
	start := strings.Index(doc, from)
	if start < 0 {
		t.Fatalf("PROTOCOL.md has no %q", from)
	}
	section := doc[start:]
	if to != "" {
		end := strings.Index(section, to)
		if end < 0 {
			t.Fatalf("PROTOCOL.md has no %q", to)
		}
		section = section[:end]
	}
	var names []string
	for _, m := range tableRow.FindAllStringSubmatch(section, -1) {
		names = append(names, m[1])
	}
	if len(names) == 0 {
		t.Fatalf("no table rows under %q", from)
	}
	return names
}

// protocol_version is the one PROTOCOL.md states.
func TestVersionIsTheDocumentedOne(t *testing.T) {
	doc, err := os.ReadFile("../../protocol/PROTOCOL.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("`protocol_version`, currently \\*\\*(\\d+)\\*\\*").FindSubmatch(doc)
	if m == nil {
		t.Fatal("PROTOCOL.md states no protocol_version")
	}
	v, _ := strconv.Atoi(string(m[1]))
	if v != Version {
		t.Fatalf("PROTOCOL.md says %d, the codec %d", v, Version)
	}
}

// This build's hello is hello.json byte for byte, but for helper_version.
func TestHelloIsTheFixtureButForHelperVersion(t *testing.T) {
	want, err := os.ReadFile(filepath.Join(fixtureDir, "hello.json"))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := DecodeEvent(bytes.TrimSuffix(want, []byte("\n")))
	if err != nil {
		t.Fatal(err)
	}
	fixtureHello := ev.(Hello)
	fixtureHello.HelperVersion = version.Helper
	got := EncodeEvent(Hello{ProtocolVersion: Version, HelperVersion: version.Helper})
	if !bytes.Equal(got, EncodeEvent(fixtureHello)) {
		t.Fatalf("hello %q differs from the fixture's shape", got)
	}
}
