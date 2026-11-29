package stun

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// answer builds a Binding success response for req naming mapped, as a
// server writes it: XOR-MAPPED-ADDRESS after an unrelated attribute.
func answer(req []byte, mapped netip.AddrPort) []byte {
	b := make([]byte, 20, 64)
	binary.BigEndian.PutUint16(b[0:], 0x0101)
	copy(b[4:20], req[4:20])
	// SOFTWARE, 5 bytes, padded to 8.
	b = append(b, 0x80, 0x22, 0x00, 0x05, 's', 't', 'a', 'n', 'd', 0, 0, 0)
	v := make([]byte, 12)
	binary.BigEndian.PutUint16(v[0:], 0x0020)
	binary.BigEndian.PutUint16(v[2:], 8)
	v[5] = 0x01
	binary.BigEndian.PutUint16(v[6:], mapped.Port()^0x2112)
	ip := mapped.Addr().As4()
	binary.BigEndian.PutUint32(v[8:], binary.BigEndian.Uint32(ip[:])^0x2112A442)
	b = append(b, v...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20))
	return b
}

type server struct {
	conn *net.UDPConn
	seen chan []byte
}

func startServer(t *testing.T, reply func(s *server, n int, req []byte, from *net.UDPAddr)) *server {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{conn: conn, seen: make(chan []byte, 16)}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for n := 1; ; n++ {
			size, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:size]...)
			s.seen <- req
			reply(s, n, req, from)
		}
	}()
	return s
}

func (s *server) addr() netip.AddrPort { return s.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

func client(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

var publicAddr = netip.MustParseAddrPort("198.51.100.7:40000")

func TestDiscoverReadsTheXORMappedAddress(t *testing.T) {
	s := startServer(t, func(s *server, _ int, req []byte, from *net.UDPAddr) {
		s.conn.WriteToUDP(answer(req, publicAddr), from)
	})
	got, err := Discover(context.Background(), client(t), s.addr(), time.Now().Add(10*time.Second))
	if err != nil || got != publicAddr {
		t.Fatalf("got %v %v", got, err)
	}
	req := <-s.seen
	if len(req) != 20 || binary.BigEndian.Uint16(req) != 0x0001 || binary.BigEndian.Uint32(req[4:]) != 0x2112A442 {
		t.Fatalf("not a Binding request: %x", req)
	}
}

func TestDiscoverRetransmitsWithinOneTransaction(t *testing.T) {
	s := startServer(t, func(s *server, n int, req []byte, from *net.UDPAddr) {
		if n == 1 {
			return // the first send is lost
		}
		s.conn.WriteToUDP(answer(req, publicAddr), from)
	})
	got, err := Discover(context.Background(), client(t), s.addr(), time.Now().Add(10*time.Second))
	if err != nil || got != publicAddr {
		t.Fatalf("got %v %v", got, err)
	}
	first, second := <-s.seen, <-s.seen
	if string(first[8:20]) != string(second[8:20]) {
		t.Fatal("a retransmission used another transaction id")
	}
}

func TestDiscoverIgnoresStrangersAndOtherTransactions(t *testing.T) {
	stranger := client(t)
	s := startServer(t, func(s *server, _ int, req []byte, from *net.UDPAddr) {
		wrong := append([]byte(nil), req...)
		wrong[19] ^= 0xFF
		s.conn.WriteToUDP(answer(wrong, netip.MustParseAddrPort("203.0.113.1:1")), from)
		stranger.WriteToUDP(answer(req, netip.MustParseAddrPort("203.0.113.2:2")), from)
		s.conn.WriteToUDP([]byte("not stun at all, not stun at all"), from)
		s.conn.WriteToUDP(answer(req, publicAddr), from)
	})
	got, err := Discover(context.Background(), client(t), s.addr(), time.Now().Add(10*time.Second))
	if err != nil || got != publicAddr {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestDiscoverGivesUpAtTheDeadline(t *testing.T) {
	s := startServer(t, func(*server, int, []byte, *net.UDPAddr) {})
	start := time.Now()
	_, err := Discover(context.Background(), client(t), s.addr(), start.Add(3*time.Second))
	if err != ErrNoAnswer {
		t.Fatalf("err %v", err)
	}
	if elapsed := time.Since(start); elapsed < 3*time.Second || elapsed > 8*time.Second {
		t.Fatalf("gave up after %v", elapsed)
	}
	sends := 0
	for len(s.seen) > 0 {
		<-s.seen
		sends++
	}
	if sends != 3 {
		t.Fatalf("%d sends, want 3", sends)
	}
}

func TestDiscoverStopsWhenTheContextEnds(t *testing.T) {
	s := startServer(t, func(*server, int, []byte, *net.UDPAddr) {})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-s.seen; cancel() }()
	_, err := Discover(ctx, client(t), s.addr(), time.Now().Add(time.Minute))
	if err != context.Canceled {
		t.Fatalf("err %v", err)
	}
}

func TestParseResponseRefusesMalformedMessages(t *testing.T) {
	id := NewTransactionID()
	req := Request(id)
	good := answer(req, publicAddr)
	if got, err := ParseResponse(good, id); err != nil || got != publicAddr {
		t.Fatalf("good: %v %v", got, err)
	}
	cases := map[string][]byte{
		"short":       good[:10],
		"bad cookie":  func() []byte { b := append([]byte(nil), good...); b[4] ^= 1; return b }(),
		"bad length":  func() []byte { b := append([]byte(nil), good...); b[3]++; return b }(),
		"truncated":   good[:len(good)-4],
		"error class": func() []byte { b := append([]byte(nil), good...); b[1] = 0x11; return b }(),
		"request":     req,
		"no mapped":   func() []byte { b := append([]byte(nil), good[:32]...); b[3] = 12; return b }(),
		"ipv6 family": func() []byte { b := append([]byte(nil), good...); b[len(b)-7] = 0x02; return b }(),
	}
	for name, b := range cases {
		if _, err := ParseResponse(b, id); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
