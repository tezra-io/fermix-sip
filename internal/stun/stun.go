// Package stun asks a STUN server (RFC 5389) for this computer's public IPv4
// address: one Binding request, retransmitted inside its own deadline, and
// the XOR-MAPPED-ADDRESS of the answer.
package stun

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const (
	magicCookie      = 0x2112A442
	headerBytes      = 20
	bindingRequest   = 0x0001
	bindingSuccess   = 0x0101
	bindingError     = 0x0111
	xorMappedAddress = 0x0020
	familyIPv4       = 0x01
)

// retransmits are when, after the first send, the request is sent again:
// RFC 5389's RTO of 500 ms, doubled.
var retransmits = []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond}

// ErrNoAnswer is a server that sent no usable answer before the deadline.
var ErrNoAnswer = errors.New("stun: no answer")

// TransactionID is a Binding request's 96-bit id.
type TransactionID [12]byte

// NewTransactionID draws a random id.
func NewTransactionID() TransactionID {
	var id TransactionID
	if _, err := rand.Read(id[:]); err != nil {
		panic("stun: no randomness: " + err.Error())
	}
	return id
}

// Request is a Binding request with no attributes.
func Request(id TransactionID) []byte {
	b := make([]byte, headerBytes)
	binary.BigEndian.PutUint16(b[0:], bindingRequest)
	binary.BigEndian.PutUint16(b[2:], 0)
	binary.BigEndian.PutUint32(b[4:], magicCookie)
	copy(b[8:], id[:])
	return b
}

// ParseResponse reads the mapped IPv4 address from a Binding success
// response to the request with id. It refuses anything else.
func ParseResponse(b []byte, id TransactionID) (netip.AddrPort, error) {
	if len(b) < headerBytes {
		return netip.AddrPort{}, fmt.Errorf("stun: %d bytes is not a message", len(b))
	}
	kind := binary.BigEndian.Uint16(b[0:])
	length := int(binary.BigEndian.Uint16(b[2:]))
	if kind&0xC000 != 0 || binary.BigEndian.Uint32(b[4:]) != magicCookie || length%4 != 0 || headerBytes+length != len(b) {
		return netip.AddrPort{}, errors.New("stun: not a STUN message")
	}
	if [12]byte(b[8:20]) != id {
		return netip.AddrPort{}, errors.New("stun: another transaction")
	}
	switch kind {
	case bindingSuccess:
	case bindingError:
		return netip.AddrPort{}, errors.New("stun: the server answered with an error")
	default:
		return netip.AddrPort{}, errors.New("stun: not a Binding response")
	}
	attrs := b[headerBytes:]
	for len(attrs) >= 4 {
		typ := binary.BigEndian.Uint16(attrs[0:])
		size := int(binary.BigEndian.Uint16(attrs[2:]))
		padded := (size + 3) &^ 3
		if 4+padded > len(attrs) {
			return netip.AddrPort{}, errors.New("stun: an attribute runs past the message")
		}
		value := attrs[4 : 4+size]
		if typ == xorMappedAddress {
			return parseXORMapped(value)
		}
		attrs = attrs[4+padded:]
	}
	return netip.AddrPort{}, errors.New("stun: the answer has no XOR-MAPPED-ADDRESS")
}

func parseXORMapped(v []byte) (netip.AddrPort, error) {
	if len(v) < 4 || v[1] != familyIPv4 || len(v) != 8 {
		return netip.AddrPort{}, errors.New("stun: the mapped address is not IPv4")
	}
	port := binary.BigEndian.Uint16(v[2:]) ^ uint16(magicCookie>>16)
	var ip [4]byte
	binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(v[4:])^magicCookie)
	return netip.AddrPortFrom(netip.AddrFrom4(ip), port), nil
}

// Discover sends one Binding request from conn to server and waits for its
// answer until deadline, sending it again at retransmits. A packet from
// another address or for another transaction is ignored. It returns when
// ctx is done, with ctx's error.
func Discover(ctx context.Context, conn net.PacketConn, server netip.AddrPort, deadline time.Time) (netip.AddrPort, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	id := NewTransactionID()
	req := Request(id)
	to := net.UDPAddrFromAddrPort(server)
	start := time.Now()
	sends := append([]time.Duration{0}, retransmits...)
	buf := make([]byte, 1500)
	for i := 0; ; {
		if i < len(sends) && time.Since(start) >= sends[i] {
			if _, err := conn.WriteTo(req, to); err != nil {
				return netip.AddrPort{}, fmt.Errorf("stun: send: %w", err)
			}
			i++
		}
		wake := deadline
		if i < len(sends) {
			if next := start.Add(sends[i]); next.Before(wake) {
				wake = next
			}
		}
		if err := conn.SetReadDeadline(wake); err != nil {
			return netip.AddrPort{}, err
		}
		n, from, err := conn.ReadFrom(buf)
		if ctx.Err() != nil {
			return netip.AddrPort{}, ctx.Err()
		}
		if err != nil {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				return netip.AddrPort{}, fmt.Errorf("stun: receive: %w", err)
			}
			if !time.Now().Before(deadline) {
				return netip.AddrPort{}, ErrNoAnswer
			}
			continue
		}
		if !sameAddr(from, server) {
			continue
		}
		mapped, err := ParseResponse(buf[:n], id)
		if err != nil {
			continue
		}
		return mapped, nil
	}
}

func sameAddr(from net.Addr, want netip.AddrPort) bool {
	udp, ok := from.(*net.UDPAddr)
	if !ok {
		return false
	}
	got := udp.AddrPort()
	return got.Addr().Unmap() == want.Addr().Unmap() && got.Port() == want.Port()
}
