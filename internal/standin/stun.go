package standin

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
)

// StunServer answers STUN Binding requests on 127.0.0.1 with a mapped
// address it is told to give, as a carrier's address-discovery server would
// give a NATed client its public one.
type StunServer struct {
	conn     *net.UDPConn
	mapped   netip.AddrPort
	silent   bool
	requests atomic.Int64
}

// StartStun listens on 127.0.0.1. silent servers never answer.
func StartStun(mapped netip.AddrPort, silent bool) (*StunServer, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	s := &StunServer{conn: conn, mapped: mapped, silent: silent}
	go s.serve()
	return s, nil
}

// Port is the server's UDP port.
func (s *StunServer) Port() int { return s.conn.LocalAddr().(*net.UDPAddr).Port }

// Requests is how many Binding requests arrived.
func (s *StunServer) Requests() int64 { return s.requests.Load() }

// Close stops the server.
func (s *StunServer) Close() error { return s.conn.Close() }

func (s *StunServer) serve() {
	buf := make([]byte, 1500)
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := buf[:n]
		if n < 20 || binary.BigEndian.Uint16(req) != 0x0001 || binary.BigEndian.Uint32(req[4:]) != 0x2112A442 {
			continue
		}
		s.requests.Add(1)
		if s.silent {
			continue
		}
		res := make([]byte, 32)
		binary.BigEndian.PutUint16(res[0:], 0x0101)
		binary.BigEndian.PutUint16(res[2:], 12)
		copy(res[4:20], req[4:20])
		binary.BigEndian.PutUint16(res[20:], 0x0020)
		binary.BigEndian.PutUint16(res[22:], 8)
		res[25] = 0x01
		binary.BigEndian.PutUint16(res[26:], s.mapped.Port()^0x2112)
		ip := s.mapped.Addr().As4()
		binary.BigEndian.PutUint32(res[28:], binary.BigEndian.Uint32(ip[:])^0x2112A442)
		_, _ = s.conn.WriteToUDP(res, from)
	}
}
