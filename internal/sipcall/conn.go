package sipcall

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"
)

const (
	// connectBudget bounds resolving the carrier's name, connecting and the
	// TLS handshake.
	connectBudget = 10 * time.Second
	// writeBudget bounds one write to the signalling connection.
	writeBudget = 5 * time.Second
	// readChunk is one read from the connection; a SIP message may span
	// several and is bounded by the parser at 64 KiB.
	readChunk = 16 * 1024
)

// resolve finds host's IPv4 address with the system's resolver. An IPv4
// literal resolves to itself.
func resolve(ctx context.Context, host string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
		return addr, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s has no IPv4 address", host)
}

// connectError says why the request could not leave; Detail is the
// helper's words for failed's detail.
type connectError struct {
	Detail string
	Err    error
}

func (e *connectError) Error() string { return e.Detail }
func (e *connectError) Unwrap() error { return e.Err }

// connect opens the call's one TLS connection to the carrier, verified for
// host: against roots when given, the system trust store otherwise.
func connect(ctx context.Context, host string, port int, roots *x509.CertPool) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectBudget)
	defer cancel()
	ip, err := resolve(ctx, host)
	if err != nil {
		return nil, &connectError{Detail: "the carrier's name did not resolve", Err: err}
	}
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{KeepAlive: 15 * time.Second},
		Config: &tls.Config{
			ServerName: host,
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return nil, &connectError{Detail: describeDialError(err), Err: err}
	}
	return conn.(*tls.Conn), nil
}

func describeDialError(err error) string {
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var verify *tls.CertificateVerificationError
	switch {
	case errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &hostname), errors.As(err, &verify):
		return "the carrier's certificate was refused: " + err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "the carrier's address did not answer"
	}
	var alert tls.AlertError
	var recordHeader tls.RecordHeaderError
	if errors.As(err, &alert) || errors.As(err, &recordHeader) {
		return "the TLS handshake with the carrier failed: " + err.Error()
	}
	return "the carrier's address did not answer: " + err.Error()
}

// sipConn is the call's one signalling connection. Every request and
// response the helper sends goes over it, whatever its Request-URI or the
// carrier's Contact names, and the helper never opens another.
type sipConn struct {
	conn   *tls.Conn
	source string

	msgs chan sip.Message
	lost chan struct{}
	quit chan struct{}

	writeMu   sync.Mutex
	closeOnce sync.Once
	wg        sync.WaitGroup
	faults    chan<- string
}

func newSIPConn(conn *tls.Conn, faults chan<- string) *sipConn {
	c := &sipConn{
		conn:   conn,
		source: conn.RemoteAddr().String(),
		msgs:   make(chan sip.Message, 32),
		lost:   make(chan struct{}),
		quit:   make(chan struct{}),
		faults: faults,
	}
	c.wg.Add(1)
	go c.read()
	return c
}

// localAddr is this side's address on the connection: the interface the
// carrier is reached through.
func (c *sipConn) localAddr() netip.AddrPort {
	return c.conn.LocalAddr().(*net.TCPAddr).AddrPort()
}

// read parses messages until the connection ends; lost closes then.
func (c *sipConn) read() {
	defer c.wg.Done()
	defer close(c.lost)
	defer func() {
		if r := recover(); r != nil {
			c.fault(fmt.Sprintf("reading the carrier connection failed: %v", r))
		}
	}()
	stream := sip.NewParser().NewSIPStream()
	defer stream.Close()
	buf := make([]byte, readChunk)
	idle := true
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			return
		}
		data := buf[:n]
		// RFC 5626 keep-alive: a double CRLF between messages is answered
		// with one CRLF.
		if idle && bytes.Equal(data, []byte("\r\n\r\n")) {
			_ = c.writeRaw([]byte("\r\n"))
			continue
		}
		stop := false
		err = stream.ParseSIPStream(data, func(m sip.Message) {
			if stop {
				return
			}
			m.SetSource(c.source)
			select {
			case c.msgs <- m:
			case <-c.quit:
				stop = true
			}
		})
		if stop {
			return
		}
		switch {
		case err == nil:
			idle = true
		case errors.Is(err, sip.ErrParseSipPartial):
			idle = false
		default:
			// A framing error leaves no message boundary to resync on.
			_ = c.conn.Close()
			return
		}
	}
}

func (c *sipConn) fault(msg string) {
	select {
	case c.faults <- msg:
	default:
	}
}

// write sends one message. sent is false only when no byte of it left.
func (c *sipConn) write(m sip.Message) (sent bool, err error) {
	var buf bytes.Buffer
	m.StringWrite(&buf)
	return c.writeBytes(buf.Bytes())
}

func (c *sipConn) writeRaw(b []byte) error {
	_, err := c.writeBytes(b)
	return err
}

func (c *sipConn) writeBytes(b []byte) (bool, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeBudget)); err != nil {
		return false, err
	}
	n, err := c.conn.Write(b)
	return n > 0, err
}

// close ends the connection and waits for its reader.
func (c *sipConn) close() {
	c.closeOnce.Do(func() {
		close(c.quit)
		_ = c.conn.SetDeadline(time.Now().Add(time.Second))
		_ = c.conn.Close()
	})
	c.wg.Wait()
}
