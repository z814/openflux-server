package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socks5Version        = 0x05
	socksNoAuth          = 0x00
	socksCmdConnect      = 0x01
	socksCmdUDPAssociate = 0x03
	socksAtypIPv4        = 0x01
	socksAtypDomain      = 0x03
	socksAtypIPv6        = 0x04
	socksAuthUserPass    = 0x02
	socksUserPassVersion = 0x01

	socksReplySuccess             = 0x00
	socksReplyGeneralFailure      = 0x01
	socksReplyHostUnreachable     = 0x04
	socksReplyConnRefused         = 0x05
	socksReplyTTLExpired          = 0x06
	socksReplyCommandNotSupported = 0x07
	socksReplyAddrNotSupported    = 0x08
)

var socksReplyText = map[byte]string{
	socksReplyGeneralFailure:      "general SOCKS server failure",
	socksReplyHostUnreachable:     "host unreachable",
	socksReplyConnRefused:         "connection refused",
	socksReplyTTLExpired:          "TTL expired",
	socksReplyCommandNotSupported: "command not supported",
	socksReplyAddrNotSupported:    "address type not supported",
}

func encodeSocksAddress(host string, port int) []byte {
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(append([]byte{socksAtypIPv4}, v4...), 0, 0)
			out[len(out)-2], out[len(out)-1] = byte(port>>8), byte(port)
			return out
		}
		out = append(append([]byte{socksAtypIPv6}, ip.To16()...), 0, 0)
		out[len(out)-2], out[len(out)-1] = byte(port>>8), byte(port)
		return out
	}
	if len(host) > 255 {
		host = host[:255]
	}
	out = append([]byte{socksAtypDomain, byte(len(host))}, []byte(host)...)
	return append(out, byte(port>>8), byte(port))
}

func decodeSocksAddress(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case socksAtypIPv4:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	case socksAtypIPv6:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	case socksAtypDomain:
		n := make([]byte, 1)
		if _, err := io.ReadFull(r, n); err != nil {
			return "", err
		}
		buf := make([]byte, n[0])
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	default:
		return "", fmt.Errorf("unknown SOCKS address type %d", atyp)
	}
}

// Upstream is a SOCKS5 proxy that the exit node sends its client-facing egress through.
//
// An Upstream wraps the connections the exit makes *to the real destination* on behalf of
// the client, so the client's traffic leaves from the proxy's address while the transport
// keeps talking to its provider directly (the node's own carrier links stay untouched).
//
// Typical deployment: a node on a home or datacenter address that carrier links work from,
// while the traffic it carries for clients goes out through an operator-controlled proxy
// (typically a local xray/3x-ui inbound with UDP enabled).
type Upstream struct {
	addr     string
	username string
	password string
	timeout  time.Duration
}

// NewUpstreamSocks5 builds an Upstream pointing at a SOCKS5 listener. Empty credentials
// mean no-auth, which is what a 3x-ui/xray socks inbound bound to loopback uses.
func NewUpstreamSocks5(addr, username, password string) *Upstream {
	return &Upstream{addr: addr, username: username, password: password, timeout: 15 * time.Second}
}

// ParseUpstream accepts socks5://[user:pass@]host:port (socks5h and socks are accepted as
// aliases) and a bare host:port. The scheme is deliberately limited to SOCKS5: an HTTP
// CONNECT proxy cannot carry the UDP flows calls need, so accepting it here would only
// produce a node whose calls silently fail.
func ParseUpstream(raw string) (*Upstream, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty proxy address")
	}
	if !strings.Contains(raw, "://") {
		if _, _, err := net.SplitHostPort(raw); err != nil {
			return nil, fmt.Errorf("proxy %q: want socks5://[user:pass@]host:port", raw)
		}
		return NewUpstreamSocks5(raw, "", ""), nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("proxy %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h", "socks":
	default:
		return nil, fmt.Errorf("proxy %q: unsupported scheme %q (only socks5 carries UDP)", raw, u.Scheme)
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "1080")
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	return NewUpstreamSocks5(host, user, pass), nil
}

// Addr is the proxy's host:port, for logs.
func (u *Upstream) Addr() string { return u.addr }

// DialContext opens a TCP stream to addr through the proxy (SOCKS5 CONNECT).
func (u *Upstream) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("upstream socks5 %s: network %q not supported here, use DialUDP", u.addr, network)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", u.addr)
	if err != nil {
		return nil, fmt.Errorf("upstream socks5 %s: %w", u.addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else if u.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(u.timeout))
	}
	if _, err := u.handshake(conn, socksCmdConnect, addr); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream socks5 %s: %w", u.addr, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// DialUDP opens a UDP association to addr through the proxy (SOCKS5 UDP ASSOCIATE).
//
// The returned conn behaves like a datagram connection to that one destination: every
// Write is prefixed with the SOCKS5 UDP header, and Read strips it back off. One relay
// socket per flow keeps the bookkeeping trivial and bounds the cost at the flow cap the
// exit already enforces; the association lives exactly as long as the control connection,
// so Close tears down both.
func (u *Upstream) DialUDP(ctx context.Context, addr string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("upstream socks5 %s: bad destination %q: %w", u.addr, addr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, fmt.Errorf("upstream socks5 %s: bad destination port %q", u.addr, portText)
	}

	var d net.Dialer
	ctrl, err := d.DialContext(ctx, "tcp", u.addr)
	if err != nil {
		return nil, fmt.Errorf("upstream socks5 %s: %w", u.addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = ctrl.SetDeadline(deadline)
	} else if u.timeout > 0 {
		_ = ctrl.SetDeadline(time.Now().Add(u.timeout))
	}
	bound, err := u.handshake(ctrl, socksCmdUDPAssociate, "")
	if err != nil {
		ctrl.Close()
		return nil, fmt.Errorf("upstream socks5 %s: udp associate: %w", u.addr, err)
	}
	_ = ctrl.SetDeadline(time.Time{})

	relayAddr, err := u.relayAddress(bound)
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	relay, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		ctrl.Close()
		return nil, fmt.Errorf("upstream socks5 %s: udp relay %s: %w", u.addr, relayAddr, err)
	}
	return &socksUDPConn{
		ctrl:     ctrl,
		relay:    relay,
		target:   encodeSocksAddress(host, port),
		targetID: addr,
	}, nil
}

// DialUDPContext adapts DialUDP to the (ctx, network, addr) shape a tunnel dialer is set up
// with, so the exit can install this as both its TCP and UDP egress in one line.
func (u *Upstream) DialUDPContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "udp", "udp4", "udp6":
	default:
		return nil, fmt.Errorf("upstream socks5 %s: network %q not supported here, use DialContext", u.addr, network)
	}
	return u.DialUDP(ctx, addr)
}

// relayAddress turns the BND.ADDR/BND.PORT of an UDP ASSOCIATE reply into something
// dialable. Servers that do not know which interface the client will use answer 0.0.0.0,
// which means "the address you already reached me on" - the same convention SOCKS5 uses
// for a CONNECT reply.
func (u *Upstream) relayAddress(bound string) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(bound)
	if err != nil {
		return nil, fmt.Errorf("upstream socks5 %s: bad relay address %q: %w", u.addr, bound, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("upstream socks5 %s: bad relay port %q", u.addr, portText)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		proxyHost, _, err := net.SplitHostPort(u.addr)
		if err != nil {
			return nil, fmt.Errorf("upstream socks5 %s: %w", u.addr, err)
		}
		ip = net.ParseIP(proxyHost)
		if ip == nil {
			resolved, rerr := net.LookupIP(proxyHost)
			if rerr != nil || len(resolved) == 0 {
				return nil, fmt.Errorf("upstream socks5 %s: cannot resolve proxy host %q", u.addr, proxyHost)
			}
			ip = resolved[0]
		}
	}
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

// handshake performs the method negotiation and one request (CONNECT or UDP ASSOCIATE),
// returning the bound address from the reply. An empty target asks the proxy to pick one,
// which is what UDP ASSOCIATE needs.
func (u *Upstream) handshake(conn net.Conn, cmd byte, target string) (string, error) {
	method := byte(socksNoAuth)
	if u.username != "" {
		method = socksAuthUserPass
	}
	greeting := []byte{socks5Version, 1, method}
	if _, err := conn.Write(greeting); err != nil {
		return "", fmt.Errorf("greeting: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return "", fmt.Errorf("greeting reply: %w", err)
	}
	if reply[0] != socks5Version {
		return "", fmt.Errorf("unexpected SOCKS version %d", reply[0])
	}
	switch reply[1] {
	case socksNoAuth:
	case socksAuthUserPass:
		if u.username == "" {
			return "", errors.New("proxy demands username/password, none configured")
		}
		if err := u.authenticate(conn); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("proxy accepted no offered auth method (wants %d)", reply[1])
	}

	request := []byte{socks5Version, cmd, 0x00}
	if target == "" {
		request = append(request, socksAtypIPv4, 0, 0, 0, 0, 0, 0)
	} else {
		host, portText, err := net.SplitHostPort(target)
		if err != nil {
			return "", fmt.Errorf("bad target %q: %w", target, err)
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			return "", fmt.Errorf("bad target port %q", portText)
		}
		request = append(request, encodeSocksAddress(host, port)...)
	}
	if _, err := conn.Write(request); err != nil {
		return "", fmt.Errorf("request: %w", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", fmt.Errorf("reply: %w", err)
	}
	if head[0] != socks5Version {
		return "", fmt.Errorf("unexpected SOCKS version %d in reply", head[0])
	}
	if head[1] != socksReplySuccess {
		if text, ok := socksReplyText[head[1]]; ok {
			return "", fmt.Errorf("%s (%s)", text, target)
		}
		return "", fmt.Errorf("SOCKS request failed with code %d", head[1])
	}
	bound, err := decodeSocksAddress(conn, head[3])
	if err != nil {
		return "", err
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", err
	}
	return net.JoinHostPort(bound, strconv.Itoa(int(portBuf[0])<<8|int(portBuf[1]))), nil
}

// authenticate runs RFC 1929 username/password auth.
func (u *Upstream) authenticate(conn net.Conn) error {
	if len(u.username) > 255 || len(u.password) > 255 {
		return errors.New("proxy credentials longer than 255 bytes")
	}
	msg := []byte{socksUserPassVersion, byte(len(u.username))}
	msg = append(msg, u.username...)
	msg = append(msg, byte(len(u.password)))
	msg = append(msg, u.password...)
	if _, err := conn.Write(msg); err != nil {
		return fmt.Errorf("auth request: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("auth reply: %w", err)
	}
	if reply[1] != 0x00 {
		return fmt.Errorf("proxy rejected credentials (status %d)", reply[1])
	}
	return nil
}

// socksUDPConn is one UDP association to one destination, carried over a SOCKS5 relay.
type socksUDPConn struct {
	ctrl     net.Conn
	relay    *net.UDPConn
	target   []byte // ATYP + ADDR + PORT, as the relay wants it
	targetID string

	closeOnce sync.Once
}

func (c *socksUDPConn) Read(b []byte) (int, error) {
	buf := make([]byte, 64*1024)
	for {
		n, _, err := c.relay.ReadFromUDP(buf)
		if err != nil {
			return 0, err
		}
		// RSV(2) FRAG(1) ATYP ADDR PORT DATA. Fragmented datagrams are rare and the relay
		// would have to reassemble them; dropping beats handing the caller half a packet.
		if n < 5 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue
		}
		addrLen, ok := socksAddressPayloadLen(buf[3], buf[4:])
		if !ok {
			continue
		}
		payload := buf[4+addrLen : n]
		return copy(b, payload), nil
	}
}

func (c *socksUDPConn) Write(b []byte) (int, error) {
	pkt := make([]byte, 0, 3+len(c.target)+len(b))
	pkt = append(pkt, 0, 0, 0) // RSV, FRAG
	pkt = append(pkt, c.target...)
	pkt = append(pkt, b...)
	if _, err := c.relay.Write(pkt); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *socksUDPConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.relay.Close()
		if cerr := c.ctrl.Close(); err == nil {
			err = cerr
		}
	})
	return err
}

func (c *socksUDPConn) LocalAddr() net.Addr  { return c.relay.LocalAddr() }
func (c *socksUDPConn) RemoteAddr() net.Addr { return c.relay.RemoteAddr() }

func (c *socksUDPConn) SetDeadline(t time.Time) error {
	if err := c.relay.SetReadDeadline(t); err != nil {
		return err
	}
	return c.relay.SetWriteDeadline(t)
}

func (c *socksUDPConn) SetReadDeadline(t time.Time) error {
	return c.relay.SetReadDeadline(t)
}

func (c *socksUDPConn) SetWriteDeadline(t time.Time) error {
	return c.relay.SetWriteDeadline(t)
}

// socksAddressPayloadLen reports how many bytes the address field after ATYP occupies,
// so the UDP header can be skipped without decoding it into a string on every packet.
func socksAddressPayloadLen(atyp byte, rest []byte) (int, bool) {
	switch atyp {
	case socksAtypIPv4:
		if len(rest) < 4+2 {
			return 0, false
		}
		return 4 + 2, true
	case socksAtypIPv6:
		if len(rest) < 16+2 {
			return 0, false
		}
		return 16 + 2, true
	case socksAtypDomain:
		if len(rest) < 1 {
			return 0, false
		}
		n := int(rest[0])
		if len(rest) < 1+n+2 {
			return 0, false
		}
		return 1 + n + 2, true
	default:
		return 0, false
	}
}
