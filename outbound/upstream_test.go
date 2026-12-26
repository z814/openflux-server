package outbound

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseUpstream(t *testing.T) {
	cases := []struct {
		in      string
		addr    string
		user    string
		pass    string
		wantErr bool
	}{
		{in: "socks5://127.0.0.1:10808", addr: "127.0.0.1:10808"},
		{in: "socks5h://user:pa%3Ass@10.0.0.1:1080", addr: "10.0.0.1:1080", user: "user", pass: "pa:ss"},
		{in: "socks5://proxy.lan", addr: "proxy.lan:1080"},
		{in: "127.0.0.1:9050", addr: "127.0.0.1:9050"},
		{in: "http://127.0.0.1:8080", wantErr: true},
		{in: "127.0.0.1", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, c := range cases {
		up, err := ParseUpstream(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("ParseUpstream(%q) = %+v, want error", c.in, up)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseUpstream(%q): %v", c.in, err)
			continue
		}
		if up.Addr() != c.addr || up.username != c.user || up.password != c.pass {
			t.Errorf("ParseUpstream(%q) = %s user=%q pass=%q, want %s user=%q pass=%q",
				c.in, up.Addr(), up.username, up.password, c.addr, c.user, c.pass)
		}
	}
}

func TestUpstreamTCPConnectThroughProxy(t *testing.T) {
	echo := startTCPEcho(t)
	srv := startFakeSocks5(t, "user", "secret")

	up, err := ParseUpstream("socks5://user:secret@" + srv.tcpAddr())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := up.DialContext(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("dial through proxy: %v", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
}

func TestUpstreamUDPAssociateEcho(t *testing.T) {
	echoAddr := startUDPEcho(t)
	srv := startFakeSocks5(t, "", "")

	up, err := ParseUpstream("socks5://" + srv.tcpAddr())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := up.DialUDP(context.Background(), echoAddr)
	if err != nil {
		t.Fatalf("udp associate: %v", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("datagram")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "datagram" {
		t.Fatalf("echo = %q, want datagram", buf[:n])
	}
}

func TestUpstreamRejectsNonTCPDial(t *testing.T) {
	up := NewUpstreamSocks5("127.0.0.1:1", "", "")
	if _, err := up.DialContext(context.Background(), "udp", "1.1.1.1:53"); err == nil {
		t.Fatal("DialContext accepted udp, want error")
	}
}

func TestUpstreamBadCredentialsRejected(t *testing.T) {
	srv := startFakeSocks5(t, "user", "secret")
	up, err := ParseUpstream("socks5://user:wrong@" + srv.tcpAddr())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.DialContext(context.Background(), "tcp", "127.0.0.1:9"); err == nil {
		t.Fatal("dial succeeded with wrong credentials")
	}
}

// startTCPEcho runs a TCP echo server and returns its address.
func startTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startUDPEcho runs a UDP echo server and returns its address.
func startUDPEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

// fakeSocks5 is a minimal SOCKS5 server: CONNECT, UDP ASSOCIATE and optional RFC 1929
// auth, enough to exercise the dialer without pulling a proxy implementation into tests.
type fakeSocks5 struct {
	ln   net.Listener
	udp  *net.UDPConn
	user string
	pass string
	mu   sync.Mutex
}

func startFakeSocks5(t *testing.T, user, pass string) *fakeSocks5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSocks5{ln: ln, udp: udp, user: user, pass: pass}
	t.Cleanup(func() {
		ln.Close()
		udp.Close()
	})
	go s.serveTCP()
	go s.serveUDP()
	return s
}

func (s *fakeSocks5) tcpAddr() string { return s.ln.Addr().String() }

func (s *fakeSocks5) serveTCP() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *fakeSocks5) handle(c net.Conn) {
	defer c.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != socks5Version {
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	want := byte(socksNoAuth)
	if s.user != "" {
		want = socksAuthUserPass
	}
	if _, err := c.Write([]byte{socks5Version, want}); err != nil {
		return
	}
	if want == socksAuthUserPass {
		v := make([]byte, 2)
		if _, err := io.ReadFull(c, v); err != nil {
			return
		}
		u := make([]byte, v[1])
		if _, err := io.ReadFull(c, u); err != nil {
			return
		}
		pl := make([]byte, 1)
		if _, err := io.ReadFull(c, pl); err != nil {
			return
		}
		p := make([]byte, pl[0])
		if _, err := io.ReadFull(c, p); err != nil {
			return
		}
		status := byte(0)
		if string(u) != s.user || string(p) != s.pass {
			status = 1
		}
		if _, err := c.Write([]byte{socksUserPassVersion, status}); err != nil {
			return
		}
		if status != 0 {
			return
		}
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != socks5Version {
		return
	}
	host, err := readSocksAddress(c, req[3])
	if err != nil {
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return
	}
	port := int(portBuf[0])<<8 | int(portBuf[1])

	switch req[1] {
	case socksCmdConnect:
		up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			_, _ = c.Write([]byte{socks5Version, socksReplyConnRefused, 0, socksAtypIPv4, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte{socks5Version, socksReplySuccess, 0, socksAtypIPv4, 0, 0, 0, 0, 0, 0})
		done := make(chan struct{})
		go func() { _, _ = io.Copy(up, c); close(done) }()
		_, _ = io.Copy(c, up)
		<-done
	case socksCmdUDPAssociate:
		relay := s.udp.LocalAddr().(*net.UDPAddr)
		reply := []byte{socks5Version, socksReplySuccess, 0, socksAtypIPv4}
		reply = append(reply, relay.IP.To4()...)
		reply = append(reply, byte(relay.Port>>8), byte(relay.Port))
		if _, err := c.Write(reply); err != nil {
			return
		}
		// The association lives as long as this control connection.
		_, _ = io.Copy(io.Discard, c)
	default:
		_, _ = c.Write([]byte{socks5Version, socksReplyCommandNotSupported, 0, socksAtypIPv4, 0, 0, 0, 0, 0, 0})
	}
}

func (s *fakeSocks5) serveUDP() {
	buf := make([]byte, 65535)
	for {
		n, from, err := s.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 5 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue
		}
		off := 4
		var host string
		switch buf[3] {
		case socksAtypIPv4:
			if n < off+4+2 {
				continue
			}
			host = net.IP(buf[off : off+4]).String()
			off += 4
		case socksAtypDomain:
			l := int(buf[off])
			if n < off+1+l+2 {
				continue
			}
			host = string(buf[off+1 : off+1+l])
			off += 1 + l
		default:
			continue
		}
		port := int(buf[off])<<8 | int(buf[off+1])
		off += 2
		// ATYP is part of the header the reply has to carry back, so the copy starts at 3.
		header := append([]byte{0, 0, 0}, buf[3:off]...)
		payload := append([]byte(nil), buf[off:n]...)
		go func(header, payload []byte, host string, port int, from *net.UDPAddr) {
			target, err := net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				return
			}
			defer target.Close()
			_ = target.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := target.Write(payload); err != nil {
				return
			}
			resp := make([]byte, 65535)
			rn, err := target.Read(resp)
			if err != nil {
				return
			}
			_, _ = s.udp.WriteToUDP(append(header, resp[:rn]...), from)
		}(header, payload, host, port, from)
	}
}

// readSocksAddress reads one ATYP-prefixed address, returning the host as a string.
func readSocksAddress(r io.Reader, atyp byte) (string, error) {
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
		return "", io.ErrUnexpectedEOF
	}
}

func TestSocksAddressPayloadLen(t *testing.T) {
	cases := []struct {
		name string
		atyp byte
		rest []byte
		want int
		ok   bool
	}{
		{"ipv4", socksAtypIPv4, []byte{1, 2, 3, 4, 0, 80}, 6, true},
		{"ipv4 short", socksAtypIPv4, []byte{1, 2}, 0, false},
		{"domain", socksAtypDomain, []byte{3, 'a', 'b', 'c', 0, 80}, 6, true},
		{"domain short", socksAtypDomain, []byte{5, 'a'}, 0, false},
		{"unknown", 0x09, []byte{0, 0}, 0, false},
	}
	for _, c := range cases {
		got, ok := socksAddressPayloadLen(c.atyp, c.rest)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got (%d,%v), want (%d,%v)", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestUpstreamAddrInErrors(t *testing.T) {
	up := NewUpstreamSocks5("127.0.0.1:1", "", "")
	_, err := up.DialUDP(context.Background(), "not-a-host-port")
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:1") {
		t.Fatalf("error %v should name the proxy", err)
	}
}
