package nodetunnel

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestExitDialsThroughTheOutboundDialer(t *testing.T) {
	tun := &TCPTunnel{}
	var gotNet, gotAddr string
	tun.SetOutboundDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		gotNet, gotAddr = network, addr
		return nil, errors.New("stop here")
	})
	if _, err := tun.dialExit("203.0.113.9:443"); err == nil {
		t.Fatal("the stub dialer's error must come back")
	}
	if gotNet != "tcp" || gotAddr != "203.0.113.9:443" {
		t.Fatalf("dialer saw %s %s", gotNet, gotAddr)
	}
}

// The UDP half has to be wired separately: setting only the TCP dialer would leave calls going
// out from the node's own address while everything else leaves from the proxy.
func TestExitDialsUDPThroughTheOutboundDialer(t *testing.T) {
	tun := &TCPTunnel{}
	var gotNet, gotAddr string
	tun.SetOutboundUDPDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		gotNet, gotAddr = network, addr
		return nil, errors.New("stop here")
	})
	if _, err := tun.dialExitUDP("203.0.113.9:53"); err == nil {
		t.Fatal("the stub dialer's error must come back")
	}
	if gotNet != "udp" || gotAddr != "203.0.113.9:53" {
		t.Fatalf("dialer saw %s %s", gotNet, gotAddr)
	}
}
