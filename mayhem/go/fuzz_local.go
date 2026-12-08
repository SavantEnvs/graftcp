//go:build gofuzz

// go-fuzz (libFuzzer mode) harnesses for graftcp's Go proxy client, package
// local. build.sh copies this file into a scratch copy of local/ (it needs the
// package's unexported parsers) and builds one target per Fuzz function.
// The fuzz input plays the upstream proxy: everything it sends back is
// network-attacker controlled. Each input gets its own net.Pipe; no state is
// kept across inputs.
package local

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/url"

	"golang.org/x/net/proxy"
)

type pipeDialer struct{ conn net.Conn }

func (d pipeDialer) Dial(network, addr string) (net.Conn, error) { return d.conn, nil }

// servePipe returns the client end of a pipe whose server end drains what the
// client writes and answers with reply, then closes.
func servePipe(reply []byte) (net.Conn, func()) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		go io.Copy(io.Discard, server)
		server.Write(reply)
		server.Close()
	}()
	return client, func() { client.Close(); <-done }
}

// FuzzHTTPConnect: the HTTP CONNECT proxy dialer registered with
// x/net/proxy (http_proxy.go), reached through proxy.FromURL like mgraftcp
// does; the input is the proxy's CONNECT response (status line, headers,
// buffered tunnel data).
func FuzzHTTPConnect(data []byte) int {
	u := &url.URL{Scheme: "http", Host: "127.0.0.1:8080"}
	if len(data) > 0 && data[0]&1 == 1 {
		u.User = url.UserPassword("user", "pass")
	}
	conn, cleanup := servePipe(data)
	defer cleanup()
	d, err := proxy.FromURL(u, pipeDialer{conn})
	if err != nil {
		return 0
	}
	c, err := d.Dial("tcp", "example.com:80")
	if err != nil {
		return 0
	}
	var buf [64]byte
	c.Read(buf[:])
	var sink bytes.Buffer
	if wt, ok := c.(io.WriterTo); ok {
		wt.WriteTo(&sink)
	}
	c.Close()
	return 1
}

// FuzzSocks5UDP: SOCKS5 replies and UDP datagram headers (socks5_udp.go).
// Byte 0 selects the path: auth negotiation (with or without credentials),
// the UDP ASSOCIATE reply parser, or the relay's datagram header parser.
func FuzzSocks5UDP(data []byte) int {
	if len(data) < 1 {
		return 0
	}
	sel, rest := data[0], data[1:]
	switch sel % 4 {
	case 0, 1:
		user, pass := "", ""
		if sel%4 == 1 {
			user, pass = "user", "pass"
		}
		conn, cleanup := servePipe(rest)
		defer cleanup()
		if socks5NegotiateAuth(conn, user, pass) != nil {
			return 0
		}
		readSocks5Reply(conn)
	case 2:
		conn, cleanup := servePipe(rest)
		defer cleanup()
		readSocks5Reply(conn)
	default:
		if p, err := parseSocks5UDPDatagram(rest); err == nil {
			_ = p
		}
		readSocks5Address(bufio.NewReader(bytes.NewReader(rest[min(1, len(rest)):])), rest0(rest))
	}
	return 1
}

func rest0(b []byte) byte {
	if len(b) == 0 {
		return 0
	}
	return b[0]
}
