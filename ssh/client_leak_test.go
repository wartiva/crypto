// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// holdConn collects the writes made between hold and release and sends them
// in one Write, so the peer receives them together.
type holdConn struct {
	net.Conn
	mu      sync.Mutex
	holding bool
	held    []byte
}

func (c *holdConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.holding {
		c.held = append(c.held, p...)
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *holdConn) hold() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.holding = true
}

func (c *holdConn) release() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.holding = false
	_, err := c.Conn.Write(c.held)
	c.held = nil
	return err
}

// handshakeLoops counts the running readLoop and kexLoop goroutines.
func handshakeLoops() int {
	buf := make([]byte, 1<<16)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	stacks := string(buf)
	return strings.Count(stacks, "(*handshakeTransport).readLoop(") +
		strings.Count(stacks, "(*handshakeTransport).kexLoop(")
}

// floodAfterAuthFailure completes the key exchange as a server, accepts the
// ssh-userauth service, and answers the first userauth request with a
// failure followed by extra global requests, all in one write.
func floodAfterAuthFailure(c net.Conn, extra int) error {
	hc := &holdConn{Conn: c}
	config := &ServerConfig{}
	config.AddHostKey(testSigners["ecdsa"])
	config.SetDefaults()

	serverVersion := []byte(packageVersion)
	clientVersion, err := exchangeVersions(hc, serverVersion)
	if err != nil {
		return err
	}
	tr := newServerTransport(newTransport(hc, config.Rand, false), clientVersion, serverVersion, config)
	defer tr.Close()
	if err := tr.waitSession(); err != nil {
		return err
	}
	if _, err := tr.readPacket(); err != nil { // the service request
		return err
	}
	if err := tr.writePacket(Marshal(&serviceAcceptMsg{Service: serviceUserAuth})); err != nil {
		return err
	}
	if _, err := tr.readPacket(); err != nil { // the "none" userauth request
		return err
	}

	hc.hold()
	if err := tr.writePacket(Marshal(&userAuthFailureMsg{Methods: []string{"password"}})); err != nil {
		return err
	}
	for range extra {
		if err := tr.writePacket(Marshal(&globalRequestMsg{Type: "keepalive@openssh.com"})); err != nil {
			return err
		}
	}
	if err := hc.release(); err != nil {
		return err
	}

	for {
		if _, err := tr.readPacket(); err != nil {
			return nil
		}
	}
}

// TestClientHandshakeFailureReleasesTransport checks that NewClientConn
// stops the transport's goroutines when the handshake fails after the key
// exchange while the server has queued more packets than the transport
// buffers.
func TestClientHandshakeFailureReleasesTransport(t *testing.T) {
	before := handshakeLoops()

	c1, c2, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	defer c1.Close()
	defer c2.Close()

	serverDone := make(chan error, 1)
	go func() {
		serverDone <- floodAfterAuthFailure(c1, chanSize+1)
	}()

	errStop := errors.New("stop")
	_, _, _, err = NewClientConn(c2, "", &ClientConfig{
		User:            "user",
		HostKeyCallback: InsecureIgnoreHostKey(),
		AuthCallback: func(*ClientAuthContext) (AuthMethod, error) {
			return nil, errStop
		},
	})
	if !errors.Is(err, errStop) {
		t.Fatalf("NewClientConn: got error %v, want %v", err, errStop)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for handshakeLoops() > before {
		if time.Now().After(deadline) {
			t.Fatal("the failed handshake left its transport goroutines running")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
