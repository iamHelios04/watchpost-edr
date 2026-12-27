//go:build linux

package main

import (
	"net"
	"sync"
)

// Limit connections before TLS to bound unauthenticated work on the LAN.
type cappedListener struct {
	net.Listener
	active chan struct{}
}

func (l cappedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.active <- struct{}{}:
			return &countedConn{Conn: conn, release: func() { <-l.active }}, nil
		default:
			_ = conn.Close()
		}
	}
}

type countedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
