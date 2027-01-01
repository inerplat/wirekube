package wireguard

import (
	"net"
	"net/netip"
	"sync"
)

// PunchedPath is a UDP socket whose NAT mapping reaches one peer only.
type PunchedPath struct {
	conn   *net.UDPConn
	remote netip.AddrPort
	done   chan struct{}
	once   sync.Once
}

// NewPunchedPath wraps a socket that is known to reach remote, and owns it.
func NewPunchedPath(conn *net.UDPConn, remote netip.AddrPort) *PunchedPath {
	return &PunchedPath{conn: conn, remote: remote, done: make(chan struct{})}
}

// Remote is the peer address the path leads to.
func (p *PunchedPath) Remote() netip.AddrPort { return p.remote }

// Close releases the socket. Safe to call more than once.
func (p *PunchedPath) Close() {
	p.once.Do(func() {
		close(p.done)
		_ = p.conn.Close()
	})
}
