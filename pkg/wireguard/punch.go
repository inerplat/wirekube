//go:build linux

package wireguard

import (
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Hole punching between a symmetric NAT and a cone NAT that filters by port.
//
// The symmetric side's external port is different for every destination, so
// neither end knows it. Both sides open many ports and rely on one pair
// matching:
//
//	symmetric side: pings the cone side's stable port from punchSockets sockets
//	cone side:      pings punchSprayPorts random ports on the symmetric side's
//	                address, opening its filter for them
//
// One spray matches with probability 1-exp(-256*1024/64512) ≈ 98%.
const (
	punchSockets       = 256
	punchSprayPorts    = 1024
	punchSprayRounds   = 2
	punchPingEvery     = 700 * time.Millisecond
	punchRequestEvery  = 6 * time.Second
	punchSymmetricWait = 20 * time.Second
	punchConeWait      = 12 * time.Second
	// punchSettle is how long the cone side listens after the first match.
	// Several sockets may match; the last source seen is the one the peer kept.
	punchSettle = 1500 * time.Millisecond
	// punchLocalPortBase keeps the local ports the same across attempts, so a
	// NAT that still holds the old mapping resumes it after an agent restart.
	// The range is below the NodePort and ephemeral ranges.
	punchLocalPortBase = 21000
)

// heartbeatTypePunchRequest asks the peer to open its NAT filter. It travels
// over the relay as an ordinary payload; agents that predate it ignore it.
const heartbeatTypePunchRequest = 3

var (
	errPunchNotReady = errors.New("peer or bind not ready for hole punching")
	errPunchTimeout  = errors.New("no matching port pair found")
)

// punchedPacket is one datagram read from a punched socket.
type punchedPacket struct {
	peerKey [32]byte
	src     netip.AddrPort
	buf     *[]byte
	n       int
}

var punchBufPool = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// SetPunchRequestHandler registers the callback for authenticated punch
// requests. It runs on the relay delivery goroutine and must not block.
func (b *WireKubeBind) SetPunchRequestHandler(fn func(pubKeyB64 string)) {
	if fn == nil {
		b.punchHandler.Store(nil)
		return
	}
	b.punchHandler.Store(&fn)
}

// handleRelayControl consumes a heartbeat-framed payload that arrived over the
// relay. Only punch requests are defined there.
func (b *WireKubeBind) handleRelayControl(pkt RelayPacket) {
	hdr, versionOK := decodeHeartbeatHeader(pkt.Payload)
	if hdr.Sender != pkt.SrcKey {
		return
	}
	pubKeyB64 := base64.StdEncoding.EncodeToString(hdr.Sender[:])
	pp := b.GetPeerPath(pubKeyB64)
	if pp == nil {
		return
	}
	key := pp.hbKey.Load()
	if key == nil {
		return
	}
	if !versionOK || hdr.Type != heartbeatTypePunchRequest ||
		int(hdr.FrameLen) != len(pkt.Payload) || !verifyHeartbeatMAC(pkt.Payload, key[:]) {
		pp.authFail.Add(1)
		return
	}
	if !heartbeatSentAtFresh(hdr.SentAt, b.clockNs()) {
		pp.replayDrop.Add(1)
		return
	}
	if fn := b.punchHandler.Load(); fn != nil {
		(*fn)(pubKeyB64)
	}
}

// heartbeatSentAtFresh reports whether a frame's timestamp is within the
// tolerated clock skew.
func heartbeatSentAtFresh(sentAt, nowNs int64) bool {
	skew := nowNs - sentAt
	return skew <= heartbeatSentAtSkewNs && skew >= -heartbeatSentAtSkewNs
}

// punchPeer gathers what both sides of a punch need about one peer.
func (b *WireKubeBind) punchPeer(pubKeyB64 string) (pp *PeerPath, key *[32]byte, self [32]byte, err error) {
	cfg := b.hbConfig.Load()
	pp = b.GetPeerPath(pubKeyB64)
	if cfg == nil || pp == nil {
		return nil, nil, self, errPunchNotReady
	}
	if key = pp.hbKey.Load(); key == nil {
		return nil, nil, self, errPunchNotReady
	}
	return pp, key, cfg.kp.Public, nil
}

// PunchSymmetric searches for a working path to a cone-NAT peer from behind a
// symmetric NAT. remote is the peer's stable external address. The returned
// path is not in use until it is passed to AdoptPunchedPath.
func (b *WireKubeBind) PunchSymmetric(ctx context.Context, pubKeyB64 string, remote netip.AddrPort) (*PunchedPath, error) {
	_, key, self, err := b.punchPeer(pubKeyB64)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil || len(raw) != 32 {
		return nil, errPunchNotReady
	}
	var peerKey [32]byte
	copy(peerKey[:], raw)
	relay := b.RelayTransport()
	if relay == nil || !relay.IsConnected() {
		return nil, fmt.Errorf("relay unavailable: %w", errPunchNotReady)
	}

	ctx, cancel := context.WithTimeout(ctx, punchSymmetricWait)
	defer cancel()

	socks, err := b.openPunchSockets()
	if err != nil {
		return nil, err
	}
	var txid [12]byte
	if _, err := crand.Read(txid[:]); err != nil {
		closeSockets(socks, nil)
		return nil, err
	}

	wins := make(chan *net.UDPConn, len(socks))
	var readers sync.WaitGroup
	for _, s := range socks {
		readers.Add(1)
		go func() {
			defer readers.Done()
			if b.awaitPunchReply(s, remote, peerKey, key, txid) {
				wins <- s
			}
		}()
	}

	winner := b.pingUntilWin(ctx, socks, remote, key, self, txid, wins, func() {
		req := encodeHeartbeat(heartbeatFrame{
			Type: heartbeatTypePunchRequest, TxID: txid, SentAt: b.clockNs(), Sender: self,
		}, key[:])
		if err := relay.SendToPeer(peerKey, req); err != nil {
			log.Printf("[punch] request to peer=%s failed: %v", shortKey(pubKeyB64), err)
		}
	})

	// Unblock the readers without closing the winner.
	for _, s := range socks {
		_ = s.SetReadDeadline(time.Unix(1, 0))
	}
	readers.Wait()
	closeSockets(socks, winner)
	if winner == nil {
		return nil, errPunchTimeout
	}
	_ = winner.SetReadDeadline(time.Time{})

	// Tell the peer which of the matching sockets was kept.
	for range 8 {
		_, _ = winner.WriteToUDPAddrPort(b.punchPing(key, self, txid), remote)
		time.Sleep(100 * time.Millisecond)
	}
	return NewPunchedPath(winner, remote), nil
}

// pingUntilWin pings remote from every socket until one reports a reply or ctx
// ends. request is invoked at the start and every punchRequestEvery.
func (b *WireKubeBind) pingUntilWin(ctx context.Context, socks []*net.UDPConn, remote netip.AddrPort,
	key *[32]byte, self [32]byte, txid [12]byte, wins <-chan *net.UDPConn, request func()) *net.UDPConn {
	var lastRequest time.Time
	for {
		if time.Since(lastRequest) >= punchRequestEvery {
			lastRequest = time.Now()
			request()
		}
		ping := b.punchPing(key, self, txid)
		for i, s := range socks {
			_, _ = s.WriteToUDPAddrPort(ping, remote)
			if i%16 != 15 {
				continue
			}
			select {
			case w := <-wins:
				return w
			case <-ctx.Done():
				return nil
			case <-time.After(4 * time.Millisecond):
			}
		}
		select {
		case w := <-wins:
			return w
		case <-ctx.Done():
			return nil
		case <-time.After(punchPingEvery):
		}
	}
}

// punchPing builds one authenticated ping. txid identifies the attempt.
func (b *WireKubeBind) punchPing(key *[32]byte, self [32]byte, txid [12]byte) []byte {
	return encodeHeartbeat(heartbeatFrame{
		Type: heartbeatTypePing, TxID: txid, SentAt: b.clockNs(), Sender: self,
	}, key[:])
}

// awaitPunchReply blocks until the socket receives proof that the peer can
// reach it: a pong to this attempt, or one of the peer's own pings. It reports
// false once the read deadline expires.
func (b *WireKubeBind) awaitPunchReply(s *net.UDPConn, remote netip.AddrPort, peerKey [32]byte, key *[32]byte, txid [12]byte) bool {
	buf := make([]byte, 2048)
	for {
		n, src, err := s.ReadFromUDPAddrPort(buf)
		if err != nil {
			return false
		}
		frame := buf[:n]
		if unmapAddrPort(src) != remote || !hasHeartbeatMagic(frame) {
			continue
		}
		hdr, ok := decodeHeartbeatHeader(frame)
		if !ok || hdr.Sender != peerKey || int(hdr.FrameLen) != n || !verifyHeartbeatMAC(frame, key[:]) {
			continue
		}
		switch hdr.Type {
		case heartbeatTypePong:
			if hdr.TxID == txid {
				return true
			}
		case heartbeatTypePing:
			if heartbeatSentAtFresh(hdr.SentAt, b.clockNs()) {
				return true
			}
		}
	}
}

// PunchCone opens this node's NAT filter for a symmetric-NAT peer and returns
// the address the peer turned out to be sending from. It uses the WireGuard
// socket, whose external port is the one the peer knows.
func (b *WireKubeBind) PunchCone(ctx context.Context, pubKeyB64 string, peerIP netip.Addr) (netip.AddrPort, error) {
	pp, key, self, err := b.punchPeer(pubKeyB64)
	if err != nil {
		return netip.AddrPort{}, err
	}
	b.mu.Lock()
	c := b.udp4
	b.mu.Unlock()
	if c == nil {
		return netip.AddrPort{}, errPunchNotReady
	}

	w := &punchWaiter{ip: peerIP, ch: make(chan netip.AddrPort, 16)}
	if !pp.punchWait.CompareAndSwap(nil, w) {
		return netip.AddrPort{}, errors.New("punch already in progress for this peer")
	}
	defer pp.punchWait.Store(nil)

	ctx, cancel := context.WithTimeout(ctx, punchConeWait)
	defer cancel()

	var found netip.AddrPort
	ports := punchPortOrder(uint16(pp.lastPunchPort.Load()), punchSprayPorts*punchSprayRounds)
spray:
	for i, port := range ports {
		var txid [12]byte
		if _, err := crand.Read(txid[:]); err != nil {
			return netip.AddrPort{}, err
		}
		_, _ = c.WriteToUDPAddrPort(b.punchPing(key, self, txid), netip.AddrPortFrom(peerIP, port))
		if i%8 != 7 {
			continue
		}
		select {
		case found = <-w.ch:
			break spray
		case <-ctx.Done():
			break spray
		case <-time.After(10 * time.Millisecond):
		}
	}
	if !found.IsValid() {
		select {
		case found = <-w.ch:
		case <-ctx.Done():
			return netip.AddrPort{}, errPunchTimeout
		}
	}
	settle := time.NewTimer(punchSettle)
	defer settle.Stop()
	for {
		select {
		case found = <-w.ch:
		case <-settle.C:
			pp.lastPunchPort.Store(uint32(found.Port()))
			return found, nil
		}
	}
}

// punchWaiter receives the sources of authenticated pings while a cone-side
// punch is running.
type punchWaiter struct {
	ip netip.Addr
	ch chan netip.AddrPort
}

// notePunchPing reports an authenticated ping to a running cone-side punch.
func (pp *PeerPath) notePunchPing(src netip.AddrPort) {
	w := pp.punchWait.Load()
	if w == nil {
		return
	}
	if src = unmapAddrPort(src); src.Addr() != w.ip {
		return
	}
	select {
	case w.ch <- src:
	default:
	}
}

// punchPortOrder returns n distinct random ports, preceded by last if set.
func punchPortOrder(last uint16, n int) []uint16 {
	const lo, hi = 1024, 65535
	all := make([]uint16, 0, hi-lo+1)
	for p := lo; p <= hi; p++ {
		all = append(all, uint16(p))
	}
	n = min(n, len(all))
	first := 0
	if last >= lo {
		all[0], all[last-lo] = all[last-lo], all[0]
		first = 1
	}
	for i := first; i < n; i++ {
		j := i + rand.IntN(len(all)-i)
		all[i], all[j] = all[j], all[i]
	}
	return all[:n]
}

// openPunchSockets opens the symmetric side's sockets with the bind's fwmark,
// which keeps their traffic out of the tunnel.
func (b *WireKubeBind) openPunchSockets() ([]*net.UDPConn, error) {
	b.mu.Lock()
	mark := b.mark
	b.mu.Unlock()

	socks := make([]*net.UDPConn, 0, punchSockets)
	var firstErr error
	for i := range punchSockets {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{Port: punchLocalPortBase + i})
		if err != nil {
			s, err = net.ListenUDP("udp4", &net.UDPAddr{})
		}
		if err == nil {
			if err = setSocketMark(s, mark); err != nil {
				_ = s.Close()
			}
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		socks = append(socks, s)
	}
	if len(socks) < punchSockets/2 {
		closeSockets(socks, nil)
		return nil, fmt.Errorf("opened %d of %d punch sockets: %w", len(socks), punchSockets, firstErr)
	}
	return socks, nil
}

func closeSockets(socks []*net.UDPConn, keep *net.UDPConn) {
	for _, s := range socks {
		if s != keep {
			_ = s.Close()
		}
	}
}

func setSocketMark(c *net.UDPConn, mark uint32) error {
	if mark == 0 {
		return nil
	}
	sc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := sc.Control(func(fd uintptr) {
		opErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
	}); err != nil {
		return err
	}
	return opErr
}

func unmapAddrPort(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// AdoptPunchedPath makes p the direct leg for a peer and starts receiving from
// it. The bind owns p from here on, including when it returns an error.
func (b *WireKubeBind) AdoptPunchedPath(pubKeyB64 string, p *PunchedPath) error {
	raw, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil || len(raw) != 32 {
		p.Close()
		return errPunchNotReady
	}
	var peerKey [32]byte
	copy(peerKey[:], raw)

	// b.mu keeps Close from running between the check and the swap.
	b.mu.Lock()
	pp := b.GetPeerPath(pubKeyB64)
	ch := b.punchCh
	if b.udp4 == nil || ch == nil || pp == nil || pp.forgotten.Load() {
		b.mu.Unlock()
		p.Close()
		return errPunchNotReady
	}
	old := pp.punched.Swap(p)
	b.mu.Unlock()
	if old != nil {
		old.Close()
	}
	// ForgetPeer does not take b.mu and may have run before the swap.
	if pp.forgotten.Load() {
		pp.dropPunched()
		return errPunchNotReady
	}
	go b.receivePunched(p, pp, peerKey, ch)
	return nil
}

// DropPunchedPath stops using a peer's punched socket, if it has one, and
// reports whether it did. Traffic falls back to the shared socket and relay.
func (b *WireKubeBind) DropPunchedPath(pubKeyB64 string) bool {
	pp := b.GetPeerPath(pubKeyB64)
	return pp != nil && pp.dropPunched()
}

// HasPunchedPath reports whether a peer's direct leg is a punched socket.
func (b *WireKubeBind) HasPunchedPath(pubKeyB64 string) bool {
	pp := b.GetPeerPath(pubKeyB64)
	return pp != nil && pp.punched.Load() != nil
}

func (pp *PeerPath) dropPunched() bool {
	p := pp.punched.Swap(nil)
	if p == nil {
		return false
	}
	p.Close()
	return true
}

// receivePunched feeds a punched socket's packets to wireguard-go until the
// path is closed.
func (b *WireKubeBind) receivePunched(p *PunchedPath, pp *PeerPath, peerKey [32]byte, ch chan<- punchedPacket) {
	for {
		buf := punchBufPool.Get().(*[]byte)
		n, src, err := p.conn.ReadFromUDPAddrPort(*buf)
		if err != nil {
			punchBufPool.Put(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-p.done:
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		if src = unmapAddrPort(src); src != p.remote {
			punchBufPool.Put(buf)
			continue
		}
		if hasHeartbeatMagic((*buf)[:n]) {
			b.handleHeartbeat(p.conn, (*buf)[:n], src)
			punchBufPool.Put(buf)
			continue
		}
		pp.DirectHealth.LastSeen.Store(time.Now().UnixNano())
		select {
		case ch <- punchedPacket{peerKey: peerKey, src: src, buf: buf, n: n}:
		case <-p.done:
			punchBufPool.Put(buf)
			return
		}
	}
}
