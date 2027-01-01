package agent

import (
	"context"
	"maps"
	"net/netip"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/inerplat/wirekube/pkg/agent/nat"
	wirekubev1alpha1 "github.com/inerplat/wirekube/pkg/api/v1alpha1"
	"github.com/inerplat/wirekube/pkg/wireguard"
)

// Scheduling for the hole punching in pkg/wireguard/punch.go. The symmetric
// side starts every attempt and the cone side answers its request. Searches run
// in the background and report to the agent's main goroutine, the sole writer
// of peer state.

const (
	// punchRetryBase doubles with every consecutive failure up to
	// punchRetryMax, as each attempt fills thousands of NAT table entries.
	punchRetryBase = time.Minute
	punchRetryMax  = 30 * time.Minute
	// punchAnswerInterval bounds how often this node opens its filter for one
	// peer, whatever that peer asks for.
	punchAnswerInterval = 30 * time.Second
	// punchGrace is how long a peer must have lacked a direct path before a
	// search starts, so that ordinary probes go first after an agent restart.
	punchGrace = 10 * time.Second
)

// holePuncher is implemented by engines that can punch through one symmetric
// NAT. Engines without it leave such pairs on the relay.
type holePuncher interface {
	SetPunchRequestHandler(fn func(pubKeyB64 string))
	PunchSymmetric(ctx context.Context, pubKey string, remote netip.AddrPort) (*wireguard.PunchedPath, error)
	PunchCone(ctx context.Context, pubKey string, peerIP netip.Addr) (netip.AddrPort, error)
	AdoptPunchedPath(pubKey string, p *wireguard.PunchedPath) error
	DropPunchedPath(pubKey string) bool
	HasPunchedPath(pubKey string) bool
}

// punchResult is what a background punch hands back. path is set on the
// symmetric side only; addr is the peer address traffic should go to.
type punchResult struct {
	peerName  string
	pubKey    string
	symmetric bool
	path      *wireguard.PunchedPath
	addr      netip.AddrPort
	err       error
}

// punchState is the agent's bookkeeping. Apart from the channels it belongs to
// the main goroutine.
type punchState struct {
	requests chan string
	results  chan punchResult
	// searching is set while this node runs a search. One at a time, because
	// every search uses the same local ports.
	searching bool
	// answering is set while this node opens its filter for a peer. One at a
	// time, to spare the router's connection table; the others ask again.
	answering bool
	answered  map[string]time.Time
	// since is when a peer was first seen without a direct path.
	since map[string]time.Time
	// nextTry and failures pace the searches. A found path counts as a failure
	// until it has carried traffic; see notePunchMode.
	nextTry  map[string]time.Time
	failures map[string]int
	// basis is the keys and endpoints the failures were observed under.
	basis map[string]string
	// active holds the peers whose direct leg is a punched socket.
	active map[string]bool
}

func newPunchState() punchState {
	return punchState{
		requests: make(chan string, 16),
		results:  make(chan punchResult, 16),
		answered: make(map[string]time.Time),
		since:    make(map[string]time.Time),
		nextTry:  make(map[string]time.Time),
		failures: make(map[string]int),
		basis:    make(map[string]string),
		active:   make(map[string]bool),
	}
}

// enqueuePunchRequest runs on the relay delivery goroutine and must not block.
func (a *Agent) enqueuePunchRequest(pubKey string) {
	select {
	case a.punch.requests <- pubKey:
	default:
	}
}

// isConeNAT reports whether the NAT keeps one external port for a socket
// whatever the destination.
func isConeNAT(natType string) bool {
	return natType == string(nat.NATCone) || natType == string(nat.NATPortRestrictedCone)
}

// punchAllowed reports whether neither end has opted out.
// natTraversal.birthdayAttack only covers symmetric-symmetric pairs.
func punchAllowed(a, b *wirekubev1alpha1.WireKubePeer) bool {
	const key = "wirekube.io/birthday-attack"
	return a.Annotations[key] != "disabled" && b.Annotations[key] != "disabled"
}

func findPeer(list *wirekubev1alpha1.WireKubePeerList, match func(*wirekubev1alpha1.WireKubePeer) bool) *wirekubev1alpha1.WireKubePeer {
	for i := range list.Items {
		if match(&list.Items[i]) {
			return &list.Items[i]
		}
	}
	return nil
}

// maybeStartPunch starts at most one search for a cone-NAT peer that has no
// working direct path. Called once per sync on every node; only symmetric-NAT
// nodes do anything.
func (a *Agent) maybeStartPunch(ctx context.Context, peerList *wirekubev1alpha1.WireKubePeerList, stats map[string]wireguard.PeerStats) {
	hp, ok := a.wgMgr.(holePuncher)
	if !ok || a.punch.searching || !a.relayTransportUsable() {
		return
	}
	p, remote := a.nextPunchPeer(peerList, stats, time.Now())
	if p == nil {
		return
	}
	a.punch.searching = true
	a.log.Info("searching for a direct path through symmetric NAT", "peer", p.Name, "remote", remote.String())
	name, pubKey := p.Name, p.Spec.PublicKey
	go func() {
		path, err := hp.PunchSymmetric(ctx, pubKey, remote)
		a.reportPunch(ctx, punchResult{peerName: name, pubKey: pubKey, symmetric: true, path: path, addr: remote, err: err})
	}()
}

// nextPunchPeer picks the peer to search a path to and its external address,
// or nil if there is none.
func (a *Agent) nextPunchPeer(peerList *wirekubev1alpha1.WireKubePeerList, stats map[string]wireguard.PeerStats, now time.Time) (*wirekubev1alpha1.WireKubePeer, netip.AddrPort) {
	if a.detectedNATType != string(nat.NATSymmetric) || a.relayMode == relayModeAlways || a.relayMode == relayModeNever {
		return nil, netip.AddrPort{}
	}
	self := findPeer(peerList, func(p *wirekubev1alpha1.WireKubePeer) bool { return p.Name == a.nodeName })
	if self == nil {
		return nil, netip.AddrPort{}
	}
	// Invalid if unparsable, which equals no peer's address.
	ownEP, _ := netip.ParseAddrPort(self.Spec.Endpoint)
	for i := range peerList.Items {
		p := &peerList.Items[i]
		if p.Name == a.nodeName || !isConeNAT(p.Status.NATType) || a.punch.active[p.Name] {
			continue
		}
		if a.pathMonitor.ModeFor(p.Name) == PathModeDirect || a.hasRecentDirectReceive(p.Spec.PublicKey) ||
			a.peerIsDormant(p, stats, now) {
			delete(a.punch.since, p.Name)
			continue
		}
		if basis := p.Spec.PublicKey + " " + p.Spec.Endpoint + " " + self.Spec.Endpoint; a.punch.basis[p.Name] != basis {
			a.punch.basis[p.Name] = basis
			delete(a.punch.failures, p.Name)
			delete(a.punch.nextTry, p.Name)
		}
		since, seen := a.punch.since[p.Name]
		if !seen {
			a.punch.since[p.Name] = now
			continue
		}
		if now.Sub(since) < punchGrace || now.Before(a.punch.nextTry[p.Name]) {
			continue
		}
		remote, err := netip.ParseAddrPort(p.Spec.Endpoint)
		// Peers behind the same NAT use their LAN addresses instead.
		if err != nil || !remote.Addr().Is4() || remote.Addr() == ownEP.Addr() || !punchAllowed(self, p) {
			continue
		}
		return p, remote
	}
	return nil, netip.AddrPort{}
}

// handlePunchRequest answers a symmetric-NAT peer's request to open this
// node's filter. The destination comes from the peer's CR, so a request cannot
// aim the spray at a third party.
func (a *Agent) handlePunchRequest(ctx context.Context, pubKey string) {
	hp, ok := a.wgMgr.(holePuncher)
	if !ok || a.punch.answering || !isConeNAT(a.detectedNATType) || a.relayMode == relayModeAlways {
		return
	}
	peers := &wirekubev1alpha1.WireKubePeerList{}
	if err := a.client.List(ctx, peers); err != nil {
		a.log.Error(err, "listing peers for a punch request")
		return
	}
	self := findPeer(peers, func(p *wirekubev1alpha1.WireKubePeer) bool { return p.Name == a.nodeName })
	p := findPeer(peers, func(p *wirekubev1alpha1.WireKubePeer) bool { return p.Spec.PublicKey == pubKey })
	if self == nil || p == nil || p.Status.NATType != string(nat.NATSymmetric) ||
		time.Since(a.punch.answered[p.Name]) < punchAnswerInterval {
		return
	}
	ep, err := netip.ParseAddrPort(p.Spec.Endpoint)
	if err != nil || !ep.Addr().Is4() || !punchAllowed(self, p) {
		return
	}
	a.punch.answering = true
	a.punch.answered[p.Name] = time.Now()
	a.log.Info("opening NAT filter for symmetric-NAT peer", "peer", p.Name, "peerIP", ep.Addr().String())
	name := p.Name
	go func() {
		addr, err := hp.PunchCone(ctx, pubKey, ep.Addr())
		a.reportPunch(ctx, punchResult{peerName: name, pubKey: pubKey, addr: addr, err: err})
	}()
}

func (a *Agent) reportPunch(ctx context.Context, r punchResult) {
	select {
	case a.punch.results <- r:
	case <-ctx.Done():
		if r.path != nil {
			r.path.Close()
		}
	}
}

// applyPunchResult installs a punched path, or leaves the peer on the relay.
func (a *Agent) applyPunchResult(ctx context.Context, r punchResult) {
	if r.symmetric {
		a.punch.searching = false
		a.schedulePunchRetry(r.peerName)
	} else {
		a.punch.answering = false
	}

	peer := &wirekubev1alpha1.WireKubePeer{}
	err := r.err
	if err == nil {
		err = a.client.Get(ctx, client.ObjectKey{Name: r.peerName}, peer)
	}
	// Things may have changed while the search was running. On the cone side a
	// recent direct packet does not count, as it may have used the new path.
	obsolete := err == nil && (peer.Spec.PublicKey != r.pubKey || a.relayMode == relayModeAlways ||
		a.pathMonitor.ModeFor(r.peerName) == PathModeDirect ||
		(r.symmetric && a.hasRecentDirectReceive(r.pubKey)))
	if r.path != nil {
		if err != nil || obsolete {
			r.path.Close()
		} else {
			// The engine was checked before the search started.
			err = a.wgMgr.(holePuncher).AdoptPunchedPath(r.pubKey, r.path)
		}
	}
	switch {
	case err != nil:
		a.log.Info("hole punching found no direct path, staying on relay", "peer", r.peerName, "reason", err.Error())
	case obsolete:
		a.log.Info("punched path no longer needed", "peer", r.peerName)
	default:
		if r.symmetric {
			a.punch.active[r.peerName] = true
		}
		a.usePunchedEndpoint(peer, r.addr.String())
	}
}

// schedulePunchRetry sets the earliest time of the next search, doubling the
// delay each time, even after a match: a matched path may still carry nothing.
func (a *Agent) schedulePunchRetry(peerName string) {
	n := a.punch.failures[peerName]
	a.punch.failures[peerName] = n + 1
	delay := punchRetryMax
	if n < 5 {
		delay = min(punchRetryBase<<n, punchRetryMax)
	}
	a.punch.nextTry[peerName] = time.Now().Add(delay)
}

// usePunchedEndpoint points WireGuard at addr and moves the peer to Warm.
// PathMonitor promotes it to Direct, as for any other path.
func (a *Agent) usePunchedEndpoint(peer *wirekubev1alpha1.WireKubePeer, addr string) {
	name, pubKey := peer.Name, peer.Spec.PublicKey
	a.directEndpoints[name] = addr
	delete(a.directProbing, name)
	delete(a.passiveProbing, name)
	delete(a.relayedPeers, name)

	state := a.getICEState(name)
	state.State = iceStateConnected
	state.ProbeFailCount = 0
	state.NextProbeAfter = time.Time{}
	state.UpgradedAt = time.Now()
	a.setICEState(name, state)

	a.pathMonitor.ClearNeverDirect(name)
	a.pathMonitor.Evaluate(name, pubKey, true, true)
	if err := a.wgMgr.SetPeerPath(pubKey, wireguard.PathWarm, addr); err != nil {
		a.log.Error(err, "SetPeerPath(Warm) failed for punched path", "peer", name)
	}
	if err := a.wgMgr.ForceEndpoint(pubKey, addr); err != nil {
		a.log.Error(err, "ForceEndpoint failed for punched path", "peer", name)
	}
	if err := a.wgMgr.PokeKeepalive(pubKey); err != nil {
		a.log.Error(err, "PokeKeepalive failed for punched path", "peer", name)
	}
	a.log.Info("hole punched, direct path in use", "peer", name, "endpoint", addr)
}

// punchedPathMissing reports whether a peer's punched socket is gone without
// the agent having released it, as after the bind was reopened.
func (a *Agent) punchedPathMissing(peerName, pubKey string) bool {
	if !a.punch.active[peerName] {
		return false
	}
	hp, ok := a.wgMgr.(holePuncher)
	return !ok || !hp.HasPunchedPath(pubKey)
}

// notePunchMode follows the path monitor's verdict on a punched path: Direct
// settles the search as a success, Relay releases the socket.
func (a *Agent) notePunchMode(peerName, pubKey string, mode PathMode) {
	if !a.punch.active[peerName] {
		return
	}
	switch mode {
	case PathModeDirect:
		delete(a.punch.failures, peerName)
		delete(a.punch.nextTry, peerName)
	case PathModeRelay:
		delete(a.punch.active, peerName)
		if hp, ok := a.wgMgr.(holePuncher); ok {
			hp.DropPunchedPath(pubKey)
		}
		a.log.Info("punched path lost, falling back to relay", "peer", peerName)
	}
}

// forgetMissingPunchPeers drops bookkeeping for peers that no longer exist.
func (a *Agent) forgetMissingPunchPeers(peers map[string]*wirekubev1alpha1.WireKubePeer) {
	gone := func(name string) bool { return peers[name] == nil }
	maps.DeleteFunc(a.punch.answered, func(k string, _ time.Time) bool { return gone(k) })
	maps.DeleteFunc(a.punch.since, func(k string, _ time.Time) bool { return gone(k) })
	maps.DeleteFunc(a.punch.nextTry, func(k string, _ time.Time) bool { return gone(k) })
	maps.DeleteFunc(a.punch.failures, func(k string, _ int) bool { return gone(k) })
	maps.DeleteFunc(a.punch.basis, func(k, _ string) bool { return gone(k) })
	maps.DeleteFunc(a.punch.active, func(k string, _ bool) bool { return gone(k) })
}
