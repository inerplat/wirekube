package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlclientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	wirekubev1alpha1 "github.com/inerplat/wirekube/pkg/api/v1alpha1"
	"github.com/inerplat/wirekube/pkg/wireguard"
)

// fakePuncher is an engine that can punch.
type fakePuncher struct {
	fakeWGEngine
	coneCalls chan netip.Addr
	adopted   []string
	dropped   []string
	adoptErr  error
	missing   bool
}

func (f *fakePuncher) SetPunchRequestHandler(func(string)) {}
func (f *fakePuncher) PunchSymmetric(context.Context, string, netip.AddrPort) (*wireguard.PunchedPath, error) {
	return nil, errors.New("unused")
}
func (f *fakePuncher) PunchCone(_ context.Context, _ string, ip netip.Addr) (netip.AddrPort, error) {
	f.coneCalls <- ip
	return netip.AddrPortFrom(ip, 40000), nil
}
func (f *fakePuncher) AdoptPunchedPath(pubKey string, p *wireguard.PunchedPath) error {
	if f.adoptErr != nil {
		p.Close()
		return f.adoptErr
	}
	f.adopted = append(f.adopted, pubKey)
	return nil
}
func (f *fakePuncher) DropPunchedPath(pubKey string) bool {
	f.dropped = append(f.dropped, pubKey)
	return true
}

func (f *fakePuncher) HasPunchedPath(string) bool { return !f.missing }

func punchPeer(name, natType, endpoint string) *wirekubev1alpha1.WireKubePeer {
	now := metav1.Now()
	return &wirekubev1alpha1.WireKubePeer{
		ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: map[string]string{}},
		Spec:       wirekubev1alpha1.WireKubePeerSpec{PublicKey: "key-" + name, Endpoint: endpoint},
		Status:     wirekubev1alpha1.WireKubePeerStatus{NATType: natType, LastReportedAt: &now},
	}
}

func newPunchAgent(t *testing.T, natType string, peers ...*wirekubev1alpha1.WireKubePeer) (*Agent, *fakePuncher) {
	t.Helper()
	b := ctrlclientfake.NewClientBuilder().WithScheme(ipsecTestScheme(t))
	for _, p := range peers {
		b = b.WithObjects(p)
	}
	eng := &fakePuncher{coneCalls: make(chan netip.Addr, 4)}
	eng.lastDirect = map[string]int64{}
	a := NewAgent(logr.Discard(), b.Build(), eng, "self", "", "", "")
	a.detectedNATType = natType
	a.relayMode = "auto"
	return a, eng
}

func newTestPunchedPath(t *testing.T) (*wireguard.PunchedPath, *net.UDPConn) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return wireguard.NewPunchedPath(c, netip.MustParseAddrPort("198.51.100.9:51822")), c
}

func isClosed(c *net.UDPConn) bool {
	_, err := c.WriteToUDPAddrPort([]byte{0}, netip.MustParseAddrPort("127.0.0.1:9"))
	return errors.Is(err, net.ErrClosed)
}

func TestNextPunchPeer(t *testing.T) {
	const remote = "198.51.100.9:51822"
	tests := []struct {
		name    string
		selfNAT string
		peer    *wirekubev1alpha1.WireKubePeer
		setup   func(*Agent, *fakePuncher, *wirekubev1alpha1.WireKubePeer)
		want    bool
	}{
		{"cone peer", "symmetric", punchPeer("p", "cone", remote), nil, true},
		{"port-restricted peer", "symmetric", punchPeer("p", "port-restricted-cone", remote), nil, true},
		{"open peer uses ordinary probes", "symmetric", punchPeer("p", "open", remote), nil, false},
		{"symmetric peer", "symmetric", punchPeer("p", "symmetric", remote), nil, false},
		{"unclassified peer", "symmetric", punchPeer("p", "", remote), nil, false},
		{"this node is not symmetric", "cone", punchPeer("p", "cone", remote), nil, false},
		{"same public address", "symmetric", punchPeer("p", "cone", "203.0.113.7:4000"), nil, false},
		{"no endpoint", "symmetric", punchPeer("p", "cone", ""), nil, false},
		{"disabled", "symmetric", punchPeer("p", "cone", remote), func(_ *Agent, _ *fakePuncher, p *wirekubev1alpha1.WireKubePeer) {
			p.Annotations["wirekube.io/birthday-attack"] = "disabled"
		}, false},
		{"disabled on this node", "symmetric", punchPeer("p", "cone", remote), func(a *Agent, _ *fakePuncher, _ *wirekubev1alpha1.WireKubePeer) {
			a.nodeName = "opted-out"
		}, false},
		{"first seen just now", "symmetric", punchPeer("p", "cone", remote), func(a *Agent, _ *fakePuncher, _ *wirekubev1alpha1.WireKubePeer) {
			delete(a.punch.since, "p")
		}, false},
		{"relay forced", "symmetric", punchPeer("p", "cone", remote), func(a *Agent, _ *fakePuncher, _ *wirekubev1alpha1.WireKubePeer) {
			a.relayMode = relayModeAlways
		}, false},
		{"waiting to retry", "symmetric", punchPeer("p", "cone", remote), func(a *Agent, _ *fakePuncher, _ *wirekubev1alpha1.WireKubePeer) {
			a.punch.nextTry["p"] = time.Now().Add(time.Minute)
		}, false},
		{"endpoint changed while waiting", "symmetric", punchPeer("p", "cone", remote), func(a *Agent, _ *fakePuncher, _ *wirekubev1alpha1.WireKubePeer) {
			a.punch.nextTry["p"] = time.Now().Add(time.Minute)
			a.punch.basis["p"] = "key-p 198.51.100.9:40123 203.0.113.7:51822"
		}, true},
		{"already punched", "symmetric", punchPeer("p", "cone", remote), func(a *Agent, _ *fakePuncher, _ *wirekubev1alpha1.WireKubePeer) {
			a.punch.active["p"] = true
		}, false},
		{"direct already works", "symmetric", punchPeer("p", "cone", remote), func(_ *Agent, e *fakePuncher, _ *wirekubev1alpha1.WireKubePeer) {
			e.lastDirect["key-p"] = time.Now().UnixNano()
		}, false},
		{"peer is gone", "symmetric", punchPeer("p", "cone", remote), func(_ *Agent, _ *fakePuncher, p *wirekubev1alpha1.WireKubePeer) {
			p.Status.LastReportedAt = &metav1.Time{Time: time.Now().Add(-24 * time.Hour)}
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			self := punchPeer("self", tt.selfNAT, "203.0.113.7:51822")
			optedOut := punchPeer("opted-out", tt.selfNAT, "203.0.113.8:51822")
			optedOut.Annotations["wirekube.io/birthday-attack"] = "disabled"
			a, eng := newPunchAgent(t, tt.selfNAT, self, tt.peer)
			a.punch.since["p"] = time.Now().Add(-time.Minute)
			a.punch.basis["p"] = "key-p " + tt.peer.Spec.Endpoint + " 203.0.113.7:51822"
			if tt.setup != nil {
				tt.setup(a, eng, tt.peer)
			}
			list := &wirekubev1alpha1.WireKubePeerList{Items: []wirekubev1alpha1.WireKubePeer{*self, *tt.peer, *optedOut}}
			p, addr := a.nextPunchPeer(list, nil, time.Now())
			if (p != nil) != tt.want {
				t.Fatalf("picked %v, want a pick: %v", p, tt.want)
			}
			if tt.want && addr.String() != remote {
				t.Errorf("remote = %v, want %v", addr, remote)
			}
		})
	}
}

func TestHandlePunchRequest(t *testing.T) {
	ctx := context.Background()
	peer := punchPeer("p", "symmetric", "203.0.113.7:51822")
	self := punchPeer("self", "cone", "198.51.100.9:51822")
	other := punchPeer("q", "symmetric", "203.0.113.8:51822")
	a, eng := newPunchAgent(t, "cone", self, peer, other)

	a.handlePunchRequest(ctx, "key-p")
	a.handlePunchRequest(ctx, "key-q") // one at a time
	r := <-a.punch.results
	if ip := <-eng.coneCalls; ip.String() != "203.0.113.7" {
		t.Errorf("filter opened towards %v, want the address in the peer's CR", ip)
	}
	a.applyPunchResult(ctx, r)
	if got := a.directEndpoints["p"]; got != "203.0.113.7:40000" {
		t.Errorf("direct endpoint = %q, want the observed source", got)
	}
	if got := a.pathMonitor.ModeFor("p"); got != PathModeWarm {
		t.Errorf("mode = %v, want warm until traffic proves the path", got)
	}

	// An immediate repeat, an unknown key and a peer that is not behind a
	// symmetric NAT are all ignored.
	a.handlePunchRequest(ctx, "key-p")
	a.handlePunchRequest(ctx, "key-unknown")
	b, engB := newPunchAgent(t, "cone", self, punchPeer("p", "cone", "203.0.113.7:51822"))
	b.handlePunchRequest(ctx, "key-p")
	c, engC := newPunchAgent(t, "symmetric", self, peer)
	c.handlePunchRequest(ctx, "key-p")
	time.Sleep(20 * time.Millisecond)
	if n := len(eng.coneCalls) + len(engB.coneCalls) + len(engC.coneCalls); n != 0 {
		t.Errorf("%d requests answered that should have been ignored", n)
	}

	// The peer that was turned away gets its turn afterwards.
	a.handlePunchRequest(ctx, "key-q")
	if ip := <-eng.coneCalls; ip.String() != "203.0.113.8" {
		t.Errorf("filter opened towards %v, want the second peer", ip)
	}
}

func TestApplyPunchResultSymmetric(t *testing.T) {
	ctx := context.Background()
	remote := netip.MustParseAddrPort("198.51.100.9:51822")

	t.Run("success, then loss", func(t *testing.T) {
		a, eng := newPunchAgent(t, "symmetric", punchPeer("p", "port-restricted-cone", remote.String()))
		a.pathMonitor.MarkNeverDirect("p", "key-p")
		a.punch.searching = true
		path, _ := newTestPunchedPath(t)
		a.applyPunchResult(ctx, punchResult{peerName: "p", pubKey: "key-p", symmetric: true, path: path, addr: remote})
		if len(eng.adopted) != 1 || !a.punch.active["p"] || a.punch.searching {
			t.Fatalf("adopted=%v active=%v searching=%v", eng.adopted, a.punch.active, a.punch.searching)
		}
		if got := a.pathMonitor.ModeFor("p"); got != PathModeWarm {
			t.Errorf("mode = %v, want warm: the never-direct pin must be lifted", got)
		}

		// Found, but not proven: the next search already has to wait.
		if a.punch.failures["p"] != 1 || time.Until(a.punch.nextTry["p"]) <= 0 {
			t.Errorf("failures=%d, want an unproven path to count as one", a.punch.failures["p"])
		}
		a.notePunchMode("p", "key-p", PathModeDirect)
		if a.punch.failures["p"] != 0 || !a.punch.nextTry["p"].IsZero() {
			t.Error("carrying traffic must clear the backoff")
		}
		a.notePunchMode("p", "key-p", PathModeRelay)
		if len(eng.dropped) != 1 || a.punch.active["p"] {
			t.Errorf("dropped=%v active=%v, want the socket released on demotion", eng.dropped, a.punch.active)
		}
	})

	t.Run("socket closed by a bind reopen", func(t *testing.T) {
		peer := punchPeer("p", "cone", remote.String())
		a, eng := newPunchAgent(t, "symmetric", peer)
		path, _ := newTestPunchedPath(t)
		a.applyPunchResult(ctx, punchResult{peerName: "p", pubKey: "key-p", symmetric: true, path: path, addr: remote})
		eng.missing = true
		a.driveTransportMode([]string{"p"}, map[string]*wirekubev1alpha1.WireKubePeer{"p": peer}, nil)
		if got := a.pathMonitor.ModeFor("p"); got != PathModeRelay || a.punch.active["p"] {
			t.Errorf("mode=%v active=%v, want relay at once and the peer free for a new search", got, a.punch.active)
		}
	})

	t.Run("ordinary probe won meanwhile", func(t *testing.T) {
		a, eng := newPunchAgent(t, "symmetric", punchPeer("p", "cone", remote.String()))
		eng.lastDirect["key-p"] = time.Now().UnixNano()
		path, conn := newTestPunchedPath(t)
		a.applyPunchResult(ctx, punchResult{peerName: "p", pubKey: "key-p", symmetric: true, path: path, addr: remote})
		if len(eng.adopted) != 0 || !isClosed(conn) {
			t.Errorf("adopted=%v, want the working path left alone", eng.adopted)
		}
	})

	t.Run("failures back off", func(t *testing.T) {
		a, _ := newPunchAgent(t, "symmetric", punchPeer("p", "cone", remote.String()))
		var last time.Duration
		for i := range 8 {
			a.applyPunchResult(ctx, punchResult{peerName: "p", pubKey: "key-p", symmetric: true, err: errors.New("timeout")})
			d := time.Until(a.punch.nextTry["p"])
			if d < last-time.Second || d > punchRetryMax {
				t.Fatalf("attempt %d: delay %v after %v, max %v", i, d, last, punchRetryMax)
			}
			last = d
		}
		if last < punchRetryMax-time.Second {
			t.Errorf("delay settled at %v, want %v", last, punchRetryMax)
		}
	})

	t.Run("peer changed key meanwhile", func(t *testing.T) {
		a, eng := newPunchAgent(t, "symmetric", punchPeer("p", "cone", remote.String()))
		path, conn := newTestPunchedPath(t)
		a.applyPunchResult(ctx, punchResult{peerName: "p", pubKey: "old-key", symmetric: true, path: path, addr: remote})
		if len(eng.adopted) != 0 || a.punch.active["p"] || !isClosed(conn) {
			t.Errorf("adopted=%v active=%v closed=%v", eng.adopted, a.punch.active, isClosed(conn))
		}
	})

	t.Run("peer deleted meanwhile", func(t *testing.T) {
		a, _ := newPunchAgent(t, "symmetric")
		path, conn := newTestPunchedPath(t)
		a.applyPunchResult(ctx, punchResult{peerName: "p", pubKey: "key-p", symmetric: true, path: path, addr: remote})
		if !isClosed(conn) {
			t.Error("socket leaked")
		}
	})
}

func TestPunchAllowed(t *testing.T) {
	peer := func(v string) *wirekubev1alpha1.WireKubePeer {
		p := &wirekubev1alpha1.WireKubePeer{}
		if v != "" {
			p.Annotations = map[string]string{"wirekube.io/birthday-attack": v}
		}
		return p
	}
	tests := []struct {
		a, b string
		want bool
	}{
		{"", "", true},
		{"enabled", "", true},
		{"disabled", "", false},
		{"enabled", "disabled", false},
	}
	for _, tt := range tests {
		// Both ends must agree, whichever of them evaluates.
		if x, y := punchAllowed(peer(tt.a), peer(tt.b)), punchAllowed(peer(tt.b), peer(tt.a)); x != tt.want || y != tt.want {
			t.Errorf("annotations %q/%q: %v and %v, want %v", tt.a, tt.b, x, y, tt.want)
		}
	}
}
