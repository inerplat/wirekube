//go:build linux

package wireguard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// The test runs two nodes, each in its own network namespace behind its own
// emulated NAT: one symmetric, one port-restricted cone. Both run a real
// wireguard-go device on a WireKubeBind. The NATs and the relay are unix
// sockets in a shared directory, so nothing touches the host's network.

const (
	punchTestPort    = 51822
	punchTestSymWAN  = "203.0.113.7"
	punchTestConeWAN = "198.51.100.9"
	punchTestRoleEnv = "WIREKUBE_PUNCH_TEST_ROLE"
	punchTestDirEnv  = "WIREKUBE_PUNCH_TEST_DIR"

	punchTestUnsupported = "punch test unsupported"
)

func TestPunchThroughSymmetricNAT(t *testing.T) {
	if testing.Short() {
		t.Skip("runs for several seconds")
	}
	// Short: unix socket paths are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "wkpunch")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	type result struct {
		role string
		out  []byte
		err  error
	}
	results := make(chan result, 2)
	for _, role := range []string{"sym", "cone"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPunchNATNode$", "-test.v", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), punchTestRoleEnv+"="+role, punchTestDirEnv+"="+dir)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
			Pdeathsig:   syscall.SIGKILL,
		}
		go func() {
			out, err := cmd.CombinedOutput()
			results <- result{role, out, err}
		}()
	}
	for range 2 {
		r := <-results
		if bytes.Contains(r.out, []byte(punchTestUnsupported)) {
			t.Skipf("namespaces are restricted here:\n%s", r.out)
		}
		var exit *exec.ExitError
		if r.err != nil && !errors.As(r.err, &exit) {
			t.Skipf("cannot create user and network namespaces here: %v", r.err)
		}
		if r.err != nil {
			t.Errorf("%s node failed: %v\n%s", r.role, r.err, r.out)
		} else {
			t.Logf("%s node:\n%s", r.role, r.out)
		}
	}
}

// TestPunchNATNode is one node of TestPunchThroughSymmetricNAT.
func TestPunchNATNode(t *testing.T) {
	role, dir := os.Getenv(punchTestRoleEnv), os.Getenv(punchTestDirEnv)
	if role == "" {
		t.Skip("helper for TestPunchThroughSymmetricNAT")
	}
	symmetric := role == "sym"
	self, peer := punchTestKey(t, 1), punchTestKey(t, 2)
	selfWAN, peerWAN := punchTestSymWAN, punchTestConeWAN
	selfTun, peerTun := netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("10.9.0.2")
	peerRole := "cone"
	if !symmetric {
		self, peer = peer, self
		selfWAN, peerWAN = peerWAN, selfWAN
		selfTun, peerTun = peerTun, selfTun
		peerRole = "sym"
	}
	peerB64 := base64.StdEncoding.EncodeToString(peer.Public[:])

	startPunchTestNAT(t, dir, selfWAN, symmetric)

	relay := newPunchTestRelay(t, dir, role, peerRole)
	bind := NewWireKubeBind()
	bind.SetHeartbeatConfig(self, 1420)
	bind.SetRelayTransport(relay)
	requests := make(chan struct{}, 16)
	bind.SetPunchRequestHandler(func(string) {
		select {
		case requests <- struct{}{}:
		default:
		}
	})
	tunDev := tuntest.NewChannelTUN()
	dev := device.NewDevice(tunDev.TUN(), bind, device.NewLogger(device.LogLevelError, ""))
	defer dev.Close()
	peerEndpoint := netip.AddrPortFrom(netip.MustParseAddr(peerWAN), punchTestPort)
	must(t, dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\nendpoint=%s\n",
		hex.EncodeToString(self.Private[:]), punchTestPort, hex.EncodeToString(peer.Public[:]), peerTun, peerEndpoint)))
	must(t, dev.Up())
	bind.SetPeerPath(peerB64, PathModeRelay, peerEndpoint)
	go relay.deliver(bind, peer.Public)
	relay.barrier(t, "ready")

	use := func(addr netip.AddrPort) {
		bind.SetPeerPath(peerB64, PathModeWarm, addr)
		must(t, dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", hex.EncodeToString(peer.Public[:]), addr)))
	}

	// 1. Control: while the cone side does not open its filter, nothing gets
	// through, which shows the emulated NATs block what real ones do.
	if symmetric {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if _, err := bind.PunchSymmetric(ctx, peerB64, peerEndpoint); !errors.Is(err, errPunchTimeout) {
			t.Fatalf("punch without the cone side's help: err = %v, want %v", err, errPunchTimeout)
		}
		cancel()
	}
	relay.barrier(t, "control")
	for len(requests) > 0 {
		<-requests
	}
	relay.barrier(t, "drained")

	// 2. Both sides cooperate.
	start := time.Now()
	if symmetric {
		path, err := bind.PunchSymmetric(context.Background(), peerB64, peerEndpoint)
		must(t, err)
		t.Logf("punched in %v from %v", time.Since(start).Round(time.Millisecond), path.conn.LocalAddr())
		must(t, bind.AdoptPunchedPath(peerB64, path))
		use(path.Remote())
	} else {
		<-requests
		addr, err := bind.PunchCone(context.Background(), peerB64, netip.MustParseAddr(peerWAN))
		must(t, err)
		t.Logf("filter opened, peer is at %v after %v", addr, time.Since(start).Round(time.Millisecond))
		use(addr)
	}
	relay.barrier(t, "punched")

	// 3. With the relay's data path cut, a WireGuard session still forms and
	// carries packets both ways.
	relay.cut.Store(true)
	exchange := func(stage string) {
		t.Helper()
		got, deadline := 0, time.After(15*time.Second)
		// Only one side opens the conversation. The barrier releases both at
		// once, and two handshake initiations that cross in flight cancel each
		// other out, possibly again on every retry.
		if !symmetric {
			select {
			case <-tunDev.Inbound:
				got++
			case <-deadline:
				t.Fatalf("%s: heard nothing from the peer with the relay cut", stage)
			}
		}
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for got < 5 {
			select {
			case tunDev.Outbound <- tuntest.Ping(peerTun, selfTun):
				<-tick.C
			case <-tunDev.Inbound:
				got++
			case <-deadline:
				ipc, _ := dev.IpcGet()
				st, _ := bind.PeerPathStats(peerB64)
				t.Fatalf("%s: received %d packets with the relay cut\npath: %+v\ndevice:\n%s", stage, got, st, ipc)
			}
		}
		// Keep answering until the peer has its five as well.
		relay.barrierWhile(t, stage, func() {
			select {
			case tunDev.Outbound <- tuntest.Ping(peerTun, selfTun):
			case <-tunDev.Inbound:
			case <-time.After(20 * time.Millisecond):
			}
		})
	}
	exchange("first path")
	pp := bind.GetPeerPath(peerB64)
	if pp.DirectHealth.LastSeen.Load() == 0 {
		t.Fatal("no direct receive recorded")
	}

	// 4. The symmetric side loses its socket, as in an agent restart. Leaving
	// from the same local ports gets the same mappings back, so the path
	// resumes although the cone side does not open anything this time.
	if symmetric {
		if !bind.DropPunchedPath(peerB64) {
			t.Fatal("no punched path to drop")
		}
		start = time.Now()
		path, err := bind.PunchSymmetric(context.Background(), peerB64, peerEndpoint)
		must(t, err)
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("resuming took %v", d)
		} else {
			t.Logf("resumed in %v without a new search", d.Round(time.Millisecond))
		}
		must(t, bind.AdoptPunchedPath(peerB64, path))
	}
	exchange("resumed path")

	// 5. Closing the bind releases the punched socket.
	if symmetric {
		p := pp.punched.Load()
		must(t, bind.Close())
		if pp.punched.Load() != nil {
			t.Error("punched path survived Close")
		}
		select {
		case <-p.done:
		default:
			t.Error("punched socket still open after Close")
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func punchTestKey(t *testing.T, seed byte) *KeyPair {
	t.Helper()
	var priv [32]byte
	for i := range priv {
		priv[i] = seed
	}
	kp, err := ParseKeyPair(base64.StdEncoding.EncodeToString(priv[:]))
	must(t, err)
	return kp
}

// punchTestRelay carries relay payloads and test barriers between the nodes.
type punchTestRelay struct {
	conn  *net.UnixConn
	peer  *net.UnixAddr
	cut   atomic.Bool
	mu    sync.Mutex
	marks map[string]chan struct{}
}

func newPunchTestRelay(t *testing.T, dir, role, peerRole string) *punchTestRelay {
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(dir, "relay-"+role), Net: "unixgram"})
	must(t, err)
	return &punchTestRelay{conn: c, marks: map[string]chan struct{}{},
		peer: &net.UnixAddr{Name: filepath.Join(dir, "relay-"+peerRole), Net: "unixgram"}}
}

func (r *punchTestRelay) SendToPeer(_ [32]byte, payload []byte) error {
	if r.cut.Load() && !hasHeartbeatMagic(payload) {
		return errors.New("relay cut")
	}
	_, err := r.conn.WriteToUnix(append([]byte{'D'}, payload...), r.peer)
	return err
}
func (r *punchTestRelay) SendToExternal(string, uint64, []byte) error { return errors.New("unused") }
func (r *punchTestRelay) SendBimodalHint([32]byte) error              { return nil }
func (r *punchTestRelay) IsConnected() bool                           { return true }

func (r *punchTestRelay) mark(name string) chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.marks[name] == nil {
		r.marks[name] = make(chan struct{})
	}
	return r.marks[name]
}

func (r *punchTestRelay) deliver(b *WireKubeBind, peerKey [32]byte) {
	buf := make([]byte, 65536)
	for {
		n, _, err := r.conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		msg := append([]byte(nil), buf[1:n]...)
		if buf[0] == 'M' {
			ch := r.mark(string(msg))
			select {
			case <-ch:
			default:
				close(ch)
			}
			continue
		}
		b.DeliverRelayPacket(RelayPacket{SrcKey: peerKey, Payload: msg})
	}
}

func (r *punchTestRelay) barrier(t *testing.T, name string) {
	t.Helper()
	r.barrierWhile(t, name, func() { time.Sleep(20 * time.Millisecond) })
}

// barrierWhile runs fn until the peer has reached the same barrier.
func (r *punchTestRelay) barrierWhile(t *testing.T, name string, fn func()) {
	t.Helper()
	ch := r.mark(name)
	announce := func() { _, _ = r.conn.WriteToUnix([]byte("M"+name), r.peer) }
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		announce()
		select {
		case <-ch:
			announce()
			return
		default:
			fn()
		}
	}
	t.Fatalf("peer never reached %q", name)
}

// startPunchTestNAT gives this namespace an uplink whose far end is an
// emulated NAT with the given external address.
func startPunchTestNAT(t *testing.T, dir, wan string, symmetric bool) {
	t.Helper()
	lan := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "lan0"}, PeerName: "nat0"}
	if err := netlink.LinkAdd(lan); err != nil {
		t.Fatalf("%s: creating a veth pair: %v", punchTestUnsupported, err)
	}
	lanLink, err := netlink.LinkByName("lan0")
	must(t, err)
	natLink, err := netlink.LinkByName("nat0")
	must(t, err)
	addr, err := netlink.ParseAddr("192.168.77.2/24")
	must(t, err)
	must(t, netlink.AddrAdd(lanLink, addr))
	must(t, netlink.LinkSetUp(natLink))
	must(t, netlink.LinkSetUp(lanLink))
	gw := net.IPv4(192, 168, 77, 1)
	must(t, netlink.NeighSet(&netlink.Neigh{LinkIndex: lanLink.Attrs().Index, IP: gw,
		HardwareAddr: natLink.Attrs().HardwareAddr, State: netlink.NUD_PERMANENT}))
	must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: lanLink.Attrs().Index, Gw: gw}))

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(binary.NativeEndian.Uint16([]byte{0x08, 0x00})))
	must(t, err)
	must(t, unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16([]byte{0x08, 0x00}), Ifindex: natLink.Attrs().Index}))
	uplink, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(dir, wan), Net: "unixgram"})
	must(t, err)

	n := &punchTestNAT{symmetric: symmetric, ext: map[natFlow]uint16{}, in: map[uint16]uint16{}, allowed: map[natFilter]bool{}}
	wanIP := netip.MustParseAddr(wan).As4()
	go func() { // LAN to WAN
		buf := make([]byte, 65536)
		for {
			size, from, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				return
			}
			if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
				continue
			}
			p := buf[:size]
			if size < 28 || p[0] != 0x45 || p[9] != unix.IPPROTO_UDP {
				continue
			}
			dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[16:20])), binary.BigEndian.Uint16(p[22:24]))
			ext := n.outbound(binary.BigEndian.Uint16(p[20:22]), dst)
			copy(p[12:16], wanIP[:])
			binary.BigEndian.PutUint16(p[20:22], ext)
			fixPunchTestChecksums(p)
			_, _ = uplink.WriteToUnix(p, &net.UnixAddr{Name: filepath.Join(dir, dst.Addr().String()), Net: "unixgram"})
		}
	}()
	go func() { // WAN to LAN
		buf := make([]byte, 65536)
		to := &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16([]byte{0x08, 0x00}), Ifindex: natLink.Attrs().Index, Halen: 6}
		copy(to.Addr[:], lanLink.Attrs().HardwareAddr)
		for {
			size, _, err := uplink.ReadFromUnix(buf)
			if err != nil {
				return
			}
			p := buf[:size]
			src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), binary.BigEndian.Uint16(p[20:22]))
			port, ok := n.inbound(binary.BigEndian.Uint16(p[22:24]), src)
			if !ok {
				continue
			}
			copy(p[16:20], net.IPv4(192, 168, 77, 2).To4())
			binary.BigEndian.PutUint16(p[22:24], port)
			fixPunchTestChecksums(p)
			_ = unix.Sendto(fd, p, 0, to)
		}
	}()
}

type natFlow struct {
	local uint16
	dst   netip.AddrPort // zero for a cone NAT, whose mapping ignores it
}

type natFilter struct {
	ext uint16
	src netip.AddrPort
}

// punchTestNAT admits only address:port pairs already sent to. The symmetric
// variant also picks a random external port per destination.
type punchTestNAT struct {
	mu        sync.Mutex
	symmetric bool
	ext       map[natFlow]uint16
	in        map[uint16]uint16
	allowed   map[natFilter]bool
}

func (n *punchTestNAT) outbound(local uint16, dst netip.AddrPort) uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	flow := natFlow{local: local}
	if n.symmetric {
		flow.dst = dst
	}
	ext, ok := n.ext[flow]
	if !ok {
		ext = local
		if n.symmetric {
			for ext = 0; ext == 0 || n.in[ext] != 0; {
				ext = uint16(1024 + rand.IntN(64512))
			}
		}
		n.ext[flow], n.in[ext] = ext, local
	}
	n.allowed[natFilter{ext, dst}] = true
	return ext
}

func (n *punchTestNAT) inbound(ext uint16, src netip.AddrPort) (uint16, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.in[ext], n.allowed[natFilter{ext, src}]
}

func fixPunchTestChecksums(p []byte) {
	p[26], p[27] = 0, 0 // a zero UDP checksum means "not computed" in IPv4
	p[10], p[11] = 0, 0
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(p[10:], ^uint16(sum))
}
