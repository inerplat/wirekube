package agent

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/inerplat/wirekube/pkg/agent/nat"
	agentrelay "github.com/inerplat/wirekube/pkg/agent/relay"
	wirekubev1alpha1 "github.com/inerplat/wirekube/pkg/api/v1alpha1"
	"github.com/inerplat/wirekube/pkg/meshalloc"
	"github.com/inerplat/wirekube/pkg/meship"
	relayproto "github.com/inerplat/wirekube/pkg/relay"
	"github.com/inerplat/wirekube/pkg/wireguard"
)

// Agent is the per-node WireKube daemon.
// It manages the WireGuard interface and keeps peers in sync with WireKubePeer CRDs.
//
// Design:
//   - Agent creates/updates its own WireKubePeer (publicKey + endpoint auto-discovered).
//   - AllowedIPs on each WireKubePeer is defined by the user (site-to-site style).
//   - Agent syncs all WireKubePeer CRDs into WireGuard peer config + kernel routes.
//   - No IPAM, no mesh IP assignment, no kubelet modification.
type Agent struct {
	log    logr.Logger
	client client.Client
	wgMgr  wireguard.WGEngine
	// lastSharedIngress is the shared external ingress identity as last read,
	// kept across a failed read.
	lastSharedIngress *wireguard.KeyPair
	// gwProbes runs the gateway health checks this node owes.
	gwProbes     gatewayProbes
	nodeName     string
	podName      string
	podNamespace string
	apiServer    string
	syncEvery    time.Duration

	relayPool    *agentrelay.Pool
	relayMode    string
	relayTimeout time.Duration
	relayRetry   time.Duration
	// relayDialEndpoint records the control endpoint the current relayPool
	// was built for, so the sync loop can detect a late-arriving
	// status.relayEndpoint and rebuild the pool without a pod restart.
	relayDialEndpoint string

	handshakeValidWindow  time.Duration
	directConnectedWindow time.Duration
	healthProbeTimeout    time.Duration
	// isSymmetricNAT is set during endpoint discovery when STUN detects
	// endpoint-dependent mapping. When true, relay is preferred for symmetric peers.
	isSymmetricNAT bool
	// detectedNATType stores the exact NAT type detected during STUN discovery.
	detectedNATType string
	// peerFirstSeen tracks when we first observed a peer without handshake,
	// used to decide when to trigger relay fallback.
	peerFirstSeen map[string]time.Time
	// relayedPeers tracks which peers are currently using relay transport.
	relayedPeers map[string]bool
	// dormantPeers tracks peers currently judged dormant, so the transition
	// is logged once instead of every sync tick.
	dormantPeers map[string]bool
	// startedAt is when this agent began syncing. Peers whose CR predates
	// the heartbeat field carry no LastReportedAt at all, so dormancy is
	// suppressed until the agent itself has been running long enough for a
	// live peer to have published one.
	startedAt time.Time
	// directEndpoints stores the original direct endpoint before relay override.
	directEndpoints map[string]string
	// directRetryTime tracks the last time we attempted direct connectivity for a relayed peer.
	directRetryTime map[string]time.Time
	// directProbing tracks peers being actively probed (ForceEndpoint=true).
	directProbing map[string]bool
	// passiveProbing tracks peers in passive observation mode.
	// WG endpoint is NOT changed — we observe if the peer initiates direct.
	passiveProbing map[string]time.Time
	// relayGracePeers tracks peers whose relay should be closed after one more cycle.
	// Allows make-before-break: WG switches to direct first, relay closes next cycle.
	relayGracePeers map[string]bool
	// iceStates tracks per-peer ICE negotiation state.
	iceStates map[string]*peerICEState
	// holePunchEndpoints maps peer name → birthday-attack proxy listen address.
	holePunchEndpoints map[string]string
	// relayPrewarmed tracks peers whose relay proxy has been pre-created for
	// make-before-break failover but not yet activated (WG still uses direct).
	relayPrewarmed map[string]bool
	// probeForced tracks symmetric NAT peers where the probe endpoint has already
	// been force-applied to WG once. After the first sync, ForceEndpoint is disabled
	// so WG can learn the peer's actual NAT-mapped port from incoming packets.
	probeForced map[string]bool
	// ownPublicKeyB64 caches the base64-encoded public key.
	ownPublicKeyB64 string
	// portPrediction stores our NAT port prediction data from STUN.
	portPrediction *nat.PortPrediction
	// stunServers is the STUN server list from the mesh, cached at setup for
	// periodic NAT re-classification.
	stunServers []string
	// reclassifyEvery is the minimum interval between periodic NAT
	// re-classifications. Defaulted in setup if unset.
	reclassifyEvery time.Duration
	// natClassCh hands a completed background NAT classification back to the
	// sync goroutine. STUN runs off-loop (it can block up to 10s), but the
	// RESULT is applied only on the sync goroutine — the sole writer of
	// detectedNATType/isSymmetricNAT/portPrediction — so no lock is needed.
	natClassCh chan *NATClassification
	// lastNATClassify / natClassifyInFlight are touched only on the sync
	// goroutine; they pace the background classification and prevent overlap.
	lastNATClassify     time.Time
	natClassifyInFlight bool
	// birthdayCh hands a completed background birthday attack back to the sync
	// goroutine. The attack blocks on UDP hole punching, but its RESULT — proxy
	// adoption and the relay→direct upgrade — is applied only on the sync
	// goroutine, the sole writer of iceStates/holePunchEndpoints/relayedPeers,
	// so no lock is needed. Buffered generously (vs natClassCh's 1) because,
	// unlike NAT classification, many symmetric↔symmetric pairs can have attacks
	// completing in the same sync interval; a full buffer only blocks the
	// background goroutine until the next drain (it never drops or leaks).
	birthdayCh chan birthdayOutcome
	// punch tracks hole punching for pairs with one symmetric NAT (punch.go).
	punch punchState
	// gwState tracks gateway configuration when this node serves as a VGW.
	gwState *gatewayState
	// ipsec is nil unless EnableIPsec was called.
	ipsec *ipsecState
	// ipsecDisabledCleaned and ipsecDisabledGuardClear let the IPsec-disabled
	// path skip work it already did in this process.
	ipsecDisabledCleaned    bool
	ipsecDisabledGuardClear bool
	// wasInterfacePreserved is set during setup when an existing WireGuard
	// interface was reused. Used to shorten the initial relayRetry so that
	// direct upgrade probing starts sooner after restart.
	wasInterfacePreserved bool
	// keepRoutesUntilHandshakes skips route replacement on the first sync
	// after adopting a surviving interface. That sync runs before any
	// handshake, so the connected-peer filter would empty the very route set
	// the adoption preserved; one deferred replacement keeps them until real
	// handshake state exists.
	keepRoutesUntilHandshakes bool
	// gwRetainedRulesChecked marks that this process has reconciled gateway
	// SNAT rules a previous run may have left in the kernel, so the
	// no-gateways path scans iptables once per process instead of every sync.
	gwRetainedRulesChecked bool
	// neighbors reads this host's resolved neighbour table; linkAddresses
	// reads the addresses this host answers for. They are the two halves of
	// the local-segment adjacency check seen from one node: what this node
	// observes on the wire, and what it publishes for other nodes to compare
	// against. Both are function fields so tests can supply a topology
	// without a kernel.
	neighbors     func() ([]wireguard.NeighborEntry, error)
	linkAddresses func() ([]wireguard.LinkAddressInfo, error)
	// localPrefixes returns the prefixes this host reaches without the
	// tunnel; injectable for tests, defaults to kernel scope-link routes.
	localPrefixes func() ([]netip.Prefix, error)
	// lastLocalPrefixes is the most recent prefix set the kernel actually
	// returned, kept so a failed read can fall back to an observation rather
	// than to an empty set that would read as a re-cabling.
	lastLocalPrefixes []netip.Prefix
	// lastSuppressedRoutes remembers the previous sync's suppression set so
	// transitions are logged once, not every tick.
	lastSuppressedRoutes map[string]string
	// lastRoutingSpec and lastMeshCIDR hold the most recently read mesh
	// routing policy. A transient getMesh failure must not fail open: with a
	// nil spec the default policy (bypass) would silently replace an explicit
	// localSubnetPolicy=tunnel, and an empty mesh CIDR would disarm the
	// overlay-route protection. Same pattern as relayMode, which also keeps
	// its previous value across read failures.
	lastRoutingSpec *wirekubev1alpha1.RoutingSpec
	lastMeshCIDR    string
	// gwClientCache maps gateway CIDR → set of authorized client peer names.
	// Rebuilt every sync cycle. nil means not yet built.
	gwClientCache map[string]map[string]bool
	// nonGwPeerIPs holds node IPs of peers that are NOT active gateway peers.
	// Rebuilt every sync cycle. Used to skip gateway route CIDRs that overlap
	// with peer subnets (those are reachable directly, not via gateway).
	nonGwPeerIPs []net.IP
	// latencyCycle counts sync iterations for periodic latency measurement.
	latencyCycle int
	// peerTrafficSnapshots stores the previous per-peer byte counters so the
	// agent can distinguish actively transferring peers from idle peers.
	peerTrafficSnapshots map[string]peerTrafficSnapshot
	// pathMonitor is the single source of truth for "which transport mode
	// should each peer be on right now". It drives SetPeerPath calls and
	// feeds Status.Connections. The legacy relayedPeers/directProbing maps
	// are compatibility shims during the transition and will be removed.
	pathMonitor *PathMonitor
	// peerMetricLabels remembers which peer names this agent has emitted
	// Prometheus samples for. Every sync pass diffs the current peer list
	// against this set and calls DeletePartialMatch on the per-peer
	// GaugeVecs for every name that has since disappeared, so /metrics
	// stops advertising vanished peers within one sync interval instead
	// of leaking labels for the lifetime of the process.
	peerMetricLabels map[string]struct{}
}

type peerTrafficSnapshot struct {
	bytesSent     int64
	bytesReceived int64
	lastDirectRX  int64
}

// meaningfulTrafficDeltaBytes is the minimum per-sync byte delta that we treat
// as real data-plane traffic rather than keepalive / control-plane noise.
//
// In CI, a healthy but mostly idle mesh can accumulate multiple 32-byte
// keepalives inside one sync interval. A threshold that's too low makes
// isDirectConnected() tear down otherwise healthy direct paths during quiet
// periods, especially on slower CNIs. Real ping / data-plane traffic is still
// far above this threshold.
const meaningfulTrafficDeltaBytes = 512

const (
	envRelayProxyMode        = "WIREKUBE_RELAY_PROXY"
	nodeAnnotationRelayProxy = "wirekube.io/relay-proxy"
)

// NewAgent creates a new Agent.
func NewAgent(log logr.Logger, k8sClient client.Client, wgMgr wireguard.WGEngine, nodeName, podName, podNamespace, apiServer string) *Agent {
	a := &Agent{
		log:                  log,
		client:               k8sClient,
		wgMgr:                wgMgr,
		nodeName:             nodeName,
		podName:              podName,
		podNamespace:         podNamespace,
		apiServer:            apiServer,
		syncEvery:            parseSyncEvery(),
		peerFirstSeen:        make(map[string]time.Time),
		relayedPeers:         make(map[string]bool),
		dormantPeers:         make(map[string]bool),
		startedAt:            time.Now(),
		directEndpoints:      make(map[string]string),
		directRetryTime:      make(map[string]time.Time),
		directProbing:        make(map[string]bool),
		passiveProbing:       make(map[string]time.Time),
		relayGracePeers:      make(map[string]bool),
		iceStates:            make(map[string]*peerICEState),
		holePunchEndpoints:   make(map[string]string),
		relayPrewarmed:       make(map[string]bool),
		probeForced:          make(map[string]bool),
		peerTrafficSnapshots: make(map[string]peerTrafficSnapshot),
		peerMetricLabels:     make(map[string]struct{}),
		punch:                newPunchState(),
	}
	if hp, ok := wgMgr.(holePuncher); ok {
		hp.SetPunchRequestHandler(a.enqueuePunchRequest)
	}
	a.localPrefixes = func() ([]netip.Prefix, error) { return wireguard.LocalLinkPrefixes(wgMgr.InterfaceName()) }
	a.neighbors = func() ([]wireguard.NeighborEntry, error) { return wireguard.NeighborsOnLinks(wgMgr.InterfaceName()) }
	a.linkAddresses = func() ([]wireguard.LinkAddressInfo, error) {
		return wireguard.LocalLinkAddresses(wgMgr.InterfaceName())
	}
	a.pathMonitor = NewPathMonitor(log.WithName("path"), wgMgr, PathMonitorConfig{}, time.Now)
	return a
}

// parseSyncEvery returns the sync interval from WIREKUBE_SYNC_INTERVAL_SECONDS
// or defaults to 30s. This allows test environments to use a shorter cycle.
func parseSyncEvery() time.Duration {
	if v := os.Getenv("WIREKUBE_SYNC_INTERVAL_SECONDS"); v != "" {
		if sec, err := strconv.Atoi(v); err == nil && sec >= 1 {
			return time.Duration(sec) * time.Second
		}
	}
	return 30 * time.Second
}

// Run starts the agent loop. Blocks until ctx is cancelled.
// Setup is retried with exponential backoff to handle transient failures
// such as CNI not yet installed (DNS/API server unreachable).
func (a *Agent) Run(ctx context.Context) error {
	// WireGuard interface is intentionally NOT deleted here.
	// If the interface already exists from a previous run with the same key,
	// it continues forwarding traffic during the restart window.
	// setup() validates the config and recreates only on mismatch.

	// The opt-in reset runs once per process, before the setup retry loop:
	// inside setup it would re-fire on every transient setup failure and
	// tear down the interface the previous attempt just rebuilt.
	if err := a.resetDataplaneIfRequested(); err != nil {
		return err
	}

	backoff := 2 * time.Second
	const maxBackoff = 60 * time.Second
	for {
		if err := a.setup(ctx); err != nil {
			a.log.Error(err, "setup failed, retrying", "backoff", backoff)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			if backoff < maxBackoff {
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}
			continue
		}
		break
	}
	defer a.cleanup()

	ticker := time.NewTicker(a.syncEvery)
	defer ticker.Stop()

	// A legacy 250ms fastFailoverTick used to race with the sync loop and
	// force Relay transitions whenever its own direct-traffic heuristic
	// (handshake age + bytes delta) disagreed with PathMonitor's
	// LastDirectReceive-based decision. Tailscale's magicsock keeps a
	// single decision loop (heartbeat + trustBestAddrUntil) — WireKube now
	// does the same: PathMonitor is the sole control-plane authority, the
	// datapath trust window (bind.go) handles sub-second failover.

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := a.sync(ctx); err != nil {
				a.log.Error(err, "sync error")
			}
		case pubKey := <-a.punch.requests:
			a.handlePunchRequest(ctx, pubKey)
		case r := <-a.punch.results:
			a.applyPunchResult(ctx, r)
		}
	}
}

// cleanup releases process-owned resources on graceful shutdown and leaves
// the dataplane (TUN, addresses, routes, ip rules, gateway SNAT rules) in
// place, the same convention CNIs follow: kernel state outliving the agent is
// what lets a rolling update pass without route churn. The persisted TUN
// keeps the routes valid; the next agent reattaches and reconciles. Teardown
// is an explicit operation: WIREKUBE_CLEAN_STATE for an in-place reset, the
// cleanup Job for decommissioning (config/cleanup/). The trade: while no
// process reads the TUN, packets matching the preserved routes are dropped
// rather than falling back to the underlay; the window is the pod restart.
func (a *Agent) cleanup() {
	a.log.Info("shutting down: leaving dataplane in place for the next agent", "interface", a.wgMgr.InterfaceName())
	for name, state := range a.iceStates {
		if state.holePunch != nil {
			state.holePunch.Close()
			state.holePunch = nil
		}
		delete(a.holePunchEndpoints, name)
	}
	if a.relayPool != nil {
		a.relayPool.Close()
	}
	if err := a.wgMgr.Close(); err != nil {
		a.log.Error(err, "closing WireGuard device on shutdown")
	}
}

// resetDataplaneIfRequested tears the interface, routes, and rules down once
// at startup when WIREKUBE_CLEAN_STATE=true. Since graceful shutdown no
// longer removes kernel state, this is the supported way to rebuild a node's
// dataplane in place; decommissioning a node uses the cleanup Job instead.
func (a *Agent) resetDataplaneIfRequested() error {
	raw := os.Getenv("WIREKUBE_CLEAN_STATE")
	if raw == "" {
		return nil
	}
	requested, err := strconv.ParseBool(raw)
	if err != nil {
		a.log.Info("ignoring unparseable WIREKUBE_CLEAN_STATE", "value", raw)
		return nil
	}
	if !requested {
		return nil
	}
	// Deleting the link drops its routes with it, and Configure recreates the
	// ip rules idempotently, so the interface is the only thing to remove. A
	// route flush here would be a no-op anyway: the engine has no link index
	// until EnsureInterface runs.
	a.log.Info("WIREKUBE_CLEAN_STATE: tearing down existing dataplane before setup", "interface", a.wgMgr.InterfaceName())
	if err := a.wgMgr.DeleteInterface(); err != nil {
		return fmt.Errorf("clean-state reset: deleting interface: %w", err)
	}
	return nil
}

// adoptSurvivingInterface reuses an interface left by a previous agent,
// unconditionally. WireGuard config lives in process memory, so nothing about
// the previous run's key can be read off the TUN; EnsureInterface reattaches
// (or migrates/rejects other link types) and Configure stamps the key this
// process loaded. A key regenerated while the agent was down is therefore
// simply applied, and remote peers pick the new public key up from the CR as
// with any rotation. What the TUN does carry across restarts, and what this
// preserves, is the dataplane: address, routes, and rules keep forwarding
// decisions stable while the pod restarts.
func (a *Agent) adoptSurvivingInterface() {
	if !a.wgMgr.InterfaceExists() {
		return
	}
	a.log.Info("existing WireGuard interface found, reusing dataplane state", "interface", a.wgMgr.InterfaceName())
	a.wasInterfacePreserved = true
	a.keepRoutesUntilHandshakes = true
}

// setup performs one-time initialization:
//  1. Load or generate WireGuard key pair.
//  2. Create the WireGuard interface.
//  3. Discover public endpoint (STUN / cloud metadata / node annotation).
//  4. Create or update this node's WireKubePeer with publicKey + endpoint.
func (a *Agent) setup(ctx context.Context) error {
	kp, err := wireguard.LoadOrGenerate()
	if err != nil {
		return fmt.Errorf("key management: %w", err)
	}

	mesh, err := a.getMesh(ctx)
	if err != nil {
		return err
	}

	if err := a.applyMeshDefaults(ctx, mesh); err != nil {
		a.log.Error(err, "applying mesh defaults")
	}

	a.adoptSurvivingInterface()

	// Discover endpoint BEFORE creating WireGuard interface.
	// STUN needs to bind the listen port, which WireGuard will claim.
	node := &corev1.Node{}
	if err := a.client.Get(ctx, client.ObjectKey{Name: a.nodeName}, node); err != nil {
		return fmt.Errorf("getting node: %w", err)
	}
	// Annotate own pod with node InternalIP so ServiceMonitor can scrape via
	// WireGuard (reachable through VGW) instead of the public host IP.
	if a.podName != "" {
		if ip := nodeInternalIP(node); ip != "" {
			a.annotateOwnPod(ctx, ip)
		}
	}

	// Cache STUN servers and arm periodic NAT re-classification so a transient
	// STUN failure at startup self-heals without a pod restart. lastNATClassify
	// is seeded to now because we classify once right here; the first periodic
	// re-classification happens one reclassifyEvery later.
	a.stunServers = mesh.Spec.STUNServers
	if a.reclassifyEvery == 0 {
		a.reclassifyEvery = 45 * time.Second
	}
	if a.natClassCh == nil {
		a.natClassCh = make(chan *NATClassification, 1)
	}
	if a.birthdayCh == nil {
		a.birthdayCh = make(chan birthdayOutcome, 16)
	}
	a.lastNATClassify = time.Now()

	epResult, err := DiscoverEndpoint(ctx, node, int(mesh.Spec.ListenPort), mesh.Spec.STUNServers)
	if err != nil {
		a.log.Error(err, "endpoint discovery failed")
	}
	if epResult != nil {
		a.detectedNATType = string(epResult.NATType)
		switch epResult.NATType {
		case nat.NATSymmetric:
			a.isSymmetricNAT = true
			a.log.Info("symmetric NAT detected, relay for symmetric peers, direct for cone/public peers")
		case nat.NATCone:
			a.log.Info("cone NAT detected, direct P2P for all peers")
		case nat.NATOpen:
			a.log.Info("no NAT detected (public IP on local interface), direct P2P for all peers")
		}
	}

	if err := a.wgMgr.EnsureInterface(); err != nil {
		return fmt.Errorf("creating WireGuard interface: %w", err)
	}
	if err := a.wgMgr.Configure(); err != nil {
		return fmt.Errorf("configuring WireGuard interface: %w", err)
	}

	// Ensure the API server is always reachable via the main routing table,
	// even when WireGuard routes capture its /32 IP. Without this, the agent
	// loses API server connectivity when the tunnel isn't fully operational.
	a.ensureAPIServerRoute()

	a.ownPublicKeyB64 = kp.PublicKeyBase64()

	// Store port prediction from STUN for birthday attack support.
	if epResult != nil && epResult.PortPrediction != nil {
		a.portPrediction = epResult.PortPrediction
	}

	// Upsert our WireKubePeer
	peerName := a.nodeName

	// When STUN fell back to an ephemeral port (preserved interface restart),
	// the cone NAT port mapping for the WG socket is unknown — the substituted
	// listenPort may be wrong. Prefer the existing CRD endpoint (set during
	// the initial startup when STUN could bind directly to the WG port).
	if epResult != nil && epResult.PortEstimated {
		existing := &wirekubev1alpha1.WireKubePeer{}
		if getErr := a.client.Get(ctx, client.ObjectKey{Name: peerName}, existing); getErr == nil && existing.Spec.Endpoint != "" {
			a.log.Info("preserved interface restart: keeping existing endpoint (ephemeral STUN port unreliable for cone NAT)", "endpoint", existing.Spec.Endpoint)
			epResult.Endpoint = existing.Spec.Endpoint
			epResult.PortEstimated = false
		}
	}

	if err := a.upsertOwnPeer(ctx, mesh, node, peerName, kp.PublicKeyBase64(), epResult); err != nil {
		return fmt.Errorf("upserting own peer: %w", err)
	}

	// Initialize relay client. The dial runs in the background; cone
	// refinement is handed to initRelay as the work to do once it lands.
	//
	// It cannot stay inline here. initRelay returns before the dial completes,
	// so IsConnected() would be false at this point even for a reachable
	// relay, and DetectPortRestriction has exactly one caller. Skipping it
	// leaves a port-restricted cone node classified as plain cone for the life
	// of the process, because the periodic re-classifier deliberately does not
	// draw that distinction (see peerIsStableNAT). The node would then keep
	// probing direct paths to symmetric peers that cannot exist.
	refineCone := func(pool *agentrelay.Pool) {
		if a.detectedNATType != string(nat.NATCone) {
			return
		}
		relayIP := pool.RelayIP()
		if relayIP == "" {
			return
		}
		a.log.Info("starting port-restriction detection", "relayIP", relayIP)
		probeFunc := func(ip net.IP, port int) error {
			return pool.SendNATProbe(ip, port)
		}
		refinedType, err := nat.DetectPortRestriction(ctx, mesh.Spec.STUNServers, relayIP, probeFunc)
		if err != nil {
			a.log.Error(err, "port-restriction detection failed, keeping cone")
			return
		}
		// Hand the result to the sync goroutine rather than writing
		// detectedNATType here. This callback runs on the dial goroutine, and
		// every mutation of the NAT fields belongs to sync (see
		// applyNATClassification). Reusing natClassCh also means the refinement
		// passes the same guards as a periodic re-classification, including the
		// one that refuses to downgrade a port-restricted result back to cone.
		select {
		case a.natClassCh <- &NATClassification{NATType: refinedType}:
		default:
			a.log.V(1).Info("NAT classification channel busy, dropping cone refinement",
				"refinedType", refinedType)
		}
	}
	if err := a.initRelay(ctx, mesh, kp.PublicKeyBase64(), refineCone); err != nil {
		a.log.Error(err, "relay init failed, will retry")
	}

	// Recover ICE state from surviving WireGuard peers. If the interface was
	// preserved across a restart, peers with a recent handshake and a non-local
	// endpoint are already directly connected — mark them as such so the agent
	// doesn't force them through relay and wait relayRetry (120s) before probing.
	a.recoverICEStateFromWG()

	// Publish ICE candidates and port prediction to CRD.
	candidates := a.gatherICECandidates(epResult)
	var natPP *nat.PortPrediction
	if epResult != nil {
		natPP = epResult.PortPrediction
	}
	if err := a.publishICEState(ctx, peerName, candidates, natPP, iceStateGathering); err != nil {
		a.log.Error(err, "publishing ICE state")
	}

	// Initial sync
	return a.sync(ctx)
}

// upsertOwnPeer creates or updates this node's WireKubePeer with publicKey, endpoint,
// and mesh IP derived from WireKubeMesh.spec.meshCIDR.
func (a *Agent) upsertOwnPeer(ctx context.Context, mesh *wirekubev1alpha1.WireKubeMesh, node *corev1.Node, name, pubKey string, ep *EndpointResult) error {
	existing := &wirekubev1alpha1.WireKubePeer{}
	err := a.client.Get(ctx, client.ObjectKey{Name: name}, existing)

	endpoint := ""
	method := ""
	if ep != nil {
		endpoint = ep.Endpoint
		method = string(ep.Method)
	}

	if apierrors.IsNotFound(err) {
		peer := &wirekubev1alpha1.WireKubePeer{
			ObjectMeta: metav1.ObjectMeta{
				Name: name,
				Labels: map[string]string{
					agentManagedPeerLabel: a.nodeName,
				},
				OwnerReferences: nodeOwnerReferences(node),
			},
			Spec: wirekubev1alpha1.WireKubePeerSpec{
				PublicKey:           pubKey,
				Endpoint:            endpoint,
				PersistentKeepalive: defaultPeerKeepaliveSeconds,
			},
		}
		claimed, err := a.allocateMeshIP(ctx, mesh, name, "")
		if err != nil {
			return err
		}
		assigned := applyMeshIP(a.log, mesh, name, claimed, &peer.Spec)
		applyNodeInternalIP(a.log, mesh, node, &peer.Spec)
		if createErr := a.client.Create(ctx, peer); createErr != nil && !apierrors.IsAlreadyExists(createErr) {
			return fmt.Errorf("creating own WireKubePeer: %w", createErr)
		}
		if err := a.recordMeshIP(ctx, mesh, name, assigned); err != nil {
			return err
		}
		if method != "" {
			if err := a.updateDiscoveryMethod(ctx, name, method); err != nil {
				a.log.V(1).Info("updating discovery method", "error", err, "peer", name)
			}
		}
		return nil
	}
	if err != nil {
		return err
	}

	// The gateway election controller edits spec.allowedIPs too, and this patch
	// replaces the list whole, so it is optimistically locked and recomputed on
	// conflict rather than dropping the controller's change.
	var assigned string
	first := true
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if !first {
			if err := a.client.Get(ctx, client.ObjectKey{Name: name}, existing); err != nil {
				return err
			}
		}
		first = false
		patch := client.MergeFromWithOptions(existing.DeepCopy(), client.MergeFromWithOptimisticLock{})
		existing.Spec.PublicKey = pubKey
		if endpoint != "" {
			existing.Spec.Endpoint = endpoint
		}
		// Backfill ownerReference for CRs created before this fix existed, so K8s
		// GC cascade-deletes them the moment the underlying Node is removed.
		if !hasNodeOwnerReference(existing.OwnerReferences, node) {
			existing.OwnerReferences = append(existing.OwnerReferences, nodeOwnerReferences(node)...)
		}
		claimed, err := a.allocateMeshIP(ctx, mesh, name, existing.Status.MeshIP)
		if err != nil {
			return err
		}
		assigned = applyMeshIP(a.log, mesh, name, claimed, &existing.Spec)
		applyNodeInternalIP(a.log, mesh, node, &existing.Spec)
		existing.Spec.PersistentKeepalive = migrateDefaultKeepalive(existing.Spec.PersistentKeepalive)
		return a.client.Patch(ctx, existing, patch)
	})
	if err != nil {
		return fmt.Errorf("patching own WireKubePeer: %w", err)
	}
	if err := a.recordMeshIP(ctx, mesh, name, assigned); err != nil {
		return err
	}
	if method != "" {
		if err := a.updateDiscoveryMethod(ctx, name, method); err != nil {
			a.log.V(1).Info("updating discovery method", "error", err, "peer", name)
		}
	}
	return nil
}

// nodeOwnerReferences builds the OwnerReference slice that ties a
// WireKubePeer to its underlying K8s Node. K8s garbage collection
// cascade-deletes the peer the moment the owning Node is removed, so
// stale CRs never accumulate. Controller=false because the agent itself
// is the active reconciler — Node is only the lifecycle parent.
// BlockOwnerDeletion=false so the user can always remove a node without
// being held up by a peer CR.
func nodeOwnerReferences(node *corev1.Node) []metav1.OwnerReference {
	if node == nil || node.UID == "" {
		return nil
	}
	return []metav1.OwnerReference{{
		APIVersion: "v1",
		Kind:       "Node",
		Name:       node.Name,
		UID:        node.UID,
	}}
}

// hasNodeOwnerReference reports whether the OwnerReference slice already
// contains a Node owner that matches the given node. Used by upsertOwnPeer
// to avoid duplicating the ownerRef when backfilling pre-existing CRs.
func hasNodeOwnerReference(refs []metav1.OwnerReference, node *corev1.Node) bool {
	if node == nil {
		return false
	}
	for _, r := range refs {
		if r.Kind == "Node" && r.UID == node.UID {
			return true
		}
	}
	return false
}

// applyMeshIP ensures this peer's mesh IP is the first entry in AllowedIPs and
// returns the address it settled on ("" when it left AllowedIPs alone).
// If meshCIDR is not configured, AllowedIPs is left unchanged so that manually
// configured peers continue to work. Gateway-injected CIDRs beyond the mesh IP
// are preserved so that injectGatewayRoutes and applyMeshIP don't fight each other.
//
// recorded is status.meshIP, the address an allocator already handed this peer.
// It wins over the name-derived one. The hash can only ever be a first choice —
// two names can reduce into the same /32 — so once something has resolved a
// collision, recomputing the hash here would drag the loser straight back onto
// the contested address on every restart. A recorded address outside the mesh
// CIDR is stale (the CIDR was widened or moved) and is re-derived.
func applyMeshIP(log logr.Logger, mesh *wirekubev1alpha1.WireKubeMesh, peerName, recorded string, spec *wirekubev1alpha1.WireKubePeerSpec) string {
	if mesh == nil || mesh.Spec.MeshCIDR == "" {
		return ""
	}
	meshIP := recorded
	if meshIP == "" || !meship.Contains(meshIP, mesh.Spec.MeshCIDR) {
		if meshIP != "" {
			log.Info("recorded mesh IP is not inside the mesh CIDR, re-deriving from the peer name",
				"peer", peerName, "recorded", meshIP, "meshCIDR", mesh.Spec.MeshCIDR)
		}
		derived, err := meship.IPForName(peerName, mesh.Spec.MeshCIDR)
		if err != nil {
			log.Error(err, "computing mesh IP", "peer", peerName, "meshCIDR", mesh.Spec.MeshCIDR)
			return ""
		}
		meshIP = derived
	}
	// If mesh IP is already first entry, preserve the rest (gateway CIDRs etc).
	if len(spec.AllowedIPs) > 0 && spec.AllowedIPs[0] == meshIP {
		return meshIP
	}
	// Replace only the first entry; keep any gateway-injected CIDRs that follow.
	extra := []string{}
	for _, cidr := range spec.AllowedIPs {
		if cidr != meshIP {
			extra = append(extra, cidr)
		}
	}
	spec.AllowedIPs = append([]string{meshIP}, extra...)
	return meshIP
}

// applyNodeInternalIP, when WireKubeMesh.spec.autoAllowedIPs.includeNodeInternalIP
// is true, ensures the node's cluster-internal IP (Node.status.addresses[InternalIP])
// appears as a /32 entry in the peer's AllowedIPs. This keeps legacy references that
// still use the physical node IP (kubelet heartbeat, etcd client certs pinned to IP,
// in-cluster services) routable through the mesh alongside the deterministic meshIP.
//
// The entry is appended at the end, after meshIP and any gateway-injected CIDRs,
// and is not re-added if already present.
func applyNodeInternalIP(log logr.Logger, mesh *wirekubev1alpha1.WireKubeMesh, node *corev1.Node, spec *wirekubev1alpha1.WireKubePeerSpec) {
	if mesh == nil || mesh.Spec.AutoAllowedIPs == nil || !mesh.Spec.AutoAllowedIPs.IncludeNodeInternalIP {
		return
	}
	ip := preferredPeerInternalIP(node)
	if ip == "" {
		return
	}
	entry := ip + "/32"
	for _, cidr := range spec.AllowedIPs {
		if cidr == entry {
			return
		}
	}
	spec.AllowedIPs = append(spec.AllowedIPs, entry)
	log.V(1).Info("autoAllowedIPs: appended node internal IP", "peer", node.Name, "entry", entry)
}

func containsString(items []string, value string) bool {
	for _, item := range items {
		if item == value {
			return true
		}
	}
	return false
}

// allocateMeshIP resolves which address this peer should hold, returning the
// value applyMeshIP treats as already recorded.
//
// On a mesh still set to hash allocation it returns recorded unchanged, which
// leaves the behaviour exactly as it was. On a mesh switched to the allocator
// it claims the address, passing recorded through so a peer already in the
// mesh keeps the address it is advertising rather than being renumbered the
// moment the switch is flipped.
//
// An allocator failure falls back to recorded, never to the name hash. The
// hash is where a collision would put two peers in the first place, and an API
// error is exactly when the peer cannot check whether that is the case, so
// keeping the address it already holds is the only safe answer.
//
// A peer with nothing recorded has no safe answer, so the error is returned.
// Falling through to the hash there would park the node on an address nobody
// claimed: this runs once per agent process, from setup, so nothing would
// revisit the decision until the pod restarts. Returning the error instead
// fails setup, which Run retries with backoff.
func (a *Agent) allocateMeshIP(ctx context.Context, mesh *wirekubev1alpha1.WireKubeMesh, peerName, recorded string) (string, error) {
	if mesh == nil || !mesh.Spec.UsesAddressAllocator() {
		return recorded, nil
	}
	allocator := &meshalloc.Allocator{
		Client:    a.client,
		Namespace: a.claimNamespace(),
		MeshName:  mesh.Name,
		MeshCIDR:  mesh.Spec.MeshCIDR,
	}
	result, err := allocator.Allocate(ctx, meshalloc.Request{
		Holder:    meshalloc.HolderForPeer(peerName),
		Name:      peerName,
		Preferred: recorded,
	})
	if err != nil {
		if recorded == "" {
			return "", fmt.Errorf("claiming a mesh address for %s: %w", peerName, err)
		}
		a.log.Error(err, "claiming a mesh address; keeping the recorded one",
			"peer", peerName, "recorded", recorded)
		return recorded, nil
	}
	if recorded != "" && result.Address != recorded {
		a.log.Info("mesh address reassigned: another peer holds the recorded one",
			"peer", peerName, "was", recorded, "now", result.Address, "attempt", result.Attempt)
	}
	return result.Address, nil
}

// claimNamespace is where address claims live. It is the namespace the agent
// runs in, so the claims are removed with the installation; the fallback
// matches relayNamespace in cmd/agent for a build running outside a pod.
func (a *Agent) claimNamespace() string {
	if a.podNamespace != "" {
		return a.podNamespace
	}
	return "wirekube-system"
}

// recordMeshIP publishes the address this peer settled on to status.meshIP, so
// the next upsert honours it instead of re-deriving the name hash. It is the
// write half of the read in applyMeshIP; the agent only ever writes its own
// peer, and only when the value actually changes, so a steady-state mesh does
// not generate status traffic.
//
// On a mesh that arbitrates addresses the record is load-bearing and a failure
// is fatal to setup, which Run retries. Nothing re-enters this code path
// otherwise — upsertOwnPeer runs once per process — so a peer moved off a
// contested address would leave status.meshIP empty for the life of the pod,
// and turning the allocator off after that would put it straight back onto the
// address somebody else is using.
//
// On a hash mesh the record is only groundwork for that future switch, and the
// operator's own check before flipping is what catches a gap, so a failure
// there is logged rather than failing an enrollment that is otherwise fine.
func (a *Agent) recordMeshIP(ctx context.Context, mesh *wirekubev1alpha1.WireKubeMesh, name, address string) error {
	if address == "" {
		return nil
	}
	if err := a.patchMeshIP(ctx, name, address); err != nil {
		if mesh != nil && mesh.Spec.UsesAddressAllocator() {
			return fmt.Errorf("recording the mesh address of %s: %w", name, err)
		}
		a.log.Error(err, "recording mesh IP", "peer", name, "address", address)
	}
	return nil
}

func (a *Agent) patchMeshIP(ctx context.Context, name, address string) error {
	peer := &wirekubev1alpha1.WireKubePeer{}
	if err := a.client.Get(ctx, client.ObjectKey{Name: name}, peer); err != nil {
		return err
	}
	if peer.Status.MeshIP == address {
		return nil
	}
	patch := client.MergeFrom(peer.DeepCopy())
	peer.Status.MeshIP = address
	return a.client.Status().Patch(ctx, peer, patch)
}

func (a *Agent) updateDiscoveryMethod(ctx context.Context, name, method string) error {
	peer := &wirekubev1alpha1.WireKubePeer{}
	if err := a.client.Get(ctx, client.ObjectKey{Name: name}, peer); err != nil {
		return err
	}
	patch := client.MergeFrom(peer.DeepCopy())
	peer.Status.EndpointDiscoveryMethod = method
	if a.detectedNATType != "" {
		peer.Status.NATType = a.detectedNATType
	}
	return a.client.Status().Patch(ctx, peer, patch)
}

// ensureInterfaceAlive recreates the WireGuard device if it disappeared while
// the agent was running. EnsureInterface already knows how to rebuild a vanished
// TUN, but setup() was its only caller, so the device could previously be
// recovered only by restarting the pod — and nothing restarted it, because the
// process stays healthy while every sync fails with "device closed".
//
// The device goes away when something outside this process removes it: an
// operator's `ip link del`, a WIREKUBE_CLEAN_STATE reset racing this pod, or,
// before shutdown stopped tearing the dataplane down, a co-scheduled agent's
// cleanup(). Following EnsureRoutingRules, this runs on every tick so it
// self-heals regardless of cause.
func (a *Agent) ensureInterfaceAlive() error {
	if a.wgMgr.InterfaceExists() {
		return nil
	}
	a.log.Info("WireGuard interface disappeared, recreating", "interface", a.wgMgr.InterfaceName())
	if err := a.wgMgr.EnsureInterface(); err != nil {
		return fmt.Errorf("recreating WireGuard interface: %w", err)
	}
	// A fresh device carries no private key or listen port, and SyncPeers
	// against an unconfigured device fails the same way it did before.
	if err := a.wgMgr.Configure(); err != nil {
		return fmt.Errorf("reconfiguring recreated WireGuard interface: %w", err)
	}
	return nil
}

// sync reconciles WireGuard peer config and kernel routes with current WireKubePeer CRDs.
func (a *Agent) sync(ctx context.Context) error {
	if err := a.ensureInterfaceAlive(); err != nil {
		return err
	}

	// Re-read relay mode from mesh CR so runtime changes are picked up.
	pokeAfterSync := false
	var meshCIDR string
	if mesh, err := a.getMesh(ctx); err == nil {
		meshCIDR = mesh.Spec.MeshCIDR
		a.lastRoutingSpec = mesh.Spec.Routing
		a.lastMeshCIDR = mesh.Spec.MeshCIDR
		if mesh.Spec.Relay != nil {
			oldMode := a.relayMode
			newMode := mesh.Spec.Relay.Mode
			if oldMode != newMode {
				a.log.Info("relay mode changed", "oldMode", oldMode, "newMode", newMode)
				a.relayMode = newMode
				// When switching away from "always", reset ICE states so peers
				// re-evaluate connectivity immediately instead of waiting for
				// the relay retry interval. Without this, peers that were forced
				// to relay by mode=always stay stuck because their ICE state
				// (iceStateConnected) + relay endpoint causes probe failures.
				if oldMode == relayModeAlways && newMode != relayModeAlways {
					for name, state := range a.iceStates {
						if state.State == iceStateConnected && a.relayedPeers[name] {
							state.State = iceStateRelay
							state.LastCheck = time.Time{} // zero → immediate retry
							a.setICEState(name, state)
							a.log.Info("reset ICE state due to mode change", "peer", name, "newMode", newMode)
						}
					}
				}
				// Poke peers AFTER SyncPeers so that SetPeerPath(PathModeRelay)
				// has been applied in the bind. Poking before would send the
				// keepalive via the old path (Direct), causing the handshake
				// to complete over direct UDP instead of relay.
				if newMode == relayModeAlways && oldMode != relayModeAlways {
					pokeAfterSync = true
				}
			} else {
				a.relayMode = newMode
			}
		}
		a.maybeRefreshRelayEndpoint(ctx, mesh)
	}

	// Invalidate gateway client cache so it's rebuilt with fresh data this cycle
	a.gwClientCache = nil
	a.nonGwPeerIPs = nil

	peerList := &wirekubev1alpha1.WireKubePeerList{}
	if err := a.client.List(ctx, peerList); err != nil {
		return fmt.Errorf("listing peers: %w", err)
	}

	a.collectNonGatewayPeerIPs(ctx, peerList)

	myPeerName := a.nodeName
	wgPeers := make([]wireguard.PeerConfig, 0, len(peerList.Items))
	allRoutes := []string{}
	routeOwners := map[string]string{}
	allowRoutesBeforeHandshake := map[string]bool{}
	ownAllowedIPsSet := false

	// Read the device once for the decisions below.
	statsByKey := make(map[string]wireguard.PeerStats)
	if stats, err := a.wgMgr.GetStats(); err == nil {
		for _, s := range stats {
			statsByKey[s.PublicKeyB64] = s
		}
	} else {
		a.log.V(1).Info("device stats unavailable this sync", "err", err)
	}

	remotePeerNames := []string{}
	remotePeers := make(map[string]*wirekubev1alpha1.WireKubePeer, len(peerList.Items))
	externalList := &wirekubev1alpha1.WireKubeExternalPeerList{}
	externalByIngress := map[string][]string{}
	if err := a.client.List(ctx, externalList); err != nil {
		a.log.Error(err, "list WireKubeExternalPeer; skipping external peer sync")
		externalList = nil
	} else {
		for i := range externalList.Items {
			ep := &externalList.Items[i]
			if ep.Status.Phase != wirekubev1alpha1.ExternalPeerPhaseActive {
				continue
			}
			if ep.Status.IngressPeerName == "" || ep.Status.PublicKey == "" || ep.Status.AssignedMeshIP == "" {
				continue
			}
			externalByIngress[ep.Status.IngressPeerName] = append(externalByIngress[ep.Status.IngressPeerName], ep.Status.AssignedMeshIP)
		}
	}

	var ownIP net.IP
	for i := range peerList.Items {
		p := &peerList.Items[i]
		if p.Name == myPeerName {
			if len(p.Spec.AllowedIPs) > 0 {
				ownAllowedIPsSet = true
				ip, _, _ := net.ParseCIDR(p.Spec.AllowedIPs[0])
				if ip != nil {
					ownIP = ip
					a.wgMgr.SetPreferredSrc(ip.String())
					if err := a.wgMgr.SetAddress(p.Spec.AllowedIPs[0]); err != nil {
						a.log.Error(err, "failed to assign address to WireGuard interface")
					}
				}
			}
			continue
		}
		if p.Spec.PublicKey == "" {
			continue
		}

		endpoint := a.resolveEndpointForPeer(p, statsByKey)
		remotePeerNames = append(remotePeerNames, p.Name)
		remotePeers[p.Name] = p

		filteredAllowedIPs := make([]string, 0, len(p.Spec.AllowedIPs))
		for _, cidr := range p.Spec.AllowedIPs {
			if a.shouldSkipGatewayRoute(ctx, cidr, myPeerName, ownIP) {
				continue
			}
			filteredAllowedIPs = append(filteredAllowedIPs, cidr)
			allRoutes = append(allRoutes, cidr)
			routeOwners[cidr] = p.Spec.PublicKey
		}
		for _, cidr := range externalByIngress[p.Name] {
			if a.shouldSkipGatewayRoute(ctx, cidr, myPeerName, ownIP) {
				continue
			}
			if containsString(filteredAllowedIPs, cidr) {
				continue
			}
			filteredAllowedIPs = append(filteredAllowedIPs, cidr)
			allRoutes = append(allRoutes, cidr)
			routeOwners[cidr] = p.Spec.PublicKey
		}

		// Symmetric peers must never be force-endpointed post-probe: the
		// NAT-mapped source port drifts and writing a stale value clobbers
		// wireguard-go's roamed endpoint.
		peerIsSymmetric := p.Status.NATType == "symmetric"
		forceForProbe := forceEndpointForProbe(a.directProbing[p.Name], peerIsSymmetric, a.probeForced[p.Name])
		if forceForProbe && peerIsSymmetric {
			a.probeForced[p.Name] = true
		}
		// Outside an active probe the device keeps whatever endpoint it has
		// roamed to. A connected direct peer is by definition answering from
		// that endpoint; the advertised one is only what STUN saw, and behind
		// a NAT that does not preserve ports the two differ. Forcing the
		// advertised value on every sync tick repointed a working peer at a
		// port its NAT never opened, and the path stayed dark until the peer
		// happened to send something that roamed the endpoint back — a
		// blackout phase-locked to this node's sync tick. This is the same
		// failure e355b36 removed for symmetric peers; the NAT classification
		// does not make the advertised endpoint of a "cone" peer any more
		// trustworthy than the one it is actually sending from.
		forceEp := forceForProbe
		wgPeers = append(wgPeers, wireguard.PeerConfig{
			PublicKeyB64:     p.Spec.PublicKey,
			Endpoint:         endpoint,
			AllowedIPs:       filteredAllowedIPs,
			KeepaliveSeconds: a.keepaliveForPeer(p),
			ForceEndpoint:    forceEp,
		})
		if a.canRouteBeforeHandshake(p.Name) {
			allowRoutesBeforeHandshake[p.Spec.PublicKey] = true
		}
	}

	// Ingress-side external peer acceptance.
	//
	// WireKubeExternalPeer CRs describe off-cluster hosts that join the mesh
	// through the relay's shared raw-WireGuard UDP listener. The reconciler
	// picks one cluster ingress peer for each external peer and writes the
	// choice to status.ingressPeerName. Only that ingress agent adds the
	// official client's WG peer. Other agents route the external peer's /32
	// through the selected ingress by augmenting that WireKubePeer's
	// AllowedIPs above, which keeps VM-to-VM and cluster-to-external traffic
	// routable without installing the external peer key everywhere.
	//
	// We do NOT set Endpoint here: the ingress peer accepts inbound and the bind
	// transport mode auto-defaults to relay when the relay pool is connected
	// (see SetPeerPath in userspace_engine.go), so outbound responses flow
	// through the relay leg back to the shared relay listener and on to the
	// external peer.
	// KeepaliveSeconds is 0 because the external peer initiates keepalives;
	// the ingress peer only responds.
	var (
		sharedIngress      *wireguard.KeyPair
		sharedIngressB64   string
		sharedIngressPeers []wireguard.ExternalPeerConfig
	)
	if externalList != nil {
		if kp, err := a.sharedExternalIngressKey(ctx); err != nil {
			// Keep serving under the identity last read: tearing the device
			// down would drop every session on it over one failed read.
			a.log.Error(err, "reading the shared external ingress identity; keeping the one last read")
			kp = a.lastSharedIngress
			if kp != nil {
				sharedIngress, sharedIngressB64 = kp, kp.PublicKeyBase64()
			}
		} else {
			a.lastSharedIngress = kp
			if kp != nil {
				sharedIngress, sharedIngressB64 = kp, kp.PublicKeyBase64()
			}
		}
		for i := range externalList.Items {
			ep := &externalList.Items[i]
			if ep.Status.IngressPeerName != myPeerName {
				continue
			}
			if ep.Status.Phase != wirekubev1alpha1.ExternalPeerPhaseActive {
				continue
			}
			if ep.Status.PublicKey == "" || ep.Status.AssignedMeshIP == "" {
				continue
			}
			allRoutes = append(allRoutes, ep.Status.AssignedMeshIP)
			routeOwners[ep.Status.AssignedMeshIP] = ep.Status.PublicKey
			allowRoutesBeforeHandshake[ep.Status.PublicKey] = true
			// A shared-identity peer goes on the device holding that identity,
			// not the mesh device, so that any node can serve it.
			if sharedIngress != nil && ep.ServerPublicKey() == sharedIngressB64 {
				sharedIngressPeers = append(sharedIngressPeers, wireguard.ExternalPeerConfig{
					PublicKeyB64: ep.Status.PublicKey,
					AllowedIP:    ep.Status.AssignedMeshIP,
				})
				continue
			}
			wgPeers = append(wgPeers, wireguard.PeerConfig{
				PublicKeyB64:     ep.Status.PublicKey,
				Endpoint:         "",
				AllowedIPs:       []string{ep.Status.AssignedMeshIP},
				KeepaliveSeconds: 0,
				ForceEndpoint:    false,
			})
		}
	}

	// When own allowedIPs is empty, this node has no identity in the mesh.
	// Remote peers will drop all packets from us (WG inbound filter).
	// Adding routes would hijack outgoing traffic (including SSH, kubelet)
	// into wire_kube where it gets silently dropped.
	if !ownAllowedIPsSet {
		allRoutes = nil
		a.wgMgr.SetPreferredSrc("")
		a.log.Info("own allowedIPs empty, passive mode (handshake only, no routes)")
	}

	if err := a.wgMgr.SyncPeers(wgPeers); err != nil {
		return fmt.Errorf("syncing WireGuard peers: %w", err)
	}
	if ext, ok := a.wgMgr.(externalIngressEngine); ok && externalList != nil {
		var key *[32]byte
		if sharedIngress != nil {
			key = &sharedIngress.Private
		}
		if err := ext.SyncExternalIngress(key, sharedIngressPeers); err != nil {
			a.log.Error(err, "syncing shared external ingress peers")
		}
	}

	// Poke all peers after SyncPeers has applied PathModeRelay in the bind.
	// This triggers an immediate WG handshake through the relay path.
	if pokeAfterSync {
		for _, p := range wgPeers {
			if err := a.wgMgr.PokeKeepalive(p.PublicKeyB64); err != nil {
				a.log.Error(err, "PokeKeepalive on always transition", "pubKey", p.PublicKeyB64[:8])
			}
		}
	}

	// Filter routes: direct-only peers need a handshake before routes are
	// installed, but relay-capable peers may need routes before the first
	// handshake so bootstrap traffic can traverse the relay. API server CIDRs
	// remain excluded regardless of transport mode.
	if len(allRoutes) > 0 {
		connectedRoutes := a.filterRoutesForConnectedPeers(allRoutes, routeOwners, allowRoutesBeforeHandshake, meshCIDR)
		if len(connectedRoutes) < len(allRoutes) {
			a.log.V(2).Info("deferred routes for peers without handshake",
				"connected", len(connectedRoutes), "total", len(allRoutes))
		}
		allRoutes = connectedRoutes
	}

	// Reassert the WireKube-managed ip rules every tick so they self-heal if a
	// co-resident component (e.g. Cilium's ip-rule reconciliation) flushes
	// them. Routes live in the WK table but are inert without these rules, and
	// the API server bypass rule must survive the same flush events to keep the
	// agent from routing its own control-plane traffic through the overlay.
	// Non-fatal: log and continue so a transient netlink error doesn't abort
	// the sync.
	a.ensureAPIServerRoute()
	if err := a.wgMgr.EnsureRoutingRules(); err != nil {
		a.log.Error(err, "reasserting routing rules")
	}

	// Sync kernel routes: AllowedIPs → wg interface. The routing policy runs
	// only on the path that actually replaces routes, so its logs and gauge
	// never describe a set that was not installed.
	if a.keepRoutesUntilHandshakes {
		a.keepRoutesUntilHandshakes = false
		a.log.Info("keeping preserved routes through the first sync; handshakes have not re-formed yet")
	} else {
		// Each peer's published link addresses are passed in rather than read
		// inside the policy, so the whole decision runs against one consistent
		// snapshot of the peer list this sync already fetched.
		kept, suppressedRoutesNow := a.applyRoutingPolicy(allRoutes, routeOwners, a.lastMeshCIDR, a.lastRoutingSpec, peerLinkAddresses(remotePeers))
		allRoutes = kept
		if err := a.wgMgr.SyncRoutes(allRoutes); err != nil {
			return fmt.Errorf("syncing routes: %w", err)
		}
		// Reported only after the kernel accepted the set: a failed sync must
		// not record a suppression state the next retry would then treat as
		// already-logged while the kernel still holds the previous routes.
		a.reportSuppressedRoutes(suppressedRoutesNow)
	}

	// Process relay grace for peers upgraded to direct.
	// Unlike the old design which fully closed relay proxies, the new standby
	// mode keeps relay proxies alive but marks the peer as non-relayed. The
	// relay proxy remains pre-warmed for instant failover.
	a.processRelayGrace()

	// Ensure relay proxies exist for ALL peers in standby mode so that
	// failover from direct→relay is instant with no warmup delay.
	a.prewarmAllPeerRelays(peerList)

	// Refresh WG stats after relay proxy closures. processRelayGrace may have
	// just closed relay proxies, and WG's ForceEndpoint (set above for
	// iceStateConnected peers) may have triggered a re-handshake during this
	// sync cycle. Using fresh stats ensures isDirectConnected sees the new
	// LastHandshake rather than the stale snapshot from the start of the cycle.
	if freshStats, err := a.wgMgr.GetStats(); err == nil {
		statsByKey = make(map[string]wireguard.PeerStats, len(freshStats))
		for _, s := range freshStats {
			statsByKey[s.PublicKeyB64] = s
		}
	}

	// Try upgrading relayed peers back to direct when conditions allow.
	a.tryDirectUpgrade(peerList, statsByKey)

	// Apply any completed background birthday attacks before driving transport,
	// so a freshly hole-punched peer's direct path is reflected this cycle.
	// Runs on the sync goroutine, the sole writer of the ICE/relay maps.
	a.drainBirthdayResults()

	// Apply any completed background NAT re-classification and arm the next one.
	// Runs on the sync goroutine so it is the sole writer of detectedNATType etc.
	a.maybeReclassifyNAT(ctx)

	// Drive the PathMonitor FSM for every remote peer and commit the
	// resulting transport mode to the Bind. This is the single authoritative
	// SetPeerPath call per sync cycle — legacy SetPeerPath calls earlier in
	// the pipeline (enableRelayForPeer, upgradeToDirect, probe logic) are
	// superseded by whatever PathMonitor.Evaluate returns here.
	a.driveTransportMode(remotePeerNames, remotePeers, statsByKey)

	// After driveTransportMode, so the decision sees this cycle's path modes.
	a.maybeStartPunch(ctx, peerList, statsByKey)

	// Publish status after ICE transitions so Status.Connections and Connected
	// reflect the current path choice instead of the pre-failover snapshot.
	if err := a.updateOwnStatus(ctx, myPeerName, remotePeerNames, remotePeers, statsByKey); err != nil {
		a.log.Error(err, "updating own peer status")
	}

	a.recordPeerTrafficSnapshots(statsByKey)

	// Keep the shortened retry interval until restart-era relay peers have had
	// a fair chance to reprobe back to direct. Some environments need more than
	// one aggressive cycle after restart before the direct path is observable
	// again; restoring the full interval immediately can strand them on relay
	// for minutes.
	if a.wasInterfacePreserved && a.relayRetry == restartRelayRetry {
		if a.hasPendingRestartRelayRecovery(remotePeerNames) {
			a.log.V(1).Info("keeping shortened relay retry while restart recovery is pending", "interval", a.relayRetry)
		} else {
			mesh, err := a.getMesh(ctx)
			if err == nil && mesh.Spec.Relay != nil {
				a.relayRetry = time.Duration(mesh.Spec.Relay.DirectRetryIntervalSeconds) * time.Second
				if a.relayRetry == 0 {
					a.relayRetry = 120 * time.Second
				}
				a.log.Info("restoring normal relay retry interval", "interval", a.relayRetry)
			}
			a.wasInterfacePreserved = false
		}
	}

	// Reflect NAT-mapped endpoints back to CRDs (only for direct peers)
	a.reflectNATEndpoints(ctx, peerList)

	// Configure gateway networking if this node is an active VGW
	if err := a.setupGateway(ctx); err != nil {
		a.log.Error(err, "gateway setup error")
	}

	// After setupGateway, so route injection and forwarding are in place.
	a.setupIPsec(ctx)

	// Delete legacy WireKubePeer CRs whose underlying Node has been removed.
	// New CRs are protected by Node ownerReferences (set in upsertOwnPeer),
	// so this loop is the safety net for entries created before that fix.
	a.cleanupOrphanedPeers(ctx, peerList)

	// Update Prometheus metrics.
	a.updateMetrics(ctx, peerList)

	// One-way keepalive settling (a pair stabilising with one silent side,
	// whose partner then watches a healthy path's watermark age out) is
	// handled by the Bind's heartbeat, not here: pongs refresh the watermark
	// every second without depending on the peer choosing to send.

	// Measure peer latency every 5th sync cycle (~2.5 min) to avoid overhead.
	a.latencyCycle++
	if a.latencyCycle%5 == 0 {
		// Snapshot the relayed-peer set on the sync goroutine; the latency
		// goroutine must not read a.relayedPeers concurrently with sync.
		relayed := make(map[string]bool, len(a.relayedPeers))
		for name := range a.relayedPeers {
			relayed[name] = true
		}
		go a.measurePeerLatency(peerList, relayed)
	}

	return nil
}

// orphanGracePeriod is how long a WireKubePeer must have existed before
// cleanupOrphanedPeers will consider it for deletion when its owning Node
// is absent. The grace window prevents a transient Node list staleness
// (control-plane hiccup, agent restart, propagation lag during cluster
// scale-up) from racing with a brand-new peer whose Node has not yet
// surfaced in this agent's cache. Tuned well above any realistic
// propagation delay and well below the WG handshake window so the worst
// case is a 10-minute lag in cleanup, not silent peer deletion.
const orphanGracePeriod = 10 * time.Minute

// agentManagedPeerLabel marks a WireKubePeer as belonging to a K8s Node
// (set by upsertOwnPeer). Manually-created external peers (home PCs,
// remote VMs — see WireKubePeer type doc) do not carry this label and
// are exempt from cleanup so user-managed CRs are never silently
// deleted.
const agentManagedPeerLabel = "wirekube.io/node"

// cleanupOrphanedPeers deletes agent-managed WireKubePeer CRs whose
// corresponding K8s Node no longer exists. The recommended cleanup
// path is the Node ownerReference set by upsertOwnPeer — K8s garbage
// collection cascade-deletes the peer the moment the Node disappears.
// This loop is the safety net for two cases:
//   - CRs created before ownerReference support existed.
//   - CRs whose ownerReference has been stripped externally (manual edit)
//     and which would otherwise leak forever.
//
// Scope: only peers with the agentManagedPeerLabel are eligible. The
// agent's own peer is also exempt — that record is owned by the local
// cleanup() path on graceful shutdown. Concurrent Delete races across
// agents are tolerated via IsNotFound.
func (a *Agent) cleanupOrphanedPeers(ctx context.Context, peerList *wirekubev1alpha1.WireKubePeerList) {
	nodeList := &corev1.NodeList{}
	if err := a.client.List(ctx, nodeList); err != nil {
		a.log.V(1).Info("cleanupOrphanedPeers: listing nodes failed", "error", err)
		return
	}
	nodeNames := make(map[string]struct{}, len(nodeList.Items))
	for _, n := range nodeList.Items {
		nodeNames[n.Name] = struct{}{}
	}

	for i := range peerList.Items {
		p := &peerList.Items[i]
		if p.Name == a.nodeName {
			continue
		}
		if _, agentManaged := p.Labels[agentManagedPeerLabel]; !agentManaged {
			continue
		}
		if _, alive := nodeNames[p.Name]; alive {
			continue
		}
		if time.Since(p.CreationTimestamp.Time) < orphanGracePeriod {
			continue
		}
		err := a.client.Delete(ctx, p)
		switch {
		case err == nil:
			a.log.Info("deleted orphaned WireKubePeer", "peer", p.Name, "reason", "no corresponding K8s Node")
		case apierrors.IsNotFound(err):
			a.log.V(1).Info("orphan already deleted by another agent", "peer", p.Name)
		default:
			a.log.Error(err, "deleting orphaned WireKubePeer", "peer", p.Name)
		}
	}
}

func (a *Agent) peerHadTrafficSinceLastSync(pubKey string, current wireguard.PeerStats) bool {
	prev, ok := a.peerTrafficSnapshots[pubKey]
	if !ok {
		return false
	}
	return current.BytesSent > prev.bytesSent || current.BytesReceived > prev.bytesReceived
}

func (a *Agent) peerHadMeaningfulTrafficSinceLastSync(pubKey string, current wireguard.PeerStats) bool {
	prev, ok := a.peerTrafficSnapshots[pubKey]
	if !ok {
		return false
	}
	deltaSent := current.BytesSent - prev.bytesSent
	if deltaSent < 0 {
		deltaSent = 0
	}
	deltaRecv := current.BytesReceived - prev.bytesReceived
	if deltaRecv < 0 {
		deltaRecv = 0
	}
	return deltaSent+deltaRecv > meaningfulTrafficDeltaBytes
}

// ownLinkAddresses reads this node's attached addresses and their MACs for
// publication in the peer's status, where observers on the same segment use
// them to complete the adjacency check.
//
// A failed read returns nil, which leaves the previously published set in
// place. Addresses and MACs change only when the node is re-cabled, so a stale
// entry is almost always still correct, while an empty one would make every
// observer tunnel traffic that could have taken the wire.
func (a *Agent) ownLinkAddresses() []wirekubev1alpha1.LinkAddress {
	if a.linkAddresses == nil {
		return nil
	}
	infos, err := a.linkAddresses()
	if err != nil {
		a.log.Error(err, "reading local link addresses; keeping the published set")
		return nil
	}
	out := make([]wirekubev1alpha1.LinkAddress, 0, len(infos))
	for _, i := range infos {
		out = append(out, wirekubev1alpha1.LinkAddress{
			Address:   i.Address.String(),
			MAC:       i.MAC,
			Interface: i.Interface,
		})
	}
	sort.Slice(out, func(x, y int) bool { return out[x].Address < out[y].Address })
	return out
}

func (a *Agent) recordPeerTrafficSnapshots(stats map[string]wireguard.PeerStats) {
	if a.peerTrafficSnapshots == nil {
		a.peerTrafficSnapshots = make(map[string]peerTrafficSnapshot, len(stats))
	}
	// Prune peers the device no longer has. A peer that returns starts its
	// counters at zero, so a retained high-water mark would make every later
	// delta read as "no traffic".
	for pubKey := range a.peerTrafficSnapshots {
		if _, ok := stats[pubKey]; !ok {
			delete(a.peerTrafficSnapshots, pubKey)
		}
	}
	for pubKey, s := range stats {
		a.peerTrafficSnapshots[pubKey] = peerTrafficSnapshot{
			bytesSent:     s.BytesSent,
			bytesReceived: s.BytesReceived,
			lastDirectRX:  a.wgMgr.LastDirectReceive(pubKey),
		}
	}
}

// reflectNATEndpoints detects when WireGuard has learned a different endpoint
// for a peer (e.g. due to NAT port mapping) and patches the WireKubePeer CRD
// so other nodes also learn the correct endpoint.
// Skips peers using relay transport (their endpoints are local proxy addresses).
func (a *Agent) reflectNATEndpoints(ctx context.Context, peerList *wirekubev1alpha1.WireKubePeerList) {
	stats, err := a.wgMgr.GetStats()
	if err != nil {
		return
	}

	statsByKey := make(map[string]wireguard.PeerStats, len(stats))
	for _, s := range stats {
		statsByKey[s.PublicKeyB64] = s
	}

	for i := range peerList.Items {
		p := &peerList.Items[i]

		if a.relayedPeers[p.Name] {
			continue
		}

		// Symmetric NAT peers have a different NAT port mapping for each
		// outbound destination. Observing from one cone node and writing it
		// to the CRD would cause every other cone node to use the wrong port.
		if p.Status.NATType == "symmetric" {
			continue
		}

		s, ok := statsByKey[p.Spec.PublicKey]
		if !ok || s.ActualEndpoint == "" {
			continue
		}
		if time.Since(s.LastHandshake) > a.effectiveHandshakeWindow() {
			continue
		}
		if s.ActualEndpoint == p.Spec.Endpoint {
			continue
		}
		if isLocalhostEndpoint(s.ActualEndpoint) {
			continue
		}

		crdHost, _, crdErr := net.SplitHostPort(p.Spec.Endpoint)
		actualHost, _, actualErr := net.SplitHostPort(s.ActualEndpoint)
		if crdErr == nil && actualErr == nil {
			if crdHost == actualHost {
				// For symmetric NAT: same IP, different port = per-destination mapping.
				// Skip to avoid poisoning the CRD with an unstable port.
				// For cone NAT: same IP, different port = the actual stable NAT-mapped port
				// for this peer's WireGuard socket (e.g. when STUN couldn't bind to the WG
				// port during a preserved-interface restart and substituted listenPort).
				// Allow the update so future probes use the correct port.
				if !isConeNAT(p.Status.NATType) {
					continue
				}
			}
			// Never downgrade a public IP to a private IP. The kernel may hold
			// a stale private endpoint from before the peer switched to relay.
			actualIP := net.ParseIP(actualHost)
			crdIP := net.ParseIP(crdHost)
			if actualIP != nil && crdIP != nil && !crdIP.IsPrivate() && actualIP.IsPrivate() {
				continue
			}
		}

		a.log.V(1).Info("NAT endpoint reflection, patching peer", "peer", p.Name, "crdEndpoint", p.Spec.Endpoint, "actualEndpoint", s.ActualEndpoint)
		patch := client.MergeFrom(p.DeepCopy())
		p.Spec.Endpoint = s.ActualEndpoint
		if patchErr := a.client.Patch(ctx, p, patch); patchErr != nil {
			a.log.Error(patchErr, "NAT endpoint reflection patch failed", "peer", p.Name)
		}
	}
}

// filterRoutesForConnectedPeers returns CIDRs that are safe to install in the
// WireKube routing table. Direct-only peers still need a WireGuard handshake
// before routes are installed. Relay-capable peers may need the peer mesh /32
// before the first handshake because their first useful traffic can itself be
// what proves the relay path. Physical node/underlay AllowedIPs must still wait
// for a handshake; installing them early can route the relay's own underlay path
// into wire_kube and create a circular dependency. API server CIDRs are never
// routed through WireKube.
func (a *Agent) filterRoutesForConnectedPeers(allRoutes []string, routeOwners map[string]string, allowBeforeHandshake map[string]bool, meshCIDR string) []string {
	stats, err := a.wgMgr.GetStats()
	if err != nil {
		a.log.Info("filterRoutes: GetStats failed, deferring all routes", "error", err)
		return nil // can't check, defer all routes until GetStats works
	}

	connected := make(map[string]bool)
	for _, s := range stats {
		a.log.V(1).Info("filterRoutes: peer stats", "pubKey", s.PublicKeyB64[:8], "lastHandshake", s.LastHandshake, "isZero", s.LastHandshake.IsZero())
		if !s.LastHandshake.IsZero() {
			connected[s.PublicKeyB64] = true
		}
	}
	a.log.Info("filterRoutes", "totalStats", len(stats), "connectedPeers", len(connected), "totalRoutes", len(allRoutes))

	var result []string
	for _, cidr := range allRoutes {
		// Never route API server traffic through the WG tunnel.
		// The ip rule (priority 199) provides primary protection, but
		// skipping the route entirely avoids any edge cases.
		if a.isAPIServerCIDR(cidr) {
			continue
		}
		key, ok := routeOwners[cidr]
		if !ok || connected[key] || (allowBeforeHandshake[key] && isMeshHostRoute(cidr, meshCIDR)) {
			result = append(result, cidr)
		}
	}
	return result
}

func isMeshHostRoute(cidr, meshCIDR string) bool {
	if meshCIDR == "" {
		return false
	}
	ip, routeNet, err := net.ParseCIDR(cidr)
	if err != nil || ip == nil || ip.To4() == nil {
		return false
	}
	ones, bits := routeNet.Mask.Size()
	if bits != 32 || ones != 32 {
		return false
	}
	_, meshNet, err := net.ParseCIDR(meshCIDR)
	if err != nil || meshNet == nil {
		return false
	}
	return meshNet.Contains(ip)
}

func (a *Agent) canRouteBeforeHandshake(peerName string) bool {
	if peerName == "" || a.relayMode == relayModeNever || !a.relayTransportUsable() {
		return false
	}
	if a.relayedPeers[peerName] {
		return true
	}
	if a.pathMonitor == nil {
		return false
	}
	switch a.pathMonitor.ModeFor(peerName) {
	case PathModeRelay, PathModeWarm:
		return true
	default:
		return false
	}
}

// updateOwnStatus reads WireGuard stats and updates this node's WireKubePeer status.
func (a *Agent) updateOwnStatus(
	ctx context.Context,
	peerName string,
	remotePeerNames []string,
	remotePeers map[string]*wirekubev1alpha1.WireKubePeer,
	statsByKey map[string]wireguard.PeerStats,
) error {
	peer := &wirekubev1alpha1.WireKubePeer{}
	if err := a.client.Get(ctx, client.ObjectKey{Name: peerName}, peer); err != nil {
		return err
	}

	if statsByKey == nil {
		stats, err := a.wgMgr.GetStats()
		if err != nil {
			return err
		}
		statsByKey = make(map[string]wireguard.PeerStats, len(stats))
		for _, s := range stats {
			statsByKey[s.PublicKeyB64] = s
		}
	}

	var totalRx, totalTx int64
	var lastHandshake time.Time
	for _, s := range statsByKey {
		totalRx += s.BytesReceived
		totalTx += s.BytesSent
		if !s.LastHandshake.IsZero() && s.LastHandshake.After(lastHandshake) {
			lastHandshake = s.LastHandshake
		}
	}

	connected := a.allRemotePeersTransportUsable(ctx, remotePeerNames, statsByKey)

	patch := client.MergeFrom(peer.DeepCopy())
	peer.Status.Connected = connected
	peer.Status.BytesReceived = totalRx
	peer.Status.BytesSent = totalTx
	if !lastHandshake.IsZero() {
		t := metav1.NewTime(lastHandshake)
		peer.Status.LastHandshake = &t
	}
	// Heartbeat. Written unconditionally on every sync so remote agents can
	// tell "this peer's agent is alive but idle" from "nobody is home".
	reportedAt := metav1.NewTime(time.Now())
	peer.Status.LastReportedAt = &reportedAt
	_, peer.Status.SharedExternalIngress = a.wgMgr.(externalIngressEngine)
	peer.Status.GatewayProbes = a.gwProbes.results()
	peer.Status.GatewayElection = true
	// Publish this node's own link addresses so observers on the same segment
	// can complete the adjacency check. The claim carries weight because this
	// peer's status has exactly one writer: its own agent. A node in another
	// VPC reusing the same private range publishes a MAC that no observer here
	// resolves for that address, so its routes stay in the tunnel.
	if links := a.ownLinkAddresses(); links != nil {
		peer.Status.LinkAddresses = links
	}
	if err := a.client.Status().Patch(ctx, peer, patch); err != nil {
		return err
	}

	// Write per-peer transport view and aggregated counts.
	return a.updatePeerConnections(ctx, peerName, remotePeerNames, remotePeers, statsByKey)
}

// updatePeerConnections writes this node's per-peer transport view to its own
// WireKubePeer status and updates aggregate counts in WireKubeMesh.
// Each agent writes only to its own peer, avoiding write conflicts at scale.
func (a *Agent) updatePeerConnections(
	ctx context.Context,
	myNode string,
	remotePeerNames []string,
	remotePeers map[string]*wirekubev1alpha1.WireKubePeer,
	statsByKey map[string]wireguard.PeerStats,
) error {
	// Build connections map (this node's view of each remote peer).
	connections := make(map[string]string, len(remotePeerNames))
	for _, name := range remotePeerNames {
		connections[name] = a.publishedTransportForPeer(remotePeers[name], statsByKey)
	}
	a.log.V(1).Info("publishing transport view", "peer", myNode, "connections", connections)

	// Write connections to own WireKubePeer status.
	ownPeer := &wirekubev1alpha1.WireKubePeer{}
	if err := a.client.Get(ctx, client.ObjectKey{Name: myNode}, ownPeer); err != nil {
		return err
	}
	peerPatch := client.MergeFrom(ownPeer.DeepCopy())
	ownPeer.Status.Connections = connections
	if err := a.client.Status().Patch(ctx, ownPeer, peerPatch); err != nil {
		return err
	}

	// Update ReadyPeers/TotalPeers in WireKubeMesh (aggregate counts).
	// Multiple agents write these concurrently; last-write-wins is acceptable
	// since the values are eventually consistent approximations.
	mesh, err := a.getMesh(ctx)
	if err != nil {
		return err
	}
	peerList := &wirekubev1alpha1.WireKubePeerList{}
	if listErr := a.client.List(ctx, peerList); listErr != nil {
		return listErr
	}
	readyCount := int32(0)
	for _, p := range peerList.Items {
		if p.Status.Connected {
			readyCount++
		}
	}
	meshPatch := client.MergeFrom(mesh.DeepCopy())
	mesh.Status.ReadyPeers = readyCount
	mesh.Status.TotalPeers = int32(len(peerList.Items))
	return a.client.Status().Patch(ctx, mesh, meshPatch)
}

// publishedTransportForPeer reports the user-visible transport mode for a
// peer ("direct" vs "relay"). PathMonitor is the single source of truth: only
// PathModeDirect (confirmed via fresh direct-receive evidence) publishes as
// "direct"; PathModeWarm (direct unproven or being demoted), PathUnknown, and
// PathModeRelay all publish as "relay", so the status never reports a probing
// or unknown path as confirmed direct.
// driveTransportMode asks PathMonitor for the current mode of every known
// peer and commits it to the Bind via SetPeerPath. This runs at the end of
// sync() and is authoritative — it overrides any intermediate SetPeerPath
// calls the legacy ICE code may have made earlier in the pipeline.
//
// For now we pass forceProbe=false unconditionally: PathMonitor's internal
// relayRetry backoff decides when Relay peers are probed for an opportunistic
// promotion to Warm. Future callers (e.g. an ICE layer that detects a peer
// initiating a handshake) can use pathMonitor.Evaluate(..., true) directly.
//
// The directAddr passed to SetPeerPath is the peer's configured endpoint.
// For symmetric-NAT peers where the real endpoint differs from the CRD
// advertisement, directEndpoints[name] holds the discovered NAT-mapped
// address; use that when present.
func (a *Agent) driveTransportMode(
	peerNames []string,
	peers map[string]*wirekubev1alpha1.WireKubePeer,
	statsByKey map[string]wireguard.PeerStats,
) {
	if a.pathMonitor == nil {
		return
	}
	now := time.Now()
	for _, name := range peerNames {
		peer := peers[name]
		if peer == nil || peer.Spec.PublicKey == "" {
			continue
		}
		// Heartbeat pongs prove the path, not the session: the Bind answers
		// them below wireguard-go, so a peer whose device is wedged or whose
		// keys no longer match still replies. Gate that evidence on a recent
		// handshake so a dead session cannot be published as direct. A peer
		// with no stats entry is not gated: the read may simply have failed
		// (an empty map on error, agent.go GetStats callers), and demoting the
		// whole mesh on a transient UAPI error would be far worse than
		// trusting a pong for one cycle. An entry that exists with no
		// handshake at all is different information — the device knows this
		// peer and has never completed a session with it — and must gate, or a
		// peer whose key no longer matches would answer pongs and be published
		// as direct forever.
		wgAlive := true
		if s, ok := statsByKey[peer.Spec.PublicKey]; ok {
			wgAlive = !s.LastHandshake.IsZero() && now.Sub(s.LastHandshake) < wgSessionAliveWindow
		}
		var mode PathMode
		if a.relayMode == relayModeAlways || a.punchedPathMissing(name, peer.Spec.PublicKey) {
			mode = a.pathMonitor.ForceRelay(name, peer.Spec.PublicKey, wgAlive)
		} else {
			mode = a.pathMonitor.Evaluate(name, peer.Spec.PublicKey, false, wgAlive)
		}
		directAddr := peer.Spec.Endpoint
		if ep, ok := a.directEndpoints[name]; ok && ep != "" {
			directAddr = ep
		}
		// Follow the device when it has roamed. The address recorded for a
		// peer is where it was reachable when the path was last probed or
		// recovered; a NAT that later hands the peer another port moves the
		// device's endpoint (authenticated packets do that) but not this
		// record. Left stale, every sync tick re-commits the old address to
		// the bind, which then probes and falls back to a port the peer no
		// longer answers on. Only a live session's endpoint on the same host
		// is adopted, so an unauthenticated or relay-synthetic address never
		// replaces the recorded one.
		if s, ok := statsByKey[peer.Spec.PublicKey]; ok && wgAlive {
			if roamed := roamedDirectEndpoint(directAddr, s.ActualEndpoint); roamed != "" {
				directAddr = roamed
				a.directEndpoints[name] = roamed
			}
		}
		// A dormant peer is demoted to direct-only dispatch. The relay leg is
		// what costs the whole mesh: a warm peer keeps duplicating every
		// packet onto a relay session the dead node will never read, and the
		// relay burns a per-destination write slot on each one.
		//
		// Recovery rides on the CR heartbeat, not on the direct path. A peer
		// that needs relay to be reachable at all would never hand us a
		// handshake while demoted, so waiting for one would strand it here.
		// Its returning agent republishes LastReportedAt instead, which the
		// next sync sees, and the relay leg comes back with no CR churn.
		wgMode := mode.toWireguardPathMode()
		dormant := a.peerIsDormant(peer, statsByKey, now)
		if dormant {
			wgMode = wireguard.PathDirect
		}
		a.noteDormantTransition(name, dormant)
		if err := a.wgMgr.SetPeerPath(peer.Spec.PublicKey, wgMode, directAddr); err != nil {
			a.log.Error(err, "SetPeerPath failed", "peer", name, "mode", mode)
		}
		// Mirror PathMonitor into the legacy relayedPeers map so any path
		// still reading that map (preferredTransportForPeer, forceEndpoint
		// decisions, restart-recovery checks) observes the same decision
		// PathMonitor made. ICE paths still write relayedPeers directly,
		// but this assignment happens at the end of every sync tick and
		// therefore wins, collapsing the old racing-writers problem.
		a.notePunchMode(name, peer.Spec.PublicKey, mode)
		if mode == PathModeRelay && !dormant {
			a.relayedPeers[name] = true
		} else {
			delete(a.relayedPeers, name)
		}
	}
	// Forget state for peers that disappeared.
	a.pathMonitor.ForgetMissing(peerNames)
	a.forgetMissingPunchPeers(peers)
	for name := range a.dormantPeers {
		if _, ok := peers[name]; !ok {
			delete(a.dormantPeers, name)
		}
	}
}

// dormantPeerThreshold is how long both liveness signals must stay silent
// before a peer is treated as dormant. Sync runs every 30s by default, so
// this allows ten missed heartbeats — long enough that a slow status write,
// a brief apiserver outage, or an agent restart never trips it.
const dormantPeerThreshold = 5 * time.Minute

// wgSessionAliveWindow is how old a peer's last handshake may be before its
// heartbeat pongs stop counting as evidence of a usable direct path. WireGuard
// rejects a keypair after RejectAfterTime (180s) and re-keys well before that
// whenever anything is sent, keepalives included, so a live pair's handshake
// age cycles far below this.
const wgSessionAliveWindow = 190 * time.Second

// peerIsDormant reports whether a peer looks abandoned rather than merely
// unreachable.
//
// Two independent signals must agree, because either one alone produces a
// wrong answer in a case that actually happens:
//
//   - Local WireGuard evidence alone cannot distinguish "the node is gone"
//     from "the direct path is broken and relay is carrying us", which is
//     the normal state for a NAT-bound peer.
//   - The CR heartbeat alone misfires during a rolling upgrade, where a peer
//     still running the previous agent never publishes LastReportedAt even
//     though it is healthy. Demoting it to direct-only would cut a live
//     relay-dependent peer off.
//
// So a recent handshake vetoes dormancy outright, and a missing heartbeat
// only counts once this agent has been up long enough for a live peer to
// have written one.
func (a *Agent) peerIsDormant(
	peer *wirekubev1alpha1.WireKubePeer,
	statsByKey map[string]wireguard.PeerStats,
	now time.Time,
) bool {
	if s, ok := statsByKey[peer.Spec.PublicKey]; ok {
		if !s.LastHandshake.IsZero() && now.Sub(s.LastHandshake) < dormantPeerThreshold {
			return false
		}
	}
	if peer.Status.LastReportedAt == nil {
		return now.Sub(a.startedAt) >= dormantPeerThreshold
	}
	return now.Sub(peer.Status.LastReportedAt.Time) >= dormantPeerThreshold
}

// noteDormantTransition logs only the edges of the dormant state so a dead
// peer does not reprint the same line every sync tick.
func (a *Agent) noteDormantTransition(name string, dormant bool) {
	if dormant == a.dormantPeers[name] {
		return
	}
	if dormant {
		// Tests and any other caller that builds an Agent literal skip
		// NewAgent, so the map may be nil on the first transition.
		if a.dormantPeers == nil {
			a.dormantPeers = map[string]bool{}
		}
		a.dormantPeers[name] = true
		a.log.Info("peer dormant, suspending relay leg", "peer", name)
		return
	}
	delete(a.dormantPeers, name)
	a.log.Info("peer no longer dormant, relay leg eligible again", "peer", name)
}

func (a *Agent) publishedTransportForPeer(
	peer *wirekubev1alpha1.WireKubePeer,
	_ map[string]wireguard.PeerStats,
) string {
	// Only a confirmed direct path is reported as "direct". PathMonitor enters
	// PathModeDirect only after fresh direct-receive evidence; PathModeWarm
	// (direct unproven or being demoted), PathUnknown (not yet evaluated), and
	// PathModeRelay all report "relay" so the status never overstates a direct
	// path as confirmed. A nil peer or nil pathMonitor (test-only literal) has no
	// evidence of direct connectivity, so it reports the conservative "relay".
	if peer == nil || a.pathMonitor == nil {
		return "relay"
	}
	if a.pathMonitor.ModeFor(peer.Name) == PathModeDirect {
		return "direct"
	}
	return "relay"
}

// maybeReclassifyNAT applies a completed background NAT classification and arms
// the next one. It runs on the sync goroutine only.
//
// Concurrency: the blocking STUN probe runs in a background goroutine (it can
// take up to 10s and must not stall the sync loop), but that goroutine ONLY
// produces a *NATClassification and hands it back on natClassCh. Every mutation
// of detectedNATType / isSymmetricNAT / portPrediction happens here, on the sync
// goroutine — the agent has no mutex, and this keeps it that way.
func (a *Agent) maybeReclassifyNAT(ctx context.Context) {
	// Drain a completed classification, if any, and apply it.
	select {
	case c := <-a.natClassCh:
		if c != nil {
			a.applyNATClassification(ctx, c)
		}
	default:
	}

	if a.natClassifyInFlight {
		return
	}
	if !a.lastNATClassify.IsZero() && time.Since(a.lastNATClassify) < a.reclassifyEvery {
		return
	}
	a.lastNATClassify = time.Now()
	a.natClassifyInFlight = true
	servers := a.stunServers
	ch := a.natClassCh
	go func() {
		c := ClassifyNAT(ctx, servers)
		select {
		case ch <- c:
		case <-ctx.Done():
		}
	}()
}

// applyNATClassification folds a fresh classification into agent state and the
// published CRD status. Called only from maybeReclassifyNAT (sync goroutine).
//
// A NATUnknown result (partial or total STUN failure) is treated as transient:
// it is logged but does NOT overwrite a previously-known type, so a brief STUN
// outage self-heals on a later cycle instead of wiping classification and
// flapping. Only a known type updates state, and only when it actually changed.
func (a *Agent) applyNATClassification(ctx context.Context, c *NATClassification) {
	a.natClassifyInFlight = false
	oldType := a.detectedNATType

	if c.NATType == nat.NATUnknown {
		a.log.Info("NAT re-classification inconclusive, keeping previous type",
			"previousNATType", oldType, "serversResponded", c.ServersResponded,
			"serversTotal", c.ServersTotal, "reason", c.Error)
		return
	}

	newType := string(c.NATType)

	// The periodic classifier is STUN-only and cannot distinguish port-restricted
	// cone from plain cone — that distinction needs the relay dual-probe run once
	// at setup (DetectPortRestriction). A "cone" result must therefore NOT
	// downgrade an existing port-restricted-cone refinement: they are the same NAT
	// family, and downgrading would wrongly un-pin a port-restricted↔symmetric pair
	// from relay (it would then probe a structurally impossible direct path) and
	// drop the CGNAT keepalive override. Keep the more-specific refined type.
	if oldType == string(nat.NATPortRestrictedCone) && c.NATType == nat.NATCone {
		return
	}

	if newType == oldType {
		// Same type: refresh port prediction for symmetric peers (mapped ports
		// drift over time), otherwise nothing to do.
		if c.NATType == nat.NATSymmetric && c.PortPrediction != nil {
			a.portPrediction = c.PortPrediction
		}
		return
	}

	a.log.Info("NAT re-classification changed type",
		"previousNATType", oldType, "natType", newType,
		"serversResponded", c.ServersResponded, "serversTotal", c.ServersTotal)

	a.detectedNATType = newType
	a.isSymmetricNAT = c.NATType == nat.NATSymmetric
	if c.NATType == nat.NATSymmetric {
		a.portPrediction = c.PortPrediction
	} else {
		// Non-symmetric: drop any stale symmetric port prediction.
		a.portPrediction = nil
	}

	// Our NAT type changed — let every peer re-probe promptly instead of waiting
	// out an unstable-NAT backoff, since the new type may make a stuck pair viable.
	a.clearDirectReprobeBackoff()

	if err := a.publishNATClassification(ctx); err != nil {
		a.log.Error(err, "publishing re-classified NAT status")
	}
}

// publishNATClassification writes the current detectedNATType / portPrediction
// to this node's WireKubePeer status. Clearing portPrediction (symmetric → cone)
// relies on MergeFrom emitting an explicit null for the now-nil pointer field;
// TestPublishNATClassificationClears asserts the field is actually removed.
func (a *Agent) publishNATClassification(ctx context.Context) error {
	peer := &wirekubev1alpha1.WireKubePeer{}
	if err := a.client.Get(ctx, client.ObjectKey{Name: a.nodeName}, peer); err != nil {
		return err
	}
	patch := client.MergeFrom(peer.DeepCopy())
	peer.Status.NATType = a.detectedNATType
	peer.Status.PortPrediction = crdPortPrediction(a.portPrediction)
	return a.client.Status().Patch(ctx, peer, patch)
}

// maybeRefreshRelayEndpoint re-resolves the managed relay dial config from a
// freshly read mesh and rebuilds the relay pool when the endpoint changed.
// This is the seam that lets an agent that started BEFORE
// status.relayEndpoint was synced (a bootstrap node dialing the cluster-DNS
// fallback, which is a blackhole without CNI) pick up the discovered
// LoadBalancer endpoint without a pod restart. The sync loop already re-reads
// the mesh every cycle, so re-checking here is the least invasive seam: it
// only acts while the pool is disconnected — an agent with a working relay
// session keeps its current endpoint.
func (a *Agent) maybeRefreshRelayEndpoint(ctx context.Context, mesh *wirekubev1alpha1.WireKubeMesh) {
	if mesh.Spec.Relay == nil || mesh.Spec.Relay.Provider != "managed" || a.relayMode == relayModeNever {
		return
	}
	config, err := managedRelayDialConfig(mesh.Spec.Relay.Managed, mesh.Status.RelayEndpoint, a.podNamespace)
	if err != nil {
		return
	}
	poolExists := a.relayPool != nil
	if !relayRebuildDecision(poolExists, poolExists && a.relayPool.IsConnected(), a.relayDialEndpoint, config.endpoint) {
		return
	}
	if poolExists {
		a.log.Info("relay dial endpoint changed while disconnected; rebuilding relay pool",
			"oldEndpoint", a.relayDialEndpoint, "newEndpoint", config.endpoint)
		a.relayPool.Close()
		a.relayPool = nil
	} else {
		// A previous rebuild failed mid-swap and left no pool; keep retrying so
		// one transient init error cannot disable this seam permanently.
		a.log.V(1).Info("relay pool missing after a failed rebuild; retrying init", "endpoint", config.endpoint)
	}
	if err := a.initRelay(ctx, mesh, a.ownPublicKeyB64, nil); err != nil {
		a.log.Error(err, "relay re-init after endpoint change failed")
	}
}

// relayRebuildDecision reports whether the relay pool must be torn down and
// re-initialized for the freshly resolved dial endpoint. A connected pool is
// never disturbed; a disconnected pool is rebuilt only when the endpoint
// actually changed; a missing pool (failed earlier rebuild) always retries.
func relayRebuildDecision(poolExists, poolConnected bool, currentEndpoint, resolvedEndpoint string) bool {
	if poolExists && poolConnected {
		return false
	}
	if poolExists && resolvedEndpoint == currentEndpoint {
		return false
	}
	return true
}

// initRelay sets up the relay client from the mesh relay configuration.
// initRelay builds the relay pool and starts dialling it in the background.
//
// onConnected, when non-nil, runs once that dial succeeds, on the goroutine
// that performed it, with the pool it succeeded on. Anything that needs an
// established relay belongs there and not after the call: initRelay returns
// before the dial completes, so a.relayPool.IsConnected() is false at the
// return in the ordinary case even when the relay is perfectly reachable.
func (a *Agent) initRelay(ctx context.Context, mesh *wirekubev1alpha1.WireKubeMesh, myPubKeyB64 string, onConnected func(*agentrelay.Pool)) error {
	if mesh.Spec.Relay == nil {
		return nil
	}

	relay := mesh.Spec.Relay
	a.relayMode = relay.Mode
	if a.relayMode == relayModeNever {
		return nil
	}

	a.relayTimeout = time.Duration(relay.HandshakeTimeoutSeconds) * time.Second
	if a.relayTimeout == 0 {
		a.relayTimeout = 30 * time.Second
	}
	a.relayRetry = time.Duration(relay.DirectRetryIntervalSeconds) * time.Second
	if a.relayRetry == 0 {
		a.relayRetry = 120 * time.Second
	}

	a.applyNATTraversalWindows(mesh.Spec.NATTraversal)

	// After restart with a preserved interface, use a shorter initial retry
	// so direct upgrade probing starts quickly instead of waiting the full 120s.
	if a.wasInterfacePreserved {
		a.relayRetry = restartRelayRetry
		a.log.Info("interface preserved, using shortened relay retry for initial probing", "interval", a.relayRetry)
	}

	var endpoint string
	var probeAddr string
	var relayTransport string
	var tokenRequired bool
	switch relay.Provider {
	case "external":
		config, err := externalRelayDialConfig(relay.External)
		if err != nil {
			return err
		}
		endpoint = config.endpoint
		probeAddr = config.probeAddr
		relayTransport = config.transport
		tokenRequired = config.tokenRequired
	case "managed":
		config, err := managedRelayDialConfig(relay.Managed, mesh.Status.RelayEndpoint, a.podNamespace)
		if err != nil {
			return err
		}
		endpoint = config.endpoint
		probeAddr = config.probeAddr
		relayTransport = config.transport
		tokenRequired = config.tokenRequired
	default:
		return fmt.Errorf("unknown relay provider: %s", relay.Provider)
	}

	var pubKey [relayproto.PubKeySize]byte
	keyBytes, err := base64.StdEncoding.DecodeString(myPubKeyB64)
	if err != nil {
		return fmt.Errorf("decoding own public key: %w", err)
	}
	copy(pubKey[:], keyBytes)

	wgPort := a.wgMgr.ListenPort()
	a.relayDialEndpoint = endpoint
	a.relayPool = agentrelay.NewPool(endpoint, pubKey, wgPort)
	a.relayPool.SetProbeAddr(probeAddr)
	if tokenRequired {
		tokenFile := os.Getenv("WIREKUBE_RELAY_TOKEN_FILE")
		if tokenFile == "" {
			tokenFile = "/var/run/secrets/wirekube-relay/token"
		}
		a.relayPool.SetTokenFile(tokenFile)
	}
	proxyMode := a.relayProxyMode(ctx)
	a.relayPool.SetProxyMode(proxyMode)
	a.log.Info("relay proxy configured", "wgPort", wgPort, "proxyMode", proxyMode, "transport", relayTransport)

	// Inject relay transport into the WG engine BEFORE Connect so that even
	// if the initial dial fails, the Bind is wired up and ready when the
	// background reconnect loop eventually succeeds.
	a.wgMgr.SetRelayTransport(a.relayPool)

	// In userspace mode, route incoming relay packets directly to the Bind
	// instead of through UDPProxy.
	type relayDeliverer interface {
		DeliverRelayPacket(wireguard.RelayPacket)
	}
	if rd, ok := a.wgMgr.(relayDeliverer); ok {
		a.relayPool.SetBindDelivery(func(pkt agentrelay.DeliveredPacket) {
			rd.DeliverRelayPacket(wireguard.RelayPacket{
				SrcKey: pkt.SrcKey,
				ExternalSource: wireguard.ExternalSource{
					Valid:     pkt.ExternalSource.Valid,
					RelayAddr: pkt.ExternalSource.RelayAddr,
					Token:     pkt.ExternalSource.Token,
					Addr:      pkt.ExternalSource.Addr,
				},
				Payload: pkt.Payload,
			})
		})
		a.log.Info("relay bind-delivery enabled (userspace mode)")
	}

	// Wire the relay-delivered bimodal hint through to the engine so the Bind
	// can dual-send to a peer that has told us its inbound direct leg is
	// blackholed. This is the cross-peer signal Tailscale provides through
	// disco; without it, asymmetric UDP drops stall for ~30s.
	a.relayPool.SetBimodalHintHandler(func(srcKey [32]byte) {
		a.wgMgr.MarkBimodalHint(srcKey)
	})

	// Dial the relay off the startup path.
	//
	// setup() runs before the agent's first sync, and the first sync is what
	// pushes transport paths into the Bind. Blocking here leaves the Bind with
	// no path for any peer until the dial finishes, so the node can receive
	// but cannot send. Measured on a ten-node cluster by restarting one agent
	// under continuous ping:
	//
	//	relay address does not answer   10.5s of outbound loss
	//	relay answers immediately        0.5s
	//
	// A tcpdump on the stalled node recorded 15801 inbound packets with no gap
	// and a single 10.9s gap outbound, ending the moment the first SetPeerPath
	// ran. Moving the dial into the background took the same node to 1.0s,
	// which is the process swap alone.
	//
	// Nothing below needs the connection established. SetRelayTransport has
	// already handed the pool to the Bind, the pool reconnects on its own, and
	// the error path here always said so. Work that genuinely does need an
	// established relay goes in onConnected.
	//
	// The goroutine dials the pool captured here, not a.relayPool. That field
	// is replaced whenever a managed endpoint changes: maybeRefreshRelayEndpoint
	// closes the old pool, sets the field to nil, and re-enters initRelay. A
	// goroutine that read the field at run time could find nil, or dial a
	// replacement that is already dialling itself, racing Pool.cancel and
	// starting a second discovery loop.
	pool := a.relayPool
	if onConnected != nil {
		// Registered on the pool rather than keyed off Connect's return value.
		// Client.Connect starts its reconnect loop even when it returns the
		// initial dial error, so a pool that comes online seconds after a
		// transient startup outage would otherwise never run this.
		pool.SetOnFirstConnect(func() { onConnected(pool) })
	}
	go func() {
		if err := pool.Connect(ctx); err != nil {
			a.log.Error(err, "relay initial connect failed, will retry in background", "endpoint", endpoint)
			return
		}
		a.log.Info("relay connected", "endpoint", endpoint, "mode", a.relayMode)
	}()
	return nil
}

type relayDialConfig struct {
	endpoint      string
	probeAddr     string
	transport     string
	tokenRequired bool
}

const (
	relayTransportTCP = "tcp"
	relayTransportWSS = "wss"
)

func externalRelayDialConfig(external *wirekubev1alpha1.ExternalRelaySpec) (relayDialConfig, error) {
	if external == nil {
		return relayDialConfig{}, fmt.Errorf("external relay not configured")
	}

	transport := strings.ToLower(strings.TrimSpace(external.Transport))
	if transport == "" {
		transport = "tcp"
	}
	config := relayDialConfig{probeAddr: external.Endpoint, transport: transport}

	switch transport {
	case "tcp":
		config.endpoint = external.Endpoint
		if external.ControlEndpoint != "" {
			config.endpoint = external.ControlEndpoint
		}
		if strings.TrimSpace(config.endpoint) == "" {
			return relayDialConfig{}, fmt.Errorf("external relay TCP endpoint not configured")
		}
		if websocketScheme(config.endpoint) != "" {
			return relayDialConfig{}, fmt.Errorf("relay transport tcp cannot use WebSocket controlEndpoint %q", config.endpoint)
		}
		host, port, err := net.SplitHostPort(config.endpoint)
		if err != nil {
			return relayDialConfig{}, fmt.Errorf("relay transport tcp requires a host:port endpoint, got %q: %w", config.endpoint, err)
		}
		if host == "" {
			return relayDialConfig{}, fmt.Errorf("relay transport tcp endpoint %q has no host", config.endpoint)
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return relayDialConfig{}, fmt.Errorf("relay transport tcp endpoint %q has an invalid port", config.endpoint)
		}
		return config, nil
	case "ws", "wss":
		if strings.TrimSpace(external.ControlEndpoint) == "" {
			return relayDialConfig{}, fmt.Errorf("relay transport %s requires external.controlEndpoint", transport)
		}
		if scheme := websocketScheme(external.ControlEndpoint); scheme != transport {
			return relayDialConfig{}, fmt.Errorf("relay transport %s requires a %s:// controlEndpoint, got %q", transport, transport, external.ControlEndpoint)
		}
		config.endpoint = external.ControlEndpoint
		config.tokenRequired = true
		return config, nil
	default:
		return relayDialConfig{}, fmt.Errorf("unsupported relay transport %q", external.Transport)
	}
}

func managedRelayDialConfig(managed *wirekubev1alpha1.ManagedRelaySpec, statusEndpoint, namespace string) (relayDialConfig, error) {
	port := int32(3478)
	transport := relayTransportTCP
	if managed != nil {
		if managed.Port != 0 {
			port = managed.Port
		}
		if strings.TrimSpace(managed.Transport) != "" {
			transport = strings.ToLower(strings.TrimSpace(managed.Transport))
		}
	}
	config := relayDialConfig{transport: transport}
	switch transport {
	case relayTransportTCP:
		// Dial priority for the managed TCP relay:
		//   1. spec.relay.managed.controlEndpoint — operator-pinned address.
		//   2. status.relayEndpoint — auto-synced from the relay Service
		//      LoadBalancer ingress by the leader agent's reconciler.
		//   3. the cluster-local control Service DNS name — legacy fallback
		//      that requires working cluster DNS, which bootstrap (CNI-less)
		//      nodes do not have.
		explicit := ""
		if managed != nil {
			explicit = strings.TrimSpace(managed.ControlEndpoint)
		}
		switch {
		case explicit != "":
			config.endpoint = explicit
		case strings.TrimSpace(statusEndpoint) != "":
			config.endpoint = strings.TrimSpace(statusEndpoint)
		default:
			config.endpoint = managedRelayControlEndpoint(namespace, port)
			return config, nil
		}
		if err := validateManagedTCPEndpoint(config.endpoint); err != nil {
			return relayDialConfig{}, err
		}
		return config, nil
	case relayTransportWSS:
		if managed == nil || strings.TrimSpace(managed.ControlEndpoint) == "" {
			return relayDialConfig{}, fmt.Errorf("managed relay transport wss requires managed.controlEndpoint")
		}
		if scheme := websocketScheme(managed.ControlEndpoint); scheme != relayTransportWSS {
			return relayDialConfig{}, fmt.Errorf("managed relay transport wss requires a wss:// controlEndpoint, got %q", managed.ControlEndpoint)
		}
		config.endpoint = managed.ControlEndpoint
		config.tokenRequired = true
		return config, nil
	default:
		return relayDialConfig{}, fmt.Errorf("unsupported managed relay transport %q", transport)
	}
}

// validateManagedTCPEndpoint mirrors the external tcp endpoint validation in
// externalRelayDialConfig for the managed provider: the dial address must be
// a plain HOST:PORT, never a WebSocket URL.
func validateManagedTCPEndpoint(endpoint string) error {
	if websocketScheme(endpoint) != "" {
		return fmt.Errorf("managed relay transport tcp cannot use WebSocket endpoint %q", endpoint)
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("managed relay transport tcp requires a host:port endpoint, got %q: %w", endpoint, err)
	}
	if host == "" {
		return fmt.Errorf("managed relay transport tcp endpoint %q has no host", endpoint)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("managed relay transport tcp endpoint %q has an invalid port", endpoint)
	}
	return nil
}

func websocketScheme(endpoint string) string {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" {
		return ""
	}
	switch strings.ToLower(parsed.Scheme) {
	case "ws", "wss":
		return strings.ToLower(parsed.Scheme)
	default:
		return ""
	}
}

func (a *Agent) relayProxyMode(ctx context.Context) agentrelay.ProxyMode {
	defaultMode := agentrelay.ProxyDisabled
	if mode, ok := parseRelayProxyMode(os.Getenv(envRelayProxyMode)); ok {
		defaultMode = mode
	}

	node := &corev1.Node{}
	if err := a.client.Get(ctx, client.ObjectKey{Name: a.nodeName}, node); err != nil {
		a.log.Error(err, "failed to read node relay proxy annotation; using default relay proxy policy", "annotation", nodeAnnotationRelayProxy, "defaultMode", defaultMode)
		return defaultMode
	}
	raw := strings.ToLower(strings.TrimSpace(node.Annotations[nodeAnnotationRelayProxy]))
	if raw == "" {
		return defaultMode
	}
	if mode, ok := parseRelayProxyMode(raw); ok {
		return mode
	}
	a.log.Info("unknown relay proxy annotation value; using default relay proxy policy", "annotation", nodeAnnotationRelayProxy, "value", raw, "defaultMode", defaultMode)
	return defaultMode
}

func parseRelayProxyMode(raw string) (agentrelay.ProxyMode, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "env", "environment", "enabled", "enable", "true", "on", "proxy":
		return agentrelay.ProxyFromEnvironment, true
	case "disabled", "disable", "false", "off", "direct", "none":
		return agentrelay.ProxyDisabled, true
	default:
		return agentrelay.ProxyDisabled, false
	}
}

func managedRelayControlEndpoint(namespace string, port int32) string {
	if namespace == "" {
		namespace = "wirekube-system"
	}
	return fmt.Sprintf("wirekube-relay-control.%s.svc.cluster.local:%d", namespace, port)
}

func (a *Agent) preferredTransportForPeer(peerName string) string {
	if a.relayedPeers[peerName] {
		return "relay"
	}
	return "direct"
}

func (a *Agent) hasPendingRestartRelayRecovery(remotePeerNames []string) bool {
	for _, name := range remotePeerNames {
		if a.relayedPeers[name] {
			return true
		}
		state := a.getICEState(name)
		switch state.State {
		case iceStateRelay, iceStateChecking, iceStateFailed:
			return true
		}
	}
	return false
}

func (a *Agent) relayTransportUsable() bool {
	return a.relayPool != nil && a.relayPool.IsConnected()
}

func (a *Agent) peerTransportUsable(peer *wirekubev1alpha1.WireKubePeer, stats map[string]wireguard.PeerStats) bool {
	if a.preferredTransportForPeer(peer.Name) == "relay" {
		return a.relayTransportUsable()
	}
	return a.hasUsableWireGuardPath(peer, stats)
}

func (a *Agent) allRemotePeersTransportUsable(ctx context.Context, remotePeerNames []string, stats map[string]wireguard.PeerStats) bool {
	if len(remotePeerNames) == 0 {
		return false
	}

	for _, name := range remotePeerNames {
		if a.preferredTransportForPeer(name) == "relay" {
			if !a.relayTransportUsable() {
				return false
			}
			continue
		}

		remote := &wirekubev1alpha1.WireKubePeer{}
		if err := a.client.Get(ctx, client.ObjectKey{Name: name}, remote); err == nil {
			if !a.peerTransportUsable(remote, stats) {
				return false
			}
			continue
		}

		return false
	}

	return true
}

// resolveEndpointForPeer determines the effective WireGuard endpoint for a peer.
//
// Relay-first strategy (DERP-like):
//   - New peers start on relay immediately for instant connectivity.
//   - ICE negotiation runs in the background to upgrade to a direct path.
//   - If a direct probe is active, the direct endpoint is returned temporarily.
//   - Birthday-attack hole-punched paths use a local proxy address.
func (a *Agent) resolveEndpointForPeer(peer *wirekubev1alpha1.WireKubePeer, stats map[string]wireguard.PeerStats) string {
	if a.relayPool == nil || a.relayMode == relayModeNever {
		return peer.Spec.Endpoint
	}

	if a.relayMode == relayModeAlways {
		return a.enableRelayForPeer(peer)
	}

	// If peer has a birthday-attack hole-punched path, use it.
	if hp, ok := a.holePunchEndpoints[peer.Name]; ok && hp != "" {
		return hp
	}

	directEndpoint := func() string {
		if peer.Status.NATType == "symmetric" {
			if ep := a.directEndpoints[peer.Name]; ep != "" && !isLocalhostEndpoint(ep) {
				return ep
			}
			return ""
		}
		return peer.Spec.Endpoint
	}

	// If ICE has determined this peer is directly reachable (post-upgrade),
	// use the direct endpoint. For symmetric NAT peers, use the NAT-mapped
	// endpoint discovered during probe Phase 2 (stored in directEndpoints).
	// If no discovered endpoint exists, return "" so WG keeps its kernel-learned port.
	//
	// However, if the WG handshake has expired (no recent handshake or endpoint
	// is localhost), fall through to relay. This handles the case where WG UDP
	// is blocked after a successful direct upgrade — without this check, the
	// peer stays stuck in iceStateConnected with no actual connectivity.
	iceState := a.getICEState(peer.Name)
	if iceState.State == iceStateConnected && !a.relayedPeers[peer.Name] {
		if a.isDirectConnected(peer, stats) {
			return directEndpoint()
		}
		// Handshake expired or endpoint is localhost — fall through to relay.
	}

	// If peer is being probed for direct connectivity, temporarily use direct.
	if a.directProbing[peer.Name] {
		if ep := a.directEndpoints[peer.Name]; ep != "" {
			// Anchor LastCheck to when the endpoint is first written into WG config
			// (via SyncPeers, which runs before tryDirectUpgrade in the same sync).
			// Without this, evaluateICECheck sees LastCheck from startICECheck (one
			// sync cycle earlier) and evaluates before WG has time to handshake.
			if !iceState.directProbeApplied {
				iceState.directProbeApplied = true
				iceState.LastCheck = time.Now()
				a.setICEState(peer.Name, iceState)
			}
			return ep
		}
	}

	// If the dataplane already proves the peer is directly reachable, prefer
	// direct immediately even if a stale relay preference is still set. This
	// keeps relayedPeers from masking an already-recovered direct path after
	// restart or relay-mode transitions.
	if a.isDirectConnected(peer, stats) {
		if a.relayedPeers[peer.Name] {
			a.log.Info("direct dataplane observed while relay preferred, promoting peer", "peer", peer.Name)
			a.upgradeToDirect(peer, "")
		}
		iceState.State = iceStateConnected
		a.setICEState(peer.Name, iceState)
		return directEndpoint()
	}

	// Default: relay-first. All new peers and peers without a proven direct path
	// go through relay for immediate connectivity.
	return a.enableRelayForPeer(peer)
}

// tryDirectUpgrade runs the ICE-based negotiation loop to upgrade relayed
// peers to direct connectivity. Replaces the old simple probe-based approach
// with a full ICE negotiation that includes:
//   - Candidate evaluation based on NAT type combination.
//   - Direct probe via STUN endpoints for cone ↔ cone / cone ↔ symmetric.
//   - Birthday attack for symmetric ↔ symmetric.
//   - Periodic retry with exponential backoff.
func (a *Agent) tryDirectUpgrade(peerList *wirekubev1alpha1.WireKubePeerList, stats map[string]wireguard.PeerStats) {
	a.runICENegotiation(context.Background(), peerList, stats)
}

func (a *Agent) enableRelayForPeer(peer *wirekubev1alpha1.WireKubePeer) string {
	if a.relayPool == nil {
		a.log.V(2).Info("enableRelayForPeer: relayPool is nil, returning direct", "peer", peer.Name)
		return peer.Spec.Endpoint
	}

	if !a.relayPool.IsConnected() {
		a.log.V(2).Info("enableRelayForPeer: relayPool not connected, returning direct", "peer", peer.Name)
		return peer.Spec.Endpoint
	}

	// In userspace mode (bind delivery active), relay packets flow through
	// the WireKubeBind directly — no UDPProxy needed. Track the peer as
	// relayed, set the Bind's path mode to Relay, and return the original
	// endpoint. The Bind's Send() checks pathTable and routes via relay.
	if a.relayPool.HasBindDelivery() {
		if !a.relayedPeers[peer.Name] {
			a.directEndpoints[peer.Name] = peer.Spec.Endpoint
			a.relayedPeers[peer.Name] = true
			a.log.Info("peer using relay via bind (userspace mode)", "peer", peer.Name)
		}
		// Set PathModeRelay in the Bind so Send() routes through relay.
		if err := a.wgMgr.SetPeerPath(peer.Spec.PublicKey, wireguard.PathRelay, peer.Spec.Endpoint); err != nil {
			a.log.Error(err, "failed to set relay path", "peer", peer.Name)
		}
		a.log.V(1).Info("relay preference set", "peer", peer.Name, "mode", "relay", "directEndpoint", peer.Spec.Endpoint)
		return peer.Spec.Endpoint
	}

	var pubKey [relayproto.PubKeySize]byte
	keyBytes, err := base64.StdEncoding.DecodeString(peer.Spec.PublicKey)
	if err != nil {
		return peer.Spec.Endpoint
	}
	copy(pubKey[:], keyBytes)

	proxy, err := a.relayPool.GetOrCreateProxy(pubKey)
	if err != nil {
		a.log.Error(err, "failed to create relay proxy", "peer", peer.Name)
		return peer.Spec.Endpoint
	}

	if !a.relayedPeers[peer.Name] {
		a.directEndpoints[peer.Name] = peer.Spec.Endpoint
		a.relayedPeers[peer.Name] = true
		a.log.Info("peer falling back to relay", "peer", peer.Name, "proxyAddr", proxy.ListenAddr())
	}

	return proxy.ListenAddr()
}

// applyNATTraversalWindows resolves the handshake and direct-connected windows
// from the mesh's NAT-traversal settings.
//
// The two windows carry one invariant in both directions:
//
//	handshakeValidWindow < directConnectedWindow <= RejectAfterTime
//
// The lower bound keeps a freshly upgraded peer from looking disconnected the
// moment it is promoted; the upper bound keeps a peer from being reported
// direct after WireGuard has discarded the session. Both operator inputs are
// resolved in one place because satisfying the invariant requires bounding
// them in a fixed order, with the handshake window first.
func (a *Agent) applyNATTraversalWindows(nt *wirekubev1alpha1.NATTraversalSpec) {
	a.handshakeValidWindow = defaultHandshakeValidWindow
	a.directConnectedWindow = defaultDirectConnectedWindow
	a.healthProbeTimeout = 5 * time.Second
	if nt != nil {
		if v := nt.HandshakeValidWindowSeconds; v >= 5 {
			a.handshakeValidWindow = time.Duration(v) * time.Second
		}
		if v := nt.HealthProbeTimeoutSeconds; v >= 1 {
			a.healthProbeTimeout = time.Duration(v) * time.Second
		}
		// Bound the handshake window first, leaving room for the direct
		// window above it. Clamping the direct window against an oversized
		// handshake window instead would invert the invariant and leave the
		// post-upgrade grace shorter than the steady-state window.
		if maxHandshake := maxDirectConnectedWindow - 20*time.Second; a.handshakeValidWindow > maxHandshake {
			a.log.Info("clamping handshakeValidWindow so the direct window can stay above it",
				"requested", a.handshakeValidWindow, "clamped", maxHandshake)
			a.handshakeValidWindow = maxHandshake
		}
		if v := nt.DirectConnectedWindowSeconds; v > 0 {
			a.directConnectedWindow = time.Duration(v) * time.Second
		} else if a.handshakeValidWindow != defaultHandshakeValidWindow {
			// Derive from the handshake window, with a floor at what a
			// post-upgrade re-handshake actually needs: the first direct
			// handshake can be RekeyAfterTime (120s) after the last relayed
			// one, which a short handshake window plus a fixed increment
			// would not reach.
			derived := a.handshakeValidWindow + 20*time.Second
			if derived < minDirectConnectedWindow {
				derived = minDirectConnectedWindow
			}
			a.directConnectedWindow = derived
		}
		// Enforce minimum: directConnectedWindow >= handshakeValidWindow + 20s
		if a.directConnectedWindow < a.handshakeValidWindow+20*time.Second {
			a.directConnectedWindow = a.handshakeValidWindow + 20*time.Second
		}
		// Cap at RejectAfterTime: past it WireGuard has discarded the
		// session, so a peer still reported as direct on handshake age alone
		// would be describing a tunnel that no longer exists.
		if a.directConnectedWindow > maxDirectConnectedWindow {
			a.log.Info("clamping directConnectedWindow below WireGuard RejectAfterTime",
				"requested", a.directConnectedWindow, "clamped", maxDirectConnectedWindow)
			a.directConnectedWindow = maxDirectConnectedWindow
		}
	}
}

// prewarmAllPeerRelays ensures a relay proxy exists for every remote peer,
// even peers currently on a direct path. The proxy sits idle in standby
// mode but is immediately available if the direct path fails, providing
// zero-delay failover.
func (a *Agent) prewarmAllPeerRelays(peerList *wirekubev1alpha1.WireKubePeerList) {
	if a.relayPool == nil || !a.relayPool.IsConnected() {
		return
	}
	if a.relayMode == relayModeNever {
		return
	}
	// In userspace mode (bind delivery active), relay packets flow through
	// the WireKubeBind — UDPProxy pre-warming is unnecessary.
	if a.relayPool.HasBindDelivery() {
		return
	}
	for i := range peerList.Items {
		p := &peerList.Items[i]
		if p.Name == a.nodeName || p.Spec.PublicKey == "" {
			continue
		}
		if a.relayedPeers[p.Name] {
			continue
		}
		var pubKey [relayproto.PubKeySize]byte
		keyBytes, err := base64.StdEncoding.DecodeString(p.Spec.PublicKey)
		if err != nil {
			continue
		}
		copy(pubKey[:], keyBytes)
		if _, err := a.relayPool.GetOrCreateProxy(pubKey); err != nil {
			a.log.Error(err, "failed to pre-warm relay proxy", "peer", p.Name)
		}
	}
}

func (a *Agent) getOwnPublicKey() string {
	return a.ownPublicKeyB64
}

// applyMeshDefaults fills in zero-value spec fields on the WireKubeMesh CR.
// This is idempotent — multiple agents may run it concurrently.
func (a *Agent) applyMeshDefaults(ctx context.Context, mesh *wirekubev1alpha1.WireKubeMesh) error {
	needsPatch := false
	if mesh.Spec.ListenPort == 0 {
		mesh.Spec.ListenPort = 51820
		needsPatch = true
	}
	if mesh.Spec.InterfaceName == "" {
		mesh.Spec.InterfaceName = "wire_kube"
		needsPatch = true
	}
	if mesh.Spec.MTU == 0 {
		mesh.Spec.MTU = 1420
		needsPatch = true
	}
	if len(mesh.Spec.STUNServers) == 0 {
		mesh.Spec.STUNServers = []string{
			"stun:stun.l.google.com:19302",
			"stun:stun1.l.google.com:19302",
		}
		needsPatch = true
	}
	if !needsPatch {
		return nil
	}
	if err := a.client.Update(ctx, mesh); err != nil && !apierrors.IsConflict(err) {
		return err
	}
	return nil
}

func (a *Agent) getMesh(ctx context.Context) (*wirekubev1alpha1.WireKubeMesh, error) {
	meshList := &wirekubev1alpha1.WireKubeMeshList{}
	if err := a.client.List(ctx, meshList); err != nil {
		return nil, err
	}
	if len(meshList.Items) == 0 {
		return nil, fmt.Errorf("no WireKubeMesh resource found")
	}
	return &meshList.Items[0], nil
}

// recoverICEStateFromWG inspects WireGuard kernel state after a restart and
// pre-populates ICE state for peers that already have a healthy direct connection.
// Without this, all peers would start in iceStateRelay and wait relayRetry (120s)
// before the first direct upgrade attempt, causing unnecessary relay detours.
func (a *Agent) recoverICEStateFromWG() {
	stats, err := a.wgMgr.GetStats()
	if err != nil || len(stats) == 0 {
		return
	}

	recovered := 0
	for _, s := range stats {
		if s.LastHandshake.IsZero() || time.Since(s.LastHandshake) > a.effectiveHandshakeWindow() {
			continue
		}
		if s.ActualEndpoint == "" || isLocalhostEndpoint(s.ActualEndpoint) {
			continue
		}

		peerName := a.findPeerNameByKey(s.PublicKeyB64)
		if peerName == "" {
			continue
		}

		// In userspace mode, bind-local direct RX history is lost across an
		// agent restart even when the preserved WG interface is still talking
		// directly to the peer. Treat a fresh non-localhost endpoint on a
		// preserved interface as restart-time direct evidence, and only fall
		// back to relay when we neither have recent bind proof nor preserved
		// direct WG state.
		if lastDirect := a.wgMgr.LastDirectReceive(s.PublicKeyB64); lastDirect >= 0 {
			hasRecentDirectRX := lastDirect > 0 && time.Since(time.Unix(0, lastDirect)) <= a.recentDirectReceiveWindow()
			if !hasRecentDirectRX && !a.wasInterfacePreserved {
				state := a.getICEState(peerName)
				state.State = iceStateRelay
				state.LastCheck = time.Time{}      // immediate reprobe
				state.NextProbeAfter = time.Time{} // no cooldown on restart recovery
				a.setICEState(peerName, state)
				continue
			}
		}

		state := a.getICEState(peerName)
		state.State = iceStateConnected
		state.FailCount = 0
		// This is restart recovery, not a fresh promotion. Keep the original
		// handshake window semantics so active peers still fail over promptly
		// if direct traffic does not resume after restart.
		state.UpgradedAt = time.Time{}
		a.directEndpoints[peerName] = s.ActualEndpoint
		delete(a.relayedPeers, peerName)
		a.setICEState(peerName, state)
		recovered++
	}

	if recovered > 0 {
		a.log.Info("recovered peers with existing direct connections", "count", recovered)
	}
}

// findPeerNameByKey resolves a WireGuard public key to the WireKubePeer name.
func (a *Agent) findPeerNameByKey(pubKeyB64 string) string {
	peerList := &wirekubev1alpha1.WireKubePeerList{}
	if err := a.client.List(context.Background(), peerList); err != nil {
		return ""
	}
	for _, p := range peerList.Items {
		if p.Spec.PublicKey == pubKeyB64 {
			return p.Name
		}
	}
	return ""
}

// defaultPeerKeepaliveSeconds is what each agent writes into its own peer CR.
//
// The value must satisfy 2×keepalive < PathMonitor's warm-stall threshold
// (30s). WireGuard's persistent-keepalive timer re-arms on packets in EITHER
// direction, so two idle peers with the same interval fall into an alternating
// ping-pong: each side receives only every 2×interval. The previous default
// of 25s produced 50-68s receive gaps on the direct socket, tripping the 30s
// stall threshold and cycling every idle pair through Warm a few times per
// hour. 10s keeps the worst-case receive gap at ~20s; the cost is one 32-byte
// datagram per peer per 10s.
const defaultPeerKeepaliveSeconds = 10

// legacyPeerKeepaliveSeconds is the old hardcoded default that predates the
// warm-stall analysis; existing CRs carrying it are migrated on the next
// own-peer patch.
const legacyPeerKeepaliveSeconds = 25

// migrateDefaultKeepalive moves the old hardcoded default (and the unset zero
// value) to the current default, while leaving any other value alone: a
// different number was set by an operator on purpose and is not ours to
// change.
func migrateDefaultKeepalive(current int32) int32 {
	if current == 0 || current == legacyPeerKeepaliveSeconds {
		return defaultPeerKeepaliveSeconds
	}
	return current
}

// keepaliveForPeer honours the peer CR's PersistentKeepalive, but shortens
// to 10s when THIS node sits behind a symmetric or port-restricted-cone
// NAT. Shared-NAT TTLs measured on carrier-grade deployments sit below the
// default 25s: a ping started while the pinhole is closed loses ~10 packets
// before the next keepalive re-opens it. Tailscale can keep a fixed interval
// because it targets typical home/office NATs with longer TTL — this
// override is WireKube's concession to shared-CGNAT-grade deployments.
func (a *Agent) keepaliveForPeer(p *wirekubev1alpha1.WireKubePeer) int {
	ka := int(p.Spec.PersistentKeepalive)
	switch a.detectedNATType {
	case string(nat.NATSymmetric), string(nat.NATPortRestrictedCone):
		if ka == 0 || ka > 10 {
			ka = 10
		}
	}
	return ka
}

// nodeInternalIP returns the first InternalIP from the node's status addresses.
func nodeInternalIP(node *corev1.Node) string {
	for _, addr := range node.Status.Addresses {
		if addr.Type == corev1.NodeInternalIP {
			return addr.Address
		}
	}
	return ""
}

// nodeAnnotationInternalIP is an optional per-node override for the address
// that autoAllowedIPs publishes. Cloud providers that attach a public IP
// directly to the NIC (Oracle Cloud) make Node.InternalIP itself a
// public address, which defeats the point of "also route by private IP".
// Operators can set this annotation on the Node to force a specific private
// address into AllowedIPs without touching kubelet flags.
const nodeAnnotationInternalIP = "wirekube.io/internal-ip"

// preferredPeerInternalIP picks the address that autoAllowedIPs should
// append to a peer's AllowedIPs. It NEVER returns a public address even as
// a fallback — publishing a public IP in AllowedIPs silently rewrites
// routes for that IP onto the WireGuard interface, which in practice
// hijacks SSH / kubelet / apiserver traffic the first time the tunnel
// flaps. Priority:
//
//  1. Node annotation wirekube.io/internal-ip (operator override).
//  2. A Node.status.addresses entry of type InternalIP whose address is
//     in a private RFC1918 / CGNAT / loopback range.
//  3. Any Node.status.addresses entry (any type) whose address is private.
//  4. Empty string — autoAllowedIPs does not apply to this node. The
//     operator can still publish an address by setting the annotation.
func preferredPeerInternalIP(node *corev1.Node) string {
	if node == nil {
		return ""
	}
	if v, ok := node.Annotations[nodeAnnotationInternalIP]; ok {
		ip := net.ParseIP(strings.TrimSpace(v))
		if ip != nil && isPrivateOrLocal(ip) {
			return ip.String()
		}
	}
	var firstPrivateAny string
	for _, addr := range node.Status.Addresses {
		ip := net.ParseIP(addr.Address)
		if ip == nil || !isPrivateOrLocal(ip) {
			continue
		}
		if addr.Type == corev1.NodeInternalIP {
			return addr.Address
		}
		if firstPrivateAny == "" {
			firstPrivateAny = addr.Address
		}
	}
	if firstPrivateAny != "" {
		return firstPrivateAny
	}
	// Cloud providers that attach a public IP directly to the NIC often
	// advertise that public IP as Node.InternalIP, leaving no private
	// address visible through the Kubernetes API at all. But the host
	// interface still has a private secondary (e.g. Oracle Cloud's
	// 10.0.0.0/24 on enp0s6 alongside the public /32). Scan local
	// interfaces as a last resort — still strictly filtering to private
	// ranges so we never end up advertising a public IP.
	return firstLocalPrivateIPv4()
}

// firstLocalPrivateIPv4 returns the first private IPv4 address found on a
// non-loopback, non-virtual interface. Returns empty when no private
// address exists — in that case autoAllowedIPs simply does not apply to
// this node, which is deliberate: we must never auto-publish a public IP.
func firstLocalPrivateIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		if isVirtualInterface(iface.Name) {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil {
				continue
			}
			if isPrivateOrLocal(ip) {
				return ip.String()
			}
		}
	}
	return ""
}

// isPrivateOrLocal reports whether ip is in a range that is safe to
// advertise via AllowedIPs without risking route-hijack of publicly
// addressable services. Excludes IsUnspecified / multicast implicitly.
func isPrivateOrLocal(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// annotateOwnPod sets the wirekube.io/node-internal-ip annotation on the agent's
// own pod so that ServiceMonitor relabeling can replace the scrape address with
// the WireGuard-reachable internal IP instead of the public host IP.
func (a *Agent) annotateOwnPod(ctx context.Context, internalIP string) {
	pod := &corev1.Pod{}
	if err := a.client.Get(ctx, client.ObjectKey{Name: a.podName, Namespace: a.podNamespace}, pod); err != nil {
		a.log.Error(err, "getting own pod for metrics annotation")
		return
	}
	if pod.Annotations != nil && pod.Annotations["wirekube.io/node-internal-ip"] == internalIP {
		return
	}
	patch := client.MergeFrom(pod.DeepCopy())
	if pod.Annotations == nil {
		pod.Annotations = map[string]string{}
	}
	pod.Annotations["wirekube.io/node-internal-ip"] = internalIP
	if err := a.client.Patch(ctx, pod, patch); err != nil {
		a.log.Error(err, "annotating own pod with node internal IP")
	}
}

// externalIngressEngine is implemented by engines that can serve external
// peers under the shared external ingress identity.
type externalIngressEngine interface {
	SyncExternalIngress(key *[32]byte, peers []wireguard.ExternalPeerConfig) error
}

// sharedExternalIngressKey reads the shared external ingress identity the
// controller keeps in this agent's namespace. It returns nil, nil while the
// controller has not created it yet.
func (a *Agent) sharedExternalIngressKey(ctx context.Context) (*wireguard.KeyPair, error) {
	ns := a.podNamespace
	if ns == "" {
		ns = "wirekube-system"
	}
	secret := &corev1.Secret{}
	err := a.client.Get(ctx, client.ObjectKey{Namespace: ns, Name: wirekubev1alpha1.ExternalIngressSecretName}, secret)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return wireguard.ParseKeyPair(string(secret.Data[wirekubev1alpha1.ExternalIngressSecretKey]))
}

// roamedDirectEndpoint returns actual when it is the same host as recorded on
// a different port — the signature of a NAT rebinding a peer's source port —
// and "" otherwise. A different host is not adopted here: that is a peer that
// moved, which the probe and reflection paths handle with more evidence than
// a single device read.
func roamedDirectEndpoint(recorded, actual string) string {
	if actual == "" || actual == recorded || isLocalhostEndpoint(actual) {
		return ""
	}
	recAddr, err := netip.ParseAddrPort(recorded)
	if err != nil {
		return ""
	}
	actAddr, err := netip.ParseAddrPort(actual)
	if err != nil || actAddr.Port() == 0 {
		return ""
	}
	if recAddr.Addr().Unmap() != actAddr.Addr().Unmap() {
		return ""
	}
	return actual
}

// forceEndpointForProbe reports whether this sync tick may force the
// advertised endpoint onto the device. Only an active probe may: outside one
// the device keeps whatever endpoint it roamed to (a NAT does not preserve
// ports for "cone" peers either), and forcing the advertised value on every
// tick blacked out the path until the peer sent something that roamed it
// back. A symmetric peer is probed once per probe session, not on every tick;
// a cone peer is re-forced for the length of the probe.
func forceEndpointForProbe(probing, symmetric, alreadyForced bool) bool {
	return probing && (!symmetric || !alreadyForced)
}
