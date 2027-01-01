# NAT Traversal

WireKube implements a multi-stage NAT traversal strategy inspired by
[Tailscale's approach](https://tailscale.com/blog/how-nat-traversal-works)
and its magicsock / disco protocol. The core idea: relay is **always warm**,
direct is an **opportunistic overlay** that duplicates packets on both legs
while the path is being proven, and a small cross-peer signalling channel
on the relay closes the gap when the failure is asymmetric.

## NAT Types

| NAT Type | Mapping Behavior | WireGuard P2P | WireKube Strategy |
|----------|-----------------|---------------|-------------------|
| **Open (no NAT)** | **STUN reflects a local interface IP** | **Direct** | **No traversal, no port-restriction probe** |
| Full Cone | Endpoint-Independent | Direct | STUN discovery |
| Restricted Cone | Endpoint-Independent | Direct (with keepalive) | STUN discovery |
| Port Restricted Cone | Endpoint-Independent | Usually works | STUN discovery |
| **Symmetric (EDM)** | **Endpoint-Dependent** | **Fails** | **Relay fallback** |

!!! tip "Open vs Cone"
    Public-IP-on-NIC cloud instances (Oracle Cloud shapes, providers that
    attach the address directly to the NIC, bare-metal servers with a
    routable address) are classified as
    `open` rather than `cone`. They skip port-restriction detection and
    relay warm-up entirely. The agent infers this by checking whether the
    STUN-reflected IP is present on any local interface.

### Why Symmetric NAT Breaks WireGuard

```mermaid
flowchart TB
    subgraph Node["Node (private: 10.0.0.5:51820)"]
        WG[WireGuard]
    end
    subgraph NAT["NAT (Symmetric)"]
        N[src port changes per destination]
    end
    subgraph STUN["STUN Servers"]
        A[STUN Server A<br/>sees: 1.2.3.4:50001]
        B[STUN Server B<br/>sees: 1.2.3.4:50002]
    end
    WG --> NAT
    NAT --> A
    NAT --> B
```

In Symmetric NAT, the NAT gateway assigns a **different external port for each
destination**. STUN discovers `1.2.3.4:50001` when talking to server A, but a
peer trying to send to `1.2.3.4:50001` gets a different mapping. The packet
never arrives.

### Cloud Provider NAT Behavior

All major cloud NAT gateways use Symmetric NAT:

| Provider | NAT Product | NAT Type |
|----------|------------|----------|
| AWS | NAT Gateway | Symmetric |
| GCP | Cloud NAT | Symmetric |
| Azure | Azure NAT Gateway | Symmetric |
| OCI | NAT Gateway | Symmetric |

Most home/ISP routers use Cone NAT (STUN-based P2P works).

!!! info "When relay is needed"
    Relay is required whenever direct probing cannot establish a usable path. Symmetric ↔ Symmetric is the common case, but restrictive firewalls, port-restricted mappings, and asymmetric filtering can also require relay. Each node publishes its `natType` so peers can choose an appropriate probe strategy.

## Traversal Strategy

```mermaid
graph TD
    A[Agent starts] --> B[Endpoint Discovery]
    B --> C{Manual annotation?}
    C -->|Yes| D[Use annotated endpoint]
    C -->|No| E[STUN binding to 2+ servers]
    E --> F{Same mapped port<br/>from all servers?}
    F -->|Yes: Cone NAT| G[Use STUN public IP:port]
    F -->|No: Symmetric NAT| H[Flag isSymmetricNAT=true<br/>Use STUN public IP with listen port]
    G --> I[Register WireKubePeer]
    D --> I
    H --> I
    I --> J[Configure WireGuard peers]
    J --> K{Symmetric NAT<br/>and peer also<br/>Symmetric?}
    K -->|Both Symmetric| L[Relay immediately]
    K -->|No / Cone peer| M{Handshake within<br/>timeout?}
    M -->|Yes| N[Direct P2P]
    M -->|No| L
    L --> O[Relay mode]
    O --> P[Periodic direct probe]
    P -->|Success| N
    P -->|Fail| O
```

### Stage 1: Endpoint Discovery

The agent runs through the discovery chain on startup:

1. **Manual annotation** (`wirekube.io/endpoint`) — Highest priority, no network calls
2. **STUN** — Binding request to 2+ configured STUN servers. If mapped ports differ between servers, the node is classified as Symmetric NAT.
3. **AWS IMDSv2** — EC2 metadata service for Elastic IP lookup
4. **UPnP / NAT-PMP** — Request port mapping from gateway router
5. **Node InternalIP** — Last resort fallback

For Symmetric NAT nodes, the agent uses the STUN-discovered public IP combined
with the configured WireGuard listen port as its registered endpoint. The port
won't match the actual NAT mapping, but it provides a valid public IP for peers
to attempt direct connections (which will fail, triggering relay).

### Stage 2: Direct P2P or Relay

After endpoint discovery:

- **Cone NAT / Public IP**: Agent configures WireGuard with the peer's discovered
  endpoint and waits for a handshake.
- **Symmetric NAT → Cone/Public peer**: Agent tries direct. The Symmetric side
  initiates a handshake to the Cone peer's stable endpoint. Cone NAT accepts
  the incoming packet, WireGuard responds to the actual source address, and a
  bidirectional tunnel is established.
- **Symmetric NAT → Symmetric NAT peer**: Relay is activated immediately (both
  sides change ports per destination — direct P2P is impossible without a birthday
  attack). The peer's `natType` field in its WireKubePeer status is used to make
  this decision.
- **Handshake timeout**: If any peer's handshake doesn't complete within
  `handshakeTimeoutSeconds` (default 30s), relay is activated for that peer.

### ICE-like Negotiation

WireKube implements an ICE-like (Interactive Connectivity Establishment)
negotiation protocol to optimize peer connectivity. Unlike full ICE/STUN/TURN,
it leverages WireGuard's built-in handshake as the connectivity check and
Kubernetes CRDs as the signaling channel.

#### Candidate Types

Each agent gathers connectivity candidates and publishes them in its
WireKubePeer status:

| Type | Description | Priority |
|------|-------------|----------|
| `host` | Node's internal/LAN IP + WG listen port | 100 |
| `srflx` | STUN-discovered public endpoint | 200 (cone) / 50 (symmetric) |
| `relay` | Relay server available | 10 |
| `prflx` | WireGuard-observed endpoint (learned during handshake) | — |

#### NAT Type Matrix

The agent evaluates the NAT type of both sides to select the optimal strategy:

| Local NAT | Peer NAT | Strategy |
|-----------|----------|----------|
| Open | Any | Direct immediately — no probe, no warm-up |
| Cone | Cone | Direct probe via STUN endpoints (high success rate) |
| Cone | Symmetric | Probe with cone's stable endpoint; symmetric peer's keepalive opens pinhole |
| Symmetric | Cone | Probe peer's stable endpoint; our NAT creates mapping for response |
| Symmetric | Cone that filters by port | Hole punching (automatic), relay until it succeeds |
| Symmetric | Symmetric | Birthday attack (if enabled) or relay fallback |

#### Same-NAT Detection

When two peers share the same public IP (behind the same NAT gateway), STUN
endpoints are unreliable: the NAT can only forward a given external port to one
internal host. WireKube detects this by comparing STUN-discovered IPs and
switches to the peer's `host` candidate (internal LAN IP) for direct
communication. If the host candidate probe fails (e.g., peers are in different
VPCs sharing a NAT gateway), it falls back to relay.

#### Hole Punching (Symmetric ↔ Cone)

Most home routers keep one external port per socket but only admit packets from
an address and port they have already sent to. An ordinary probe from a
symmetric-NAT peer fails against such a router: the peer's external port is
chosen per destination, so neither side knows it, and the router drops the
packet that would reveal it. Reporting the port through the relay does not help,
because the port the relay sees is a different one.

The agents recognise such a pair from the NAT types they detect and search for
the port together. Nothing has to be enabled:

1. The symmetric side opens 256 sockets, asks the cone side over the relay to
   open its filter, and pings the cone side's endpoint from all of them.
2. The cone side pings 1,024 random ports on the symmetric side's address from
   its WireGuard socket, and another 1,024 if nothing matched.
3. The first socket that hears back becomes the direct path for that peer. One
   round matches about 98% of the time.

The relay carries traffic throughout, and the path is promoted to direct only
once packets arrive on it. A search starts only for a peer that ordinary probes
have not reached, and one that leads nowhere is repeated after one minute, then
at doubling intervals up to 30 minutes. The symmetric side always uses local
ports 21000–21255 when they are free, so a NAT that still remembers the previous
mapping reconnects after an agent restart without a new search.

If a NAT gateway mistakes the search for a port scan, annotate that node's
WireKubePeer with `wirekube.io/birthday-attack: disabled` to keep the node out
of it. `natTraversal.birthdayAttack` does not affect this search.

This needs agents on both nodes that support it, but no relay upgrade. If the
cone side's router can forward UDP 51822 to the node, prefer that: an ordinary
probe then succeeds and no search is needed.

#### Birthday Attack (Symmetric ↔ Symmetric)

For two Symmetric NAT peers, no direct path exists through normal means. The
birthday attack opens many UDP sockets simultaneously (256 by default), sending
probes to predicted port ranges on the peer's public IP. With enough entropy,
the probability of finding a matching port pair is approximately 1 − e^(−n²/2k)
where n is the number of probes and k is the port range.

!!! warning "Birthday attack considerations"
    Some NAT gateways may interpret the burst of UDP probes as a port-scanning
    attack and temporarily block the source. Birthday attack is **disabled by
    default** and can be enabled via:

    - **Cluster-wide**: `WireKubeMesh.spec.natTraversal.birthdayAttack: enabled`
    - **Per-peer override**: annotation `wirekube.io/birthday-attack: enabled` on the WireKubePeer

    Priority: peer annotation > mesh global > default (disabled).

#### Endpoint Reflection

When a direct connection succeeds, the WireGuard kernel module learns the
peer's actual NAT-mapped endpoint (which may differ from the STUN-discovered
one). The agent detects this change and patches the WireKubePeer CRD so other
nodes also learn the correct endpoint. To prevent flapping with Symmetric NAT
ports, endpoint updates for same-IP-different-port cases are only applied when
ICE confirms the connection is stable.

### Bimodal Warm-Relay Datapath

The custom `WireKubeBind` (sitting between wireguard-go and the network)
runs every peer in one of three modes:

| Mode | Direct UDP | Relay TCP | When it applies |
|------|-----------|-----------|-----------------|
| `PathModeDirect` | ✓ | auto (evidence stale >3s) | Fresh evidence within the trust window |
| `PathModeWarm` | ✓ | while direct is unproven | Probing, demoting, or hinted by peer |
| `PathModeRelay` | — | ✓ | Explicit give-up on direct (symmetric↔PRC etc.) |

Key properties:

- **The relay leg follows the evidence, not the mode.** `Send()` computes
  `evidence = max(DirectHealth.LastSeen, lastPong)` and duplicates onto the
  relay whenever that is older than `directTrustWindow` (3s), missing
  entirely, or vetoed by a stale MTU probe. Direct and Warm therefore behave
  identically on the datapath; they differ in what the agent publishes and in
  the Warm→Relay countdown. WireGuard's replay window dedupes the duplicate on
  the receiver, so bimodal send is correctness-free.
- **Evidence comes from the peer's data or from a heartbeat pong.** The Bind
  pings the peer's current send address once a second while a session is
  active and treats a matching, authenticated pong as proof the path carries a
  round trip. Without it, an idle or one-way pair settles with one silent side
  (WireGuard re-arms persistent keepalive on receive as well as send), and its
  partner mirrors healthy traffic onto the relay indefinitely.
- **A pong proves the path, not the session.** The responder sits in the Bind,
  below wireguard-go, so PathMonitor discounts pong evidence for a peer whose
  last handshake is older than the reject window; only data evidence can hold
  such a pair in `direct`.
- **The failover blackout is bounded by the trust window**, not by the agent's
  sync interval.
- **Error-based fallback is intentionally absent**. UDP `WriteToUDP` only
  errors on local socket failures; using it as a reachability signal
  would actively mask the inbound-only blackhole case that hints fix.

### Disco-Style Bimodal Hints

Local staleness alone cannot recover from **asymmetric UDP drops** (e.g.
iptables INPUT DROP on one side only). The blocked side sees stale
receive and fires bimodal, but the unblocked side keeps sending
direct-only because its outbound traffic is still succeeding. Without a
signal, the receiving peer only learns about the outage when the FSM
finally demotes the path ~30s later.

WireKube borrows Tailscale's disco idea but reuses the existing relay
TCP connection as the signalling channel instead of inventing a new
protocol:

```
peer A                  relay                  peer B
  |                       |                      |
  | (DirectHealth stale)  |                      |
  | MsgBimodalHint(B) --->|                      |
  |                       | MsgBimodalHint(A) -->|
  |                       |                      | armed: 10s dual-send window
  |                       |                      |
  | <-- relay reply (A reachable via relay) ---- |
```

Rate-limited to one hint per peer per 250 ms; the receiving side arms a
10-second dual-send window on that peer. The FSM continues to run as
before. Hints are a datapath accelerator, not a replacement for the
mode transitions.

### Per-Peer FSM (`PathMonitor`)

Each peer carries a finite state machine whose only input is the
direct-receive watermark:

```mermaid
stateDiagram-v2
    [*] --> Warm : first sight (bimodal until proven)
    Relay --> Warm : backoff elapsed (30s) / force probe
    Warm --> Direct : fresh direct RX (within 30s)
    Warm --> Relay : no direct RX for 60s
    Direct --> Warm : RX watermark stalls 30s (aggressive)
```

First sight starts on Warm, not Relay: the FSM lives in process memory, so
after an agent restart every peer is a first sight, and a Relay start would
hairpin all traffic through the relay (or, on a relay-less mesh, blackhole
TX outright) until the first backoff elapsed. Warm degrades safely instead:
no relay means direct-only, no direct endpoint means relay-only.

`Warm → Direct` is conservative, `Direct → Warm` is aggressive. `Warm →
Relay` (60s) is the only slow transition, and bimodal send keeps the
datapath working the entire time. The datapath additionally protects Direct
with its own 3s trust window in the Bind, independent of this FSM.

### Stage 3: Relay Fallback

When relay is activated for a peer:

1. Agent connects to the relay server (or relay pool) via TCP
2. Registers its WireGuard public key with the relay
3. Sets the userspace Bind path for that peer to relay or warm mode
4. Bind sends encrypted WireGuard packets through the relay transport while preserving the direct endpoint for later probing
5. Incoming relay packets are delivered directly from the relay pool to the userspace Bind

The relay connection auto-reconnects with exponential backoff (1s–30s) if the TCP connection drops. Bind path state remains available while the relay client reconnects.

### Stage 4: Direct Path Recovery

Every `directRetryIntervalSeconds` (default 120s), the agent probes relayed peers to check if direct connectivity has become available:

1. Move the peer from relay to warm mode so direct and relay can run together
2. Observe direct receive evidence and WireGuard health
3. Promote to direct when the direct path becomes healthy
4. Demote to relay when the probe fails and wait for the next retry interval

!!! note "Skipping futile probes"
    The agent skips direct probes for peers whose `WireKubePeer.Status.NATType`
    is `symmetric` when the local node is also Symmetric NAT. This prevents
    wasting cycles probing paths that cannot succeed (both sides use endpoint-
    dependent mapping).

## Transport Modes and NAT Type Reporting

Each agent publishes two transport-related fields in its WireKubePeer status:

**`natType`** — The node's detected NAT mapping behavior. One of `open`,
`cone`, `port-restricted-cone`, `symmetric`, or empty if detection was
inconclusive. Other agents use this to decide whether direct P2P is
possible and what strategy to apply.

**`peerTransports`** — A per-peer map recording the transport mode to each
remote peer (e.g., `{"node-worker1": "direct", "node-worker7": "relay"}`).
This gives full visibility into which paths use relay.

**`transportMode`** — Aggregate derived from `peerTransports`:

| Mode | Meaning |
|------|---------|
| `direct` | All peers connected via direct P2P |
| `relay` | All peers via relay |
| `mixed` | Some peers direct, some relayed |

Both `natType` and `transportMode` appear as kubectl print columns (`NAT`, `Mode`)
for quick inspection: `kubectl get wirekubepeers`.

Each agent only updates its **own** node's status. This prevents
conflicting updates from multiple agents and eliminates status flapping.

## Relay Protocol

See [Relay System](relay.md) for the full relay protocol specification.

## Performance

| Scenario | Typical Latency | Notes |
|----------|----------------|-------|
| Direct P2P (same VPC) | 0.5 – 2 ms | WireGuard overhead only |
| Relay (same region) | 1.5 – 3 ms | Added TCP hop through relay |
| Relay (cross-region) | 40 – 60 ms | Dominated by geographic distance |

The relay adds minimal latency within the same region because it only
introduces one additional TCP hop (agent ↔ relay ↔ agent).
