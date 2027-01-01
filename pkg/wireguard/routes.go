//go:build linux

package wireguard

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"net/netip"
)

// Routing constants used by UserspaceEngine for the fwmark/table scheme.
// 0x574B = "WK" in ASCII.
const (
	WKFwMark     = 0x574B
	WKRouteTable = 0x574B
)

// EnsureRoutingRules sets up the fwmark and WireKube routing table ip rules.
//
//  1. fwmark 0x574B → main table: WG socket bypasses tunnel routes
//  2. all → WireKube table (priority 200): normal traffic uses WG tunnel routes
//
// The fwmark rule priority is placed AFTER the kernel's local routing table
// rule to ensure packets to 127.0.0.0/8 (relay proxy) are delivered via
// loopback rather than the main table's default route. Some CNIs (notably
// Cilium) move the local table from its default priority 0 to higher values
// like 100; we detect the current local table priority and place our rule
// 10 positions after it (minimum 110).
func EnsureRoutingRules() error {
	fwPrio := fwmarkRulePriority()

	// Migrate: remove stale fwmark rule at the old hard-coded priority 100.
	if fwPrio != 100 {
		old := netlink.NewRule()
		old.Mark = WKFwMark
		old.Table = 254
		old.Priority = 100
		_ = netlink.RuleDel(old)
	}

	fwRule := netlink.NewRule()
	fwRule.Mark = WKFwMark
	fwRule.Table = 254
	fwRule.Priority = fwPrio
	if !ruleExists(fwRule) {
		if err := netlink.RuleAdd(fwRule); err != nil {
			return fmt.Errorf("adding fwmark rule: %w", err)
		}
	}

	wgRule := netlink.NewRule()
	wgRule.Table = WKRouteTable
	wgRule.Priority = 200
	// SuppressPrefixlen 0 makes the rule skip default routes (prefix /0) in
	// the WK table. Since we only add /32 host routes, those still match.
	// Traffic that doesn't match any /32 falls through to the next rule
	// (main table), preserving connectivity to the API server and other
	// destinations not reachable through WireGuard tunnels.
	wgRule.SuppressPrefixlen = 0

	// Reassert the WK rule idempotently. EnsureRoutingRules runs on every sync
	// tick (not only at startup) so the rule self-heals if a co-resident
	// component — notably Cilium's ip-rule reconciliation — flushes it. When a
	// healthy exact catch-all rule is already present we leave it untouched, so
	// the steady-state tick performs no Del/Add and never opens a window where
	// traffic falls through to the main table. Only when the rule is missing or
	// stale/selector-limited (e.g. an old rule without SuppressPrefixlen, which
	// would trap non-WG traffic and break API access) do we delete and re-add it.
	if err := ensureWGTableRule(wgRule); err != nil {
		return err
	}

	return nil
}

func ensureWGTableRule(wgRule *netlink.Rule) error {
	rules, err := netlink.RuleList(syscall.AF_INET)
	if err != nil {
		return fmt.Errorf("listing wg table rules: %w", err)
	}

	healthy, toDelete := wgTableRulePlan(rules)
	if healthy {
		return nil
	}

	for _, r := range toDelete {
		rule := r
		if err := netlink.RuleDel(&rule); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("deleting stale wg table rule: %w", err)
		}
	}

	if err := netlink.RuleAdd(wgRule); err != nil {
		if isNetlinkFileExists(err) {
			rules, listErr := netlink.RuleList(syscall.AF_INET)
			if listErr == nil && wgRuleHealthyIn(rules) {
				return nil
			}
		}
		return fmt.Errorf("adding wg table rule: %w", err)
	}
	return nil
}

// RemoveRoutingRules removes the fwmark and WireKube routing table ip rules.
func RemoveRoutingRules() {
	// Remove fwmark rule at the dynamically chosen priority and the legacy 100.
	for _, prio := range []int{fwmarkRulePriority(), 100} {
		fwRule := netlink.NewRule()
		fwRule.Mark = WKFwMark
		fwRule.Table = 254
		fwRule.Priority = prio
		_ = netlink.RuleDel(fwRule)
	}

	wgRule := netlink.NewRule()
	wgRule.Table = WKRouteTable
	wgRule.Priority = 200
	_ = netlink.RuleDel(wgRule)
}

// SyncRoutesForLink ensures exactly the given CIDRs are routed through the
// given link in the WireKube routing table. Routes present in the kernel but
// not in desired are removed. Routes in desired but not in kernel are added.
// Routes whose preferred source IP changed are replaced.
func SyncRoutesForLink(linkIndex int, preferredSrc net.IP, desired []string) error {
	// Build desired set
	desiredSet := make(map[string]struct{}, len(desired))
	for _, cidr := range desired {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("parsing desired CIDR %s: %w", cidr, err)
		}
		desiredSet[ipnet.String()] = struct{}{}
	}

	// The WireKube table belongs to exactly one agent per node, so any entry
	// on a different link is a leftover from a previous interface name. Those
	// routes point into a persistent TUN nothing reads (the rename means no
	// engine will ever adopt it), so they blackhole traffic until removed.
	// Reconciled every sync, same as the ip rules.
	all, err := netlink.RouteListFiltered(syscall.AF_INET, &netlink.Route{Table: WKRouteTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("listing routes: %w", err)
	}
	current := all[:0:0]
	for _, r := range all {
		if r.LinkIndex != linkIndex {
			log.Printf("[wk-routes] removing route %v owned by another link (index %d); the interface name changed", r.Dst, r.LinkIndex)
			_ = netlink.RouteDel(&r)
			continue
		}
		current = append(current, r)
	}

	for _, r := range current {
		if r.Dst == nil {
			continue
		}
		if _, ok := desiredSet[r.Dst.String()]; !ok {
			_ = netlink.RouteDel(&r)
			continue
		}
		if preferredSrc != nil && !preferredSrc.Equal(r.Src) {
			_ = netlink.RouteDel(&r)
		}
	}

	// Add missing routes (including those just deleted for src mismatch)
	for _, cidr := range desired {
		if err := AddRouteForLink(linkIndex, preferredSrc, cidr); err != nil {
			log.Printf("warning: adding route %s: %v\n", cidr, err)
		}
	}
	return nil
}

// isRouteExists returns true when an error from netlink.RouteAdd indicates
// that the route already exists. netlink returns a sentinel string rather
// than a typed error, so a string compare is the interface we have.
func isRouteExists(err error) bool {
	return isNetlinkFileExists(err)
}

func isNetlinkFileExists(err error) bool {
	return err != nil && err.Error() == "file exists"
}

// AddRouteForLink adds a route for dst through the given link in the WireKube
// routing table.
func AddRouteForLink(linkIndex int, preferredSrc net.IP, dst string) error {
	_, ipnet, err := net.ParseCIDR(dst)
	if err != nil {
		return fmt.Errorf("parsing dst CIDR %s: %w", dst, err)
	}
	route := &netlink.Route{
		LinkIndex: linkIndex,
		Dst:       ipnet,
		Table:     WKRouteTable,
		Src:       preferredSrc,
	}
	if addErr := netlink.RouteAdd(route); addErr != nil {
		if isRouteExists(addErr) {
			return nil
		}
		return addErr
	}
	return nil
}

// DelRouteForLink removes a route for dst through the given link.
func DelRouteForLink(linkIndex int, dst string) error {
	_, ipnet, err := net.ParseCIDR(dst)
	if err != nil {
		return nil
	}
	route := &netlink.Route{
		LinkIndex: linkIndex,
		Dst:       ipnet,
		Table:     WKRouteTable,
	}
	return netlink.RouteDel(route)
}

// fwmarkRulePriority returns the ip rule priority for the fwmark rule.
// It must be AFTER the local routing table rule so that packets to loopback
// (127.0.0.0/8) are routed via lo before the fwmark rule can send them to
// the main table's default route. Returns max(localPriority+10, 110),
// capped below the WireKube table rule at 200.
func fwmarkRulePriority() int {
	localPrio := 0
	rules, _ := netlink.RuleList(syscall.AF_INET)
	for _, r := range rules {
		if r.Table == 255 && r.Priority > localPrio {
			localPrio = r.Priority
		}
	}
	prio := localPrio + 10
	if prio < 110 {
		prio = 110
	}
	if prio >= 200 {
		prio = 199
	}
	return prio
}

// wgRuleHealthyIn is the pure predicate behind ensureWGTableRule. The WK table
// rule must be an exact catch-all table lookup rule; any rule at the same
// table/priority that carries selectors or stale attributes is unhealthy and
// must be recreated.
func wgRuleHealthyIn(rules []netlink.Rule) bool {
	found := 0
	for _, r := range rules {
		if r.Table != WKRouteTable || r.Priority != 200 {
			continue
		}
		if !wgRuleExactCatchAll(r) {
			return false
		}
		found++
	}
	return found == 1
}

func wgRuleExactCatchAll(r netlink.Rule) bool {
	return r.Table == WKRouteTable &&
		r.Priority == 200 &&
		r.SuppressPrefixlen == 0 &&
		r.Mark == 0 &&
		r.Mask == nil &&
		r.Tos == 0 &&
		r.TunID == 0 &&
		r.Goto < 0 &&
		r.Src == nil &&
		r.Dst == nil &&
		r.Flow < 0 &&
		r.IifName == "" &&
		r.OifName == "" &&
		r.SuppressIfgroup < 0 &&
		!r.Invert &&
		r.Dport == nil &&
		r.Sport == nil &&
		r.IPProto == 0 &&
		r.UIDRange == nil
}

func wgTableRulePlan(rules []netlink.Rule) (bool, []netlink.Rule) {
	if wgRuleHealthyIn(rules) {
		return true, nil
	}
	return false, wgTablePriorityRules(rules)
}

func wgTablePriorityRules(rules []netlink.Rule) []netlink.Rule {
	out := make([]netlink.Rule, 0)
	for _, r := range rules {
		if r.Table == WKRouteTable && r.Priority == 200 {
			out = append(out, r)
		}
	}
	return out
}

// ruleExists checks if a matching ip rule already exists.
func ruleExists(target *netlink.Rule) bool {
	rules, _ := netlink.RuleList(syscall.AF_INET)
	for _, r := range rules {
		if r.Mark == target.Mark && r.Table == target.Table && r.Priority == target.Priority {
			return true
		}
	}
	return false
}

// setRpFilterForIface puts the WireGuard interface in loose reverse-path mode
// and relaxes every interface that is strict. Replies to relay traffic arriving
// on eth0 from cross-VPC peers resolve through the WireGuard table instead of
// eth0, so a strict eth0 drops that traffic.
//
// Interfaces at 0, including "all", are left alone: the effective value is
// max(conf/all, conf/<iface>), and even loose mode drops traffic from pod
// interfaces that have no IPv4 address.
func setRpFilterForIface(ifaceName string) {
	for _, root := range []string{"/host/proc/sys/net/ipv4/conf", "/proc/sys/net/ipv4/conf"} {
		if relaxRpFilter(root, ifaceName) == nil {
			return
		}
	}
	log.Printf("[wireguard] warning: could not set rp_filter on %s\n", ifaceName)
}

// relaxRpFilter applies setRpFilterForIface to one sysctl tree. The error
// covers ifaceName only; other interfaces can disappear while it runs.
func relaxRpFilter(root, ifaceName string) error {
	if err := os.WriteFile(filepath.Join(root, ifaceName, "rp_filter"), []byte("2"), 0644); err != nil {
		return err
	}
	log.Printf("[wireguard] rp_filter=2 set on %s\n", ifaceName)

	entries, err := os.ReadDir(root)
	if err != nil {
		log.Printf("[wireguard] warning: listing interfaces for rp_filter: %v\n", err)
		return nil
	}
	for _, e := range entries {
		path := filepath.Join(root, e.Name(), "rp_filter")
		// "default" only seeds future interfaces, which are not ours to decide.
		if v, err := os.ReadFile(path); e.Name() == "default" || err != nil || strings.TrimSpace(string(v)) != "1" {
			continue
		}
		if err := os.WriteFile(path, []byte("2"), 0644); err != nil {
			log.Printf("[wireguard] warning: relaxing strict rp_filter on %s: %v\n", e.Name(), err)
			continue
		}
		log.Printf("[wireguard] rp_filter relaxed from strict to loose on %s\n", e.Name())
	}
	return nil
}

// disableXfrmForIface disables xfrm (IPSec) policy matching on the given
// interface so IPSec policies don't intercept tunnel traffic.
func disableXfrmForIface(ifaceName string) {
	for _, sysctl := range []string{"disable_xfrm", "disable_policy"} {
		paths := []string{
			fmt.Sprintf("/host/proc/sys/net/ipv4/conf/%s/%s", ifaceName, sysctl),
			fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/%s", ifaceName, sysctl),
		}
		set := false
		for _, path := range paths {
			if err := os.WriteFile(path, []byte("1"), 0644); err == nil {
				set = true
				break
			}
		}
		if !set {
			log.Printf("[wireguard] warning: could not set %s on %s\n", sysctl, ifaceName)
		}
	}
	log.Printf("[wireguard] xfrm bypass enabled on %s\n", ifaceName)
}

// LocalLinkPrefixes returns the IPv4 prefixes this host reaches without the
// WireKube tunnel: main-table scope-link routes on interfaces other than
// excludeIface. Other tunnels (an unrelated wg0, a corporate VPN) count as
// reachable paths on purpose; the policy question is only whether WireKube
// must carry the traffic.
// This is the observer-side half of the local-subnet bypass; the WireKube
// interface's own connected routes must not count as "reachable without the
// tunnel", and neither must entries in the WireKube table.
// The error is returned rather than folded into an empty result so that a
// caller can tell "this host has no attached prefixes" from "the kernel did not
// answer". Conflated, a transient netlink failure reads as a re-cabling, and
// the local-subnet bypass reinstates every suppressed route for that cycle.
func LocalLinkPrefixes(excludeIface string) ([]netip.Prefix, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("listing links: %w", err)
	}
	nameByIndex := map[int]string{}
	for _, l := range links {
		nameByIndex[l.Attrs().Index] = l.Attrs().Name
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("listing main-table routes: %w", err)
	}
	return localPrefixesFromRoutes(routes, nameByIndex, excludeIface), nil
}

// localPrefixesFromRoutes is the pure filtering half of LocalLinkPrefixes,
// split out so the selection rules are unit-testable without netlink access.
func localPrefixesFromRoutes(routes []netlink.Route, nameByIndex map[int]string, excludeIface string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, r := range routes {
		if r.Scope != netlink.SCOPE_LINK || r.Dst == nil {
			continue
		}
		if nameByIndex[r.LinkIndex] == excludeIface {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		if bits != 32 {
			continue
		}
		addr, ok := netip.AddrFromSlice(r.Dst.IP.To4())
		if !ok {
			continue
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, ones))
	}
	return prefixes
}
