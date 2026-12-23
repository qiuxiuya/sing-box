package tun

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
)

const disableIPv6AutoDetectEnv = "SING_BOX_TUN_DISABLE_IPV6_DETECT"

type ipv6InterfaceSnapshot struct {
	Interface net.Interface
	Addresses []netip.Addr
}

type ipv6TunConfig struct {
	inet6Address             []netip.Prefix
	inet6RouteAddress        []netip.Prefix
	inet6RouteExcludeAddress []netip.Prefix
	inet6LoopbackAddress     []netip.Addr
	dnsAddress               []netip.Addr
}

func (c ipv6TunConfig) hasIPv6Config() bool {
	if len(c.inet6Address) > 0 || len(c.inet6RouteAddress) > 0 ||
		len(c.inet6RouteExcludeAddress) > 0 || len(c.inet6LoopbackAddress) > 0 {
		return true
	}
	return slices.ContainsFunc(c.dnsAddress, netip.Addr.Is6)
}

func captureIPv6Config(options tun.Options) ipv6TunConfig {
	return ipv6TunConfig{
		inet6Address:             slices.Clone(options.Inet6Address),
		inet6RouteAddress:        slices.Clone(options.Inet6RouteAddress),
		inet6RouteExcludeAddress: slices.Clone(options.Inet6RouteExcludeAddress),
		inet6LoopbackAddress:     slices.Clone(options.Inet6LoopbackAddress),
		dnsAddress:               slices.Clone(options.DNSAddress),
	}
}

func applyIPv6Config(options tun.Options, config ipv6TunConfig, enabled bool) tun.Options {
	if !config.hasIPv6Config() {
		return options
	}
	if enabled {
		options.Inet6Address = config.inet6Address
		options.Inet6RouteAddress = config.inet6RouteAddress
		options.Inet6RouteExcludeAddress = config.inet6RouteExcludeAddress
		options.Inet6LoopbackAddress = config.inet6LoopbackAddress
		options.DNSAddress = config.dnsAddress
		return options
	}
	options.Inet6Address = nil
	options.Inet6RouteAddress = nil
	options.Inet6RouteExcludeAddress = nil
	options.Inet6LoopbackAddress = nil
	options.DNSAddress = common.Filter(config.dnsAddress, netip.Addr.Is4)
	return options
}

func ipv6DetectionSkippedByEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(disableIPv6AutoDetectEnv))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// VerifyIPv6 reports whether interfaceName has a usable global IPv6 unicast
// address. When interfaceName is empty all up, non-loopback interfaces are
// checked. Interfaces listed in excludedInterfaces (for example the TUN device
// itself) are ignored. Loopback, link-local, multicast and unspecified
// addresses are excluded, matching the behaviour used by other proxy clients.
func VerifyIPv6(interfaceName string, excludedInterfaces ...string) bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	snapshot := make([]ipv6InterfaceSnapshot, 0, len(interfaces))
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		parsedAddresses := make([]netip.Addr, 0, len(addresses))
		for _, address := range addresses {
			if parsed, ok := netAddrToAddr(address); ok {
				parsedAddresses = append(parsedAddresses, parsed)
			}
		}
		snapshot = append(snapshot, ipv6InterfaceSnapshot{
			Interface: networkInterface,
			Addresses: parsedAddresses,
		})
	}
	return hasUsableIPv6OnInterface(snapshot, interfaceName, excludedInterfaces...)
}

func snapshotFromInterface(networkInterface control.Interface) ipv6InterfaceSnapshot {
	addresses := make([]netip.Addr, 0, len(networkInterface.Addresses))
	for _, prefix := range networkInterface.Addresses {
		addresses = append(addresses, prefix.Addr())
	}
	return ipv6InterfaceSnapshot{
		Interface: net.Interface{
			Index: networkInterface.Index,
			MTU:   networkInterface.MTU,
			Name:  networkInterface.Name,
			Flags: networkInterface.Flags,
		},
		Addresses: addresses,
	}
}

// verifyIPv6FromNetworkInterfaces checks IPv6 using interface information provided by
// the platform network manager. On Android, Go's netlink based net.Interfaces is blocked
// for app processes, so platform interfaces are the only reliable source of addresses.
// The second result reports whether usable platform interface information was found.
func verifyIPv6FromNetworkInterfaces(interfaces []adapter.NetworkInterface, interfaceName string, excludedInterfaces ...string) (detected bool, available bool) {
	var snapshots []ipv6InterfaceSnapshot
	for _, networkInterface := range interfaces {
		if interfaceName != "" && networkInterface.Name != interfaceName {
			continue
		}
		if len(networkInterface.Addresses) == 0 {
			continue
		}
		snapshots = append(snapshots, snapshotFromInterface(networkInterface.Interface))
	}
	if len(snapshots) == 0 {
		return false, false
	}
	return hasUsableIPv6OnInterface(snapshots, interfaceName, excludedInterfaces...), true
}

func netAddrToAddr(address net.Addr) (netip.Addr, bool) {
	switch value := address.(type) {
	case *net.IPNet:
		parsed, ok := netip.AddrFromSlice(value.IP)
		if !ok {
			return netip.Addr{}, false
		}
		return parsed.Unmap(), true
	case *net.IPAddr:
		parsed, ok := netip.AddrFromSlice(value.IP)
		if !ok {
			return netip.Addr{}, false
		}
		return parsed.Unmap(), true
	default:
		parsed, err := netip.ParseAddr(address.String())
		if err != nil {
			return netip.Addr{}, false
		}
		return parsed.Unmap(), true
	}
}

func hasUsableIPv6(snapshot []ipv6InterfaceSnapshot, excludedInterfaces ...string) bool {
	return hasUsableIPv6OnInterface(snapshot, "", excludedInterfaces...)
}

func hasUsableIPv6OnInterface(snapshot []ipv6InterfaceSnapshot, interfaceName string, excludedInterfaces ...string) bool {
	for _, entry := range snapshot {
		if interfaceName != "" && entry.Interface.Name != interfaceName {
			continue
		}
		if entry.Interface.Flags&net.FlagUp == 0 {
			continue
		}
		if entry.Interface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if slices.Contains(excludedInterfaces, entry.Interface.Name) {
			continue
		}
		for _, address := range entry.Addresses {
			address = address.Unmap()
			if !address.Is6() {
				continue
			}
			if address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() ||
				address.IsMulticast() || address.IsUnspecified() {
				continue
			}
			if !address.IsGlobalUnicast() {
				continue
			}
			return true
		}
	}
	return false
}

type ipv6ReconcileDecision struct {
	Configured bool
	Current    bool
	Detected   bool
	Desired    bool
	Changed    bool
}

func decideIPv6Reconcile(configured, current, detected bool) ipv6ReconcileDecision {
	desired := configured && detected
	return ipv6ReconcileDecision{
		Configured: configured,
		Current:    current,
		Detected:   detected,
		Desired:    desired,
		Changed:    desired != current,
	}
}

func (t *Inbound) detectIPv6OnCurrentEgress() (detected bool, interfaceName string) {
	if t.networkManager == nil || t.networkManager.InterfaceMonitor() == nil {
		t.logger.Debug("ipv6 auto detect: default interface monitor unavailable, fallback to scanning all interfaces")
		if t.networkManager != nil {
			if detected, ok := verifyIPv6FromNetworkInterfaces(t.networkManager.NetworkInterfaces(), "", t.tunOptions.Name); ok {
				return detected, ""
			}
		}
		return VerifyIPv6("", t.tunOptions.Name), ""
	}
	defaultInterface := t.networkManager.DefaultNetworkInterface()
	if defaultInterface == nil || defaultInterface.Name == "" {
		t.logger.Debug("ipv6 auto detect: no default egress interface")
		return false, ""
	}
	interfaceName = defaultInterface.Name
	t.logger.Debug("ipv6 auto detect: selected egress interface ", interfaceName)
	if detected, ok := verifyIPv6FromNetworkInterfaces(t.networkManager.NetworkInterfaces(), interfaceName, t.tunOptions.Name); ok {
		return detected, interfaceName
	}
	return VerifyIPv6(interfaceName, t.tunOptions.Name), interfaceName
}

func formatEgressInterface(interfaceName string) string {
	if interfaceName == "" {
		return "none"
	}
	return interfaceName
}

func (t *Inbound) prepareIPv6(options *tun.Options) {
	t.ipv6Config = captureIPv6Config(*options)
	if !t.ipv6Config.hasIPv6Config() {
		t.ipv6Enabled = false
		t.logger.Debug("ipv6 auto detect: no IPv6 options configured, skip detection")
		return
	}
	if !ipv6AutoDetectSupported {
		t.ipv6Enabled = true
		t.logger.Debug("ipv6 auto detect: unsupported on current platform, keep static IPv6 config")
		return
	}
	if t.ipv6DetectDisabled {
		t.ipv6Enabled = true
		t.logger.Info("ipv6 auto detect: disabled by config or environment, keep static IPv6 config")
		return
	}
	detected, egressInterface := t.detectIPv6OnCurrentEgress()
	t.ipv6Enabled = detected
	*options = applyIPv6Config(*options, t.ipv6Config, detected)
	t.logger.Info("ipv6 auto detect: egress interface=", formatEgressInterface(egressInterface),
		", detected=", detected, ", tun ipv6=", detected)
}

func (t *Inbound) canRebuildTun() bool {
	if t.usePlatformInterface || t.platformInterface != nil && t.platformInterface.UnderNetworkExtension() {
		return false
	}
	if t.tunOptions.NetNs != "" || t.tunOptions.FileDescriptor != 0 {
		return false
	}
	if t.enableAutoRedirect && !C.IsLinux {
		return false
	}
	return true
}

func (t *Inbound) reconcileIPv6(reason string) {
	t.ipv6ReconcileAccess.Lock()
	defer t.ipv6ReconcileAccess.Unlock()
	if t.networkManager != nil {
		if err := t.networkManager.UpdateInterfaces(); err != nil {
			t.logger.Warn("ipv6 auto detect: refresh interface cache: ", err)
		}
	}
	detected, egressInterface := t.detectIPv6OnCurrentEgress()
	decision := decideIPv6Reconcile(t.ipv6Config.hasIPv6Config(), t.ipv6Enabled, detected)
	if !decision.Changed {
		t.logger.Debug("ipv6 auto detect: ", reason, ": egress interface=", formatEgressInterface(egressInterface),
			", detected=", decision.Detected, ", tun ipv6=", decision.Current, ", no change")
		t.refreshAfterNetworkUpdate()
		return
	}
	if !t.canRebuildTun() {
		t.logger.Warn("ipv6 auto detect: ", reason, ": egress interface=", formatEgressInterface(egressInterface),
			", detected=", decision.Detected, ", tun ipv6=", decision.Current,
			", tun runtime cannot be rebuilt on this platform")
		t.refreshAfterNetworkUpdate()
		return
	}
	t.logger.Info("ipv6 auto detect: ", reason, ": egress interface=", formatEgressInterface(egressInterface),
		", detected=", decision.Detected, ", tun ipv6 ", decision.Current, " -> ", decision.Desired,
		", reconfiguring TUN")
	if err := t.reconfigureTun(decision.Desired); err != nil {
		t.logger.Error("ipv6 auto detect: reconfigure TUN failed: ", err)
		t.refreshAfterNetworkUpdate()
		return
	}
	t.logger.Info("ipv6 auto detect: TUN ipv6 ", decision.Desired, " applied")
	t.refreshAfterNetworkUpdate()
}

func (t *Inbound) refreshAfterNetworkUpdate() {
	if t.networkManager != nil {
		if err := t.networkManager.UpdateInterfaces(); err != nil {
			t.logger.Warn("ipv6 auto detect: refresh interface cache: ", err)
		}
		t.networkManager.FlushSystemDNSCache()
	}
	if t.router != nil {
		t.router.ResetNetwork()
	}
}

func (t *Inbound) reconfigureTun(enableIPv6 bool) error {
	t.runtimeAccess.Lock()
	oldOptions := t.tunOptions
	oldEnabled := t.ipv6Enabled
	oldRuntime := t.takeRuntimeLocked()
	t.runtimeAccess.Unlock()

	if oldRuntime != nil {
		if err := oldRuntime.close(); err != nil {
			t.logger.Warn("ipv6 auto detect: close old tun runtime: ", err)
		}
	}

	prepareAutoRedirectSets := func() {
		if t.enableAutoRedirect {
			t.routeAddressSet = common.FlatMap(t.routeRuleSet, adapter.RuleSet.ExtractIPSet)
			t.routeExcludeAddressSet = common.FlatMap(t.routeExcludeRuleSet, adapter.RuleSet.ExtractIPSet)
		}
	}
	clearAutoRedirectSets := func() {
		if t.enableAutoRedirect {
			t.routeAddressSet = nil
			t.routeExcludeAddressSet = nil
		}
	}

	prepareAutoRedirectSets()
	newOptions := applyIPv6Config(t.tunOptions, t.ipv6Config, enableIPv6)
	newRuntime, err := t.openRuntime(newOptions)
	if err == nil {
		err = newRuntime.start()
	}
	if err == nil {
		t.runtimeAccess.Lock()
		t.setRuntimeLocked(newRuntime)
		t.runtimeAccess.Unlock()
		t.tunOptions = newOptions
		t.ipv6Enabled = enableIPv6
		clearAutoRedirectSets()
		return nil
	}

	if newRuntime != nil {
		_ = newRuntime.close()
	}
	t.logger.Error("ipv6 auto detect: create new tun runtime: ", err)

	// Roll back to the previous configuration, keeping the runtime initialized.
	t.tunOptions = oldOptions
	prepareAutoRedirectSets()
	rollbackRuntime, rollbackErr := t.openRuntime(oldOptions)
	if rollbackErr == nil {
		rollbackErr = rollbackRuntime.start()
	}
	if rollbackErr != nil {
		if rollbackRuntime != nil {
			_ = rollbackRuntime.close()
		}
		t.runtimeAccess.Lock()
		t.setRuntimeLocked(nil)
		t.runtimeAccess.Unlock()
		t.tunOptions = oldOptions
		t.ipv6Enabled = oldEnabled
		clearAutoRedirectSets()
		return E.Errors(err, E.Cause(rollbackErr, "rollback tun runtime"))
	}
	t.runtimeAccess.Lock()
	t.setRuntimeLocked(rollbackRuntime)
	t.runtimeAccess.Unlock()
	t.tunOptions = oldOptions
	t.ipv6Enabled = oldEnabled
	clearAutoRedirectSets()
	return err
}
