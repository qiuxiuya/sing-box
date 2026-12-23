package tun

import (
	"net"
	"net/netip"
	"testing"

	tun "github.com/sagernet/sing-tun"
)

func testInterface(name string, flags net.Flags) net.Interface {
	return net.Interface{
		Index: 1,
		MTU:   1500,
		Name:  name,
		Flags: flags,
	}
}

func TestHasUsableIPv6(t *testing.T) {
	upNonLoopback := net.FlagUp | net.FlagMulticast
	loopback := net.FlagUp | net.FlagLoopback

	tests := []struct {
		name     string
		snapshot []ipv6InterfaceSnapshot
		exclude  []string
		want     bool
	}{
		{
			name: "ipv4 only",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			}},
			want: false,
		},
		{
			name: "global ipv6",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
			}},
			want: true,
		},
		{
			name: "ula ipv6",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("fd00::1")},
			}},
			want: true,
		},
		{
			name: "loopback interface ignored",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("lo", loopback),
				Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
			}},
			want: false,
		},
		{
			name: "loopback address ignored",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("::1")},
			}},
			want: false,
		},
		{
			name: "link local ignored",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("fe80::1")},
			}},
			want: false,
		},
		{
			name: "link local multicast ignored",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("ff02::1")},
			}},
			want: false,
		},
		{
			name: "multicast ignored",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("ff00::1")},
			}},
			want: false,
		},
		{
			name: "unspecified ignored",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("::")},
			}},
			want: false,
		},
		{
			name: "ipv4 mapped ignored",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1")},
			}},
			want: false,
		},
		{
			name: "down interface ignored",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("eth0", net.FlagMulticast),
				Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
			}},
			want: false,
		},
		{
			name: "tun interface excluded",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("tun0", upNonLoopback),
				Addresses: []netip.Addr{netip.MustParseAddr("fdfe:dcba:9876::1")},
			}},
			exclude: []string{"tun0"},
			want:    false,
		},
		{
			name: "other interface still detected when tun excluded",
			snapshot: []ipv6InterfaceSnapshot{
				{
					Interface: testInterface("tun0", upNonLoopback),
					Addresses: []netip.Addr{netip.MustParseAddr("fdfe:dcba:9876::1")},
				},
				{
					Interface: testInterface("wlan0", upNonLoopback),
					Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::2")},
				},
			},
			exclude: []string{"tun0"},
			want:    true,
		},
		{
			name: "switch from global to link local only",
			snapshot: []ipv6InterfaceSnapshot{{
				Interface: testInterface("wlan0", upNonLoopback),
				Addresses: []netip.Addr{
					netip.MustParseAddr("fe80::1"),
					netip.MustParseAddr("192.0.2.10"),
				},
			}},
			want: false,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			got := hasUsableIPv6(testCase.snapshot, testCase.exclude...)
			if got != testCase.want {
				t.Fatalf("hasUsableIPv6() = %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestHasUsableIPv6OnInterface(t *testing.T) {
	upNonLoopback := net.FlagUp | net.FlagMulticast
	snapshot := []ipv6InterfaceSnapshot{
		{
			Interface: testInterface("wlan0", upNonLoopback),
			Addresses: []netip.Addr{
				netip.MustParseAddr("fe80::1"),
				netip.MustParseAddr("192.0.2.10"),
			},
		},
		{
			Interface: testInterface("rmnet_data1", upNonLoopback),
			Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		},
	}
	if hasUsableIPv6OnInterface(snapshot, "wlan0") {
		t.Fatal("wlan0 only has link-local IPv6")
	}
	if !hasUsableIPv6OnInterface(snapshot, "rmnet_data1") {
		t.Fatal("rmnet_data1 has global IPv6")
	}
	if hasUsableIPv6OnInterface(snapshot, "nonexistent") {
		t.Fatal("unknown interface should not report IPv6")
	}
	if !hasUsableIPv6OnInterface(snapshot, "") {
		t.Fatal("empty interface name should scan all interfaces")
	}
	if hasUsableIPv6OnInterface(snapshot, "rmnet_data1", "rmnet_data1") {
		t.Fatal("excluded interface should not report IPv6")
	}
}

func TestNetAddrToAddr(t *testing.T) {
	ipNet := &net.IPNet{
		IP:   net.ParseIP("2001:db8::1"),
		Mask: net.CIDRMask(64, 128),
	}
	addr, ok := netAddrToAddr(ipNet)
	if !ok || addr.String() != "2001:db8::1" {
		t.Fatalf("netAddrToAddr(IPNet) = %v, %v", addr, ok)
	}

	ipNetMapped := &net.IPNet{
		IP:   net.ParseIP("192.0.2.1").To16(),
		Mask: net.CIDRMask(120, 128),
	}
	addr, ok = netAddrToAddr(ipNetMapped)
	if !ok || !addr.Is4() || addr.String() != "192.0.2.1" {
		t.Fatalf("netAddrToAddr(mapped IPNet) = %v, %v", addr, ok)
	}

	ipAddr := &net.IPAddr{IP: net.ParseIP("fd00::1")}
	addr, ok = netAddrToAddr(ipAddr)
	if !ok || addr.String() != "fd00::1" {
		t.Fatalf("netAddrToAddr(IPAddr) = %v, %v", addr, ok)
	}
}

func TestDecideIPv6Reconcile(t *testing.T) {
	tests := []struct {
		name       string
		configured bool
		current    bool
		detected   bool
		desired    bool
		changed    bool
	}{
		{
			name:       "enable ipv6 when network gains ipv6",
			configured: true,
			current:    false,
			detected:   true,
			desired:    true,
			changed:    true,
		},
		{
			name:       "disable ipv6 when network loses ipv6",
			configured: true,
			current:    true,
			detected:   false,
			desired:    false,
			changed:    true,
		},
		{
			name:       "keep ipv6 when still available",
			configured: true,
			current:    true,
			detected:   true,
			desired:    true,
			changed:    false,
		},
		{
			name:       "stay without ipv6",
			configured: true,
			current:    false,
			detected:   false,
			desired:    false,
			changed:    false,
		},
		{
			name:       "no configured ipv6 stays disabled",
			configured: false,
			current:    false,
			detected:   true,
			desired:    false,
			changed:    false,
		},
		{
			name:       "no configured ipv6 never enables",
			configured: false,
			current:    true,
			detected:   true,
			desired:    false,
			changed:    true,
		},
		{
			name:       "no configured ipv6 and no detection",
			configured: false,
			current:    false,
			detected:   false,
			desired:    false,
			changed:    false,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			decision := decideIPv6Reconcile(testCase.configured, testCase.current, testCase.detected)
			if decision.Desired != testCase.desired {
				t.Fatalf("Desired = %v, want %v", decision.Desired, testCase.desired)
			}
			if decision.Changed != testCase.changed {
				t.Fatalf("Changed = %v, want %v", decision.Changed, testCase.changed)
			}
		})
	}
}

func TestDecideIPv6ReconcileTransitions(t *testing.T) {
	configured := true
	current := false

	// No IPv6 at startup, TUN has IPv6 disabled.
	decision := decideIPv6Reconcile(configured, current, false)
	if decision.Changed {
		t.Fatal("expected no rebuild when both sides have no IPv6")
	}

	// Switch to a network with IPv6.
	decision = decideIPv6Reconcile(configured, current, true)
	if !decision.Changed || !decision.Desired {
		t.Fatal("expected enabling IPv6 after network gains IPv6")
	}
	current = decision.Desired

	// Switch back to a network without IPv6.
	decision = decideIPv6Reconcile(configured, current, false)
	if !decision.Changed || decision.Desired {
		t.Fatal("expected disabling IPv6 after network loses IPv6")
	}
	current = decision.Desired

	// Stable state should not rebuild again.
	decision = decideIPv6Reconcile(configured, current, false)
	if decision.Changed {
		t.Fatal("expected no rebuild when state is stable")
	}
}

func TestApplyIPv6Config(t *testing.T) {
	full := tun.Options{
		Inet6Address:             []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		Inet6RouteAddress:        []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
		Inet6RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
		Inet6LoopbackAddress:     []netip.Addr{netip.MustParseAddr("fdfe:dcba:9876::2")},
		DNSAddress: []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("2606:4700:4700::1111"),
		},
	}
	config := captureIPv6Config(full)
	if !config.hasIPv6Config() {
		t.Fatal("expected IPv6 config to be detected")
	}

	disabled := applyIPv6Config(full, config, false)
	if len(disabled.Inet6Address) != 0 || len(disabled.Inet6RouteAddress) != 0 ||
		len(disabled.Inet6RouteExcludeAddress) != 0 || len(disabled.Inet6LoopbackAddress) != 0 {
		t.Fatalf("expected all IPv6 TUN options to be cleared, got %+v", disabled)
	}
	if len(disabled.DNSAddress) != 1 || disabled.DNSAddress[0].String() != "1.1.1.1" {
		t.Fatalf("expected only IPv4 DNS to remain, got %v", disabled.DNSAddress)
	}

	enabled := applyIPv6Config(disabled, config, true)
	if len(enabled.Inet6Address) != 1 || enabled.Inet6Address[0].String() != "fdfe:dcba:9876::1/126" {
		t.Fatalf("expected IPv6 address restored, got %v", enabled.Inet6Address)
	}
	if len(enabled.DNSAddress) != 2 {
		t.Fatalf("expected IPv6 DNS restored, got %v", enabled.DNSAddress)
	}
}

func TestIPv6DetectionSkippedByEnv(t *testing.T) {
	t.Setenv(disableIPv6AutoDetectEnv, "")
	if ipv6DetectionSkippedByEnv() {
		t.Fatal("empty env should not skip detection")
	}
	for _, value := range []string{"1", "true", "TRUE", "yes", "on"} {
		t.Setenv(disableIPv6AutoDetectEnv, value)
		if !ipv6DetectionSkippedByEnv() {
			t.Fatalf("env %q should skip detection", value)
		}
	}
	t.Setenv(disableIPv6AutoDetectEnv, "0")
	if ipv6DetectionSkippedByEnv() {
		t.Fatal("env 0 should not skip detection")
	}
}
