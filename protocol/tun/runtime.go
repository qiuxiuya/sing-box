package tun

import (
	"net/netip"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/service/oomkiller"
	tun "github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

type tunRuntime struct {
	iface        tun.Tun
	stack        tun.Stack
	autoRedirect tun.AutoRedirect
}

func (t *Inbound) openRuntime(options tun.Options) (*tunRuntime, error) {
	previousOptions := t.tunOptions
	t.tunOptions = options
	var autoRedirect tun.AutoRedirect
	var err error
	if t.enableAutoRedirect {
		if t.usePlatformAutoRedirect {
			autoRedirect, err = newPlatformAutoRedirect(t)
		} else {
			var routeAddressSetCallback func() ([]netip.Prefix, []netip.Prefix, error)
			if len(t.routeRuleSet) > 0 || len(t.routeExcludeRuleSet) > 0 {
				routeAddressSetCallback = func() ([]netip.Prefix, []netip.Prefix, error) {
					include, exclude := t.routeAddressSetPrefixes()
					return include, exclude, nil
				}
			}
			autoRedirect, err = tun.NewAutoRedirect(tun.AutoRedirectOptions{
				TunOptions:      &t.tunOptions,
				Context:         t.ctx,
				Handler:         (*autoRedirectHandler)(t),
				Logger:          t.logger,
				NetworkMonitor:  t.networkManager.NetworkMonitor(),
				InterfaceFinder: t.networkManager.InterfaceFinder(),
				TableName:       "sing-box",
				DisableNFTables: t.disableNFTables,
				RouteAddressSet: routeAddressSetCallback,
			})
		}
		if err != nil {
			t.tunOptions = previousOptions
			return nil, E.Cause(err, "initialize auto-redirect")
		}
	}
	cleanupAutoRedirect := func() {
		if autoRedirect != nil {
			_ = autoRedirect.Close()
		}
	}
	var tunInterface tun.Tun
	if t.usePlatformInterface {
		// Routing bypass actions also need VPN route compatibility without address sets.
		androidVPNRouteBypass := C.IsAndroid && t.usePlatformAutoRedirect
		tunInterface, err = t.platformInterface.OpenInterface(&t.tunOptions, t.platformOptions, androidVPNRouteBypass)
	} else {
		tunInterface, err = tun.New(t.tunOptions)
	}
	if err != nil {
		cleanupAutoRedirect()
		t.tunOptions = previousOptions
		return nil, E.Cause(err, "configure tun interface")
	}
	t.tunOptions.Name = options.Name
	if t.tunOptions.Name == "" {
		t.tunOptions.Name, err = tunInterface.Name()
		if err != nil {
			_ = tunInterface.Close()
			cleanupAutoRedirect()
			t.tunOptions = previousOptions
			return nil, E.Cause(err, "query tun interface name")
		}
	}
	if t.tunOptions.NetNs != "" && t.tunOptions.InterfaceMonitor != nil {
		t.tunOptions.InterfaceMonitor.RegisterMyInterface(t.tunOptions.Name)
	}
	if t.platformInterface != nil {
		err = t.platformInterface.ProcessPlatformOptions(t.platformOptions)
		if err != nil {
			_ = tunInterface.Close()
			cleanupAutoRedirect()
			t.tunOptions = previousOptions
			return nil, E.Cause(err, "process platform options")
		}
	}
	var includeAllNetworks bool
	if t.platformInterface != nil && t.platformInterface.UnderNetworkExtension() {
		includeAllNetworks = t.platformInterface.NetworkExtensionIncludeAllNetworks()
	}
	var memoryPressure func() tun.MemoryPressure
	oomKiller := service.FromContext[*oomkiller.Service](t.ctx)
	if oomKiller != nil {
		memoryPressure = oomKiller.MemoryPressure
	}
	tunStack, err := tun.NewStack(t.stack, tun.StackOptions{
		Context:                t.ctx,
		Tun:                    tunInterface,
		TunOptions:             t.tunOptions,
		UDPTimeout:             t.udpTimeout,
		ICMPTimeout:            C.ICMPTimeout,
		UDPMapping:             t.udpMapping,
		UDPFiltering:           t.udpFiltering,
		UDPNATMax:              t.udpNATMax,
		Handler:                t,
		Logger:                 t.logger,
		ForwarderBindInterface: C.IsDarwin,
		InterfaceFinder:        t.networkManager.InterfaceFinder(),
		IncludeAllNetworks:     includeAllNetworks,
		MemoryPressure:         memoryPressure,
	})
	if err != nil {
		_ = tunInterface.Close()
		cleanupAutoRedirect()
		t.tunOptions = previousOptions
		return nil, err
	}
	return &tunRuntime{
		iface:        tunInterface,
		stack:        tunStack,
		autoRedirect: autoRedirect,
	}, nil
}

func (r *tunRuntime) start() error {
	if r == nil {
		return E.New("tun runtime is nil")
	}
	if r.stack != nil {
		if err := r.stack.Start(); err != nil {
			return E.Cause(err, "starting tun stack")
		}
	}
	if r.iface != nil {
		if err := r.iface.Start(); err != nil {
			return E.Cause(err, "starting TUN interface")
		}
	}
	if r.autoRedirect != nil {
		if err := r.autoRedirect.Start(); err != nil {
			return E.Cause(err, "auto-redirect")
		}
	}
	return nil
}

func (r *tunRuntime) close() error {
	if r == nil {
		return nil
	}
	var errs []error
	if r.autoRedirect != nil {
		errs = append(errs, r.autoRedirect.Close())
	}
	if r.stack != nil {
		errs = append(errs, r.stack.Close())
	}
	if r.iface != nil {
		errs = append(errs, r.iface.Close())
	}
	return E.Errors(errs...)
}

func (t *Inbound) setRuntimeLocked(runtime *tunRuntime) {
	t.runtime = runtime
	if runtime == nil {
		t.tunIf = nil
		t.tunStack = nil
		t.autoRedirect = nil
		return
	}
	t.tunIf = runtime.iface
	t.tunStack = runtime.stack
	t.autoRedirect = runtime.autoRedirect
}

func (t *Inbound) takeRuntimeLocked() *tunRuntime {
	runtime := t.runtime
	t.setRuntimeLocked(nil)
	return runtime
}

func (t *Inbound) closeRuntime() error {
	t.runtimeAccess.Lock()
	runtime := t.takeRuntimeLocked()
	t.runtimeAccess.Unlock()
	return runtime.close()
}
