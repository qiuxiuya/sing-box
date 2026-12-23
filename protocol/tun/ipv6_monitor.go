package tun

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
)

// ipv6AutoDetectSupported is enabled for all platforms. Platforms where the
// TUN runtime cannot be recreated at runtime are handled by canRebuildTun.
const ipv6AutoDetectSupported = true

func (t *Inbound) startIPv6Monitor(scope *adapter.Scope) {
	if !ipv6AutoDetectSupported || t.ipv6DetectDisabled || !t.ipv6Config.hasIPv6Config() {
		return
	}
	if t.networkManager == nil {
		return
	}
	networkMonitor := t.networkManager.NetworkMonitor()
	interfaceMonitor := t.networkManager.InterfaceMonitor()
	if networkMonitor == nil && interfaceMonitor == nil {
		t.logger.Debug("ipv6 auto detect: network monitor is unavailable, skip ipv6 monitoring")
		return
	}
	t.ipv6MonitorAccess.Lock()
	updateCh := make(chan struct{}, 1)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	t.ipv6UpdateCh = updateCh
	t.ipv6UpdateStop = stopCh
	t.ipv6UpdateDone = doneCh
	t.ipv6MonitorAccess.Unlock()

	notifyUpdate := func() {
		select {
		case updateCh <- struct{}{}:
		default:
		}
	}
	go t.ipv6UpdateLoop(updateCh, stopCh, doneCh)
	var cleanups []func()
	if networkMonitor != nil {
		element := networkMonitor.RegisterCallback(notifyUpdate)
		cleanups = append(cleanups, func() {
			networkMonitor.UnregisterCallback(element)
		})
	}
	if interfaceMonitor != nil {
		element := interfaceMonitor.RegisterCallback(func(_ *control.Interface, _ int) {
			notifyUpdate()
		})
		cleanups = append(cleanups, func() {
			interfaceMonitor.UnregisterCallback(element)
		})
	}
	scope.Add(func() error {
		for _, cleanup := range cleanups {
			cleanup()
		}
		t.stopIPv6Monitor()
		return nil
	})
}

func (t *Inbound) stopIPv6Monitor() {
	t.ipv6MonitorAccess.Lock()
	stopCh := t.ipv6UpdateStop
	doneCh := t.ipv6UpdateDone
	t.ipv6UpdateStop = nil
	t.ipv6UpdateDone = nil
	t.ipv6UpdateCh = nil
	t.ipv6MonitorAccess.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if doneCh != nil {
		<-doneCh
	}
}

func (t *Inbound) ipv6UpdateLoop(updateCh <-chan struct{}, stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	const debounceInterval = 500 * time.Millisecond
	var timer *time.Timer
	var timerC <-chan time.Time
	for {
		select {
		case <-stopCh:
			if timer != nil {
				timer.Stop()
			}
			return
		case <-updateCh:
			if timer == nil {
				timer = time.NewTimer(debounceInterval)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(debounceInterval)
			}
			timerC = timer.C
		case <-timerC:
			timerC = nil
			t.reconcileIPv6("network changed")
		}
	}
}
