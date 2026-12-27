// Package tun adapts the two interface monitors used by zju-connect/underlay
// to upstream sing-tun. Remove this module when underlay switches to upstream.
package tun

import (
	"net/netip"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

type DefaultInterfaceMonitorOptions = tun.DefaultInterfaceMonitorOptions

func NewNetworkUpdateMonitor(log logger.Logger) (tun.NetworkUpdateMonitor, error) {
	return tun.NewNetworkUpdateMonitor(log)
}

type defaultMonitor struct{ tun.DefaultInterfaceMonitor }

func NewDefaultInterfaceMonitor(network tun.NetworkUpdateMonitor, log logger.Logger, options DefaultInterfaceMonitorOptions) (*defaultMonitor, error) {
	if options.InterfaceFinder == nil {
		options.InterfaceFinder = control.NewDefaultInterfaceFinder()
	}
	monitor, err := tun.NewDefaultInterfaceMonitor(network, log, options)
	if err != nil {
		return nil, err
	}
	return &defaultMonitor{monitor}, nil
}

// Underlay asks for the IPv4 default with an unspecified destination. An
// empty name lets it fall back to detecting the gateway's outgoing interface.
func (m *defaultMonitor) DefaultInterfaceName(_ netip.Addr) string {
	if iface := m.DefaultInterface(); iface != nil {
		return iface.Name
	}
	return ""
}
