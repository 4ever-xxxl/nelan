package tun

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
)

type interfaceSnapshot struct {
	tun.DefaultInterfaceMonitor
	current *control.Interface
}

func (m *interfaceSnapshot) DefaultInterface() *control.Interface { return m.current }

func TestDefaultInterfaceNameTracksRouteChanges(t *testing.T) {
	source := new(interfaceSnapshot)
	monitor := defaultMonitor{source}
	for _, name := range []string{"", "ethernet", "wifi", ""} {
		source.current = nil
		if name != "" {
			source.current = &control.Interface{Name: name}
		}
		if got := monitor.DefaultInterfaceName(netip.IPv4Unspecified()); got != name {
			t.Fatalf("default interface = %q, want %q", got, name)
		}
	}
}
