package tun

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/tcp"
	"github.com/metacubex/gvisor/pkg/waiter"
	"github.com/sagernet/sing-tun"
)

type packetDevice struct {
	tun.Tun
	// sing-tun exposes raw utun frames on macOS. Only the packet stack's
	// single writer appends to this IPv4 header and reuses its capacity.
	header []byte
}

func newPacketDevice(device tun.Tun) packetDevice {
	d := packetDevice{Tun: device}
	if tun.PacketOffset > 0 {
		d.header = make([]byte, tun.PacketOffset, tun.PacketOffset+mtu)
		tun.PacketFillHeader(d.header, header.IPv4Version)
	}
	return d
}

func (d packetDevice) Read(p []byte) (int, error) {
	if windows, ok := d.Tun.(interface{ ReadFunc(func([]byte)) error }); ok {
		// ReadFunc keeps the Wintun session alive until the copy and the
		// driver's release both finish, even when Close runs concurrently.
		var n int
		err := windows.ReadFunc(func(packet []byte) { n = copy(p, packet) })
		return n, err
	}
	n, err := d.Tun.Read(p)
	if offset := len(d.header); offset > 0 {
		if n <= offset {
			return 0, err
		}
		n = copy(p, p[offset:n])
	}
	return n, err
}

func (d packetDevice) Write(p []byte) (int, error) {
	if len(d.header) == 0 {
		return d.Tun.Write(p)
	}
	n, err := d.Tun.Write(append(d.header, p...))
	return max(0, n-len(d.header)), err
}

type packetStack struct {
	link  *channel.Endpoint
	ip    *stack.Stack
	loops sync.WaitGroup
}

func newPacketStack(ctx context.Context, cancel context.CancelFunc, device io.ReadWriteCloser, handler *connHandler) (*packetStack, error) {
	link := channel.New(128, mtu, "")
	ip := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	setupErr := ip.CreateNIC(1, link)
	if setupErr == nil {
		setupErr = ip.SetSpoofing(1, true)
	}
	if setupErr == nil {
		setupErr = ip.SetPromiscuousMode(1, true)
	}
	if setupErr != nil {
		ip.Close()
		link.Close()
		return nil, errors.New(setupErr.String())
	}
	ip.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	forward := tcp.NewForwarder(ip, 0, 128, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		dst := netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
		if !handler.routed(dst.Addr()) || ctx.Err() != nil {
			r.Complete(true)
			return
		}
		queue := new(waiter.Queue)
		endpoint, err := r.CreateEndpoint(queue)
		r.Complete(err != nil)
		if err != nil {
			return
		}
		conn := gonet.NewTCPConn(queue, endpoint)
		go handler.NewConnection(ctx, conn, dst)
	})
	ip.SetTransportProtocolHandler(tcp.ProtocolNumber, forward.HandlePacket)
	result := &packetStack{link: link, ip: ip}
	result.loops.Go(func() {
		defer cancel()
		p := make([]byte, 65539)
		for ctx.Err() == nil {
			n, err := device.Read(p)
			if err != nil {
				return
			}
			if n > 0 && p[0]>>4 == 4 {
				input := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p[:n])})
				link.InjectInbound(ipv4.ProtocolNumber, input)
				input.DecRef()
			}
		}
	})
	result.loops.Go(func() {
		defer cancel()
		for {
			packet := link.ReadContext(ctx)
			if packet == nil {
				return
			}
			data := packet.ToBuffer()
			_, err := device.Write(data.Flatten())
			data.Release()
			packet.DecRef()
			if err != nil {
				return
			}
		}
	})
	return result, nil
}

func (s *packetStack) Close() {
	s.loops.Wait()
	s.ip.Close()
	s.link.Close()
}
