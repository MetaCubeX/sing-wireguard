//go:build with_gvisor

package wireguard

import (
	"net/netip"
	"testing"

	"github.com/metacubex/gvisor/pkg/tcpip"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv4"
	"github.com/metacubex/gvisor/pkg/tcpip/network/ipv6"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/gvisor/pkg/tcpip/transport/tcp"
	"github.com/metacubex/gvisor/pkg/waiter"
)

func TestStackDeviceTCPBufferBounds(t *testing.T) {
	for _, lowMem := range []bool{false, true} {
		ipStack := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		})
		if err := configureTCPStackOptions(ipStack, lowMem); err != nil {
			ipStack.Close()
			t.Fatalf("configureTCPStackOptions(%v): %s", lowMem, err)
		}

		var mod tcpip.TCPModerateReceiveBufferOption
		_ = ipStack.TransportProtocolOption(tcp.ProtocolNumber, &mod)
		if !bool(mod) {
			ipStack.Close()
			t.Fatal("TCPModerateReceiveBufferOption = false, want true")
		}

		wantRcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultReceiveBufferSize, Max: tcp.MaxBufferSize}
		wantSnd := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultSendBufferSize, Max: tcp.MaxBufferSize}
		if lowMem {
			wantRcv = tcpip.TCPReceiveBufferSizeRangeOption{Min: lowMemoryTCPBufferMin, Default: lowMemoryTCPBufferDefault, Max: lowMemoryTCPBufferMax}
			wantSnd = tcpip.TCPSendBufferSizeRangeOption{Min: lowMemoryTCPBufferMin, Default: lowMemoryTCPBufferDefault, Max: lowMemoryTCPBufferMax}
		}

		var gotRcv tcpip.TCPReceiveBufferSizeRangeOption
		var gotSnd tcpip.TCPSendBufferSizeRangeOption
		_ = ipStack.TransportProtocolOption(tcp.ProtocolNumber, &gotRcv)
		_ = ipStack.TransportProtocolOption(tcp.ProtocolNumber, &gotSnd)
		if gotRcv != wantRcv || gotSnd != wantSnd {
			ipStack.Close()
			t.Fatalf("lowMem=%v ranges got (%+v, %+v), want (%+v, %+v)", lowMem, gotRcv, gotSnd, wantRcv, wantSnd)
		}
		if got := tcpForwarderReceiveWindow(ipStack); got != wantRcv.Default {
			ipStack.Close()
			t.Fatalf("lowMem=%v forwarder window = %d, want %d", lowMem, got, wantRcv.Default)
		}
		ipStack.Close()
		ipStack.Wait()
	}

	dev, err := NewStackDevice([]netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	var wq waiter.Queue
	ep, tcpErr := dev.stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if tcpErr != nil {
		t.Fatalf("NewEndpoint: %s", tcpErr)
	}
	defer ep.Close()
	if got, want := ep.SocketOptions().GetReceiveBufferSize(), int64(tcpForwarderReceiveWindow(dev.stack)); got != want {
		t.Fatalf("endpoint initial receive buffer = %d, want %d", got, want)
	}
}
