package openvpn

import (
	"context"
	"net/netip"
	"sync"

	singovpn "github.com/sagernet/sing-openvpn"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/wireguard"
)

// tunnel wraps a connected sing-openvpn client together with a userspace
// gVisor netstack (reused from proxy/wireguard). IP packets are pumped between
// the OpenVPN data channel (ReadDataPacket/WriteDataPacket) and the netstack
// device, and outbound connections are dialed through tnet.
//
// This mirrors proxy/masque's tunnel, with the CONNECT-IP net.Conn replaced by
// the sing-openvpn packet API. By design there is NO auto-reconnect: when the
// data channel errors, the pump returns and the tunnel closes for good.
type tunnel struct {
	client    *singovpn.Client
	dev       tun.Device
	tnet      *wireguard.Net
	done      chan struct{}
	closeOnce sync.Once
}

// newTunnel builds the netstack from the server-pushed local addresses and DNS,
// then starts the two pump goroutines.
func newTunnel(client *singovpn.Client, local []netip.Addr, dns []netip.Addr, mtu int) (*tunnel, error) {
	dev, tnet, err := wireguard.CreateNetTUN(local, dns, mtu, nil)
	if err != nil {
		client.Close()
		return nil, errors.New("failed to create OpenVPN netstack").Base(err)
	}
	t := &tunnel{
		client: client,
		dev:    dev,
		tnet:   tnet,
		done:   make(chan struct{}),
	}
	go t.readFromTunnel()
	go t.writeToTunnel()
	return t, nil
}

func (t *tunnel) IsClosed() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

func (t *tunnel) Close() error {
	t.close()
	return nil
}

// readFromTunnel: OpenVPN data channel -> netstack (inbound IP packets).
func (t *tunnel) readFromTunnel() {
	defer t.close()
	for {
		pkt, err := t.client.ReadDataPacket(context.Background())
		if err != nil {
			errors.LogInfoInner(context.Background(), err, "openvpn: data channel closed")
			return
		}
		if len(pkt) == 0 {
			continue
		}
		t.dev.Write([][]byte{pkt}, 0)
	}
}

// writeToTunnel: netstack -> OpenVPN data channel (outbound IP packets).
func (t *tunnel) writeToTunnel() {
	defer t.close()
	bufs := [][]byte{make([]byte, 2048)}
	sizes := []int{0}
	for {
		if _, err := t.dev.Read(bufs, sizes, 0); err != nil {
			return
		}
		if sizes[0] == 0 {
			continue
		}
		if err := t.client.WriteDataPacket(bufs[0][:sizes[0]]); err != nil {
			return
		}
	}
}

func (t *tunnel) close() {
	t.closeOnce.Do(func() {
		close(t.done)
		if t.client != nil {
			t.client.Close()
		}
		if t.dev != nil {
			t.dev.Close()
		}
	})
}
