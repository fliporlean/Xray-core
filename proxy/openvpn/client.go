package openvpn

import (
	"context"
	gonet "net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	singovpn "github.com/sagernet/sing-openvpn"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

const establishTimeout = 30 * time.Second

// Client is the "ov" (OpenVPN) outbound. It establishes one sing-openvpn
// tunnel on first use and reuses it; a dropped tunnel is not reconnected
// automatically (by design).
type Client struct {
	config        *ClientConfig
	policyManager policy.Manager

	mu  sync.Mutex
	tun *tunnel
}

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	v := core.MustFromContext(ctx)
	p := v.GetFeature(policy.ManagerType()).(policy.Manager)

	if config.GetServer() == nil && config.GetOvpn() == "" && config.GetOvpnBase64() == "" {
		return nil, errors.New("openvpn: no server configured")
	}
	return &Client{
		config:        config,
		policyManager: p,
	}, nil
}

func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	ob.Name = "openvpn"
	ob.CanSpliceCopy = 3

	t, err := c.getTunnel(ctx, dialer)
	if err != nil {
		return errors.New("failed to establish OpenVPN tunnel").Base(err)
	}

	sessionPolicy := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	var reader buf.Reader
	var writer buf.Writer

	switch ob.Target.Network {
	case net.Network_TCP:
		conn, err := t.tnet.DialContext(ctx, "tcp", ob.Target.NetAddr())
		if err != nil {
			return errors.New("failed to create TCP connection").Base(err)
		}
		defer conn.Close()
		reader = buf.NewReader(conn)
		writer = buf.NewWriter(conn)
	case net.Network_UDP:
		conn, err := t.tnet.Dial("udp", ob.Target.NetAddr())
		if err != nil {
			return errors.New("failed to create UDP connection").Base(err)
		}
		defer conn.Close()
		uc := &wireguard.UDPConnClient{
			PacketConn: conn.(*net.PacketConnWrapper).PacketConn,
			Dest:       conn.RemoteAddr().(*net.UDPAddr),
		}
		reader = uc
		writer = uc
	default:
		return errors.New("unknown network: ", ob.Target.Network)
	}

	requestFunc := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}

	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return errors.New("connection ends").Base(err)
	}
	return nil
}

// getTunnel returns the established tunnel, establishing it on first use.
// It never reconnects a tunnel that has dropped mid-session; a later Process
// call establishes a fresh one.
func (c *Client) getTunnel(ctx context.Context, dialer internet.Dialer) (*tunnel, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tun != nil && !c.tun.IsClosed() {
		return c.tun, nil
	}
	t, err := establish(ctx, c.config, dialer)
	if err != nil {
		return nil, err
	}
	c.tun = t
	return t, nil
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tun != nil {
		c.tun.Close()
	}
	return nil
}

// establish dials the OpenVPN server through the xray dialer, performs the
// OpenVPN handshake, and builds the netstack from the pushed configuration.
func establish(ctx context.Context, config *ClientConfig, dialer internet.Dialer) (*tunnel, error) {
	options, err := buildClientOptions(config, dialer)
	if err != nil {
		return nil, err
	}
	sc, err := singovpn.NewClient(options)
	if err != nil {
		return nil, errors.New("failed to create OpenVPN client").Base(err)
	}
	if err := sc.Start(); err != nil {
		sc.Close()
		return nil, errors.New("failed to start OpenVPN client").Base(err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, establishTimeout)
	defer cancel()
	if err := sc.WaitReady(waitCtx); err != nil {
		sc.Close()
		return nil, errors.New("OpenVPN handshake did not complete").Base(err)
	}

	tc := sc.TunnelConfiguration()
	local := make([]netip.Addr, 0, len(tc.LocalIPv4)+len(tc.LocalIPv6))
	for _, p := range tc.LocalIPv4 {
		local = append(local, p.Addr())
	}
	for _, p := range tc.LocalIPv6 {
		local = append(local, p.Addr())
	}
	if len(local) == 0 {
		sc.Close()
		return nil, errors.New("openvpn: server pushed no tunnel address")
	}
	mtu := int(tc.TunMTU)
	if mtu == 0 {
		if adv := config.GetAdvanced(); adv != nil && adv.GetMtu() != 0 {
			mtu = int(adv.GetMtu())
		} else {
			mtu = 1500
		}
	}
	return newTunnel(sc, local, tc.DNS, mtu)
}

// buildClientOptions maps the "ov" config onto sing-openvpn ClientOptions and
// wires the underlying transport through the xray dialer (so the OpenVPN
// server connection honours the outbound's stream settings and sockopt).
func buildClientOptions(config *ClientConfig, dialer internet.Dialer) (singovpn.ClientOptions, error) {
	var opt singovpn.ClientOptions

	if config.GetOvpn() != "" || config.GetOvpnBase64() != "" {
		return opt, errors.New("openvpn: raw .ovpn profile is not yet supported; use the structured fields")
	}
	srv := config.GetServer()
	if srv == nil {
		return opt, errors.New("openvpn: server is required")
	}
	network := srv.GetNetwork()
	if network == "" {
		network = "udp"
	}

	opt.Mode = singovpn.ModeTLS
	opt.Transport = singovpn.ClientTransportOptions{
		Protocol: network, // global transport protocol; sing resolves this first (empty => "unsupported openvpn protocol")
		Remotes: []singovpn.Remote{{
			Host:     srv.GetAddress(),
			Port:     uint16(srv.GetPort()),
			Protocol: network,
		}},
		DialContext: func(dialCtx context.Context, dialNetwork string, address string) (gonet.Conn, error) {
			dest, err := net.ParseDestination(dialNetwork + ":" + address)
			if err != nil {
				return nil, err
			}
			conn, err := dialer.Dial(dialCtx, dest)
			if err != nil {
				return nil, err
			}
			return conn, nil
		},
	}

	if cr := config.GetCrypto(); cr != nil {
		opt.DataChannel.Ciphers = cr.GetDataCiphers()
		opt.DataChannel.Cipher = cr.GetCipher()
		opt.DataChannel.Auth = cr.GetAuthHash()
	}

	if a := config.GetAuth(); a != nil {
		opt.Authentication.Username = a.GetUsername()
		opt.Authentication.Password = a.GetPassword()
	}

	if certs := config.GetCertificates(); certs != nil {
		if certs.GetPkcs12() != "" {
			return opt, errors.New("openvpn: PKCS#12 bundle is not yet wired")
		}
		if certs.GetCa() != "" {
			opt.TLS.CertificateAuthority = singovpn.Material{Content: []byte(certs.GetCa())}
		}
		if certs.GetCert() != "" {
			opt.TLS.Certificate = singovpn.Material{Content: []byte(certs.GetCert())}
		}
		if certs.GetKey() != "" {
			opt.TLS.Key = singovpn.Material{Content: []byte(certs.GetKey())}
		}
		if certs.GetTlsCrypt() != "" {
			opt.TLS.Crypt = singovpn.Material{Content: []byte(certs.GetTlsCrypt())}
		}
		if certs.GetTlsAuth() != "" {
			opt.TLS.Auth = singovpn.Material{Content: []byte(certs.GetTlsAuth())}
		}
		if certs.GetTlsCryptV2() != "" {
			opt.TLS.CryptV2 = singovpn.Material{Content: []byte(certs.GetTlsCryptV2())}
		}
		if kd := certs.GetKeyDirection(); kd != "" {
			if n, err := strconv.Atoi(kd); err == nil {
				opt.KeyDirection = n
			}
		}
		// NOTE: certs.GetClientProof() (Torob "UV_CORE_PROOF") is wired in a
		// later step via the forked sing-openvpn peer-info hook.
	}

	if adv := config.GetAdvanced(); adv != nil {
		if d := adv.GetDev(); d != "" && d != "tun" {
			return opt, errors.New("openvpn: only dev tun is supported")
		}
		opt.Tunnel.DevType = "tun"
		opt.TLS.RemoteCertificateTLS = adv.GetRemoteCertTls()
		opt.TLS.RemoteCertificateEKU = adv.GetRemoteCertEku()
		if adv.GetMtu() != 0 {
			opt.DataChannel.MTU = adv.GetMtu()
		}
	}

	// Pull the server-pushed options (assigned IP, routes, DNS).
	opt.Pull.Enabled = true

	return opt, nil
}
