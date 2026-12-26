package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/openvpn"
	"google.golang.org/protobuf/proto"
)

type OpenVPNServerConfig struct {
	Address string `json:"address"`
	Network string `json:"network"`
	Port    uint16 `json:"port"`
}

type OpenVPNAuthConfig struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type OpenVPNCryptoConfig struct {
	AuthHash    string   `json:"authHash"`
	DataCiphers []string `json:"dataCiphers"`
	Cipher      string   `json:"cipher"`
}

type OpenVPNClientProofConfig struct {
	KeyID string `json:"keyId"`
	Key   string `json:"key"`
}

type OpenVPNCertificatesConfig struct {
	CA             string                    `json:"ca"`
	Cert           string                    `json:"cert"`
	Key            string                    `json:"key"`
	TLSCrypt       string                    `json:"tlsCrypt"`
	TLSAuth        string                    `json:"tlsAuth"`
	TLSCryptV2     string                    `json:"tlsCryptV2"`
	ClientProof    *OpenVPNClientProofConfig `json:"clientProof"`
	KeyDirection   string                    `json:"keyDirection"`
	PKCS12         string                    `json:"pkcs12"`
	PKCS12Password string                    `json:"pkcs12Password"`
}

type OpenVPNAdvancedConfig struct {
	Dev           string `json:"dev"`
	MTU           uint32 `json:"mtu"`
	Nobind        bool   `json:"nobind"`
	RemoteCertTLS string `json:"remoteCertTls"`
	RemoteCertEKU string `json:"remoteCertEku"`
}

type OpenVPNConfig struct {
	Server       *OpenVPNServerConfig       `json:"server"`
	Auth         *OpenVPNAuthConfig         `json:"auth"`
	Crypto       *OpenVPNCryptoConfig       `json:"crypto"`
	Certificates *OpenVPNCertificatesConfig `json:"certificates"`
	Advanced     *OpenVPNAdvancedConfig     `json:"advanced"`
	OVPN         string                     `json:"ovpn"`
	OVPNBase64   string                     `json:"ovpnBase64"`
}

func (c *OpenVPNConfig) Build() (proto.Message, error) {
	if c.Server == nil && c.OVPN == "" && c.OVPNBase64 == "" {
		return nil, errors.New(`OpenVPN: "server" is not set`)
	}

	config := &openvpn.ClientConfig{
		Ovpn:       c.OVPN,
		OvpnBase64: c.OVPNBase64,
	}

	if c.Server != nil {
		config.Server = &openvpn.Server{
			Address: c.Server.Address,
			Network: c.Server.Network,
			Port:    uint32(c.Server.Port),
		}
	}

	if c.Auth != nil {
		config.Auth = &openvpn.Auth{
			Username: c.Auth.Username,
			Password: c.Auth.Password,
		}
	}

	if c.Crypto != nil {
		config.Crypto = &openvpn.Crypto{
			AuthHash:    c.Crypto.AuthHash,
			DataCiphers: c.Crypto.DataCiphers,
			Cipher:      c.Crypto.Cipher,
		}
	}

	if c.Certificates != nil {
		certs := &openvpn.Certificates{
			Ca:             c.Certificates.CA,
			Cert:           c.Certificates.Cert,
			Key:            c.Certificates.Key,
			TlsCrypt:       c.Certificates.TLSCrypt,
			TlsAuth:        c.Certificates.TLSAuth,
			TlsCryptV2:     c.Certificates.TLSCryptV2,
			KeyDirection:   c.Certificates.KeyDirection,
			Pkcs12:         c.Certificates.PKCS12,
			Pkcs12Password: c.Certificates.PKCS12Password,
		}
		if c.Certificates.ClientProof != nil {
			certs.ClientProof = &openvpn.ClientProof{
				KeyId: c.Certificates.ClientProof.KeyID,
				Key:   c.Certificates.ClientProof.Key,
			}
		}
		config.Certificates = certs
	}

	if c.Advanced != nil {
		config.Advanced = &openvpn.Advanced{
			Dev:           c.Advanced.Dev,
			Mtu:           c.Advanced.MTU,
			Nobind:        c.Advanced.Nobind,
			RemoteCertTls: c.Advanced.RemoteCertTLS,
			RemoteCertEku: c.Advanced.RemoteCertEKU,
		}
	}

	return config, nil
}
