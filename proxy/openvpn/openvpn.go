package openvpn

import (
	"context"

	"github.com/xtls/xray-core/common"
)

// init registers the "ov" outbound. The JSON parser lives in
// infra/conf/openvpn.go and builds a *ClientConfig, which this creator turns
// into a running *Client outbound.
func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
