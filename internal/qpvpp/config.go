package qpvpp

// Config for the QP instance
type Config struct {

	// The name of the instance as referenced in logs
	QPName string `yaml:"qp-name"`

	// If set to true, the instance will use Qrypt-SDK to generate new AES key
	Initiator bool `yaml:"initiator"`

	// A list of IPs (peers) Qrypt metadata are shared with
	SynchronizerIPs []string `yaml:"synchronizer-ips"`

	// Time when the key will be periodically refreshed (if set to >0)
	KeyRotationTTL int `yaml:"key-rotation-ttl"`

	// The name and IP of the af-packet interface that connects VPP with the host
	HostIfName string `yaml:"host-if-name"`
	HostIfIp   string `yaml:"host-if-ip"`

	// The name of the WireGuard interface, it's IP address and the peer reference
	WgIfIP   string `yaml:"wg-if-ip"`
	WgSrcIP  string `yaml:"wg-src-ip"`
	WgPeerIP string `yaml:"wg-peer-ip"`

	// WireGuard public-facing IP address
	EndpointIP string `yaml:"endpoint-ip"`

	// WireGuard key setup
	PublicKey  string `yaml:"public-key"`
	PrivateKey string `yaml:"private-key"`
}
