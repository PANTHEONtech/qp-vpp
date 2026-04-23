package vpp

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"quantum-wireguard/go-api/af_packet"
	"quantum-wireguard/go-api/fib_types"
	interfaces "quantum-wireguard/go-api/interface"
	"quantum-wireguard/go-api/interface_types"
	ipApi "quantum-wireguard/go-api/ip"
	"quantum-wireguard/go-api/ip_types"
	"quantum-wireguard/go-api/wireguard"

	"go.fd.io/govpp"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/core"
)

// Stream is the API link between the client and VPP
type Stream struct {
	api.Stream
}

// NewStream asynchronously connects to VPP API socket
func NewStream(target string) (*Stream, error) {
	connection, connChan, err := govpp.AsyncConnect(target, 5, 5)
	if err != nil {
		return nil, fmt.Errorf("failed to connect VPP: %v", err)
	}
	e := <-connChan
	if e.State != core.Connected {
		return nil, fmt.Errorf("cannot async connect to VPP: '%s'", e.State)
	}
	s := new(Stream)
	if s.Stream, err = connection.NewStream(context.Background()); err != nil {
		return nil, fmt.Errorf("failed to create VPP stream: %v", err)
	}
	return s, nil
}

// ConfigureAfPacket creates an af-packet interface and configures it's links state and IP address
func (s *Stream) ConfigureAfPacket(hostName, hostIP string) (interface_types.InterfaceIndex, error) {
	// create
	if err := s.SendMsg(&af_packet.AfPacketCreateV3{
		Mode:            af_packet.AF_PACKET_API_MODE_ETHERNET,
		HostIfName:      hostName,
		UseRandomHwAddr: true,
	}); err != nil {
		return 0, fmt.Errorf("failed to send the AF-packet request: %v", err)
	}
	reply, err := s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to receive the AF-packet request: %v", err)
	}
	createReply := reply.(*af_packet.AfPacketCreateV3Reply)
	if createReply.Retval != 0 {
		return 0, fmt.Errorf("failed to create AF-packet: error code %v", createReply.Retval)
	}

	// set the link state
	if err = s.SendMsg(&interfaces.SwInterfaceSetFlags{
		SwIfIndex: createReply.SwIfIndex,
		Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
	}); err != nil {
		return 0, fmt.Errorf("failed to send the set the AF-packet link state request: %v", err)
	}
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to receive the set the AF-packet link state request: %v", err)
	}
	linkStateReply := reply.(*interfaces.SwInterfaceSetFlagsReply)
	if linkStateReply.Retval != 0 {
		return 0, fmt.Errorf("failed to set the AF-packet link state: error code %v", linkStateReply.Retval)
	}

	// set IP
	ip, ipNet, err := net.ParseCIDR(hostIP)
	if err != nil {
		return 0, fmt.Errorf("failed to set the AF-packet link state: invalid CIDR %s: %v", hostIP, err)
	}
	ipNet.IP = ip
	if err = s.SendMsg(&interfaces.SwInterfaceAddDelAddress{
		SwIfIndex: createReply.SwIfIndex,
		IsAdd:     true,
		Prefix:    ip_types.NewAddressWithPrefix(*ipNet),
	}); err != nil {
		return 0, fmt.Errorf("failed to send the set the AF-packet IP address request %s: %v", hostIP, err)
	}
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to receive the set the AF-packet IP address request %s: %v", hostIP, err)
	}
	setIPReply := reply.(*interfaces.SwInterfaceAddDelAddressReply)
	if setIPReply.Retval != 0 {
		return 0, fmt.Errorf("failed to set the AF-packet IP address: error code %v", setIPReply.Retval)
	}

	return createReply.SwIfIndex, nil
}

// ConfigureWireguard creates a new WireGuard interface and configures it's links state, IP address and MTU
func (s *Stream) ConfigureWireguard(wgIP, wgSrcIP, privateKey string) (interface_types.InterfaceIndex, error) {
	// create
	if err := s.SendMsg(&wireguard.WireguardInterfaceCreate{
		Interface: wireguard.WireguardInterface{
			Port:       51820,
			PrivateKey: ParseKey(privateKey),
			SrcIP:      ip_types.NewAddress(net.ParseIP(wgSrcIP)),
		},
	}); err != nil {
		return 0, fmt.Errorf("failed to send the configure wireguard request: %v", err)
	}
	reply, err := s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to receive the configure wireguard request: %v", err)
	}
	createReply := reply.(*wireguard.WireguardInterfaceCreateReply)
	if createReply.Retval != 0 {
		return 0, fmt.Errorf("failed to configure wireguard: error code %v", createReply.Retval)
	}

	// set link state
	if err = s.SendMsg(&interfaces.SwInterfaceSetFlags{
		SwIfIndex: createReply.SwIfIndex,
		Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
	}); err != nil {
		return 0, fmt.Errorf("failed to send the set the wireguard link state request: %v", err)
	}
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to receive the set the wireguard link state request: %v", err)
	}
	linkStateReply := reply.(*interfaces.SwInterfaceSetFlagsReply)
	if linkStateReply.Retval != 0 {
		return 0, fmt.Errorf("failed to set the wireguard link state: error code %v", linkStateReply.Retval)
	}

	// set IP
	ip, ipNet, err := net.ParseCIDR(wgIP)
	if err != nil {
		return 0, fmt.Errorf("failed to set the wireguard IP address %s, failed to parse: %v", wgIP, err)
	}
	ipNet.IP = ip
	if err = s.SendMsg(&interfaces.SwInterfaceAddDelAddress{
		SwIfIndex: createReply.SwIfIndex,
		IsAdd:     true,
		Prefix:    ip_types.NewAddressWithPrefix(*ipNet),
	}); err != nil {
		return 0, fmt.Errorf("failed to send the set the wireguard IP address %s request: %v", wgIP, err)
	}
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to receive the set the wireguard IP address %s request: %v", wgIP, err)
	}
	setIPReply := reply.(*interfaces.SwInterfaceAddDelAddressReply)
	if setIPReply.Retval != 0 {
		return 0, fmt.Errorf("failed to set the wireguard IP address: error code %v", setIPReply.Retval)
	}

	// set MTU
	if err = s.SendMsg(&interfaces.SwInterfaceSetMtu{
		SwIfIndex: createReply.SwIfIndex,
		Mtu:       []uint32{1420},
	}); err != nil {
		return 0, fmt.Errorf("failed to send the set the wireguard MTU request: %v", err)
	}
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to receive the set the wireguard MTU request: %v", err)
	}
	setMtuReply := reply.(*interfaces.SwInterfaceSetMtuReply)
	if setMtuReply.Retval != 0 {
		return 0, fmt.Errorf("failed to set the wireguard MTU: error code %v", setMtuReply.Retval)
	}

	return createReply.SwIfIndex, nil
}

// ConfigureWireguardPeer attaches peer to a WireGuard interface. This step requires Qrypt PSK key.
func (s *Stream) ConfigureWireguardPeer(wgIfIdx interface_types.InterfaceIndex, peerIP, endpointIP, psk,
	publicKey string) (peerIdx uint32, err error) {
	ip, _, err := net.ParseCIDR(peerIP)
	if err != nil {
		return peerIdx, fmt.Errorf("failed to set the wireguard peer %s, failed to parse: %v", peerIP, err)
	}
	allowedAddress := ip_types.Prefix{
		Address: ip_types.Address{
			Af: ip_types.ADDRESS_IP4,
			Un: ip_types.AddressUnionIP4(ip_types.NewIP4Address(ip)),
		},
		Len: 32,
	}
	epIP, _, err := net.ParseCIDR(endpointIP)
	if err != nil {
		return peerIdx, fmt.Errorf("failed to set the wireguard peer %s, failed to parse: %v", endpointIP, err)
	}
	if err = s.SendMsg(&wireguard.WireguardPeerAddV2{
		Peer: wireguard.WireguardPeerV2{
			SwIfIndex:           wgIfIdx,
			PresharedKey:        ParseKey(psk),
			PresharedKeySet:     true,
			PublicKey:           ParseKey(publicKey),
			Endpoint:            ip_types.NewAddress(epIP),
			Port:                51820,
			AllowedIps:          []ip_types.Prefix{allowedAddress},
			PersistentKeepalive: 25,
		},
	}); err != nil {
		return peerIdx, fmt.Errorf("failed to send the set the wireguard peer request: %v", err)
	}
	reply, err := s.RecvMsg()
	if err != nil {
		return peerIdx, fmt.Errorf("failed to receive the set the wireguard peer request: %v", err)
	}
	setWgPeerReply := reply.(*wireguard.WireguardPeerAddV2Reply)
	if setWgPeerReply.Retval != 0 {
		return peerIdx, fmt.Errorf("failed to set the wireguard peer: error code %v", setWgPeerReply.Retval)
	}
	return setWgPeerReply.PeerIndex, nil
}

// RemoveWireguardPeer removes peer from a WireGuard interface.
func (s *Stream) RemoveWireguardPeer(peerIndex uint32) error {
	err := s.SendMsg(&wireguard.WireguardPeerRemove{
		PeerIndex: peerIndex,
	})
	if err != nil {
		return fmt.Errorf("failed to send the remove the wireguard peer request: %v", err)
	}
	reply, err := s.RecvMsg()
	if err != nil {
		return fmt.Errorf("failed to receive the remove the wireguard peer request: %v", err)
	}
	setWgPeerReply := reply.(*wireguard.WireguardPeerRemoveReply)
	if setWgPeerReply.Retval != 0 {
		return fmt.Errorf("failed to remove the wireguard peer: error code %v", setWgPeerReply.Retval)
	}
	return nil
}

// ConfigureWireguardRoute adds the route to the WireGuard peer
func (s *Stream) ConfigureWireguardRoute(wgIfIdx interface_types.InterfaceIndex, peerIP string) error {
	ip, _, err := net.ParseCIDR(peerIP)
	if err != nil {
		return fmt.Errorf("failed to set the wireguard route %s, failed to parse: %v", peerIP, err)
	}
	routeAddress := ip_types.Prefix{
		Address: ip_types.Address{
			Af: ip_types.ADDRESS_IP4,
			Un: ip_types.AddressUnionIP4(ip_types.NewIP4Address(ip)),
		},
		Len: 32,
	}
	err = s.SendMsg(&ipApi.IPRouteAddDelV2{
		IsAdd: true,
		Route: ipApi.IPRouteV2{
			TableID: 0,
			Prefix:  routeAddress,
			Paths: []fib_types.FibPath{
				{
					SwIfIndex: uint32(wgIfIdx),
					Type:      fib_types.FIB_API_PATH_TYPE_NORMAL,
					Proto:     fib_types.FIB_API_PATH_NH_PROTO_IP4,
					Flags:     fib_types.FIB_API_PATH_FLAG_NONE,
					Nh: fib_types.FibPathNh{
						Address: ip_types.AddressUnionIP4(ip_types.NewIP4Address(ip)),
					},
				},
			},
			NPaths: 1,
		},
	})
	if err != nil {
		return fmt.Errorf("failed to send the set the wireguard route request: %v", err)
	}
	reply, err := s.RecvMsg()
	if err != nil {
		return fmt.Errorf("failed to receive the set the wireguard route request: %v", err)
	}
	setWgPeerReply := reply.(*ipApi.IPRouteAddDelV2Reply)
	if setWgPeerReply.Retval != 0 {
		return fmt.Errorf("failed to set the wireguard route: error code %v", setWgPeerReply.Retval)
	}
	return nil
}

// ParseKey the psk/public/private key to its base64 byte representation
func ParseKey(key string) (parsedKey []byte) {
	var err error
	if parsedKey, err = base64.StdEncoding.DecodeString(key); err != nil {
		fmt.Printf("ERROR: parsing key %s: %v\n", key, err)
	}
	return
}
