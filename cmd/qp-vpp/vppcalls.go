package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"quantum-wireguard/go-api/af_packet"
	"quantum-wireguard/go-api/fib_types"
	interfaces "quantum-wireguard/go-api/interface"
	"quantum-wireguard/go-api/interface_types"
	ip2 "quantum-wireguard/go-api/ip"
	"quantum-wireguard/go-api/ip_types"
	"quantum-wireguard/go-api/wireguard"

	"go.fd.io/govpp"
	"go.fd.io/govpp/api"
)

type vppStream struct {
	api.Stream
}

func newVppStream(target string) (*vppStream, error) {
	connection, err := govpp.Connect(target)
	if err != nil {
		return nil, fmt.Errorf("failed to connect VPP: %v", err)
	}
	s := new(vppStream)
	if s.Stream, err = connection.NewStream(context.Background()); err != nil {
		return nil, fmt.Errorf("failed to create VPP stream: %v", err)
	}
	return s, nil
}

func (s *vppStream) close() error {
	if err := s.Close(); err != nil {
		return fmt.Errorf("failed to close VPP stream: %v", err)
	}
	return nil
}

func (s *vppStream) configureAfPacket(hostName, hostIP string) (interface_types.InterfaceIndex, error) {
	// create
	err := s.SendMsg(&af_packet.AfPacketCreateV2{
		HostIfName:      hostName,
		UseRandomHwAddr: true,
	})
	reply, err := s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to create AF-packet: %v", err)
	}
	createReply := reply.(*af_packet.AfPacketCreateV2Reply)
	if createReply.Retval != 0 {
		return 0, fmt.Errorf("failed to create AF-packet: error code %v", createReply.Retval)
	}

	// set the link state
	err = s.SendMsg(&interfaces.SwInterfaceSetFlags{
		SwIfIndex: createReply.SwIfIndex,
		Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
	})
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to set the AF-packet link state: %v", err)
	}
	linkStateReply := reply.(*interfaces.SwInterfaceSetFlagsReply)
	if linkStateReply.Retval != 0 {
		return 0, fmt.Errorf("failed to set the AF-packet link state: error code %v", linkStateReply.Retval)
	}

	// set IP
	ip, ipNet, _ := net.ParseCIDR(hostIP)
	ipNet.IP = ip
	err = s.SendMsg(&interfaces.SwInterfaceAddDelAddress{
		SwIfIndex: createReply.SwIfIndex,
		IsAdd:     true,
		Prefix:    ip_types.NewAddressWithPrefix(*ipNet),
	})
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to set the AF-packet IP address %s: %v", hostIP, err)
	}
	setIPReply := reply.(*interfaces.SwInterfaceAddDelAddressReply)
	if linkStateReply.Retval != 0 {
		return 0, fmt.Errorf("failed to set the AF-packet IP address: error code %v", setIPReply.Retval)
	}

	return createReply.SwIfIndex, nil
}

func (s *vppStream) configureWireguard(wgIP, wgSrcIP, privateKey string) (interface_types.InterfaceIndex, error) {
	// create
	err := s.SendMsg(&wireguard.WireguardInterfaceCreate{
		Interface: wireguard.WireguardInterface{
			Port:       51820,
			PrivateKey: parseKey(privateKey),
			SrcIP:      ip_types.NewAddress(net.ParseIP(wgSrcIP)),
		},
	})
	reply, err := s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to configure wireguard: %v", err)
	}
	createReply := reply.(*wireguard.WireguardInterfaceCreateReply)
	if createReply.Retval != 0 {
		return 0, fmt.Errorf("failed to configure wireguard: error code %v", createReply.Retval)
	}

	// set link state
	err = s.SendMsg(&interfaces.SwInterfaceSetFlags{
		SwIfIndex: createReply.SwIfIndex,
		Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
	})
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to set the wireguard link state: %v", err)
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
	err = s.SendMsg(&interfaces.SwInterfaceAddDelAddress{
		SwIfIndex: createReply.SwIfIndex,
		IsAdd:     true,
		Prefix:    ip_types.NewAddressWithPrefix(*ipNet),
	})
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to set the wireguard IP address %s: %v", wgIP, err)
	}
	setIPReply := reply.(*interfaces.SwInterfaceAddDelAddressReply)
	if linkStateReply.Retval != 0 {
		return 0, fmt.Errorf("failed to set the wireguard IP address: error code %v", setIPReply.Retval)
	}

	// set MTU
	err = s.SendMsg(&interfaces.SwInterfaceSetMtu{
		SwIfIndex: createReply.SwIfIndex,
		Mtu:       []uint32{1420},
	})
	reply, err = s.RecvMsg()
	if err != nil {
		return 0, fmt.Errorf("failed to set the wireguard MTU: %v", err)
	}
	setMtuReply := reply.(*interfaces.SwInterfaceSetMtuReply)
	if linkStateReply.Retval != 0 {
		return 0, fmt.Errorf("failed to set the wireguard MTU: error code %v", setMtuReply.Retval)
	}

	return createReply.SwIfIndex, nil
}

func (s *vppStream) configureWireguardPeer(wgIfIdx interface_types.InterfaceIndex, peerIP, endpointIP, psk,
	publicKey string) error {
	ip, _, err := net.ParseCIDR(peerIP)
	if err != nil {
		return fmt.Errorf("failed to set the wireguard peer %s, failed to parse: %v", peerIP, err)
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
		return fmt.Errorf("failed to set the wireguard peer %s, failed to parse: %v", endpointIP, err)
	}
	err = s.SendMsg(&wireguard.WireguardPeerAddV2{
		Peer: wireguard.WireguardPeerV2{
			SwIfIndex:           wgIfIdx,
			PresharedKey:        parseKey(psk),
			PresharedKeySet:     true,
			PublicKey:           parseKey(publicKey),
			Endpoint:            ip_types.NewAddress(epIP),
			Port:                51820,
			AllowedIps:          []ip_types.Prefix{allowedAddress},
			PersistentKeepalive: 25,
		},
	})
	reply, err := s.RecvMsg()
	if err != nil {
		return fmt.Errorf("failed to set the wireguard peer: %v", err)
	}
	setWgPeerReply := reply.(*wireguard.WireguardPeerAddV2Reply)
	if setWgPeerReply.Retval != 0 {
		return fmt.Errorf("failed to set the wireguard peer: error code %v", setWgPeerReply.Retval)
	}
	return nil
}

func (s *vppStream) configureWireguardRoute(wgIfIdx interface_types.InterfaceIndex, peerIP string) error {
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
	err = s.SendMsg(&ip2.IPRouteAddDelV2{
		IsAdd: true,
		Route: ip2.IPRouteV2{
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
	reply, err := s.RecvMsg()
	if err != nil {
		return fmt.Errorf("failed to set the wireguard route: %v", err)
	}
	setWgPeerReply := reply.(*ip2.IPRouteAddDelV2Reply)
	if setWgPeerReply.Retval != 0 {
		return fmt.Errorf("failed to set the wireguard route: error code %v", setWgPeerReply.Retval)
	}
	return nil
}

// parse the psk/public/private key to its base64 byte representation
func parseKey(key string) (parsedKey []byte) {
	var err error
	if parsedKey, err = base64.StdEncoding.DecodeString(key); err != nil {
		fmt.Printf("ERROR: parsing key %s: %v", key, err)
	}
	return
}
