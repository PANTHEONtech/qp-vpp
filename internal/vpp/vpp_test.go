package vpp

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"quantum-wireguard/go-api/af_packet"
	"quantum-wireguard/go-api/fib_types"
	interfaces "quantum-wireguard/go-api/interface"
	"quantum-wireguard/go-api/interface_types"
	ipApi "quantum-wireguard/go-api/ip"
	"quantum-wireguard/go-api/ip_types"
	"quantum-wireguard/go-api/wireguard"
	"testing"

	"github.com/onsi/gomega"
	"go.fd.io/govpp/api"
)

// streamMock mocks GoVPP stream
type streamMock struct {
	index    int
	requests []api.Message
	replies  []api.Message
}

func (sm *streamMock) Context() context.Context {
	return context.Background()
}

func (sm *streamMock) SendMsg(msg api.Message) error {
	sm.requests = append(sm.requests, msg)
	return nil
}

func (sm *streamMock) RecvMsg() (api.Message, error) {
	if sm.index > len(sm.replies)-1 {
		return nil, errors.New("no more replies available")
	}
	replies := sm.replies[sm.index]
	sm.index++
	return replies, nil
}

func (sm *streamMock) Close() error {
	return nil
}

func TestConfigureAfPacket(t *testing.T) {
	g := gomega.NewWithT(t)
	_, hostIPNet, err := net.ParseCIDR("10.0.0.1/32")
	g.Expect(err).ToNot(gomega.HaveOccurred())

	tests := []struct {
		name             string
		host             string
		requests         []api.Message
		replies          []api.Message
		hostIP           string
		expectedIndex    interface_types.InterfaceIndex
		expectedErr      string
		expectedReqCount int
	}{
		{
			name: "TestConfigureAfPacket", host: "host-name", replies: []api.Message{
				&af_packet.AfPacketCreateV3Reply{SwIfIndex: 10},
				&interfaces.SwInterfaceSetFlagsReply{},
				&interfaces.SwInterfaceAddDelAddressReply{},
			}, hostIP: hostIPNet.String(), expectedIndex: 10, expectedReqCount: 3, requests: []api.Message{
				&af_packet.AfPacketCreateV3{
					Mode:            af_packet.AF_PACKET_API_MODE_ETHERNET,
					HostIfName:      "host-name",
					UseRandomHwAddr: true,
				},
				&interfaces.SwInterfaceSetFlags{
					SwIfIndex: 10,
					Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
				},
				&interfaces.SwInterfaceAddDelAddress{
					SwIfIndex: 10,
					IsAdd:     true,
					Prefix:    ip_types.NewAddressWithPrefix(*hostIPNet),
				},
			},
		},
		{
			name: "TestConfigureAfPacketCreateError", host: "host-name", replies: []api.Message{
				&af_packet.AfPacketCreateV3Reply{SwIfIndex: 0, Retval: 1},
			}, hostIP: hostIPNet.String(), expectedErr: "failed to create AF-packet", expectedReqCount: 1,
		},
		{
			name: "TestConfigureAfPacketSetFlagsError", host: "host-name", replies: []api.Message{
				&af_packet.AfPacketCreateV3Reply{SwIfIndex: 10},
				&interfaces.SwInterfaceSetFlagsReply{Retval: 1},
			}, hostIP: hostIPNet.String(), expectedErr: "failed to set the AF-packet link state", expectedReqCount: 2,
		},
		{
			name: "TestConfigureAfPacketAddAddressError", host: "host-name", replies: []api.Message{
				&af_packet.AfPacketCreateV3Reply{SwIfIndex: 10},
				&interfaces.SwInterfaceSetFlagsReply{},
				&interfaces.SwInterfaceAddDelAddressReply{Retval: 1},
			}, hostIP: hostIPNet.String(), expectedErr: "failed to set the AF-packet IP address", expectedReqCount: 3,
		},
		{
			name: "TestConfigureAfPacketBadCIDRError", host: "host-name", replies: []api.Message{
				&af_packet.AfPacketCreateV3Reply{SwIfIndex: 10},
				&interfaces.SwInterfaceSetFlagsReply{},
			}, hostIP: "<invalid-cidr>", expectedErr: "invalid CIDR", expectedReqCount: 3,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := &streamMock{replies: test.replies}
			s := &Stream{Stream: mock}

			var idx interface_types.InterfaceIndex
			idx, err = s.ConfigureAfPacket(test.host, test.hostIP)
			if test.expectedErr != "" {
				g.Expect(err).To(gomega.HaveOccurred())
				g.Expect(err.Error()).To(gomega.ContainSubstring(test.expectedErr))
				return
			}
			g.Expect(err).ToNot(gomega.HaveOccurred())
			g.Expect(idx).To(gomega.Equal(test.expectedIndex))
			g.Expect(s.Stream.(*streamMock).requests).To(gomega.Equal(test.requests))
			g.Expect(s.Stream.(*streamMock).replies).To(gomega.Equal(test.replies))
		})
	}
}

func TestConfigureWireguard(t *testing.T) {
	g := gomega.NewWithT(t)
	_, wgIPNet, err := net.ParseCIDR("20.0.0.1/32")
	g.Expect(err).ToNot(gomega.HaveOccurred())

	privateKey := "QHEuFodNm4SGZPm6iKeJssMuf3Bnw+qVoz4QbPkorlo="
	parsedKey, err := base64.StdEncoding.DecodeString(privateKey)
	g.Expect(err).ToNot(gomega.HaveOccurred())

	tests := []struct {
		name             string
		wgIP             string
		wgSrcIP          string
		requests         []api.Message
		replies          []api.Message
		expectedIndex    interface_types.InterfaceIndex
		expectedErr      string
		expectedReqCount int
	}{
		{
			name: "TestConfigureWireguard", wgIP: "20.0.0.1/32", wgSrcIP: "100.0.0.1", replies: []api.Message{
				&wireguard.WireguardInterfaceCreateReply{SwIfIndex: 20},
				&interfaces.SwInterfaceSetFlagsReply{},
				&interfaces.SwInterfaceAddDelAddressReply{},
				&interfaces.SwInterfaceSetMtuReply{},
			}, expectedIndex: 20, expectedReqCount: 3, requests: []api.Message{
				&wireguard.WireguardInterfaceCreate{
					Interface: wireguard.WireguardInterface{
						Port:       51820,
						PrivateKey: parsedKey,
						SrcIP:      ip_types.NewAddress(net.ParseIP("100.0.0.1")),
					},
				},
				&interfaces.SwInterfaceSetFlags{
					SwIfIndex: 20,
					Flags:     interface_types.IF_STATUS_API_FLAG_ADMIN_UP,
				},
				&interfaces.SwInterfaceAddDelAddress{
					SwIfIndex: 20,
					IsAdd:     true,
					Prefix:    ip_types.NewAddressWithPrefix(*wgIPNet),
				},
				&interfaces.SwInterfaceSetMtu{
					SwIfIndex: 20,
					Mtu:       []uint32{1420},
				},
			},
		},
		{
			name: "TestConfigureWireguardCreateError", wgIP: "20.0.0.1/32", wgSrcIP: "100.0.0.1",
			replies: []api.Message{
				&wireguard.WireguardInterfaceCreateReply{Retval: 1},
			}, expectedErr: "failed to configure wireguard", expectedReqCount: 3,
		},
		{
			name: "TestConfigureWireguardSetFlagsError", wgIP: "20.0.0.1/32", wgSrcIP: "100.0.0.1",
			replies: []api.Message{
				&wireguard.WireguardInterfaceCreateReply{SwIfIndex: 20},
				&interfaces.SwInterfaceSetFlagsReply{Retval: 1},
			}, expectedErr: "failed to set the wireguard link state", expectedReqCount: 3,
		},
		{
			name: "TestConfigureWireguardAddDelAddressError", wgIP: "20.0.0.1/32", wgSrcIP: "100.0.0.1",
			replies: []api.Message{
				&wireguard.WireguardInterfaceCreateReply{SwIfIndex: 20},
				&interfaces.SwInterfaceSetFlagsReply{},
				&interfaces.SwInterfaceAddDelAddressReply{Retval: 1},
			}, expectedErr: "failed to set the wireguard IP address", expectedReqCount: 3,
		},
		{
			name: "TestConfigureWireguardMTUError", wgIP: "20.0.0.1/32", wgSrcIP: "100.0.0.1",
			replies: []api.Message{
				&wireguard.WireguardInterfaceCreateReply{SwIfIndex: 20},
				&interfaces.SwInterfaceSetFlagsReply{},
				&interfaces.SwInterfaceAddDelAddressReply{},
				&interfaces.SwInterfaceSetMtuReply{Retval: 1},
			}, expectedErr: "failed to set the wireguard MTU", expectedReqCount: 3,
		},
		{
			name: "TestConfigureWireguardBadCIDRError", wgIP: "<invalid-cidr>", wgSrcIP: "100.0.0.1",
			replies: []api.Message{
				&wireguard.WireguardInterfaceCreateReply{SwIfIndex: 20},
				&interfaces.SwInterfaceSetFlagsReply{},
			}, expectedErr: "failed to parse", expectedReqCount: 3,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := &streamMock{replies: test.replies}
			s := &Stream{Stream: mock}

			var idx interface_types.InterfaceIndex
			idx, err = s.ConfigureWireguard(test.wgIP, test.wgSrcIP, privateKey)
			if test.expectedErr != "" {
				g.Expect(err).To(gomega.HaveOccurred())
				g.Expect(err.Error()).To(gomega.ContainSubstring(test.expectedErr))
				return
			}
			g.Expect(err).ToNot(gomega.HaveOccurred())
			g.Expect(idx).To(gomega.Equal(test.expectedIndex))
			g.Expect(s.Stream.(*streamMock).requests).To(gomega.Equal(test.requests))
			g.Expect(s.Stream.(*streamMock).replies).To(gomega.Equal(test.replies))
		})
	}
}

func TestConfigureWireguardPeer(t *testing.T) {
	g := gomega.NewWithT(t)
	_, hostIPNet, err := net.ParseCIDR("10.0.0.1/32")
	g.Expect(err).ToNot(gomega.HaveOccurred())

	pskKey := "QdcpNj1BykqkCAQmW7glF7TF72WCjxJr996ks/ok2GQ="
	publicKey := "jz9yvXDhLgmGEMiu40MQlg6CDfM/o9KttquF+lEWkX0="
	parsedPskKey, err := base64.StdEncoding.DecodeString(pskKey)
	parsedPublicKey, err := base64.StdEncoding.DecodeString(publicKey)
	g.Expect(err).ToNot(gomega.HaveOccurred())

	tests := []struct {
		name              string
		wgIP              string
		wgSrcIP           string
		requests          []api.Message
		replies           []api.Message
		hostIP            string
		expectedPeerIndex uint32
		expectedErr       string
		expectedReqCount  int
	}{
		{
			name: "TestConfigureWireguardPeer", wgIP: "10.0.0.1/32", wgSrcIP: "100.0.0.1", replies: []api.Message{
				&wireguard.WireguardPeerAddV2Reply{PeerIndex: 1},
			}, hostIP: hostIPNet.String(), expectedPeerIndex: 1, expectedReqCount: 1, requests: []api.Message{
				&wireguard.WireguardPeerAddV2{
					Peer: wireguard.WireguardPeerV2{
						SwIfIndex:           10,
						PresharedKey:        parsedPskKey,
						PresharedKeySet:     true,
						PublicKey:           parsedPublicKey,
						Endpoint:            ip_types.NewAddress(net.ParseIP("100.0.0.1")),
						Port:                51820,
						AllowedIps:          []ip_types.Prefix{ip_types.NewPrefix(*hostIPNet)},
						PersistentKeepalive: 25,
					},
				},
			},
		},
		{
			name: "TestConfigureWireguardPeerError", wgIP: "10.0.0.1/32", wgSrcIP: "100.0.0.1",
			replies: []api.Message{
				&wireguard.WireguardPeerAddV2Reply{Retval: 1},
			}, hostIP: hostIPNet.String(), expectedErr: "failed to set the wireguard peer", expectedReqCount: 3,
		},
		{
			name: "TestConfigureWireguardPeerIPError", wgIP: "<invalid-cidr>", wgSrcIP: "100.0.0.1",
			replies: []api.Message{
				&wireguard.WireguardPeerAddV2Reply{Retval: 1},
			}, hostIP: hostIPNet.String(), expectedErr: "failed to set the wireguard peer", expectedReqCount: 3,
		},
		{
			name: "TestConfigureWireguardPeerEndpointError", wgIP: "10.0.0.1/32", wgSrcIP: "<invalid-cidr>",
			replies: []api.Message{
				&wireguard.WireguardPeerAddV2Reply{Retval: 1},
			}, hostIP: hostIPNet.String(), expectedErr: "failed to set the wireguard peer", expectedReqCount: 3,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := &streamMock{replies: test.replies}
			s := &Stream{Stream: mock}

			var peerIndex uint32
			peerIndex, err = s.ConfigureWireguardPeer(interface_types.InterfaceIndex(10), "10.0.0.1/32", "100.0.0.1/32",
				pskKey, publicKey)
			if test.expectedErr != "" {
				g.Expect(err).To(gomega.HaveOccurred())
				g.Expect(err.Error()).To(gomega.ContainSubstring(test.expectedErr))
				return
			}
			g.Expect(err).ToNot(gomega.HaveOccurred())
			g.Expect(peerIndex).To(gomega.Equal(test.expectedPeerIndex))
			g.Expect(s.Stream.(*streamMock).requests).To(gomega.Equal(test.requests))
			g.Expect(s.Stream.(*streamMock).replies).To(gomega.Equal(test.replies))
		})
	}
}

func TestRemoveWireguardPeer(t *testing.T) {
	g := gomega.NewWithT(t)

	tests := []struct {
		name             string
		requests         []api.Message
		replies          []api.Message
		peerIndex        uint32
		expectedErr      string
		expectedReqCount int
	}{
		{
			name: "TestRemoveWireguardPeer", replies: []api.Message{
				&wireguard.WireguardPeerRemoveReply{},
			}, peerIndex: 1, expectedReqCount: 1, requests: []api.Message{
				&wireguard.WireguardPeerRemove{PeerIndex: 1},
			},
		},
		{
			name: "TestRemoveWireguardPeerError", replies: []api.Message{
				&wireguard.WireguardPeerRemoveReply{Retval: 1},
			}, peerIndex: 1, expectedErr: "failed to remove the wireguard peer", expectedReqCount: 3, requests: []api.Message{
				&wireguard.WireguardPeerRemove{PeerIndex: 1},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := &streamMock{replies: test.replies}
			s := &Stream{Stream: mock}

			err := s.RemoveWireguardPeer(test.peerIndex)
			if test.expectedErr != "" {
				g.Expect(err).To(gomega.HaveOccurred())
				g.Expect(err.Error()).To(gomega.ContainSubstring(test.expectedErr))
				return
			}
			g.Expect(err).ToNot(gomega.HaveOccurred())
			g.Expect(s.Stream.(*streamMock).requests).To(gomega.Equal(test.requests))
			g.Expect(s.Stream.(*streamMock).replies).To(gomega.Equal(test.replies))
		})
	}
}

func TestWireguardRoute(t *testing.T) {
	g := gomega.NewWithT(t)
	prefixIP, prefixIPNet, err := net.ParseCIDR("10.0.0.2/32")
	g.Expect(err).ToNot(gomega.HaveOccurred())

	tests := []struct {
		name             string
		requests         []api.Message
		replies          []api.Message
		peerIndex        uint32
		expectedErr      string
		expectedReqCount int
	}{
		{
			name: "TestWireguardRoute", replies: []api.Message{
				&ipApi.IPRouteAddDelV2Reply{},
			}, peerIndex: 1, expectedReqCount: 1, requests: []api.Message{
				&ipApi.IPRouteAddDelV2{
					IsAdd: true,
					Route: ipApi.IPRouteV2{
						Prefix: ip_types.NewPrefix(*prefixIPNet),
						NPaths: 1,
						Paths: []fib_types.FibPath{
							{
								SwIfIndex: 20,
								Type:      fib_types.FIB_API_PATH_TYPE_NORMAL,
								Proto:     fib_types.FIB_API_PATH_NH_PROTO_IP4,
								Flags:     fib_types.FIB_API_PATH_FLAG_NONE,
								Nh: fib_types.FibPathNh{
									Address: ip_types.AddressUnionIP4(ip_types.NewIP4Address(prefixIP)),
								},
							},
						},
					},
				},
			},
		},
		{
			name: "TestWireguardRouteError", replies: []api.Message{
				&ipApi.IPRouteAddDelV2Reply{Retval: 1},
			}, peerIndex: 1, expectedErr: "failed to set the wireguard route: error code 1", expectedReqCount: 3,
			requests: []api.Message{
				&ipApi.IPRouteAddDelV2{},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := &streamMock{replies: test.replies}
			s := &Stream{Stream: mock}

			err := s.ConfigureWireguardRoute(interface_types.InterfaceIndex(20), "10.0.0.2/32")
			if test.expectedErr != "" {
				g.Expect(err).To(gomega.HaveOccurred())
				g.Expect(err.Error()).To(gomega.ContainSubstring(test.expectedErr))
				return
			}
			g.Expect(err).ToNot(gomega.HaveOccurred())
			g.Expect(s.Stream.(*streamMock).requests).To(gomega.Equal(test.requests))
			g.Expect(s.Stream.(*streamMock).replies).To(gomega.Equal(test.replies))
		})
	}
}
