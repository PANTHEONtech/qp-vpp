#!/bin/bash

if [ "$EUID" -ne 0 ]; then
  echo "This script must be run as root." >&2
  exit 1
fi

echo "Deleting old containers and starting new ..."
docker rm -f vpp1 vpp2

docker run -id --privileged --name vpp1 --net wireguard-net --ip 172.30.0.2 --cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 vpp:wireguard.2
docker run -id --privileged --name vpp2 --net wireguard-net --ip 172.30.0.3 --cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 vpp:wireguard.2

sleep 5

# configure both nodes
echo "Configuring connection ..."
vpp1_pid=$(docker inspect -f '{{.State.Pid}}' vpp1)
vpp2_pid=$(docker inspect -f '{{.State.Pid}}' vpp2)

ip link add veth1 type veth peer name veth2
ip link set veth1 netns ${vpp1_pid}
ip link set veth2 netns ${vpp2_pid}

docker exec vpp1 ip link set veth1 up
docker exec vpp1 vppctl create host-interface name veth1
docker exec vpp1 vppctl set interface state host-veth1 up
docker exec vpp1 vppctl set interface ip address host-veth1 172.30.0.10/24
docker exec vpp1 vppctl wireguard create listen-port 51820 private-key QHEuFodNm4SGZPm6iKeJssMuf3Bnw+qVoz4QbPkorlo= src 172.30.0.10
docker exec vpp1 vppctl set interface state wg0 up
docker exec vpp1 vppctl set interface ip address wg0 192.168.100.1/30
docker exec vpp1 vppctl wireguard peer add wg0 preshared-key PSssMuf3BQ0p5d2x4N1p3a0VqN0V3Q2tVZzZ5d0pWbA= public-key jz9yvXDhLgmGEMiu40MQlg6CDfM/o9KttquF+lEWkX0= endpoint 172.30.0.11 dst-port 51820 allowed-ip 192.168.100.2/32 persistent-keepalive 25
docker exec vpp1 vppctl set interface mtu packet 1420 wg0
docker exec vpp1 vppctl ip route add 192.168.100.2/32 via wg0

docker exec vpp2 ip link set veth2 up
docker exec vpp2 vppctl create host-interface name veth2
docker exec vpp2 vppctl set interface state host-veth2 up
docker exec vpp2 vppctl set interface ip address host-veth2 172.30.0.11/24
docker exec vpp2 vppctl wireguard create listen-port 51820 private-key SPvhY9/8jJL4pvTW0t0disfF7T+mYcxZx8VGICir30M= src 172.30.0.11
docker exec vpp2 vppctl set interface state wg0 up
docker exec vpp2 vppctl set interface ip address wg0 192.168.100.2/30
docker exec vpp2 vppctl wireguard peer add wg0 preshared-key PSssMuf3BQ0p5d2x4N1p3a0VqN0V3Q2tVZzZ5d0pWbA= public-key QdcpNj1BykqkCAQmW7glF7TF72WCjxJr996ks/ok2GQ= endpoint 172.30.0.10 dst-port 51820 allowed-ip 192.168.100.1/32 persistent-keepalive 25
docker exec vpp2 vppctl ip route add 192.168.100.1/32 via wg0
docker exec vpp2 vppctl set interface mtu packet 1420 wg0

sleep 5

# test wireguard connection
echo "Testing connection ..."
docker exec vpp1 vppctl ping 192.168.100.2 repeat 10
docker exec vpp2 vppctl ping 192.168.100.1 repeat 10
