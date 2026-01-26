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


