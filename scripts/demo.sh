#!/bin/bash

if [ "$EUID" -ne 0 ]; then
  echo "This script must be run as root." >&2
  exit 1
fi

remove_container() {
    local name=$1
    if docker container inspect "$name" >/dev/null 2>&1; then
        docker rm -f "$name"
    fi
}

remove_network() {
    local name=$1
    if docker network inspect "$name" >/dev/null 2>&1; then
        docker network rm "$name"
    fi
}

echo "First, delete any previous setup"
remove_container qp-vpp-1
remove_container qp-vpp-2
remove_network wireguard-net
sudo ip link delete veth1 type veth peer name veth2 >/dev/null 2>&1

sleep 2

echo "Deploy qp-vpp endpoints"
docker network create wireguard-net --subnet 172.30.0.0/24 >/dev/null
docker run -id --privileged --name qp-vpp-1 --net wireguard-net --ip 172.30.0.2 --cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 vpp:wireguard >/dev/null
docker run -id --privileged --name qp-vpp-2 --net wireguard-net --ip 172.30.0.3 --cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 vpp:wireguard >/dev/null

vpp1_pid=$(docker inspect -f '{{.State.Pid}}' qp-vpp-1)
vpp2_pid=$(docker inspect -f '{{.State.Pid}}' qp-vpp-2)

echo "Configure local veth to connect endpoints"
ip link add veth1 type veth peer name veth2
ip link set veth1 netns ${vpp1_pid}
ip link set veth2 netns ${vpp2_pid}

sleep 2

echo "Starting QP-VPP service"
# you can use this token while it works, or create your own Qrypt account and replace it with a new one
docker exec qp-vpp-1 /bin/qp-vpp -config-file-path=/etc/qrypt/qp-vpp-1.yaml -token-file-path=/etc/qrypt/token &
docker exec qp-vpp-2 /bin/qp-vpp -config-file-path=/etc/qrypt/qp-vpp-2.yaml -token-file-path=/etc/qrypt/token &

sleep 10

echo "Testing connection secured by Qrypt"
docker exec qp-vpp-1 vppctl ping 192.168.100.2 repeat 10
docker exec qp-vpp-2 vppctl ping 192.168.100.1 repeat 10
