#!/bin/bash

if [ "$EUID" -ne 0 ]; then
  echo "This script must be run as root." >&2
  exit 1
fi

# If you run the script by hand, make sure all containers from previous runs are gone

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
docker exec qp-vpp-1 vppctl ping 192.168.100.2 repeat 100 &
docker exec qp-vpp-2 vppctl ping 192.168.100.1 repeat 100 &

wait
