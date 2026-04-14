#!/bin/bash

if [ "$EUID" -ne 0 ]; then
  echo "This script must be run as root." >&2
  exit 1
fi

echo "Deleting old containers and starting new ..."
docker rm -f vpp1 vpp2 || true
docker network rm wireguard-net || true
docker network create wireguard-net --subnet 172.30.0.0/24 || true

sleep 2

docker run -id --privileged --name vpp1 --net wireguard-net --ip 172.30.0.2 --cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 vpp:wireguard
docker run -id --privileged --name vpp2 --net wireguard-net --ip 172.30.0.3 --cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 vpp:wireguard

vpp1_pid=$(docker inspect -f '{{.State.Pid}}' vpp1)
vpp2_pid=$(docker inspect -f '{{.State.Pid}}' vpp2)

echo "Configuring veth"
ip link add veth1 type veth peer name veth2
ip link set veth1 netns ${vpp1_pid}
ip link set veth2 netns ${vpp2_pid}

sleep 2

echo "Starting QP-VPP"
# you can use this token while it works, or create your own Qrypt account and replace it with a new one
BEARER_TOKEN="eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjlkYjE3Y2E4ZjE4YzRmZTA5ZjQ2OTBjNzNjNTAyNTMzIn0.eyJleHAiOjE4MDA1MzIzODAsIm5iZiI6MTc2ODk5NjM4MCwiaXNzIjoiQVVUSCIsImlhdCI6MTc2ODk5NjM4MCwiZ3JwcyI6WyJQVUIiXSwiYXVkIjpbIlJQUyJdLCJybHMiOlsiUk5EVVNSIl0sImNpZCI6Ikl0ZzVpU2o4UUhOM0hnbktzMHF6SCIsImR2YyI6IjU2NGQyM2FhZGRmYzQzYzk4NDE0MzNiZTBjNzRhMjVlIiwianRpIjoiMDBlNDVmNDFmMmFlNDlkNWIyN2Y2ZTdmNDY1Y2FlYzgiLCJ0eXAiOjN9.Dn12qVFU56UD-vXeeTTS5SqxrIWFPsIb8wVYWP4Bb9XfgjhlQLCD24QLrn1nLvdsRwC_6PUI0rfLqC4PpAR4Cw"
docker exec vpp2 /bin/qp-vpp --vpp-index=2 &
sleep 5
docker exec vpp1 /bin/qp-vpp --vpp-index=1 -token=${BEARER_TOKEN} &

sleep 5

echo "Testing connection ..."
docker exec vpp1 vppctl ping 192.168.100.2 repeat 10
docker exec vpp2 vppctl ping 192.168.100.1 repeat 10
