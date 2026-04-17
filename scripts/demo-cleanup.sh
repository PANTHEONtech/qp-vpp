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

echo "Delete any previous demo setup"
remove_container qp-vpp-1
remove_container qp-vpp-2
remove_network wireguard-net
sudo ip link delete veth1 type veth peer name veth2 >/dev/null 2>&1

sleep 2
