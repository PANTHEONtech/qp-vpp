#!/bin/bash

set -eo pipefail

VPP_API_JSON="/usr/local/share/vpp/api"
VPP_API_GO="go-api"
go build -o . go.fd.io/govpp/cmd/binapi-generator
./binapi-generator --input "${VPP_API_JSON}" \
    --output-dir "${VPP_API_GO}" \
    --import-prefix="quantum-wireguard/go-api" \
    --no-source-path-info \
    --no-version-info