#!/bin/bash

set -eo pipefail

LOCAL_VPP_API_JSON="json-api"
LOCAL_VPP_API_GO="go-api"
go build -o . go.fd.io/govpp/cmd/binapi-generator
./binapi-generator --input "${LOCAL_VPP_API_JSON}" \
    --output-dir "${LOCAL_VPP_API_GO}" \
    --import-prefix="quantum-wireguard/go-api" \
    --no-source-path-info \
    --no-version-info