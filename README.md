# Quantum-Proof VPP

This demo uses an entropy stream to derive a pre-shared key (PSK) for each WireGuard peer. In WireGuard, the PSK is an
optional parameter that adds an extra layer of encryption on top of the standard key exchange. Deriving it from a
quantum-safe entropy source is intended to improve resistance against future quantum-computing threats.

## Current Caveats

- The entropy stream is currently shared directly between endpoints. The free-tier Qrypt API does not appear to provide
  a beacon or session ID that would let independent nodes retrieve the same entropy stream on their own.

## Future Work

- The PSK should be rotated periodically.
- With the current setup, rotating the PSK would require WireGuard to recreate the tunnel and perform a new handshake
  using the updated key.

## How to Run the Demo

1. Run `make build-qp-vpp` to build the qp-vpp binary
2. Build the qp-vpp docker container with `make build-qp-vpp-image`. The VPP version with wireguard-psk feature enabled
   is pre-configured. The image is tagged as `vpp:wireguard`
3. Start the demo `make run-demo`

## What the Demo Does

1. Starts two VPP endpoints: vpp1 and vpp2.
2. vpp2 starts a server and waits for the entropy stream.
3. vpp1 fetches the entropy stream from Qrypt and forwards it to vpp2.
4. Both endpoints configure a WireGuard interface and peer using a PSK derived from the entropy stream.
5. The demo verifies connectivity by having both VPP instances ping each other.

All interface names, IP addresses, and public/private keys are hardcoded for the purpose of the demo.

## Inspect the Running Demo

Open a shell inside the containers:

```
docker exec vpp1 bash
docker exec vpp2 bash
```

Or inspect the VPP configuration directly:

```
docker exec vpp1 vppctl sh int
docker exec vpp1 vppctl sh wireguard peer
```

