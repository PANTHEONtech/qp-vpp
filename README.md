# Quantum-proof VPP

The idea is to use the entropy stream to generate pre-shared key, that would be provided to each wireguard peer. PSK is
optional parameter that offers further wireguard traffic encryption, and provisioning it using entropy stream-generated
provides protection against threat from quantum computers.

Current caveats:
* The entropy stream is being shared between endpoints, as there seems to be no beacon/sesson ID in free-tier Qrypt API
  that would ensure the same entropy being retrieved on independent nodes. Without the input key material (that is 
  currently hardcoded) the stream itself is useless, but this is not the best approach.
* VPP wireguard plugin does not support PSK. Until the patch is accepted, `wireguard.patch` is applied to the container
  node.

Further work: 
* The PSK is supposed to be rotated. With the current setup, wireguard would have to recreate the tunnel and re-do
  handshake with the new PSK. 

## How to run the demo

1. Build the `qp-vpp` binary. Go into cmd/qp-vpp and run `go build`
2. Build the docker image with `docker build .`. Image is build with VPP which API is compatible with the one in the 
   repository, the wireguard patch is applied and necessary files (binary, startup.conf) are copied inside. When the 
   image is built, tag it `docker tag <image-id> vpp:wireguard` (or whatever you like, but then don't forget to change 
   the image tag in `demo.sh`)
3. Start the demo `sudo ./demo.sh`

The demo does the following:
1. Starts two VPP endpoints, VPP1 & VPP 2
2. VPP2 will open a server, and waits for the entropy stream
3. VPP1 fetches the entropy stream from Qrypt and passes it to VPP2
4. Both configure wireguard interface and peer with the PSK generated from the entropy stream. All interface names, IP 
   addresses, public and private keys are hardcoded so don't worry about that.
5. Both VPPs ping each other to make sure the connection works.

You can then look into both containers and inspect the configuration by yourself.
```
docker exec vpp1 bash
docker exec vpp2 bash
```

Or

```
docker exec vpp1 vppctl sh int
docker exec vpp1 vppctl sh wireguard peer
```

