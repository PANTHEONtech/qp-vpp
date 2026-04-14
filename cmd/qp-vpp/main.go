package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"

	"go.fd.io/govpp/adapter"
)

var (
	vppIndex = flag.Int("vpp-index", 0, "VPP index")
	token    = flag.String("token", "", "Qrypt token")
)

// QP keeps the data to configure quantum-proof wireguard VPP
type QP struct {
	s *vppStream

	hostIfName string
	hostIfIP   string

	wireguardIfIP   string
	wireguardSrcIP  string
	wireguardPeerIP string
	endpointIP      string

	pskKey     string
	publicKey  string
	privateKey string
}

func main() {
	flag.Parse()

	// connect to the VPP
	s, err := newVppStream(adapter.DefaultBinapiSocket)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer func() {
		if err = s.Close(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	}()

	var qp *QP
	fmt.Printf("VPP index %d\n", *vppIndex)
	switch *vppIndex {
	case 1:
		var entropy []byte
		// VPP-1 reads the entropy stream using Qrypt API and shares it with the VPP-2.
		// TODO: figure out how to get the same entropy stream on both sides only using Qrypt API (beacons, session IDs?)
		qp = newQP1(s)
		fmt.Print("VPP-1: Reading quantum entropy\n")
		entropy, err = getEntropy()
		if err != nil {
			fmt.Println("VPP-1: failed to get entropy stream: ", err)
		}
		var resp *http.Response
		fmt.Print("VPP-1: Sharing quantum entropy with VPP-2\n")
		resp, err = http.Post("http://172.30.0.3:7007", "application/json", bytes.NewBuffer(entropy))
		if err != nil {
			fmt.Println("VPP-1: failed to send entropy stream to VPP-2: ", err)
			os.Exit(1)
		}
		var es EntropyStream
		if err = json.Unmarshal(entropy, &es); err != nil {
			fmt.Println("VPP-1: failed to unmarshall VPP-2 reply: ", err)
			os.Exit(1)
		}
		if qp.pskKey, err = es.derivePSK(); err != nil {
			fmt.Println("VPP-1: failed to derive psk key: ", err)
			os.Exit(1)
		}
		defer func() {
			if err = resp.Body.Close(); err != nil {
				fmt.Println("VPP-1: failed to close the response body: ", err)
				os.Exit(1)
			}
		}()
	case 2:
		// VPP-2 constructs the PSK key using the entropy stream retrieved from VPP-1
		qp = newQP2(s)
		keyChan := make(chan string)
		fmt.Print("VPP-2: Receiving quantum entropy from VPP-1\n")
		go func() {
			if err = http.ListenAndServe(":7007", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var resp EntropyStream
				body, _ := io.ReadAll(r.Body)
				if err = json.Unmarshal(body, &resp); err != nil {
					fmt.Print("VPP-2: failed to parse JSON: %w", err)
					os.Exit(1)
				}
				if _, err = w.Write([]byte("OK")); err != nil {
					fmt.Println("VPP-2: failed to write response: ", err)
					os.Exit(1)
				}
				var pskKey string
				if pskKey, err = resp.derivePSK(); err != nil {
					fmt.Println("VPP-2: failed to derive psk key: ", err)
					os.Exit(1)
				}
				keyChan <- pskKey
			})); err != nil {
				fmt.Println("VPP-2: failed to receive entropy stream from VPP-1 ")
				os.Exit(1)
			}
		}()
		qp.pskKey = <-keyChan
	default:
		fmt.Println("invalid VPP QP index, use 1 & 2")
		os.Exit(1)
	}

	// Leak the key for demo purposes
	fmt.Printf("VPP-%d: Generated PSK key %s\n", *vppIndex, qp.pskKey)

	// Configure VPP + wireguard peer with PSK
	fmt.Printf("VPP-%d: Configuring AF-packet ...\n", *vppIndex)
	_, err = qp.s.configureAfPacket(qp.hostIfName, qp.hostIfIP)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Printf("VPP-%d: Configuring wireguard ...\n", *vppIndex)
	wgIfIdx, err := qp.s.configureWireguard(qp.wireguardIfIP, qp.wireguardSrcIP, qp.privateKey)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Printf("VPP-%d: Configuring peer ...\n", *vppIndex)
	err = qp.s.configureWireguardPeer(wgIfIdx, qp.wireguardPeerIP, qp.endpointIP, qp.pskKey, qp.publicKey)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	err = qp.s.configureWireguardRoute(wgIfIdx, qp.wireguardPeerIP)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Printf("VPP-%d: Done\n", *vppIndex)
}

// QP VPP 1
func newQP1(s *vppStream) *QP {
	return &QP{
		s:               s,
		hostIfName:      "veth1",
		hostIfIP:        "172.30.0.10/24",
		wireguardIfIP:   "192.168.100.1/30",
		wireguardSrcIP:  "172.30.0.10",
		wireguardPeerIP: "192.168.100.2/30",
		endpointIP:      "172.30.0.11/24",
		publicKey:       "jz9yvXDhLgmGEMiu40MQlg6CDfM/o9KttquF+lEWkX0=",
		privateKey:      "QHEuFodNm4SGZPm6iKeJssMuf3Bnw+qVoz4QbPkorlo=",
	}
}

// QP VPP 2
func newQP2(s *vppStream) *QP {
	return &QP{
		s:               s,
		hostIfName:      "veth2",
		hostIfIP:        "172.30.0.11/24",
		wireguardIfIP:   "192.168.100.2/30",
		wireguardSrcIP:  "172.30.0.11",
		wireguardPeerIP: "192.168.100.1/30",
		endpointIP:      "172.30.0.10/24",
		publicKey:       "QdcpNj1BykqkCAQmW7glF7TF72WCjxJr996ks/ok2GQ=",
		privateKey:      "SPvhY9/8jJL4pvTW0t0disfF7T+mYcxZx8VGICir30M=",
	}
}

// EntropyStream is the Qrypt entropy response format
type EntropyStream struct {
	Random []string `json:"random"`
	Size   int      `json:"size"`
}

func getEntropy() ([]byte, error) {
	url := "https://api-eus.qrypt.com/api/v1/quantum-entropy"
	cmd := exec.Command("curl", "-s", "-f", "-H", "Authorization: Bearer "+*token, url)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to retrieve Qrypt entropy: %v", err)
	}
	return stdout.Bytes(), nil
}

func (es *EntropyStream) derivePSK() (key string, err error) {
	hkdfKey, errKey := hkdf.Key(sha256.New, parseKey(es.Random[0]), []byte("wireguard-qp-salt"), "", 32)
	if errKey != nil {
		return "", fmt.Errorf("failed to generate HKDF: %v", errKey)
	}
	return base64.StdEncoding.EncodeToString(hkdfKey), nil

}
