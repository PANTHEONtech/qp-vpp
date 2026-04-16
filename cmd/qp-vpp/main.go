package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"quantum-wireguard/internal/qpvpp"
	"quantum-wireguard/internal/qrypt"
	"quantum-wireguard/internal/vpp"

	"go.fd.io/govpp/adapter"
	"gopkg.in/yaml.v3"
)

// the file path with the Qrypt token
var (
	configFilePath = flag.String("config-file-path", "", "Qrypt token file path")
	tokenFilePath  = flag.String("token-file-path", "", "Qrypt token file path")
)

// porto all synchronizer instances listen to
const syncPort = 7007

// QP keeps the data to configure quantum-proof wireguard VPP
type QP struct {
	c *qpvpp.Config
	s *vpp.Stream

	qryptClient *qrypt.Security

	disconnectFunc func()
}

func main() {
	flag.Parse()

	qp := newQP()
	defer qp.disconnectFunc()

	fmt.Printf("%s initialized\n", qp.c.QPName)
	var err error
	var key qrypt.SymmetricKey
	var metadata qrypt.Metadata
	if qp.c.Initiator {
		fmt.Printf("%s is the initiator\n", qp.c.QPName)
		if key, metadata, err = qp.qryptClient.GenerateAES(60); err != nil { // metadata ttl
			logError(qp.c.QPName, err)
		}
		fmt.Printf("%s: synchronize metadata ... \n", qp.c.QPName)
		if err = synchronizeMetadata(metadata, qp.c.SynchronizerIPs); err != nil {
			logError(qp.c.QPName, err)
		}
	} else {
		fmt.Printf("%s is key synchronizer (BLAST key replication), waiting for metadata ...\n", qp.c.QPName)
		metadataRecvChan := make(chan qrypt.Metadata)
		errChan := make(chan error)
		go openMetadataListener(metadataRecvChan, errChan)
		select {
		case metadata = <-metadataRecvChan:
			if key, err = qp.qryptClient.GenerateAESFromMeta(metadata); err != nil {
				logError(qp.c.QPName, err)
			}
			break
		case err = <-errChan:
			logError(qp.c.QPName, err)
		}
		if key == "" {
			logError(qp.c.QPName, fmt.Errorf("the AES/PSK key is empty"))
		}
	}

	// Leak the key for display purposes
	fmt.Printf("%s AES/PSK key (initiator: %t): %s\n", qp.c.QPName, qp.c.Initiator, key)

	// Configure VPP + wireguard peer with PSK
	fmt.Printf("%s configures VPP\n", qp.c.QPName)
	_, err = qp.s.ConfigureAfPacket(qp.c.HostIfName, qp.c.HostIfIp)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	wgIfIdx, err := qp.s.ConfigureWireguard(qp.c.WgIfIP, qp.c.WgSrcIP, qp.c.PrivateKey)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	err = qp.s.ConfigureWireguardPeer(wgIfIdx, qp.c.WgPeerIP, qp.c.EndpointIP, string(key), qp.c.PublicKey)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	err = qp.s.ConfigureWireguardRoute(wgIfIdx, qp.c.WgPeerIP)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Printf("%s is done\n", qp.c.QPName)
}

// read the file with the token verify and return it
// empty token is valid value, in that case the QP opens Qrypt metadata listener
func parseFlags() (*qpvpp.Config, string, error) {
	byteConfig, err := os.ReadFile(*configFilePath)
	if err != nil {
		return nil, "", err
	}

	var config qpvpp.Config
	if err = yaml.Unmarshal(byteConfig, &config); err != nil {
		return nil, "", err
	}
	byteToken, err := os.ReadFile(*tokenFilePath)
	if err != nil {
		return nil, "", err
	}

	return &config, string(byteToken), nil
}

// init the QP instance
func newQP() *QP {
	config, token, err := parseFlags()
	if err != nil {
		logError("Init", err)
	}
	if config == nil {
		logError("Init", fmt.Errorf("config is empty"))
	}
	if token == "" {
		logError("Init", fmt.Errorf("token is empty"))
	}
	qryptClient, err := qrypt.NewSecurity(token)
	if err != nil {
		logError("Init", err)
	}
	stream, disconnectFunc := connectVPP(adapter.DefaultBinapiSocket)

	return &QP{
		c:              config,
		qryptClient:    qryptClient,
		s:              stream,
		disconnectFunc: disconnectFunc,
	}
}

// connectVPP to VPP and return the function close the connection stream afterward
func connectVPP(socket string) (*vpp.Stream, func()) {
	// connect to the VPP
	s, err := vpp.NewStream(socket)
	if err != nil {
		logError("VPP Init", err)
	}
	return s, func() {
		if err = s.Close(); err != nil {
			logError("VPP Init", err)
		}
	}
}

// shares metadata with all remote synchronizer IPs
func synchronizeMetadata(metadata qrypt.Metadata, synchronizerIPs []string) error {
	var err error
	for _, synchronizerIP := range synchronizerIPs {
		url := fmt.Sprintf("http://%s:%d", synchronizerIP, syncPort)
		fmt.Printf(" > sent to %s\n", url)
		var response *http.Response

		response, err = http.Post(url, "application/octet-stream", bytes.NewReader(metadata))
		if err != nil {
			return fmt.Errorf("failed to send metadata to %s: %v", synchronizerIP, err)
		}
		if err = response.Body.Close(); err != nil {
			return fmt.Errorf("failed to close %s response body: %v", synchronizerIP, err)
		}
	}
	return nil
}

// listen for metadata from some other QP instance
func openMetadataListener(metadataRecvChan chan<- qrypt.Metadata, errChan chan<- error) {
	if err := http.ListenAndServe(fmt.Sprintf(":%d", syncPort),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			metadata, err := io.ReadAll(r.Body)
			if err != nil {
				errChan <- fmt.Errorf("failed to read metadata body: %v", err)
			}
			if _, err = w.Write([]byte("OK")); err != nil {
				errChan <- fmt.Errorf("failed to write metadata response: %v", err)
			}
			metadataRecvChan <- metadata
		})); err != nil {
		errChan <- fmt.Errorf("failed to receive entropy stream")
	}
}

func logError(name string, err error) {
	fmt.Println(name + ": " + err.Error())
	os.Exit(1)
}
