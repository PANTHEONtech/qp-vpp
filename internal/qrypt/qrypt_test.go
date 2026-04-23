package qrypt

import (
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/onsi/gomega"
)

// qryptAPIMock mocks Qrypt-SDK
type qryptAPIMock struct {
	keys map[string][]byte
}

func (q *qryptAPIMock) generateAES(_ uint32) (key []byte, metadata []byte, retVal int) {
	key, meta := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return key, meta, -3
	}
	if _, err := rand.Read(meta); err != nil {
		return key, meta, -3
	}

	q.keys[hex.EncodeToString(meta)] = key
	return key, meta, 0
}

func (q *qryptAPIMock) generateAESFromMeta(metadata []byte) (key []byte, retVal int) {
	key, ok := q.keys[hex.EncodeToString(metadata)]
	if !ok {
		return nil, -1
	}
	return key, 0
}

func TestGenerateAES(t *testing.T) {
	g := gomega.NewWithT(t)

	security := &Security{qryptAPI: &qryptAPIMock{keys: make(map[string][]byte)}}

	// generate new key
	key, metadata, err := security.GenerateAES(60)
	g.Expect(err).ToNot(gomega.HaveOccurred())
	g.Expect(key).ToNot(gomega.BeNil())
	g.Expect(metadata).ToNot(gomega.BeNil())

	// re-generate the key
	regenKey, err := security.GenerateAESFromMeta(metadata)
	g.Expect(err).ToNot(gomega.HaveOccurred())
	g.Expect(regenKey).ToNot(gomega.BeNil())
	g.Expect(key).To(gomega.Equal(regenKey))

	// re-generate the key from nonexisting metadata
	invalidMeta := make([]byte, 32)
	_, err = rand.Read(invalidMeta)
	g.Expect(err).ToNot(gomega.HaveOccurred())
	_, err = security.GenerateAESFromMeta(invalidMeta)
	g.Expect(err).To(gomega.HaveOccurred())
}
