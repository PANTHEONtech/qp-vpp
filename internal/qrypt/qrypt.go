package qrypt

import (
	"encoding/hex"
	"fmt"
)

// Qrypt error codes
const (
	Unknown             = -1
	InvalidArgument     = -2
	SystemError         = -3
	CannotDownload      = -4
	DataCorrupted       = -5
	IncompatibleVersion = -6
)

// Security is the Qrypt security top-level handler
type Security struct {
	ptr *securityC
}

// SymmetricKey is the AES key + metadata
type SymmetricKey string

// Metadata to generate the same AES as the parent SymmetricKey that populated it
type Metadata []byte

// NewSecurity initializes the new Qrypt security client
func NewSecurity(token string) (security *Security, err error) {
	security = new(Security)

	var code int
	if security.ptr, code = newSecurity(token); code != 0 {
		return nil, fmt.Errorf("failed to create qrypt security `qrypt_security_create`: %v", getCodeError(code))
	}
	return security, nil
}

// GenerateAES generates new AES/PSK key with metadata. The metadata validity is defined by the TTL
func (s *Security) GenerateAES(ttl uint32) (key SymmetricKey, metadata Metadata, err error) {
	var code int
	var byteKey []byte
	byteKey, metadata, code = s.ptr.generateAES(ttl)
	if code != 0 {
		return "", nil, fmt.Errorf("failed to generate AES `qrypt_security_gen_init_aes`: %v", getCodeError(code))
	}
	return SymmetricKey(hex.EncodeToString(byteKey)), metadata, nil
}

// GenerateAESFromMeta generates AES/PSK key from the provided metadata (while they are valid)
func (s *Security) GenerateAESFromMeta(metadata Metadata) (key SymmetricKey, err error) {
	var code int
	var byteKey []byte
	byteKey, code = s.ptr.generateAESFromMeta(metadata)
	if code != 0 {
		return "", fmt.Errorf("failed to generate AES `qrypt_security_gen_sync`: %v", getCodeError(code))
	}
	return SymmetricKey(hex.EncodeToString(byteKey)), nil
}

func getCodeError(code int) error {
	switch code {
	case Unknown:
		return fmt.Errorf("unknown error (code %d)", code)
	case InvalidArgument:
		return fmt.Errorf("invalid argument (code %d)", code)
	case SystemError:
		return fmt.Errorf("system error (code %d)", code)
	case CannotDownload:
		return fmt.Errorf("cannot download (code %d)", code)
	case DataCorrupted:
		return fmt.Errorf("data corrupted (code %d)", code)
	case IncompatibleVersion:
		return fmt.Errorf("incompatible (code %d)", code)
	default:
		return fmt.Errorf("unknown code %d", code)
	}
}
