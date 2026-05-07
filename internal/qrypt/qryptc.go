package qrypt

/*
#cgo CFLAGS: -I${SRCDIR}/../../qrypt-sdk/linux-x86_64/c/include
#cgo LDFLAGS: -L${SRCDIR}/../../qrypt-sdk/linux-x86_64/c/lib -lQryptSecurityC -Wl,-rpath=/usr/local/lib/qrypt

#include "QryptSecurityC/qryptsecurity_c.h"
#include <stdlib.h>
*/
import "C"
import (
	"unsafe"
)

// This file contains all interactions with the CGO

// Static QDEA infrastructure - temporary solution.
// When set, the SDK skips the directory service lookup and talks to these
// servers directly. The t_g/t_f/t_a/t_p values describe the assumed trust
// model of this fleet (9 good, 0 faulty, 0 malicious, 1 curious).
var staticQDEAServers = []string{
	"qdea-1-aws-eastus.qrypt.com",
	"qdea-2-aws-eastus.qrypt.com",
	"qdea-3-aws-eastus.qrypt.com",
	"qdea-4-aws-eastus.qrypt.com",
	"qdea-5-aws-eastus.qrypt.com",
	"qdea-6-aws-eastus.qrypt.com",
	"qdea-7-aws-eastus.qrypt.com",
	"qdea-8-aws-eastus.qrypt.com",
	"qdea-9-aws-eastus.qrypt.com",
	"qdea-10-aws-eastus.qrypt.com",
}

const (
	staticQDEATg = 9
	staticQDEATf = 0
	staticQDEATa = 0
	staticQDEATp = 1
)

// Qrypt-SDK
type qryptAPI interface {

	// generates new AES key with respective metadata
	generateAES(ttl uint32) (key []byte, metadata []byte, retVal int)

	// re-generates AES key from metadata
	generateAESFromMeta(metadata []byte) (key []byte, retVal int)
}

type securityC struct {
	ptr C.qrypt_security_t
}

func newSecurity(token string) (*securityC, int) {
	var sc C.qrypt_security_t
	if ret := C.qrypt_security_create(&sc); ret != 0 {
		return nil, int(ret)
	}

	cToken := C.CString(token)
	defer C.free(unsafe.Pointer(cToken))

	n := len(staticQDEAServers)
	cServersArr := C.malloc(C.size_t(n) * C.size_t(unsafe.Sizeof(uintptr(0))))
	defer C.free(cServersArr)

	cServers := unsafe.Slice((**C.char)(cServersArr), n)
	for i, s := range staticQDEAServers {
		cServers[i] = C.CString(s)
	}
	defer func() {
		for i := 0; i < n; i++ {
			C.free(unsafe.Pointer(cServers[i]))
		}
	}()

	cfg := C.client_config_t{
		custom_http_client:   nil,
		ca_cert_path:         nil,
		static_servers:       (**C.char)(cServersArr),
		static_servers_count: C.int(n),
		static_servers_tg:    C.int(staticQDEATg),
		static_servers_tf:    C.int(staticQDEATf),
		static_servers_ta:    C.int(staticQDEATa),
		static_servers_tp:    C.int(staticQDEATp),
		auth_header_type:     C.int(C.XAPI_AUTH),
		user_agent:           nil,
	}

	ret := C.qrypt_security_initialize_client_config(
		&sc,
		cToken,
		C.size_t(len(token)),
		cfg,
	)

	return &securityC{ptr: sc}, int(ret)
}

func (sc *securityC) generateAES(ttl uint32) (key []byte, metadata []byte, retVal int) {
	kc := newKeyConfig(ttl)
	sk := newSymmetricKey(nil, nil)
	defer sk.free()

	ret := C.qrypt_security_gen_init_aes(&sc.ptr, sk.ptr, kc.ptr)

	key = C.GoBytes(unsafe.Pointer(sk.ptr.key), C.int(sk.ptr.key_size))
	if sk.ptr.metadata != nil && sk.ptr.metadata_size > 0 {
		metadata = C.GoBytes(unsafe.Pointer(sk.ptr.metadata), C.int(sk.ptr.metadata_size))
	}

	return key, metadata, int(ret)
}

func (sc *securityC) generateAESFromMeta(metadata []byte) (key []byte, retVal int) {
	sk := newSymmetricKey(nil, metadata)
	defer sk.free()

	ret := C.qrypt_security_gen_sync(&sc.ptr, sk.ptr)

	return C.GoBytes(unsafe.Pointer(sk.ptr.key), C.int(sk.ptr.key_size)), int(ret)
}

type symmetricKey struct {
	ptr  *C.symmetric_key_data_t
	free func()
}

func newSymmetricKey(key, metadata []byte) *symmetricKey {
	sk := new(symmetricKey)
	var skdC C.symmetric_key_data_t
	sk.ptr = &skdC

	keyC := C.CBytes(key)
	sk.ptr.key = (*C.char)(keyC)
	sk.ptr.key_size = C.size_t(len(key))

	var metaC unsafe.Pointer
	if len(metadata) > 0 {
		metaC = C.CBytes(metadata)
		sk.ptr.metadata = (*C.uint8_t)(metaC)
		sk.ptr.metadata_size = C.size_t(len(metadata))
	}

	sk.free = func() {
		C.free(keyC)
		if metaC != nil {
			C.free(metaC)
		}
	}

	return sk
}

type keyConfig struct {
	ptr C.key_config_t
}

func newKeyConfig(ttl uint32) *keyConfig {
	kc := new(keyConfig)
	var keyConfigC C.key_config_t
	kc.ptr = keyConfigC

	keyConfigC.ttl = C.uint32_t(ttl)

	return kc
}
