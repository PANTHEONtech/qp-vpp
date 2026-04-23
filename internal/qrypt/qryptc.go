package qrypt

/*
#cgo CFLAGS: -I/usr/local/include/qrypt
#cgo LDFLAGS: -L/usr/local/lib/qrypt -lQryptSecurityC -Wl,-rpath=/usr/local/lib/qrypt

#include "qryptsecurity_c.h"
#include <stdlib.h>
*/
import "C"
import (
	"unsafe"
)

// This file contains all interactions with the CGO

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

	ret := C.qrypt_security_initialize(
		&sc,
		cToken,
		C.size_t(len(token)),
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
