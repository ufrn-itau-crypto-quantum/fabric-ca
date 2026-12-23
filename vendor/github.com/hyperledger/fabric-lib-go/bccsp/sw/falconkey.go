/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package sw

import (
	"crypto/sha256"
	"errors"

	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
)

type falconPrivateKey struct {
	privKey *falcon.PrivateKey
}

// Bytes returns an error: the private key is not exported.
func (k *falconPrivateKey) Bytes() ([]byte, error) {
	return nil, errors.New("Not supported.")
}

func (k *falconPrivateKey) SKI() []byte {
	if k.privKey == nil {
		return nil
	}
	return falconSKI(k.privKey.PublicKey())
}

func (k *falconPrivateKey) Symmetric() bool {
	return false
}

func (k *falconPrivateKey) Private() bool {
	return true
}

func (k *falconPrivateKey) PublicKey() (bccsp.Key, error) {
	if k.privKey == nil {
		return nil, errors.New("Error casting Falcon public key")
	}
	return &falconPublicKey{k.privKey.PublicKey()}, nil
}

type falconPublicKey struct {
	pubKey *falcon.PublicKey
}

// Bytes returns the SubjectPublicKeyInfo DER.
func (k *falconPublicKey) Bytes() ([]byte, error) {
	return falcon.MarshalPKIXPublicKey(k.pubKey)
}

func (k *falconPublicKey) SKI() []byte {
	if k.pubKey == nil {
		return nil
	}
	return falconSKI(k.pubKey)
}

func (k *falconPublicKey) Symmetric() bool {
	return false
}

func (k *falconPublicKey) Private() bool {
	return false
}

func (k *falconPublicKey) PublicKey() (bccsp.Key, error) {
	return k, nil
}

// falconSKI is the SHA-256 of the raw public key. The private key and the public key of a pair
// have the same SKI.
func falconSKI(pub *falcon.PublicKey) []byte {
	sum := sha256.Sum256(pub.Bytes())
	return sum[:]
}
