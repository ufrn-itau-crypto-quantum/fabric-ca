/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon

import (
	"crypto"
	"encoding/asn1"

	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext"
	"github.com/pkg/errors"
)

func init() {
	pkixext.Register(scheme{})
}

// scheme is the Falcon entry of the pkixext registry. Each OID names one parameter set, both for
// the key and for the signature it produces.
type scheme struct{}

func (scheme) Name() string {
	return "Falcon"
}

func (scheme) OIDs() []asn1.ObjectIdentifier {
	oids := make([]asn1.ObjectIdentifier, 0, len(parameterSets))
	for _, ps := range parameterSets {
		oids = append(oids, ps.OID)
	}
	return oids
}

func (scheme) ParsePKIXPublicKey(spki []byte) (crypto.PublicKey, error) {
	return ParsePKIXPublicKey(spki)
}

func (scheme) MarshalPKIXPublicKey(pub crypto.PublicKey) ([]byte, error) {
	pk, err := publicKeyOf(pub)
	if err != nil {
		return nil, err
	}
	return MarshalPKIXPublicKey(pk)
}

func (scheme) ParsePKCS8PrivateKey(der []byte) (crypto.Signer, error) {
	return ParsePKCS8PrivateKey(der)
}

func (scheme) Verify(pub crypto.PublicKey, message, signature []byte) error {
	pk, err := publicKeyOf(pub)
	if err != nil {
		return err
	}
	return Verify(pk, message, signature)
}

func (scheme) AlgorithmIdentifier(pub crypto.PublicKey) ([]byte, error) {
	pk, err := publicKeyOf(pub)
	if err != nil {
		return nil, err
	}
	return AlgorithmIdentifier(pk.ParameterSet)
}

func (scheme) SubjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	pk, err := publicKeyOf(pub)
	if err != nil {
		return nil, err
	}
	return SubjectKeyID(pk), nil
}

func publicKeyOf(pub crypto.PublicKey) (*PublicKey, error) {
	pk, ok := pub.(*PublicKey)
	if !ok || pk == nil {
		return nil, errors.Errorf("%T is not a Falcon public key", pub)
	}
	return pk, nil
}
