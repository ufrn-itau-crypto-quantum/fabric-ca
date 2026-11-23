/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon

import (
	"crypto/sha1"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/pkg/errors"
)

// ErrNotFalcon reports an SPKI or PKCS#8 whose OID is not a Falcon OID of this package.
var ErrNotFalcon = errors.New("not a Falcon key")

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type pkcs8PrivateKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

type oneAsymmetricKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue  `asn1:"optional,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,tag:1"`
}

func MarshalPKIXPublicKey(pk *PublicKey) ([]byte, error) {
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: pk.ParameterSet.OID},
		PublicKey: asn1.BitString{Bytes: pk.key, BitLength: len(pk.key) * 8},
	})
}

// ParsePKIXPublicKey returns ErrNotFalcon when the OID is not a Falcon OID.
func ParsePKIXPublicKey(der []byte) (*PublicKey, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, errors.WithMessage(err, "Failed to decode the SubjectPublicKeyInfo")
	}
	if len(rest) != 0 {
		return nil, errors.New("Trailing data after the SubjectPublicKeyInfo")
	}
	ps, err := parameterSetFromIdentifier(spki.Algorithm)
	if err != nil {
		return nil, err
	}
	if spki.PublicKey.BitLength != len(spki.PublicKey.Bytes)*8 {
		return nil, errors.Errorf("%s public key is not a whole number of bytes", ps.Name)
	}
	return ParsePublicKey(ps, spki.PublicKey.Bytes)
}

// IsPKIXPublicKey reports whether the SubjectPublicKeyInfo carries a Falcon OID, without parsing
// the key.
func IsPKIXPublicKey(der []byte) bool {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.RawValue
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return false
	}
	_, err := ParameterSetByOID(spki.Algorithm.Algorithm)
	return err == nil
}

// MarshalPKCS8PrivateKey writes the layout of oqs-provider: version 0, and a privateKey that holds
// the DER OCTET STRING of the secret key followed by the public key.
func MarshalPKCS8PrivateKey(sk *PrivateKey) ([]byte, error) {
	inner, err := asn1.Marshal(append(sk.Bytes(), sk.public.key...))
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(pkcs8PrivateKey{
		Algorithm:  pkix.AlgorithmIdentifier{Algorithm: sk.ParameterSet.OID},
		PrivateKey: inner,
	})
}

// ParsePKCS8PrivateKey returns ErrNotFalcon when the OID is not a Falcon OID. It accepts two
// layouts, both with a DER OCTET STRING inside privateKey. Version 0 holds the secret key followed
// by the public key, as oqs-provider writes it. Version 1 holds the secret key, and the public key
// is in the publicKey field of RFC 5958.
func ParsePKCS8PrivateKey(der []byte) (*PrivateKey, error) {
	var key oneAsymmetricKey
	rest, err := asn1.Unmarshal(der, &key)
	if err != nil {
		return nil, errors.WithMessage(err, "Failed to decode the PKCS#8 private key")
	}
	if len(rest) != 0 {
		return nil, errors.New("Trailing data after the PKCS#8 private key")
	}
	ps, err := parameterSetFromIdentifier(key.Algorithm)
	if err != nil {
		return nil, err
	}
	var inner []byte
	rest, err = asn1.Unmarshal(key.PrivateKey, &inner)
	if err != nil {
		return nil, errors.WithMessagef(err, "Failed to decode the %s private key", ps.Name)
	}
	if len(rest) != 0 {
		return nil, errors.Errorf("Trailing data after the %s private key", ps.Name)
	}
	hasPublic := key.PublicKey.BitLength != 0

	switch {
	case key.Version == 0 && !hasPublic && len(inner) == ps.PrivateKeySize()+ps.PublicKeySize():
		return NewPrivateKey(ps, inner[:ps.PrivateKeySize()], inner[ps.PrivateKeySize():])
	case key.Version == 1 && hasPublic && len(inner) == ps.PrivateKeySize():
		if key.PublicKey.BitLength != len(key.PublicKey.Bytes)*8 {
			return nil, errors.Errorf("%s public key is not a whole number of bytes", ps.Name)
		}
		return NewPrivateKey(ps, inner, key.PublicKey.Bytes)
	default:
		return nil, errors.Errorf("Unsupported PKCS#8 layout for %s: version %d, %d key bytes, publicKey field present: %t",
			ps.Name, key.Version, len(inner), hasPublic)
	}
}

// AlgorithmIdentifier returns the DER AlgorithmIdentifier of the set, with parameters absent.
func AlgorithmIdentifier(ps ParameterSet) ([]byte, error) {
	return asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: ps.OID})
}

// SubjectKeyID is the SHA-1 of the raw public key, method 1 of RFC 5280, section 4.2.1.2.
func SubjectKeyID(pk *PublicKey) []byte {
	sum := sha1.Sum(pk.key)
	return sum[:]
}

func parameterSetFromIdentifier(ai pkix.AlgorithmIdentifier) (ParameterSet, error) {
	ps, err := ParameterSetByOID(ai.Algorithm)
	if err != nil {
		return ParameterSet{}, ErrNotFalcon
	}
	if len(ai.Parameters.FullBytes) != 0 {
		return ParameterSet{}, errors.Errorf("Falcon algorithm identifier %s must not carry parameters", ai.Algorithm)
	}
	return ps, nil
}
