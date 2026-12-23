/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package falcon implements Falcon keys and signatures on top of liboqs, through
// github.com/open-quantum-safe/liboqs-go.
//
// The algorithm is the Falcon of liboqs, not the final FN-DSA of FIPS 206: the two are not
// compatible. The OIDs are the provisional ones of oqs-provider, under the 1.3.9999.3 arc.
//
// The package does not depend on the BCCSP. Building it requires cgo and the liboqs-go
// pkg-config file (scripts/pkgconfig/liboqs-go.pc).
package falcon

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"encoding/asn1"
	"io"
	"runtime"
	"sync"

	"github.com/open-quantum-safe/liboqs-go/oqs"
	"github.com/pkg/errors"
)

// ParameterSet is one of the four Falcon parameter sets of liboqs.
type ParameterSet struct {
	Name           string
	OID            asn1.ObjectIdentifier
	publicKeySize  int
	privateKeySize int
	signatureSize  int
	padded         bool
}

var (
	Falcon512 = ParameterSet{
		Name: "Falcon-512", OID: oidFalcon(11),
		publicKeySize: 897, privateKeySize: 1281, signatureSize: 752,
	}
	Falcon1024 = ParameterSet{
		Name: "Falcon-1024", OID: oidFalcon(14),
		publicKeySize: 1793, privateKeySize: 2305, signatureSize: 1462,
	}
	FalconPadded512 = ParameterSet{
		Name: "Falcon-padded-512", OID: oidFalcon(16),
		publicKeySize: 897, privateKeySize: 1281, signatureSize: 666, padded: true,
	}
	FalconPadded1024 = ParameterSet{
		Name: "Falcon-padded-1024", OID: oidFalcon(19),
		publicKeySize: 1793, privateKeySize: 2305, signatureSize: 1280, padded: true,
	}
	parameterSets = []ParameterSet{Falcon512, Falcon1024, FalconPadded512, FalconPadded1024}
)

func oidFalcon(arc int) asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 9999, 3, arc}
}

func ParameterSets() []ParameterSet {
	return append([]ParameterSet(nil), parameterSets...)
}

func ParameterSetByOID(oid asn1.ObjectIdentifier) (ParameterSet, error) {
	for _, ps := range parameterSets {
		if ps.OID.Equal(oid) {
			return ps, nil
		}
	}
	return ParameterSet{}, errors.Errorf("%s is not a Falcon OID", oid)
}

func (ps ParameterSet) PublicKeySize() int {
	return ps.publicKeySize
}

func (ps ParameterSet) PrivateKeySize() int {
	return ps.privateKeySize
}

// SignatureSize is the exact size of a padded signature, or the maximum size of an unpadded one.
func (ps ParameterSet) SignatureSize() int {
	return ps.signatureSize
}

func (ps ParameterSet) Padded() bool {
	return ps.padded
}

func (ps ParameterSet) String() string {
	return ps.Name
}

type PublicKey struct {
	ParameterSet ParameterSet
	key          []byte
}

// PrivateKey holds the liboqs secret key and the public key of the pair.
type PrivateKey struct {
	ParameterSet ParameterSet
	key          []byte
	public       *PublicKey

	once    sync.Once
	signer  *oqs.Signature
	initErr error
}

var _ crypto.Signer = (*PrivateKey)(nil)

func GenerateKey(ps ParameterSet) (*PrivateKey, error) {
	var s oqs.Signature
	if err := s.Init(ps.Name, nil); err != nil {
		return nil, errors.WithMessagef(err, "Failed to load %s from liboqs", ps.Name)
	}
	defer s.Clean()
	pub, err := s.GenerateKeyPair()
	if err != nil {
		return nil, errors.WithMessagef(err, "Failed to generate the %s key", ps.Name)
	}
	return &PrivateKey{
		ParameterSet: ps,
		key:          bytes.Clone(s.ExportSecretKey()),
		public:       &PublicKey{ParameterSet: ps, key: pub},
	}, nil
}

func ParsePublicKey(ps ParameterSet, data []byte) (*PublicKey, error) {
	if len(data) != ps.PublicKeySize() {
		return nil, errors.Errorf("%s public key must be %d bytes, got %d", ps.Name, ps.PublicKeySize(), len(data))
	}
	return &PublicKey{ParameterSet: ps, key: bytes.Clone(data)}, nil
}

func (pk *PublicKey) Bytes() []byte {
	return bytes.Clone(pk.key)
}

func (pk *PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(*PublicKey)
	return ok && pk.ParameterSet.OID.Equal(other.ParameterSet.OID) && bytes.Equal(pk.key, other.key)
}

// NewPrivateKey pairs a liboqs secret key with its public key. It signs and verifies a probe
// message to reject a public key that does not belong to the secret key.
func NewPrivateKey(ps ParameterSet, secret, public []byte) (*PrivateKey, error) {
	if len(secret) != ps.PrivateKeySize() {
		return nil, errors.Errorf("%s private key must be %d bytes, got %d", ps.Name, ps.PrivateKeySize(), len(secret))
	}
	pub, err := ParsePublicKey(ps, public)
	if err != nil {
		return nil, err
	}
	sk := &PrivateKey{ParameterSet: ps, key: bytes.Clone(secret), public: pub}
	probe := []byte("falcon key pair check")
	sig, err := sk.Sign(nil, probe, nil)
	if err != nil {
		return nil, err
	}
	if err := Verify(pub, probe, sig); err != nil {
		return nil, errors.Errorf("%s public key does not match the private key", ps.Name)
	}
	return sk, nil
}

func (sk *PrivateKey) Bytes() []byte {
	return bytes.Clone(sk.key)
}

func (sk *PrivateKey) PublicKey() *PublicKey {
	return sk.public
}

func (sk *PrivateKey) Public() crypto.PublicKey {
	return sk.public
}

func (sk *PrivateKey) Equal(x crypto.PrivateKey) bool {
	other, ok := x.(*PrivateKey)
	return ok && sk.ParameterSet.OID.Equal(other.ParameterSet.OID) &&
		subtle.ConstantTimeCompare(sk.key, other.key) == 1 && sk.public.Equal(other.public)
}

// Sign produces a Falcon signature over the whole message. It rejects opts with a nonzero
// HashFunc. It does not use random: liboqs draws its own randomness.
func (sk *PrivateKey) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != 0 {
		return nil, errors.Errorf("Falcon signs the whole message, not a %s digest", opts.HashFunc())
	}
	s, err := sk.liboqsSigner()
	if err != nil {
		return nil, err
	}
	sig, err := s.Sign(message)
	if err != nil {
		return nil, errors.WithMessagef(err, "Failed to compute the %s signature", sk.ParameterSet.Name)
	}
	return sig, nil
}

func (sk *PrivateKey) liboqsSigner() (*oqs.Signature, error) {
	sk.once.Do(func() {
		s := new(oqs.Signature)
		if err := s.Init(sk.ParameterSet.Name, bytes.Clone(sk.key)); err != nil {
			sk.initErr = errors.WithMessagef(err, "Failed to load %s from liboqs", sk.ParameterSet.Name)
			return
		}
		sk.signer = s
		runtime.AddCleanup(sk, func(s *oqs.Signature) { s.Clean() }, s)
	})
	return sk.signer, sk.initErr
}

var verifiers sync.Map

func liboqsVerifier(ps ParameterSet) (*oqs.Signature, error) {
	if v, ok := verifiers.Load(ps.Name); ok {
		return v.(*oqs.Signature), nil
	}
	s := new(oqs.Signature)
	if err := s.Init(ps.Name, nil); err != nil {
		return nil, errors.WithMessagef(err, "Failed to load %s from liboqs", ps.Name)
	}
	v, loaded := verifiers.LoadOrStore(ps.Name, s)
	if loaded {
		s.Clean()
	}
	return v.(*oqs.Signature), nil
}

// Verify checks a Falcon signature over the whole message. A padded signature must have the exact
// size of the set.
func Verify(pk *PublicKey, message, signature []byte) error {
	ps := pk.ParameterSet
	if len(signature) == 0 || len(signature) > ps.SignatureSize() {
		return errors.Errorf("%s signature must be at most %d bytes, got %d", ps.Name, ps.SignatureSize(), len(signature))
	}
	if ps.Padded() && len(signature) != ps.SignatureSize() {
		return errors.Errorf("%s signature must be %d bytes, got %d", ps.Name, ps.SignatureSize(), len(signature))
	}
	v, err := liboqsVerifier(ps)
	if err != nil {
		return err
	}
	ok, err := v.Verify(message, signature, pk.key)
	if err != nil {
		return errors.WithMessagef(err, "Failed to verify the %s signature", ps.Name)
	}
	if !ok {
		return errors.Errorf("Invalid %s signature", ps.Name)
	}
	return nil
}
