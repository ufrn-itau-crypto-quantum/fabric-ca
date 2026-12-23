/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package sw

import (
	"errors"
	"fmt"

	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
)

type falconSigner struct{}

// Sign signs the whole message. It rejects opts with a nonzero HashFunc.
func (s *falconSigner) Sign(k bccsp.Key, msg []byte, opts bccsp.SignerOpts) ([]byte, error) {
	return k.(*falconPrivateKey).privKey.Sign(nil, msg, opts)
}

func verifyFalcon(k *falcon.PublicKey, signature, msg []byte) (bool, error) {
	if err := falcon.Verify(k, msg, signature); err != nil {
		return false, nil
	}
	return true, nil
}

type falconPrivateKeyVerifier struct{}

func (v *falconPrivateKeyVerifier) Verify(k bccsp.Key, signature, msg []byte, opts bccsp.SignerOpts) (bool, error) {
	return verifyFalcon(k.(*falconPrivateKey).privKey.PublicKey(), signature, msg)
}

type falconPublicKeyVerifier struct{}

func (v *falconPublicKeyVerifier) Verify(k bccsp.Key, signature, msg []byte, opts bccsp.SignerOpts) (bool, error) {
	return verifyFalcon(k.(*falconPublicKey).pubKey, signature, msg)
}

type falconKeyGenerator struct{}

func (kg *falconKeyGenerator) KeyGen(opts bccsp.KeyGenOpts) (bccsp.Key, error) {
	o, ok := opts.(*bccsp.FalconKeyGenOpts)
	if !ok || o == nil {
		return nil, errors.New("Invalid opts. Expected *bccsp.FalconKeyGenOpts.")
	}
	ps, err := falcon.ParameterSetByOID(o.OID)
	if err != nil {
		return nil, err
	}
	privKey, err := falcon.GenerateKey(ps)
	if err != nil {
		return nil, fmt.Errorf("Failed generating %s key: [%s]", ps.Name, err)
	}
	return &falconPrivateKey{privKey}, nil
}

type falconPrivateKeyImportOptsKeyImporter struct{}

func (*falconPrivateKeyImportOptsKeyImporter) KeyImport(raw interface{}, opts bccsp.KeyImportOpts) (bccsp.Key, error) {
	der, ok := raw.([]byte)
	if !ok {
		return nil, errors.New("[FalconPrivateKeyImportOpts] Invalid raw material. Expected byte array.")
	}
	if len(der) == 0 {
		return nil, errors.New("[FalconPrivateKeyImportOpts] Invalid raw. It must not be nil.")
	}
	privKey, err := falcon.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("Failed converting PKCS#8 to Falcon private key [%s]", err)
	}
	return &falconPrivateKey{privKey}, nil
}

type falconPKIXPublicKeyImportOptsKeyImporter struct{}

func (*falconPKIXPublicKeyImportOptsKeyImporter) KeyImport(raw interface{}, opts bccsp.KeyImportOpts) (bccsp.Key, error) {
	der, ok := raw.([]byte)
	if !ok {
		return nil, errors.New("[FalconPKIXPublicKeyImportOpts] Invalid raw material. Expected byte array.")
	}
	if len(der) == 0 {
		return nil, errors.New("[FalconPKIXPublicKeyImportOpts] Invalid raw. It must not be nil.")
	}
	pubKey, err := falcon.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("Failed converting PKIX to Falcon public key [%s]", err)
	}
	return &falconPublicKey{pubKey}, nil
}

type falconGoPublicKeyImportOptsKeyImporter struct{}

func (*falconGoPublicKeyImportOptsKeyImporter) KeyImport(raw interface{}, opts bccsp.KeyImportOpts) (bccsp.Key, error) {
	pubKey, ok := raw.(*falcon.PublicKey)
	if !ok || pubKey == nil {
		return nil, errors.New("Invalid raw material. Expected *falcon.PublicKey.")
	}
	return &falconPublicKey{pubKey}, nil
}
