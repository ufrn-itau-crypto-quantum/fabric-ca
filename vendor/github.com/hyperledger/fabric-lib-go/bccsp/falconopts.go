/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package bccsp

import "encoding/asn1"

// FALCON is Falcon of liboqs, with the parameter set carried by the oqs-provider OID.
const FALCON = "FALCON"

// FalconKeyGenOpts picks the parameter set by its OID, for example falcon.Falcon512.OID.
type FalconKeyGenOpts struct {
	OID       asn1.ObjectIdentifier
	Temporary bool
}

func (opts *FalconKeyGenOpts) Algorithm() string {
	return FALCON
}

func (opts *FalconKeyGenOpts) Ephemeral() bool {
	return opts.Temporary
}

// FalconPrivateKeyImportOpts imports a Falcon private key from PKCS#8 DER.
type FalconPrivateKeyImportOpts struct {
	Temporary bool
}

func (opts *FalconPrivateKeyImportOpts) Algorithm() string {
	return FALCON
}

func (opts *FalconPrivateKeyImportOpts) Ephemeral() bool {
	return opts.Temporary
}

// FalconPKIXPublicKeyImportOpts imports a Falcon public key from SubjectPublicKeyInfo DER.
type FalconPKIXPublicKeyImportOpts struct {
	Temporary bool
}

func (opts *FalconPKIXPublicKeyImportOpts) Algorithm() string {
	return FALCON
}

func (opts *FalconPKIXPublicKeyImportOpts) Ephemeral() bool {
	return opts.Temporary
}

// FalconGoPublicKeyImportOpts imports a *falcon.PublicKey.
type FalconGoPublicKeyImportOpts struct {
	Temporary bool
}

func (opts *FalconGoPublicKeyImportOpts) Algorithm() string {
	return FALCON
}

func (opts *FalconGoPublicKeyImportOpts) Ephemeral() bool {
	return opts.Temporary
}
