/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package util

import (
	"github.com/cloudflare/cfssl/csr"
	"github.com/cloudflare/cfssl/log"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/pkg/errors"
)

// Key request algorithms for Falcon. The level (512 or 1024) is the size, as in "falcon" with
// size 512.
const (
	AlgoFalcon       = "falcon"
	AlgoFalconPadded = "falcon-padded"
)

// falconKeyRequest maps a key request onto its Falcon parameter set.
func falconKeyRequest(kr *csr.KeyRequest) (falcon.ParameterSet, error) {
	var sets map[int]falcon.ParameterSet
	switch kr.Algo() {
	case AlgoFalcon:
		sets = map[int]falcon.ParameterSet{512: falcon.Falcon512, 1024: falcon.Falcon1024}
	case AlgoFalconPadded:
		sets = map[int]falcon.ParameterSet{512: falcon.FalconPadded512, 1024: falcon.FalconPadded1024}
	default:
		return falcon.ParameterSet{}, errors.Errorf("Not a Falcon algorithm: %s", kr.Algo())
	}
	ps, ok := sets[kr.Size()]
	if !ok {
		return falcon.ParameterSet{}, errors.Errorf("Invalid Falcon key size: %d (expecting 512 or 1024)", kr.Size())
	}
	return ps, nil
}

func IsFalconKeyRequest(kr *csr.KeyRequest) bool {
	if kr == nil {
		return false
	}
	_, err := falconKeyRequest(kr)
	return err == nil
}

func falconKeyGenOpts(kr *csr.KeyRequest, ephemeral bool) (bccsp.KeyGenOpts, error) {
	ps, err := falconKeyRequest(kr)
	if err != nil {
		return nil, err
	}
	log.Debugf("Falcon: key request %s-%d -> %s", kr.Algo(), kr.Size(), ps.Name)
	return &bccsp.FalconKeyGenOpts{OID: ps.OID, Temporary: ephemeral}, nil
}
