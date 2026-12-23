/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package util

import (
	"encoding/asn1"
	"testing"

	"github.com/cloudflare/cfssl/csr"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/stretchr/testify/require"
)

func TestFalconKeyGenOpts(t *testing.T) {
	cases := []struct {
		algo string
		size int
		oid  asn1.ObjectIdentifier
	}{
		{"falcon", 512, asn1.ObjectIdentifier{1, 3, 9999, 3, 11}},
		{"falcon", 1024, asn1.ObjectIdentifier{1, 3, 9999, 3, 14}},
		{"falcon-padded", 512, asn1.ObjectIdentifier{1, 3, 9999, 3, 16}},
		{"falcon-padded", 1024, asn1.ObjectIdentifier{1, 3, 9999, 3, 19}},
	}
	for _, c := range cases {
		kr := &csr.KeyRequest{A: c.algo, S: c.size}
		require.True(t, IsFalconKeyRequest(kr))
		require.True(t, IsExternalKeyRequest(kr))
		for _, ephemeral := range []bool{false, true} {
			opts, err := getBCCSPKeyOpts(kr, ephemeral)
			require.NoError(t, err)
			falconOpts, ok := opts.(*bccsp.FalconKeyGenOpts)
			require.True(t, ok, "%s-%d", c.algo, c.size)
			require.True(t, c.oid.Equal(falconOpts.OID), "%s-%d", c.algo, c.size)
			require.Equal(t, ephemeral, falconOpts.Ephemeral())
		}
	}

	for _, kr := range []*csr.KeyRequest{
		{A: "falcon", S: 256},
		{A: "falcon-padded", S: 0},
		{A: "falconpadded", S: 512},
	} {
		require.False(t, IsFalconKeyRequest(kr))
		_, err := getBCCSPKeyOpts(kr, false)
		require.Error(t, err, "%s-%d", kr.A, kr.S)
	}
	require.False(t, IsFalconKeyRequest(nil))
}
