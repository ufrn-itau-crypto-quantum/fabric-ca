//go:build tlsext

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lib

import (
	"crypto/x509"
	"fmt"
	"testing"

	"github.com/hyperledger/fabric-ca/api"
	stls "github.com/hyperledger/fabric-ca/lib/tls"
)

// TestFalconTLSLeaf runs the TLS PKI of TestSLHDSATLSPKI with Falcon CAs and Falcon TLS leaves: the
// root and the intermediate serve TLS with a Falcon certificate, the intermediate enrolls with the
// root over TLS, and a client enrolls with the intermediate over TLS. It needs the go-tlsext
// toolchain and the tlsext tag, which register Falcon in crypto/tls.
func TestFalconTLSLeaf(t *testing.T) {
	for _, kr := range []api.KeyRequest{
		{Algo: "falcon", Size: 1024},
		{Algo: "falcon-padded", Size: 512},
	} {
		t.Run(fmt.Sprintf("%s-%d", kr.Algo, kr.Size), func(t *testing.T) {
			testTLSPKI(t, &kr, stls.KeyRequest{Algo: kr.Algo, Size: kr.Size}, x509.UnknownPublicKeyAlgorithm)
		})
	}
}
