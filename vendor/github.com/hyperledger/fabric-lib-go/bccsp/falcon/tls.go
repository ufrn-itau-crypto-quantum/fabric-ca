/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon

// TLSCodepoint returns the TLS 1.3 SignatureScheme of ps, from the private use range that
// oqs-provider assigns to Falcon. Peers that disagree on it fail to negotiate Falcon.
func TLSCodepoint(ps ParameterSet) uint16 {
	switch ps.Name {
	case Falcon512.Name:
		return 0xfed7
	case Falcon1024.Name:
		return 0xfeda
	case FalconPadded512.Name:
		return 0xfedc
	case FalconPadded1024.Name:
		return 0xfedf
	default:
		return 0
	}
}
