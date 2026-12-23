/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lib

import (
	"crypto/ecdsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"testing"

	"github.com/hyperledger/fabric-ca/api"
	"github.com/hyperledger/fabric-ca/util"
	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const falconEnrollPort = 7089

// Provisional OIDs of oqs-provider for the four Falcon parameter sets.
var falconCAFixtures = []struct {
	algo string
	size int
	oid  string
}{
	{"falcon", 512, "1.3.9999.3.11"},
	{"falcon", 1024, "1.3.9999.3.14"},
	{"falcon-padded", 512, "1.3.9999.3.16"},
	{"falcon-padded", 1024, "1.3.9999.3.19"},
}

func TestFalconRootCACert(t *testing.T) {
	for _, fx := range falconCAFixtures {
		t.Run(fmt.Sprintf("%s-%d", fx.algo, fx.size), func(t *testing.T) {
			ca := newTestCAForKeyRequest(t, &api.KeyRequest{Algo: fx.algo, Size: fx.size})
			cert := caCertOf(t, ca)

			pub, err := pkixext.ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
			require.NoError(t, err)
			require.IsType(t, &falcon.PublicKey{}, pub)
			require.NoError(t, pkixext.CheckCertificateSignature(cert, pub))

			algID, err := pkixext.AlgorithmIdentifier(pub)
			require.NoError(t, err)
			var ai struct{ Algorithm asn1.ObjectIdentifier }
			_, err = asn1.Unmarshal(algID, &ai)
			require.NoError(t, err)
			require.Equal(t, fx.oid, ai.Algorithm.String())
			var parts compositeCertParts
			_, err = asn1.Unmarshal(cert.Raw, &parts)
			require.NoError(t, err)
			require.Equal(t, algID, parts.SignatureAlgorithm.FullBytes)

			require.True(t, cert.IsCA)
			require.NotZero(t, cert.KeyUsage&x509.KeyUsageCertSign)
			require.Equal(t, falcon.SubjectKeyID(pub.(*falcon.PublicKey)), cert.SubjectKeyId)
			require.Nil(t, cert.PublicKey)
		})
	}
}

func TestFalconKeyRequestRejectsInvalid(t *testing.T) {
	for _, kr := range []*api.KeyRequest{
		{Algo: "falcon", Size: 256},
		{Algo: "falcon", Size: 0},
		{Algo: "falcon-padded", Size: 768},
		{Algo: "falconpadded", Size: 512},
	} {
		ca := newTestCAForKeyRequest(t, kr)
		_, err := ca.getCACert()
		require.Error(t, err, "%s-%d", kr.Algo, kr.Size)
	}
}

func TestFalconCAKeyMaterialReload(t *testing.T) {
	kr := &api.KeyRequest{Algo: "falcon", Size: 1024}
	ca := newTestCAForKeyRequest(t, kr)
	certFile := filepath.Join(ca.HomeDir, "ca-cert.pem")
	ca.Config.CA.Certfile = certFile
	require.NoError(t, ca.initKeyMaterial(false))

	reloaded := &CA{HomeDir: ca.HomeDir, Config: &CAConfig{}}
	reloaded.Config.CA.Certfile = certFile
	reloaded.Config.CSR.KeyRequest = kr
	csp, err := util.InitBCCSP(&reloaded.Config.CSP, "msp", ca.HomeDir)
	require.NoError(t, err)
	reloaded.csp = csp
	require.NoError(t, reloaded.initKeyMaterial(false))

	_, signer, cert, err := util.GetSignerFromCertFile(certFile, csp)
	require.NoError(t, err)
	pub, ok := signer.Public().(*falcon.PublicKey)
	require.True(t, ok)
	require.NoError(t, pkixext.CheckCertificateSignature(cert, pub))

	keyFiles, err := filepath.Glob(filepath.Join(ca.HomeDir, "msp", "keystore", "*_sk"))
	require.NoError(t, err)
	require.Len(t, keyFiles, 1)
	require.NoError(t, validateMatchingKeys(cert, keyFiles[0]))

	other := newTestCAForKeyRequest(t, kr)
	caCertOf(t, other)
	otherKeys, err := filepath.Glob(filepath.Join(other.HomeDir, "msp", "keystore", "*_sk"))
	require.NoError(t, err)
	require.Error(t, validateMatchingKeys(cert, otherKeys[0]))
}

// TestFalconEnrollment covers the issuance path of a Falcon-1024 CA: enroll with a Falcon-512 key,
// reenroll with the same key, enroll with a Falcon-padded-512 key and with a classical key,
// register and enroll a user through the Falcon identity, then revoke and generate the CRL. When
// FALCON_OQSPROVIDER_DIR is set, OpenSSL with oqs-provider also verifies the issued chain.
func TestFalconEnrollment(t *testing.T) {
	home := path.Join(serversDir, "falconenroll")
	srv := TestGetServer(falconEnrollPort, home, "", -1, t)
	require.NotNil(t, srv)
	srv.CA.Config.CSR.KeyRequest = &api.KeyRequest{Algo: "falcon", Size: 1024}
	require.NoError(t, srv.Start())
	defer func() {
		assert.NoError(t, srv.Stop())
		os.RemoveAll(home)
	}()

	caCert, err := util.GetX509CertificateFromPEMFile(srv.CA.Config.CA.Certfile)
	require.NoError(t, err)
	caPub, err := pkixext.ParsePKIXPublicKey(caCert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	caAlgID, err := pkixext.AlgorithmIdentifier(caPub)
	require.NoError(t, err)

	serverURL := fmt.Sprintf("http://localhost:%d", falconEnrollPort)
	enrollAs := func(user, secret string, kr *api.KeyRequest) (*EnrollmentResponse, *x509.Certificate) {
		t.Helper()
		cfg := &ClientConfig{URL: serverURL}
		if kr != nil {
			cfg.CSR = api.CSRInfo{KeyRequest: kr}
		}
		resp, err := cfg.Enroll(fmt.Sprintf("http://%s:%s@localhost:%d", user, secret, falconEnrollPort), t.TempDir())
		require.NoError(t, err)
		cert, err := util.GetX509CertificateFromPEM(resp.Identity.GetECert().Cert())
		require.NoError(t, err)
		require.NoError(t, pkixext.CheckCertificateSignature(cert, caPub))
		require.Equal(t, caCert.RawSubject, cert.RawIssuer)
		require.Equal(t, caCert.SubjectKeyId, cert.AuthorityKeyId)
		var parts compositeCertParts
		_, err = asn1.Unmarshal(cert.Raw, &parts)
		require.NoError(t, err)
		require.Equal(t, caAlgID, parts.SignatureAlgorithm.FullBytes)
		require.NoError(t, srv.CA.VerifyCertificate(cert, false))
		return resp, cert
	}

	resp, cert := enrollAs("admin", "adminpw", &api.KeyRequest{Algo: "falcon", Size: 512})
	pub, err := pkixext.ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	falconPub, ok := pub.(*falcon.PublicKey)
	require.True(t, ok)
	require.Equal(t, falcon.Falcon512.Name, falconPub.ParameterSet.Name)
	sum := sha1.Sum(falconPub.Bytes())
	require.Equal(t, sum[:], cert.SubjectKeyId)
	keySPKI, err := resp.Identity.GetECert().Key().PublicKey()
	require.NoError(t, err)
	keyDER, err := keySPKI.Bytes()
	require.NoError(t, err)
	require.Equal(t, keyDER, cert.RawSubjectPublicKeyInfo, "the certificate must carry the client's key")

	reenrolled, err := resp.Identity.Reenroll(&api.ReenrollmentRequest{
		CSR: &api.CSRInfo{KeyRequest: &api.KeyRequest{ReuseKey: true}},
	})
	require.NoError(t, err)
	recert, err := util.GetX509CertificateFromPEM(reenrolled.Identity.GetECert().Cert())
	require.NoError(t, err)
	require.Equal(t, cert.RawSubjectPublicKeyInfo, recert.RawSubjectPublicKeyInfo)
	require.NoError(t, pkixext.CheckCertificateSignature(recert, caPub))

	_, paddedCert := enrollAs("admin", "adminpw", &api.KeyRequest{Algo: "falcon-padded", Size: 512})
	paddedPub, err := pkixext.ParsePKIXPublicKey(paddedCert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	require.Equal(t, falcon.FalconPadded512.Name, paddedPub.(*falcon.PublicKey).ParameterSet.Name)

	_, classic := enrollAs("admin", "adminpw", nil)
	_, ok = classic.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)

	registered, err := resp.Identity.Register(&api.RegistrationRequest{
		Name:        "falconuser",
		Type:        "user",
		Affiliation: "hyperledger.fabric.security",
	})
	require.NoError(t, err)
	_, userCert := enrollAs("falconuser", registered.Secret, &api.KeyRequest{Algo: "falcon-padded", Size: 1024})
	require.Equal(t, "falconuser", userCert.Subject.CommonName)

	outsider := caCertOf(t, newTestCAForKeyRequest(t, &api.KeyRequest{Algo: "falcon", Size: 1024}))
	require.ErrorContains(t, srv.CA.VerifyCertificate(outsider, false), "unknown authority")

	_, err = resp.Identity.Revoke(&api.RevocationRequest{
		Serial: util.GetSerialAsHex(classic.SerialNumber),
		AKI:    hex.EncodeToString(classic.AuthorityKeyId),
	})
	require.NoError(t, err)
	crlResp, err := resp.Identity.GenCRL(&api.GenCRLRequest{})
	require.NoError(t, err)
	block, _ := pem.Decode(crlResp.CRL)
	require.NotNil(t, block)
	//nolint:staticcheck
	crl, err := x509.ParseCRL(block.Bytes)
	require.NoError(t, err)
	require.True(t, pkixext.IsCRLSignedWithExternal(crl))
	require.NoError(t, pkixext.CheckCRLSignature(crl, caPub))
	require.Len(t, crl.TBSCertList.RevokedCertificates, 1)
	require.Equal(t, classic.SerialNumber, crl.TBSCertList.RevokedCertificates[0].SerialNumber)

	verifyWithOpenSSL(t, caCert, []*x509.Certificate{cert, paddedCert, userCert}, crlResp.CRL)
}

// verifyWithOpenSSL has the OpenSSL CLI with oqs-provider verify the leaves against the CA and the
// CRL. It runs only when FALCON_OQSPROVIDER_DIR names the directory that holds oqsprovider.so.
func verifyWithOpenSSL(t *testing.T, ca *x509.Certificate, leaves []*x509.Certificate, crlPEM []byte) {
	t.Helper()
	dir := os.Getenv("FALCON_OQSPROVIDER_DIR")
	if dir == "" {
		t.Log("FALCON_OQSPROVIDER_DIR is not set: OpenSSL check skipped")
		return
	}
	run := func(cmd string, args ...string) string {
		full := append([]string{cmd, "-provider-path", dir, "-provider", "default", "-provider", "oqsprovider"}, args...)
		out, err := exec.Command("openssl", full...).CombinedOutput()
		require.NoError(t, err, "openssl %v: %s", full, out)
		return string(out)
	}
	tmp := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(tmp, name)
		require.NoError(t, os.WriteFile(p, data, 0o600))
		return p
	}
	caFile := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	for i, leaf := range leaves {
		leafFile := write(fmt.Sprintf("leaf%d.pem", i), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
		require.Contains(t, run("verify", "-CAfile", caFile, leafFile), ": OK")
	}
	crlFile := write("crl.pem", crlPEM)
	require.Contains(t, run("crl", "-in", crlFile, "-CAfile", caFile, "-noout"), "verify OK")
}
