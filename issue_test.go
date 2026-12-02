// SPDX-License-Identifier: BSD-3-Clause

package sshcert

import (
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestIssuingNeedsAPrincipal pins what the package documentation tells an
// issuer since golang.org/x/crypto v0.59.0: SignCert refuses a certificate
// with no principal, or with an empty one, and leaves it unsigned -- a
// domain grant does not stand in for a principal. With x/crypto v0.58.0 all
// three were signed, the first two as certificates OpenSSH reads as valid
// for every principal.
func TestIssuingNeedsAPrincipal(t *testing.T) {
	ca := testSigner(t)
	for _, c := range []struct {
		name       string
		principals []string
		want       string // "" for a certificate that must be signed
	}{
		{"no principal", nil, "no principals"},
		{"an empty list", []string{}, "no principals"},
		{"an empty principal", []string{"abc123@myaccessid.org", ""}, "empty principal"},
		{"one principal", []string{"abc123@myaccessid.org"}, ""},
	} {
		cert := &ssh.Certificate{
			Key:             testSigner(t).PublicKey(),
			Serial:          1,
			CertType:        ssh.UserCert,
			KeyId:           "test",
			ValidPrincipals: c.principals,
			ValidBefore:     ssh.CertTimeInfinity,
		}
		if err := SetDomainGrant(cert, []string{"login.example.org"}); err != nil {
			t.Fatalf("%s: SetDomainGrant: %v", c.name, err)
		}
		err := cert.SignCert(rand.Reader, ca)
		if c.want == "" {
			if err != nil || cert.Signature == nil {
				t.Errorf("%s: SignCert: %v, signature %v; want a signed certificate", c.name, err, cert.Signature)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: SignCert: %v, want an error naming %q", c.name, err, c.want)
		}
		if cert.Signature != nil {
			t.Errorf("%s: the refused certificate carries a signature", c.name)
		}
	}
}
