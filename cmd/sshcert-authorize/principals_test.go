// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"strings"
	"testing"
)

// TestRefusesACertificateWithoutPrincipals: a certificate whose principal
// list is empty is one OpenSSH reads as valid for every principal, and an
// empty principal names nobody. The command refuses both itself, and logs
// the refusal, instead of printing the account's principals and leaving
// the decision to sshd. The fixtures are otherwise acceptable: a grant for
// this host, no expiry.
func TestRefusesACertificateWithoutPrincipals(t *testing.T) {
	e := newEnv(t)
	for _, c := range []struct{ name, blob, want string }{
		{"no principals", noPrincipalCert, `action=denied user=alice domain=login.example.org reason="certificate has no principals" serial=201`},
		{"an empty principal", emptyPrincipalCert, `action=denied user=alice domain=login.example.org reason="certificate has an empty principal" serial=202`},
		{"a principal and an empty one", mixedPrincipalCert, `action=denied user=alice domain=login.example.org reason="certificate has an empty principal" serial=203`},
	} {
		e.expect(c.name, false, c.want, "", "--domain", host, "alice", c.blob)
		e.expect(c.name+", --allow-no-grant", false, c.want, "", "--allow-no-grant", "--domain", host, "alice", c.blob)
		e.expect(c.name+", on stdin", false, c.want, c.blob+"\n", "--domain", host, "alice")
		e.expect(c.name+", as a -cert.pub line", false, c.want, "", "--domain", host, "alice", "ssh-ed25519-cert-v01@openssh.com "+c.blob+" alice@laptop")
		if code, _, log := e.run("", "--domain", host, "alice", c.blob); code != 1 || strings.Contains(log, "action=authorized") {
			t.Errorf("%s: exit %d, logged as authorized:\n%s", c.name, code, log)
		}
	}
}
