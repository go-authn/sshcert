// SPDX-License-Identifier: BSD-3-Clause

package main

import "testing"

// TestRefusesDSACertificates pins what a site sees since golang.org/x/crypto
// v0.59.0 removed DSA: a certificate for an ssh-dss key, and one signed by
// an ssh-dss CA, no longer parse, so the command refuses them itself, as
// unreadable, whatever the flags. Both fixtures are otherwise acceptable
// (right principal, a grant for this host, no expiry): with x/crypto
// v0.58.0 the command printed the principals for each of them and left the
// refusal to sshd.
func TestRefusesDSACertificates(t *testing.T) {
	e := newEnv(t)
	for _, c := range []struct{ name, blob, keyType string }{
		{"a DSA key", dsaKeyCert, "ssh-dss-cert-v01@openssh.com"},
		{"a DSA CA", dsaCACert, "ssh-ed25519-cert-v01@openssh.com"},
	} {
		e.expect(c.name, false, `reason="unreadable certificate: `, "", "--domain", host, "alice", c.blob)
		e.expect(c.name+", with %t", false, `reason="unreadable certificate: `, "", "--domain", host, "alice", c.blob, c.keyType)
		e.expect(c.name+", --allow-no-grant", false, `reason="unreadable certificate: `, "", "--allow-no-grant", "--domain", host, "alice", c.blob)
		e.expect(c.name+", on stdin", false, `reason="unreadable certificate: `, c.blob+"\n", "--domain", host, "alice")
		e.expect(c.name+", as a -cert.pub line", false, `reason="unreadable certificate: `, "", "--domain", host, "alice", c.keyType+" "+c.blob+" alice@laptop")
	}
}
