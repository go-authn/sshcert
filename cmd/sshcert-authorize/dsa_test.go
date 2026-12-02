// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"crypto/dsa" //nolint:staticcheck // DSA is the subject: the test needs a real key
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"
)

// sshString and sshMpint encode as the SSH wire format does (RFC 4251).
func sshString(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func sshMpint(mag []byte) []byte {
	if len(mag) > 0 && mag[0]&0x80 != 0 {
		mag = append([]byte{0}, mag...)
	}
	return sshString(mag)
}

// TestKRLNamingADSACA: since golang.org/x/crypto v0.59.0 (krl v0.7.0) a KRL
// whose certificate section names an ssh-dss CA does not parse. The command
// keeps refusing every certificate (failing open would let in what the KRL
// was meant to keep out), and the log says why and what to do: a site-wide
// refusal must not read as a corrupt file.
func TestKRLNamingADSACA(t *testing.T) {
	var priv dsa.PrivateKey
	if err := dsa.GenerateParameters(&priv.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(&priv, rand.Reader); err != nil {
		t.Fatal(err)
	}
	key := sshString([]byte("ssh-dss"))
	for _, n := range []interface{ Bytes() []byte }{priv.P, priv.Q, priv.G, priv.Y} {
		key = append(key, sshMpint(n.Bytes())...)
	}
	// A KRL as OpenSSH's ssh-keygen -k writes it: a header, then one
	// certificates section for the CA with a serial list (0x20) revoking 7.
	serials := binary.BigEndian.AppendUint64(nil, 7)
	cs := append(sshString(key), sshString(nil)...)
	cs = append(cs, 0x20)
	cs = append(cs, sshString(serials)...)
	k := []byte("SSHKRL\n\x00")
	k = binary.BigEndian.AppendUint32(k, 1)          // format version
	k = binary.BigEndian.AppendUint64(k, 1)          // KRL version
	k = binary.BigEndian.AppendUint64(k, 1700000000) // generated
	k = binary.BigEndian.AppendUint64(k, 0)          // expires: never
	k = append(k, sshString(nil)...)                 // reserved
	k = append(k, sshString([]byte("test"))...)      // comment
	k = append(k, 1)                                 // section: certificates
	k = append(k, sshString(cs)...)

	e := newEnv(t)
	e.write("dsa.krl", string(k))
	granted := blob(cert(t, e.ca, 1, ptr(`["login.example.org"]`)))
	want := `reason="KRL invalid: it names a DSA (ssh-dss) CA, which is refused since golang.org/x/crypto v0.59.0: regenerate the KRL without it (`
	e.expect("a KRL naming a DSA CA", false, want, "", "--domain", host, "--krl", e.at("dsa.krl"), "alice", granted)
	e.expect("a KRL naming a DSA CA, --allow-no-grant", false, want, "", "--allow-no-grant", "--domain", host, "--krl", e.at("dsa.krl"), "alice", granted)
	// Any other invalid KRL keeps the plain message.
	e.write("junk.krl", "not a KRL")
	if _, _, log := e.run("", "--domain", host, "--krl", e.at("junk.krl"), "alice", granted); strings.Contains(log, "ssh-dss") {
		t.Errorf("an unrelated invalid KRL is blamed on DSA:\n%s", log)
	}
}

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
