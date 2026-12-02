package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"

	"golang.org/x/crypto/ssh"
)

// The certificates of the ssh.
//
// A certificate of the ssh says who a person is and which machines they
// may enter, without a password and without a key that sits on the
// machine of the person. The authority signs it, and the machine of the
// service trusts the certificate of the authority.
//
// The platform makes the key of the user and the agent of the ssh asks the
// authority to sign it. The private key of the provisioner that signs the
// certificates stays in the agent, so the authority only holds the public
// part of it.

// GenerateSSHKey makes a key of the ssh for a user.
//
// The key is an ed25519 key, which is what the ssh uses by default, and
// it never leaves the machine of the user.
//
// The public key comes in the form that the ssh puts in the file of the
// known hosts, and the private key in the open ssh form, which is the
// form that the ssh reads.
func GenerateSSHKey() (publicKey, privateKey string, err error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}

	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		return "", "", err
	}

	// The public key in the form that the ssh puts it in: the type, the
	// key itself and the comment.
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublic)))
	key = key + " hormoz-ssl"

	// The private key in the open ssh form.
	block, err := ssh.MarshalPrivateKey(private, "hormoz-ssl")
	if err != nil {
		return "", "", err
	}
	return key, string(pem.EncodeToMemory(block)), nil
}
