package ca

import (
	"fmt"
	"strings"
)

// The certificate profiles of the authority.
//
// A profile says what a certificate is for, and it decides the key usage
// and the extended key usage that the certificate carries. Without a
// profile every certificate carries the same extensions, so a client
// cannot tell a certificate of a server from a certificate of a person.
//
// The profiles follow the shape that the certificate profiles of the
// public authorities have, so the names are the same and a client that
// knows them knows what they mean.
type Profile struct {
	// Name is the name of the profile.
	Name string
	// Description is a short text about the profile.
	Description string
	// ServerAuth asks for the extended key usage of a server.
	ServerAuth bool
	// ClientAuth asks for the extended key usage of a client.
	ClientAuth bool
	// CodeSigning asks for the extended key usage of a signature of code.
	CodeSigning bool
	// EmailProtection asks for the extended key usage of a message.
	EmailProtection bool
	// TimeStamping asks for the extended key usage of a timestamp.
	TimeStamping bool
	// OCSPSigning asks for the extended key usage of the responder of the
	// status of a certificate.
	OCSPSigning bool
	// KeyEncipherment asks for the key usage of the encryption of a key.
	KeyEncipherment bool
	// DigitalSignature asks for the key usage of a signature.
	DigitalSignature bool
	// KeyAgreement asks for the key usage of an agreement of a key.
	KeyAgreement bool
}

// The profiles that the authority carries.
var profiles = []Profile{
	{
		Name:             "tlsserver",
		Description:      "a certificate of a server, for the tls of a service",
		ServerAuth:       true,
		ClientAuth:       true,
		DigitalSignature: true,
		KeyEncipherment:  true,
	},
	{
		Name:             "tlsclient",
		Description:      "a certificate of a client, for the tls of a service",
		ClientAuth:       true,
		DigitalSignature: true,
	},
	{
		Name:             "client",
		Description:      "a certificate of a client, for the identity of a person",
		ClientAuth:       true,
		DigitalSignature: true,
	},
	{
		Name:             "codesigning",
		Description:      "a certificate for the signature of code",
		CodeSigning:      true,
		DigitalSignature: true,
	},
	{
		Name:             "email",
		Description:      "a certificate for a message of mail",
		EmailProtection:  true,
		DigitalSignature: true,
		KeyEncipherment:  true,
	},
	{
		Name:             "timestamping",
		Description:      "a certificate for the timestamp of a signature",
		TimeStamping:     true,
		DigitalSignature: true,
	},
	{
		Name:             "ocspsigning",
		Description:      "a certificate for the responder of the status of a certificate",
		OCSPSigning:      true,
		DigitalSignature: true,
	},
}

// Profiles returns the profiles that the authority carries.
func Profiles() []Profile {
	out := make([]Profile, len(profiles))
	copy(out, profiles)
	return out
}

// ProfileByName returns a profile by its name.
func ProfileByName(name string) (Profile, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return Profile{}, fmt.Errorf("the profile is required")
	}
	for _, p := range profiles {
		if p.Name == name {
			return p, nil
		}
	}
	return Profile{}, fmt.Errorf("unknown profile: %s", name)
}

// ExtendedKeyUsage returns the names of the extended key usage of a
// profile, in the order that they go into the certificate.
func (p Profile) ExtendedKeyUsage() []string {
	out := []string{}
	if p.ServerAuth {
		out = append(out, "server auth")
	}
	if p.ClientAuth {
		out = append(out, "client auth")
	}
	if p.CodeSigning {
		out = append(out, "code signing")
	}
	if p.EmailProtection {
		out = append(out, "email protection")
	}
	if p.TimeStamping {
		out = append(out, "time stamping")
	}
	if p.OCSPSigning {
		out = append(out, "ocsp signing")
	}
	return out
}

// KeyUsage returns the names of the key usage of a profile.
func (p Profile) KeyUsage() []string {
	out := []string{}
	if p.DigitalSignature {
		out = append(out, "digital signature")
	}
	if p.KeyEncipherment {
		out = append(out, "key encipherment")
	}
	if p.KeyAgreement {
		out = append(out, "key agreement")
	}
	return out
}
