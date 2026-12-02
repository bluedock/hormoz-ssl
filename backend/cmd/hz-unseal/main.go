// Command hz-unseal opens a value that the platform sealed with the keyring.
//
// It is the operational tool that an operator uses to recover a secret that
// the platform keeps, for example when the ACME account key has to be moved
// to another authority.
//
//	hz-unseal enc:<base64 envelope>
//
// Hormoz SSL - A modern, secure, private Certificate Authority platform
// Copyright (C) 2024 Hormoz SSL Contributors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
package main

import (
	"fmt"
	"os"

	hormozcrypto "github.com/hormoz-ssl/backend/internal/crypto"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: hz-unseal enc:<envelope>")
		os.Exit(2)
	}
	sealer, closer, err := hormozcrypto.NewSealer(
		hormozcrypto.BackendFromEnv(), os.Getenv("HORMOZ_KEYRING_SECRET"), hormozcrypto.PKCS11FromEnv())
	if err != nil {
		fmt.Fprintln(os.Stderr, "keyring error:", err)
		os.Exit(1)
	}
	defer func() { _ = closer() }()

	plaintext, err := sealer.OpenAndUnwrap(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not open the value:", err)
		os.Exit(1)
	}
	fmt.Println(string(plaintext))
}
