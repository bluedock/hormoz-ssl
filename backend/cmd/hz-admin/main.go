// Command hz-admin helps the administration scripts with the credentials of
// the administrator.
//
//	hz-admin hash <password>   the Argon2id hash of the password
//	hz-admin seal <secret>     the sealed form of the one-time password secret
//	hz-admin unseal <sealed>   the one-time password secret in the clear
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

	"github.com/hormoz-ssl/backend/internal/auth"
	"github.com/hormoz-ssl/backend/internal/crypto"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: hz-admin hash|seal|unseal <value>")
		os.Exit(2)
	}
	action, value := os.Args[1], os.Args[2]

	switch action {
	case "hash":
		hash, err := auth.HashPasswordDefault(value)
		if err != nil {
			fmt.Fprintln(os.Stderr, "could not hash the password:", err)
			os.Exit(1)
		}
		fmt.Println(hash)
	case "seal", "unseal":
		sealer, closer, err := crypto.NewSealer(
			crypto.BackendFromEnv(), os.Getenv("HORMOZ_KEYRING_SECRET"), crypto.PKCS11FromEnv())
		if err != nil {
			fmt.Fprintln(os.Stderr, "could not open the keyring:", err)
			os.Exit(1)
		}
		defer closer()

		if action == "seal" {
			sealed, err := sealer.SealAndWrap([]byte(value))
			if err != nil {
				fmt.Fprintln(os.Stderr, "could not seal the secret:", err)
				os.Exit(1)
			}
			fmt.Println(sealed)
			return
		}
		plain, err := sealer.OpenAndUnwrap(value)
		if err != nil {
			fmt.Fprintln(os.Stderr, "could not open the secret:", err)
			os.Exit(1)
		}
		fmt.Println(string(plain))
	default:
		fmt.Fprintln(os.Stderr, "unknown action:", action)
		os.Exit(2)
	}
}
