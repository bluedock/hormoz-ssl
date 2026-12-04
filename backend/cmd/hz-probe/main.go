//go:build cgo

// Command hz-probe tests the PKCS#11 token directly.
package main

import (
	"fmt"
	"os"

	"github.com/miekg/pkcs11"
)

func main() {
	module := os.Args[1]
	pin := os.Args[2]
	ctx := pkcs11.New(module)
	if err := ctx.Initialize(); err != nil {
		fmt.Println("initialize:", err)
		return
	}
	defer ctx.Finalize()

	slots, err := ctx.GetSlotList(true)
	fmt.Println("slots:", len(slots), err)
	for i, s := range slots {
		info, err := ctx.GetTokenInfo(s)
		if err == nil {
			fmt.Printf("  slot %d: %d label=%q\n", i, s, info.Label)
		} else {
			fmt.Printf("  slot %d: info error %v\n", i, err)
		}
	}

	for i, s := range slots {
		session, err := ctx.OpenSession(s, pkcs11.CKF_SERIAL_SESSION)
		if err != nil {
			fmt.Printf("slot %d open: %v\n", i, err)
			continue
		}
		if err := ctx.Login(session, pkcs11.CKU_USER, pin); err != nil {
			fmt.Printf("slot %d login: %v\n", i, err)
			ctx.CloseSession(session)
			continue
		}
		template := []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, "hormoz-ssl-keyring"),
		}
		if err := ctx.FindObjectsInit(session, template); err != nil {
			fmt.Printf("slot %d find init: %v\n", i, err)
			ctx.CloseSession(session)
			continue
		}
		handles, _, err := ctx.FindObjects(session, 2)
		ctx.FindObjectsFinal(session)
		fmt.Printf("slot %d: %d keys, err=%v\n", i, len(handles), err)
		if len(handles) == 0 {
			ctx.CloseSession(session)
			continue
		}
		key := handles[0]

		// The ECB mechanism works when the data length is a multiple of the
		// block size, so it is tried with a padded value as well.
		{
			m := pkcs11.NewMechanism(pkcs11.CKM_AES_ECB, nil)
			err := ctx.EncryptInit(session, []*pkcs11.Mechanism{m}, key)
			if err != nil {
				fmt.Printf("  ECB(16) encryptInit: %v\n", err)
			} else {
				out, err := ctx.Encrypt(session, make([]byte, 16))
				fmt.Printf("  ECB(16) encrypt: len=%d err=%v\n", len(out), err)
				if err == nil {
					back, err := ctx.Decrypt(session, out)
					fmt.Printf("  ECB(16) decrypt: len=%d err=%v\n", len(back), err)
				}
			}
		}

		// Try every mechanism the token lists.
		for _, mech := range []struct {
			name string
			m    uint
			param []byte
		}{
			{"AES-CBC-PAD", pkcs11.CKM_AES_CBC_PAD, cbcPadParam(make([]byte, 16))},
			{"AES-CBC", pkcs11.CKM_AES_CBC, cbcParam(make([]byte, 16))},
			{"AES-GCM", pkcs11.CKM_AES_GCM, nil},
			{"AES-CTR", pkcs11.CKM_AES_CTR, nil},
			{"AES-ECB", pkcs11.CKM_AES_ECB, nil},
		} {
			m := pkcs11.NewMechanism(mech.m, mech.param)
			err := ctx.EncryptInit(session, []*pkcs11.Mechanism{m}, key)
			if err != nil {
				fmt.Printf("  %s encryptInit: %v\n", mech.name, err)
				continue
			}
			out, err := ctx.Encrypt(session, []byte("hello pkcs11"))
			fmt.Printf("  %s encrypt: len=%d err=%v\n", mech.name, len(out), err)
		}
		ctx.CloseSession(session)
	}
}

// cbcParam builds the CK_CBC_ENCRYPT_PARAMS structure:
//
//   struct { CK_BYTE iv[16]; CK_ULONG len; }
//
// The initialisation vector comes first, the length second.
func cbcParam(iv []byte) []byte {
	out := make([]byte, 16+8)
	copy(out, iv)
	length := uint64(len(iv))
	for i := 0; i < 8; i++ {
		out[16+i] = byte(length >> (8 * i))
	}
	return out
}

// cbcPadParam is the same structure for the padded variant.
func cbcPadParam(iv []byte) []byte { return cbcParam(iv) }
