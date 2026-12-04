package sshauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"golang.org/x/crypto/ssh"
)

func securityKeyFixture(t *testing.T, algorithm string) (ssh.PublicKey, func([]byte, byte) *ssh.Signature) {
	t.Helper()
	const application = "ssh:medtech-workstation"
	var wire []byte
	var sign func([]byte) []byte
	switch algorithm {
	case ssh.KeyAlgoSKED25519:
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		wire = ssh.Marshal(struct {
			Algorithm   string
			Key         []byte
			Application string
		}{algorithm, public, application})
		sign = func(data []byte) []byte { return ed25519.Sign(private, data) }
	case ssh.KeyAlgoSKECDSA256:
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		wire = ssh.Marshal(struct {
			Algorithm, Curve string
			Key              []byte
			Application      string
		}{algorithm, "nistp256", elliptic.Marshal(private.Curve, private.X, private.Y), application})
		sign = func(data []byte) []byte {
			digest := sha256.Sum256(data)
			r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			return ssh.Marshal(struct{ R, S *big.Int }{r, s})
		}
	}
	key, err := ssh.ParsePublicKey(wire)
	if err != nil {
		t.Fatal(err)
	}
	return key, func(signedData []byte, flags byte) *ssh.Signature {
		rest := ssh.Marshal(struct {
			Flags   byte
			Counter uint32
		}{flags, 12})
		app := sha256.Sum256([]byte(application))
		message := sha256.Sum256(signedData)
		data := bytes.Join([][]byte{app[:], rest, message[:]}, nil)
		return &ssh.Signature{Format: algorithm, Blob: sign(data), Rest: rest}
	}
}

func TestSecurityKeyLogin(t *testing.T) {
	for _, algorithm := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		t.Run(algorithm, func(t *testing.T) {
			b, storage := getBackend(t)
			call := func(op logical.Operation, path string, data map[string]interface{}) (*logical.Response, error) {
				return b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Storage: storage, Data: data})
			}
			if resp, err := call(logical.UpdateOperation, "config", map[string]interface{}{"secure_nonce": true}); err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("configure backend: %v, %v", resp, err)
			}
			key, sign := securityKeyFixture(t, algorithm)
			publicKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
			if resp, err := call(logical.CreateOperation, "role/fido", map[string]interface{}{"public_keys": []string{publicKey}}); err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("create role: %v, %v", resp, err)
			}
			encodeSignature := func(sig *ssh.Signature) []byte { return ssh.Marshal(sig) }
			for _, tt := range []struct {
				name   string
				modify func(*ssh.Signature) []byte
				flags  byte
				ok     bool
			}{
				{"presence", encodeSignature, 1, true},
				{"presence and verification", encodeSignature, 5, true},
				{"no presence", encodeSignature, 4, false},
				{"legacy blob", func(sig *ssh.Signature) []byte { return sig.Blob }, 1, false},
				{"tampered counter", func(sig *ssh.Signature) []byte { sig.Rest[4] ^= 1; return ssh.Marshal(sig) }, 1, false},
			} {
				t.Run(tt.name, func(t *testing.T) {
					resp, err := call(logical.ReadOperation, "nonce", nil)
					if err != nil || resp == nil || resp.IsError() {
						t.Fatalf("read nonce: %v, %v", resp, err)
					}
					nonce := []byte(resp.Data["nonce"].(string))
					sig := tt.modify(sign(securityKeyChallenge(nonce), tt.flags))
					request := map[string]interface{}{
						"role": "fido", "public_key": publicKey,
						"nonce": base64.StdEncoding.EncodeToString(nonce), "signature": base64.StdEncoding.EncodeToString(sig),
					}
					resp, err = call(logical.UpdateOperation, "login", request)
					if ok := err == nil && resp != nil && resp.Auth != nil; ok != tt.ok {
						t.Fatalf("login = %v, %v; expected accepted=%v", resp, err, tt.ok)
					}
					if tt.ok {
						resp, _ = call(logical.UpdateOperation, "login", request)
						if resp != nil && resp.Auth != nil {
							t.Fatal("nonce was accepted twice")
						}
					}
				})
			}
		})
	}
}

func TestLegacySignatureStillUsesRawNonceAndBlob(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte("legacy nonce")
	sig, err := signer.Sign(rand.Reader, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySignature(signer.PublicKey(), nonce, sig.Blob); err != nil {
		t.Fatal(err)
	}
}
