package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"os"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestOpenPGPP521(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point := elliptic.Marshal(key.Curve, key.X, key.Y)
	pub, err := pgpPublicKey([]byte{19, 0x2b, 0x81, 4, 0, 0x23}, point)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Type() != ssh.KeyAlgoECDSA521 {
		t.Fatal(pub.Type())
	}
	data := bytes.Repeat([]byte("SSH authentication message"), 20)
	digest := sha512.Sum512(data)
	if !bytes.Equal(pgpSigningMessage(pub, data), digest[:]) {
		t.Fatal("P-521 must sign the SHA-512 digest")
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 132)
	r.FillBytes(raw[:66])
	s.FillBytes(raw[66:])
	sig, err := pgpSignature(pub, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if _, err := pgpSignature(pub, raw[:131]); err == nil {
		t.Fatal("accepted truncated signature")
	}
	if _, err := pgpPublicKey([]byte{19, 0x2b, 0x81, 4, 0, 0x23}, point[:30]); err == nil {
		t.Fatal("accepted truncated public key")
	}
}

func TestOpenPGPEd25519(t *testing.T) {
	key, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range [][]byte{key, append([]byte{0x40}, key...)} {
		pub, err := pgpPublicKey([]byte{22, 0x2b, 6, 1, 4, 1, 0xda, 0x47, 0x0f, 1}, point)
		if err != nil {
			t.Fatal(err)
		}
		data := []byte("SSH authentication message")
		if !bytes.Equal(pgpSigningMessage(pub, data), data) {
			t.Fatal("Ed25519 must sign the original message")
		}
		sig, err := pgpSignature(pub, ed25519.Sign(private, data))
		if err != nil {
			t.Fatal(err)
		}
		if err := pub.Verify(data, sig); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenPGPAuthenticateFraming(t *testing.T) {
	for _, size := range []int{0, 1, 255, 256, 510, 511} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			message := bytes.Repeat([]byte{0x42}, size)
			wantSignature := []byte("signature")
			var commands [][]byte
			sig, err := pgpAuthenticate(message, func(apdu []byte) ([]byte, error) {
				commands = append(commands, apdu)
				return wantSignature, nil
			})
			if err != nil || !bytes.Equal(sig, wantSignature) {
				t.Fatalf("signature = %x, error = %v", sig, err)
			}
			if size == 0 {
				if len(commands) != 1 || !bytes.Equal(commands[0], []byte{0, 0x88, 0, 0, 0}) {
					t.Fatalf("empty-message commands = %x", commands)
				}
				return
			}
			if want := (size + 254) / 255; len(commands) != want {
				t.Fatalf("command count = %d, want %d", len(commands), want)
			}
			var payload []byte
			for i, apdu := range commands {
				last := i == len(commands)-1
				cla, overhead := byte(0x10), 5
				if last {
					cla, overhead = 0, 6
				}
				if len(apdu) < overhead || !bytes.Equal(apdu[:4], []byte{cla, 0x88, 0, 0}) {
					t.Fatalf("invalid APDU: %x", apdu)
				}
				n := int(apdu[4])
				if n == 0 || len(apdu) != n+overhead || (!last && n != 255) || (last && apdu[len(apdu)-1] != 0) {
					t.Fatalf("invalid APDU length or Le: %x", apdu)
				}
				payload = append(payload, apdu[5:5+n]...)
			}
			if !bytes.Equal(payload, message) {
				t.Fatal("APDU payload differs from message")
			}
		})
	}
}

func TestOpenPGPAuthenticateCommandFailure(t *testing.T) {
	want := errors.New("card failure")
	calls := 0
	_, err := pgpAuthenticate(make([]byte, 256), func([]byte) ([]byte, error) {
		calls++
		return nil, want
	})
	if !errors.Is(err, want) || calls != 1 {
		t.Fatalf("error = %v, calls = %d; want card failure after one call", err, calls)
	}
}

func TestPGPTLVLengths(t *testing.T) {
	for _, data := range [][]byte{
		{0xc3, 0x88, 0x80, 0, 0, 0, 0, 0, 0, 0}, // Overflows to a negative int64.
		{0xc3, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0}, // Overflows to zero.
		{0xc3, 0x84, 0xff, 0xff, 0xff, 0xff},
		{0xc3, 0x82, 1},    // Truncated length.
		{0xc3, 0x81, 2, 1}, // Truncated value.
		{0xc3, 0x80},       // Indefinite length is unsupported.
	} {
		if got := pgpTLV(data, 0xc3); got != nil {
			t.Errorf("pgpTLV(%x) = %x, want nil", data, got)
		}
	}
	for _, tc := range []struct {
		length []byte
		size   int
	}{
		{[]byte{0}, 0},
		{[]byte{3}, 3},
		{[]byte{0x81, 0x80}, 128},
		{[]byte{0x82, 1, 0}, 256},
	} {
		value := bytes.Repeat([]byte{0x42}, tc.size)
		data := append([]byte{0xc3}, tc.length...)
		data = append(data, value...)
		if got := pgpTLV(data, 0xc3); got == nil || !bytes.Equal(got, value) {
			t.Errorf("pgpTLV with length %x = %x, want %x", tc.length, got, value)
		}
	}
}

func TestOpenPGPOperationsUnsupported(t *testing.T) {
	var a agent.ExtendedAgent = &openPGPAgent{}
	for name, err := range map[string]error{
		"Add":       a.Add(agent.AddedKey{}),
		"Remove":    a.Remove(nil),
		"RemoveAll": a.RemoveAll(),
	} {
		if !errors.Is(err, ErrOperationUnsupported) {
			t.Errorf("%s() = %v, want ErrOperationUnsupported", name, err)
		}
	}
	if signers, err := a.Signers(); signers != nil || !errors.Is(err, ErrOperationUnsupported) {
		t.Errorf("Signers() = %v, %v, want nil, ErrOperationUnsupported", signers, err)
	}
	if _, err := a.Extension("test", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Errorf("Extension() = %v, want ErrExtensionUnsupported", err)
	}
	if err := a.Lock([]byte("password")); !errors.Is(err, ErrOperationUnsupported) {
		t.Fatalf("Lock() = %v, want ErrOperationUnsupported", err)
	}
	if err := a.Unlock([]byte("password")); !errors.Is(err, ErrOperationUnsupported) {
		t.Fatalf("Unlock() = %v, want ErrOperationUnsupported", err)
	}
}

func TestOpenPGPHardware(t *testing.T) {
	if os.Getenv("YUBIKEY_OPENPGP_TEST") == "" {
		t.Skip("set YUBIKEY_OPENPGP_TEST=1 to read the attached card; =sign to also prompt for PIN/touch")
	}
	a := &openPGPAgent{}
	keys, err := a.List()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("public key: %x", keys[0].Blob)
	if os.Getenv("YUBIKEY_OPENPGP_TEST") != "sign" {
		return
	}
	// Exercise both short and chained authentication APDUs.
	for _, size := range []int{32, 400} {
		pub, err := ssh.ParsePublicKey(keys[0].Blob)
		if err != nil {
			t.Fatal(err)
		}
		data := bytes.Repeat([]byte("x"), size)
		sig, err := a.Sign(pub, data)
		if err != nil {
			t.Fatal(err)
		}
		if err := pub.Verify(data, sig); err != nil {
			t.Fatal(err)
		}
	}
}
