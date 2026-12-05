package main

/*
#cgo darwin LDFLAGS: -framework PCSC
#cgo linux pkg-config: libpcsclite
#ifdef __APPLE__
#include <PCSC/winscard.h>
typedef uint32_t DWORD;
typedef int32_t LONG;
#else
#include <winscard.h>
#endif
#include <stdlib.h>

static LONG transmit(SCARDHANDLE card, DWORD protocol, unsigned char *in,
                     DWORD inlen, unsigned char *out, DWORD *outlen) {
    SCARD_IO_REQUEST pci = {protocol, sizeof(SCARD_IO_REQUEST)};
    return SCardTransmit(card, &pci, in, inlen, NULL, out, outlen);
}
*/
import "C"

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Wire formats: OpenPGP Card 3.4.1, sections 4.4 (data objects), 7.2 (commands):
// https://gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.1.pdf
// APDU framing, status words and BER-TLV encoding come from ISO 7816-4.
// Short APDUs use CLA INS P1 P2 [Lc DATA] [Le]: class, instruction, parameters,
// data length/data, expected response length (Le=00 means up to 256 bytes).
// Replies are DATA SW1 SW2, where the last two bytes are a status word.
type openPGPAgent struct {
	mu sync.Mutex
}

type openPGPCard struct {
	context     C.SCARDCONTEXT
	handle      C.SCARDHANDLE
	protocol    C.DWORD
	transaction bool
}

func pcscError(code C.LONG) error {
	if code != C.SCARD_S_SUCCESS {
		return fmt.Errorf("PC/SC error 0x%08x", uint32(code))
	}
	return nil
}

func openPGPConnect() (*openPGPCard, error) {
	c := new(openPGPCard)
	if err := pcscError(C.SCardEstablishContext(C.SCARD_SCOPE_SYSTEM, nil, nil, &c.context)); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	var readers [4096]byte
	n := C.DWORD(len(readers))
	if err := pcscError(C.SCardListReaders(c.context, nil, (*C.char)(unsafe.Pointer(&readers[0])), &n)); err != nil {
		return nil, err
	}
	// PC/SC gives NUL-separated reader names. Single-device shortcut: pick the
	// first YubiKey, skipping unrelated readers. This is not device authentication.
	var reader string
	for _, name := range strings.Split(string(readers[:n]), "\x00") {
		if strings.Contains(strings.ToLower(name), "yubikey") {
			reader = name
			break
		}
	}
	if reader == "" {
		return nil, errors.New("no YubiKey reader found")
	}
	name := C.CString(reader)
	defer C.free(unsafe.Pointer(name))
	if err := pcscError(C.SCardConnect(c.context, name, C.SCARD_SHARE_SHARED,
		C.SCARD_PROTOCOL_T0|C.SCARD_PROTOCOL_T1, &c.handle, &c.protocol)); err != nil {
		return nil, err
	}
	// Serialize the entire operation against other PC/SC clients, including
	// SELECT, key reads, PIN verification and signing (not just individual APDUs).
	if err := pcscError(C.SCardBeginTransaction(c.handle)); err != nil {
		return nil, err
	}
	c.transaction = true
	// SELECT: CLA=00, INS=A4, P1=04 (by name), P2=00, Lc=06,
	// DATA=D2 76 00 01 24 01 (OpenPGP application identifier), Le=00.
	_, err := c.command([]byte{0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1, 0})
	if err != nil {
		return nil, err
	}
	ok = true
	return c, nil
}

func (c *openPGPCard) Close() {
	if c.handle != 0 {
		if c.transaction {
			// Release exclusivity without resetting the card's PIN verification.
			C.SCardEndTransaction(c.handle, C.SCARD_LEAVE_CARD)
		}
		C.SCardDisconnect(c.handle, C.SCARD_LEAVE_CARD)
	}
	C.SCardReleaseContext(c.context)
}

func (c *openPGPCard) exchange(apdu []byte) ([]byte, uint16, error) {
	var out [4096]byte
	n := C.DWORD(len(out))
	if err := pcscError(C.transmit(c.handle, c.protocol, (*C.uchar)(&apdu[0]),
		C.DWORD(len(apdu)), (*C.uchar)(&out[0]), &n)); err != nil {
		return nil, 0, err
	}
	if n < 2 {
		return nil, 0, errors.New("short card response")
	}
	// Split payload from the trailing two-byte status word SW1/SW2.
	return out[:n-2], uint16(out[n-2])<<8 | uint16(out[n-1]), nil
}

// Keep the status code available so signing can distinguish a missing PIN
// verification (6982) from failures that should not trigger a PIN prompt.
type openPGPStatus uint16

func (s openPGPStatus) Error() string { return fmt.Sprintf("OpenPGP card status %04x", uint16(s)) }

func (c *openPGPCard) command(apdu []byte) ([]byte, error) {
	var result []byte
	for {
		data, sw, err := c.exchange(apdu)
		if err != nil {
			return nil, err
		}
		result = append(result, data...)
		if sw>>8 == 0x61 { // 61xx: more response bytes available.
			// GET RESPONSE: CLA=00, INS=C0, P1/P2=00, Le=SW2 (00 means 256).
			apdu = []byte{0, 0xc0, 0, 0, byte(sw)}
			continue
		}
		if sw != 0x9000 { // 9000: successful completion.
			return nil, openPGPStatus(sw)
		}
		return result, nil
	}
}

// pgpTLV searches a sequence of TAG LENGTH VALUE objects, excluding APDU status.
// TAG is one or two bytes here. LENGTH is a byte below 128, or 81 followed by
// one length byte, 82 followed by two length bytes, etc. VALUE has LENGTH bytes.
// Constructed tags contain nested TLV objects; primitive tags contain raw data.
//
// Example data (hex): 6E 0A 73 08 C3 06 13 2B 81 04 00 23
//
//	6E: application-related data, length 10 (constructed)
//	  73: discretionary data, length 8 (constructed)
//	    C3: AUT algorithm attributes, length 6
//	      13 2B 81 04 00 23: ECDSA / P-521 attributes
//
// pgpTLV(data, 0xC3) returns []byte{0x13, 0x2B, 0x81, 0x04, 0x00, 0x23}.
// A public-key reply looks like 7F 49 22 86 20 <32 key bytes>: tag 7F49
// (public-key template), containing tag 86 (public point), length 0x20 = 32.
// This is a minimal parser for card responses, not a general BER decoder.
func pgpTLV(data []byte, want int) []byte {
	for len(data) >= 2 {
		// Tag bit 0x20 marks constructed/nested data.
		tag, constructed := int(data[0]), data[0]&0x20 != 0
		data = data[1:]
		if tag&0x1f == 0x1f { // Low five bits 11111 introduce a multi-byte tag.
			tag = tag<<8 | int(data[0])
			data = data[1:]
		}
		if len(data) == 0 {
			return nil
		}
		n := int(data[0])
		data = data[1:]
		if n&0x80 != 0 { // Low seven bits count the following length bytes.
			count := n & 0x7f
			if count == 0 || count > len(data) {
				return nil
			}
			n = 0
			for _, b := range data[:count] {
				// A length larger than the response cannot fit. Bound it
				// before shifting so malformed lengths cannot overflow int.
				if n > len(data)>>8 {
					return nil
				}
				n = n<<8 | int(b)
			}
			data = data[count:]
		}
		if n > len(data) {
			return nil
		}
		value := data[:n]
		data = data[n:]
		if tag == want {
			return value
		}
		if constructed {
			if v := pgpTLV(value, want); v != nil {
				return v
			}
		}
	}
	return nil
}

func (c *openPGPCard) publicKey() (ssh.PublicKey, error) {
	// GET DATA: CLA=00, INS=CA, P1/P2=006E (application-related data), Le=00.
	application, err := c.command([]byte{0, 0xca, 0, 0x6e, 0})
	if err != nil {
		return nil, err
	}
	attrs := pgpTLV(application, 0xc3) // C3: authentication-slot algorithm attributes.
	// GENERATE ASYMMETRIC KEY PAIR instruction in READ mode:
	// CLA=00, INS=47, P1=81 (read existing public key; NOT 80/generate), P2=00,
	// Lc=02, DATA=A4 00 (empty AUT control-reference template), Le=00.
	data, err := c.command([]byte{0, 0x47, 0x81, 0, 2, 0xa4, 0, 0})
	if err != nil {
		return nil, err
	}
	return pgpPublicKey(attrs, pgpTLV(data, 0x86)) // 86: EC public point inside 7F49.
}

func pgpPublicKey(attrs, point []byte) (ssh.PublicKey, error) {
	switch {
	// 16 (decimal 22) = EdDSA; remaining bytes encode the legacy Ed25519
	// curve OID 1.3.6.1.4.1.11591.15.1, without ASN.1 tag/length.
	case bytes.Equal(attrs, []byte{22, 0x2b, 6, 1, 4, 1, 0xda, 0x47, 0x0f, 1}):
		if len(point) == 33 && point[0] == 0x40 { // Optional native-point marker.
			point = point[1:]
		}
		if len(point) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("unexpected Ed25519 public key: %x", point)
		}
		return ssh.NewPublicKey(ed25519.PublicKey(point))
	// 13 (decimal 19) = ECDSA; OID 1.3.132.0.35 = secp521r1 / P-521.
	// Public point is SEC1 uncompressed: 04 || X (66 bytes) || Y (66 bytes).
	case bytes.Equal(attrs, []byte{19, 0x2b, 0x81, 4, 0, 0x23}):
		x, y := elliptic.Unmarshal(elliptic.P521(), point)
		if x == nil {
			return nil, errors.New("invalid P-521 public key")
		}
		return ssh.NewPublicKey(&ecdsa.PublicKey{Curve: elliptic.P521(), X: x, Y: y})
	default:
		return nil, fmt.Errorf("only Ed25519 and P-521 AUT keys supported; attributes: %x", attrs)
	}
}

func pgpSigningMessage(pub ssh.PublicKey, data []byte) []byte {
	if pub.Type() == ssh.KeyAlgoECDSA521 {
		digest := sha512.Sum512(data)
		return digest[:]
	}
	return data
}

func pgpSignature(pub ssh.PublicKey, raw []byte) (*ssh.Signature, error) {
	if pub.Type() == ssh.KeyAlgoECDSA521 {
		// The card returns two fixed-width 66-byte integers; SSH uses mpints.
		if len(raw) != 132 {
			return nil, fmt.Errorf("unexpected P-521 signature length: %d", len(raw))
		}
		raw = ssh.Marshal(struct{ R, S *big.Int }{
			new(big.Int).SetBytes(raw[:66]), new(big.Int).SetBytes(raw[66:]),
		})
	}
	return &ssh.Signature{Format: pub.Type(), Blob: raw}, nil
}

func (a *openPGPAgent) List() ([]*agent.Key, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := openPGPConnect()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	pub, err := c.publicKey()
	if err != nil {
		return nil, err
	}
	return []*agent.Key{{Format: pub.Type(), Blob: pub.Marshal(), Comment: "YubiKey OpenPGP AUT"}}, nil
}

func (a *openPGPAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *openPGPAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := openPGPConnect()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	pub, err := c.publicKey()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pub.Marshal(), key.Marshal()) {
		return nil, errors.New("key does not match OpenPGP AUT key")
	}
	// LEAVE_CARD preserves PIN verification on the tested YubiKey even across
	// disconnect/reconnect and SELECT.
	message := pgpSigningMessage(pub, data)
	sig, err := c.authenticate(message)
	if errors.Is(err, openPGPStatus(0x6982)) { // Security status not satisfied: verify PW1.
		if err := c.verifyPIN(); err != nil {
			return nil, err // Never automatically retry a failed PIN.
		}
		sig, err = c.authenticate(message) // Retry signing exactly once.
	}
	if err != nil {
		return nil, err
	}
	s, err := pgpSignature(pub, sig)
	if err != nil {
		return nil, err
	}
	if err := pub.Verify(data, s); err != nil {
		return nil, fmt.Errorf("card signature verification: %w", err)
	}
	return s, nil
}

func (c *openPGPCard) verifyPIN() error {
	// GET DATA: CLA=00, INS=CA, P1/P2=006E (application-related data), Le=00.
	application, err := c.command([]byte{0, 0xca, 0, 0x6e, 0})
	if err != nil {
		return err
	}
	// C4: [PW1 signature policy, max PW1 length, max reset-code length,
	// max PW3 length, PW1 retries, reset-code retries, PW3 retries].
	status := pgpTLV(application, 0xc4)
	if len(status) != 7 {
		return errors.New("missing PIN retry status")
	}
	pin, err := getPIN(0, int(status[4]))
	if err != nil {
		return err
	}
	// VERIFY: CLA=00, INS=20, P1=00, P2=82 (PW1 for AUT/decipher, not
	// 81/signature slot), Lc=PIN length, DATA=PIN, no Le.
	verify := append([]byte{0, 0x20, 0, 0x82, byte(len(pin))}, []byte(pin)...)
	_, err = c.command(verify)
	return err
}

func (c *openPGPCard) authenticate(message []byte) ([]byte, error) {
	// Signing starts immediately; only the reminder waits five seconds to avoid
	// notifications for quick touches. Not a signing timeout or touch enforcement:
	// the YubiKey enforces its existing touch policy. Stop the reminder on return.
	timer := time.AfterFunc(5*time.Second, func() { showNotification("Waiting for YubiKey touch...") })
	defer timer.Stop()
	return pgpAuthenticate(message, c.command)
}

func pgpAuthenticate(message []byte, command func([]byte) ([]byte, error)) ([]byte, error) {
	// INTERNAL AUTHENTICATE; chain messages that exceed a short APDU.
	for len(message) > 255 {
		// CLA=10 (more chunks follow), INS=88 (INTERNAL AUTHENTICATE),
		// P1/P2=00, Lc=FF (255), DATA=chunk, no Le on intermediate chunks.
		if _, err := command(append([]byte{0x10, 0x88, 0, 0, 255}, message[:255]...)); err != nil {
			return nil, err
		}
		message = message[255:]
	}
	// Empty input uses a case-2 short APDU: header and Le, without Lc.
	if len(message) == 0 {
		return command([]byte{0, 0x88, 0, 0, 0})
	}
	// Final/only INTERNAL AUTHENTICATE: CLA=00 (no more chunks), INS=88,
	// P1/P2=00, Lc=remaining length, DATA=message/digest, trailing Le=00.
	apdu := append([]byte{0, 0x88, 0, 0, byte(len(message))}, message...)
	return command(append(apdu, 0))
}

func (a *openPGPAgent) Add(agent.AddedKey) error {
	return ErrOperationUnsupported
}

func (a *openPGPAgent) Remove(ssh.PublicKey) error {
	return ErrOperationUnsupported
}

func (a *openPGPAgent) RemoveAll() error {
	return ErrOperationUnsupported
}

func (a *openPGPAgent) Signers() ([]ssh.Signer, error) {
	return nil, ErrOperationUnsupported
}

func (a *openPGPAgent) Lock(passphrase []byte) error {
	return ErrOperationUnsupported
}

func (a *openPGPAgent) Unlock(passphrase []byte) error {
	return ErrOperationUnsupported
}

func (a *openPGPAgent) Close() error { return nil }
func (a *openPGPAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
