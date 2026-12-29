// A test-only RFC 9427 TEAP peer. It uses Go's TLS implementation and sends
// ordinary RADIUS over UDP. It has no dependency on the Rust server or its
// vectors. Run only against the isolated synthetic PKI and user fixtures.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"time"
)

const (
	teapType = 55
	version  = 1
	lenFlag  = 0x80
	moreFlag = 0x40
	start    = 0x20

	identityType = 2
	result       = 3
	intermediate = 10
	binding      = 12
	passwordReq  = 13
	passwordResp = 14
)

// The TLS goroutine writes its current flight and then blocks waiting for the
// next one. The test driver carries those flights over EAP-TEAP.
type tunnel struct {
	net.Conn          // unused methods are never called by crypto/tls's in-memory handshake
	input             <-chan []byte
	flight            chan<- []byte
	pending, buffered []byte
}

func (t *tunnel) Write(p []byte) (int, error) {
	t.buffered = append(t.buffered, p...)
	return len(p), nil
}

func (t *tunnel) Read(p []byte) (int, error) {
	for len(t.pending) == 0 {
		t.flight <- t.buffered
		t.buffered = nil
		var ok bool
		t.pending, ok = <-t.input
		if !ok {
			return 0, io.EOF
		}
	}
	n := copy(p, t.pending)
	t.pending = t.pending[n:]
	return n, nil
}

func tlv(kind uint16, value []byte) []byte {
	return append(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, 0x8000|kind), uint16(len(value))), value...)
}

func readTLVs(conn *tls.Conn, required ...uint16) (map[uint16][]byte, error) {
	values := make(map[uint16][]byte)
	for range 8 {
		var header [4]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return nil, err
		}
		tag := binary.BigEndian.Uint16(header[:])
		kind := tag & 0x3fff
		length := binary.BigEndian.Uint16(header[2:])
		if length > 4096 || tag&0x4000 != 0 || values[kind] != nil {
			return nil, errors.New("invalid or duplicate TEAP TLV")
		}
		value := make([]byte, length)
		if _, err := io.ReadFull(conn, value); err != nil {
			return nil, err
		}
		values[kind] = value
		complete := true
		for _, name := range required {
			complete = complete && values[name] != nil
		}
		if complete {
			return values, nil
		}
	}
	return nil, errors.New("missing required TEAP TLVs")
}

func teap(conn *tls.Conn, user, password string, wrongBinding bool) ([]byte, string, error) {
	if err := conn.Handshake(); err != nil {
		return nil, "", err
	}
	state := conn.ConnectionState()
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 {
		return nil, "", errors.New("TLS 1.3 with authenticated server certificate required")
	}
	values, err := readTLVs(conn, passwordReq, identityType)
	if err != nil {
		return nil, "", err
	}
	if len(values[passwordReq]) == 0 || !bytes.Equal(values[identityType], []byte{0, 1}) {
		return nil, "", errors.New("expected prompted user/password authentication")
	}
	credential := append([]byte{byte(len(user))}, user...)
	credential = append(append(credential, byte(len(password))), password...)
	if _, err = conn.Write(append(tlv(identityType, []byte{0, 1}), tlv(passwordResp, credential)...)); err != nil {
		return nil, "", err
	}
	values, err = readTLVs(conn, binding, intermediate, result)
	if err != nil {
		return nil, "", err
	}
	cb := values[binding]
	if !bytes.Equal(values[result], []byte{0, 1}) || !bytes.Equal(values[intermediate], []byte{0, 1}) ||
		len(cb) != 76 || !bytes.Equal(cb[:4], []byte{0, 1, 1, 0x20}) || cb[35]&1 != 0 ||
		!bytes.Equal(cb[36:56], make([]byte, 20)) {
		return nil, "", errors.New("invalid server binding or protected result")
	}
	seed, err := state.ExportKeyingMaterial("EXPORTER: teap session key seed", []byte{teapType}, 40)
	if err != nil {
		return nil, "", err
	}
	compound, err := state.ExportKeyingMaterial("EXPORTER: Inner Methods Compound Keys", append(seed, make([]byte, 32)...), 60)
	if err != nil {
		return nil, "", err
	}
	hash := "SHA256"
	if state.CipherSuite == tls.TLS_AES_256_GCM_SHA384 {
		hash = "SHA384"
	}
	mac := func(value []byte) []byte {
		encoded := tlv(binding, value)
		clear(encoded[40:80])
		return hmacSum(hash, compound[40:], append(encoded, teapType))[:20]
	}
	if !hmac.Equal(mac(cb), cb[56:]) {
		return nil, "", errors.New("server Compound MAC verification failed")
	}
	cb[3] = 0x21
	cb[35] |= 1
	copy(cb[56:], mac(cb))
	if wrongBinding {
		cb[56] ^= 1
	}
	response := append(tlv(intermediate, []byte{0, 1}), tlv(result, []byte{0, 1})...)
	if _, err = conn.Write(append(response, tlv(binding, cb)...)); err != nil {
		return nil, "", err
	}
	if wrongBinding {
		values, err = readTLVs(conn, result)
		if err != nil {
			return nil, "", err
		}
		if !bytes.Equal(values[result], []byte{0, 2}) {
			return nil, "", errors.New("invalid binding did not produce a protected failure")
		}
		_, err = conn.Write(tlv(result, []byte{0, 2}))
		return nil, hash, err
	}
	msk, err := state.ExportKeyingMaterial("EXPORTER: Session Key Generating Function", compound[:40], 64)
	return msk, hash, err
}

func hmacSum(algorithm string, key, message []byte) []byte {
	hashes := map[string]func() hash.Hash{"MD5": md5.New, "SHA256": sha256.New, "SHA384": sha512.New384}
	mac := hmac.New(hashes[algorithm], key)
	mac.Write(message)
	return mac.Sum(nil)
}

// Attribute types used here are from RFC 2865, RFC 3579 and RFC 2548.
func attribute(kind byte, value []byte) []byte {
	return append([]byte{kind, byte(len(value) + 2)}, value...)
}

func exchange(conn net.Conn, id byte, user string, secret, state, eap []byte) (byte, map[byte][][]byte, []byte, error) {
	request := make([]byte, 20)
	request[0], request[1] = 1, id
	if _, err := rand.Read(request[4:20]); err != nil {
		return 0, nil, nil, err
	}
	request = append(request, attribute(1, []byte(user))...)
	request = append(request, attribute(32, []byte("teap13-reference-peer"))...)
	if state != nil {
		request = append(request, attribute(24, state)...)
	}
	for len(eap) != 0 {
		n := min(len(eap), 253)
		request = append(request, attribute(79, eap[:n])...)
		eap = eap[n:]
	}
	request = append(request, attribute(80, make([]byte, 16))...)
	binary.BigEndian.PutUint16(request[2:4], uint16(len(request)))
	copy(request[len(request)-16:], hmacSum("MD5", secret, request))
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return 0, nil, nil, err
	}
	if _, err := conn.Write(request); err != nil {
		return 0, nil, nil, err
	}
	wire := make([]byte, 4097)
	n, err := conn.Read(wire)
	if err != nil {
		return 0, nil, nil, err
	}
	wire = wire[:n]
	if n < 20 || n > 4096 || int(binary.BigEndian.Uint16(wire[2:4])) != n || wire[1] != id {
		return 0, nil, nil, errors.New("invalid RADIUS response header")
	}
	requestAuth := request[4:20]
	responseAuth := bytes.Clone(wire[4:20])
	copy(wire[4:20], requestAuth)
	digest := md5.New()
	digest.Write(wire)
	digest.Write(secret)
	if !hmac.Equal(digest.Sum(nil), responseAuth) {
		return 0, nil, nil, errors.New("response authenticator mismatch")
	}
	attrs := make(map[byte][][]byte)
	for p := wire[20:]; len(p) != 0; {
		if len(p) < 2 || p[1] < 2 || int(p[1]) > len(p) {
			return 0, nil, nil, errors.New("invalid RADIUS response attribute length")
		}
		length := int(p[1])
		value := p[2:length]
		attrs[p[0]] = append(attrs[p[0]], bytes.Clone(value))
		if p[0] == 80 {
			clear(value)
		}
		p = p[length:]
	}
	if len(attrs[80]) != 1 || !hmac.Equal(attrs[80][0], hmacSum("MD5", secret, wire)) {
		return 0, nil, nil, errors.New("response Message-Authenticator mismatch")
	}
	return wire[0], attrs, requestAuth, nil
}

func eapResponse(id, method byte, data []byte) []byte {
	return append([]byte{2, id, byte((5 + len(data)) >> 8), byte(5 + len(data)), method}, data...)
}

func verifyMPPE(vendor [][]byte, secret, authenticator, msk []byte) error {
	seen := make(map[byte]bool)
	for _, attr := range vendor {
		if len(attr) < 6 || binary.BigEndian.Uint32(attr) != 311 || (attr[4] != 16 && attr[4] != 17) {
			continue
		}
		kind := attr[4]
		if seen[kind] || len(attr) != 56 || int(attr[5]) != len(attr)-4 || attr[6]&0x80 == 0 {
			return errors.New("invalid or duplicate MPPE key attribute")
		}
		seen[kind] = true
		mask := md5.Sum(append(append(bytes.Clone(secret), authenticator...), attr[6:8]...))
		ciphertext := attr[8:]
		plaintext := make([]byte, len(ciphertext))
		for offset := 0; offset < len(ciphertext); offset += 16 {
			for i := range 16 {
				plaintext[offset+i] = ciphertext[offset+i] ^ mask[i]
			}
			mask = md5.Sum(append(bytes.Clone(secret), ciphertext[offset:offset+16]...))
		}
		expected := msk[:32]
		if kind == 16 {
			expected = msk[32:]
		}
		if plaintext[0] != 32 || !hmac.Equal(plaintext[1:33], expected) || !bytes.Equal(plaintext[33:], make([]byte, 15)) {
			return errors.New("MPPE key differs from independently exported MSK")
		}
	}
	if len(seen) != 2 {
		return errors.New("missing MPPE key")
	}
	return nil
}

type peerResult struct {
	msk  []byte
	hash string
	err  error
}

func run(address, user, password string, secret []byte, config *tls.Config, badBinding bool) (string, error) {
	udp, err := net.Dial("udp", address)
	if err != nil {
		return "", err
	}
	defer udp.Close()
	input, output := make(chan []byte), make(chan []byte, 1)
	done := make(chan peerResult, 1)
	defer close(input)
	var radiusState, received, outstanding []byte
	var expectedLength uint32
	var lastEAPID byte
	started := false
	eap := eapResponse(0, 1, []byte(user))
	for id := byte(1); id < 96; id++ {
		code, attrs, authenticator, err := exchange(udp, id, user, secret, radiusState, eap)
		if err != nil {
			return "", err
		}
		reply := bytes.Join(attrs[79], nil)
		if len(reply) < 4 || int(binary.BigEndian.Uint16(reply[2:4])) != len(reply) {
			return "", errors.New("invalid EAP response length")
		}
		if code != 11 {
			if len(reply) != 4 || reply[1] != lastEAPID {
				return "", errors.New("invalid terminal EAP identifier or length")
			}
			select {
			case result := <-done:
				if result.err != nil {
					return "", result.err
				}
				if badBinding && code == 3 && reply[0] == 4 && len(attrs[26]) == 0 {
					return result.hash, nil
				}
				if !badBinding && code == 2 && reply[0] == 3 && len(result.msk) == 64 {
					return result.hash, verifyMPPE(attrs[26], secret, authenticator, result.msk)
				}
				return "", errors.New("unexpected terminal EAP or RADIUS result")
			default:
				return "", errors.New("terminal result before TLS peer completed its protected exchange")
			}
		}
		if len(reply) < 6 || reply[0] != 1 || reply[4] != teapType || len(attrs[24]) != 1 {
			return "", errors.New("expected TEAP Request with one RADIUS State")
		}
		radiusState = attrs[24][0]
		lastEAPID = reply[1]
		flags, fragment := reply[5], reply[6:]
		if flags&0x1f != version {
			return "", errors.New("unsupported TEAP version or outer TLVs")
		}
		if !started {
			if flags != start|version || len(fragment) != 0 {
				return "", errors.New("invalid TEAP Start")
			}
			started = true
			go func() {
				transport := &tunnel{Conn: udp, input: input, flight: output}
				msk, hash, err := teap(tls.Client(transport, config), user, password, badBinding)
				done <- peerResult{msk, hash, err}
				output <- transport.buffered
			}()
		} else if len(outstanding) > 0 {
			if flags != version || len(fragment) != 0 {
				return "", errors.New("expected a fragment acknowledgment")
			}
		} else {
			if flags&start != 0 || flags&lenFlag != 0 && (len(received) != 0 || len(fragment) < 4) {
				return "", errors.New("invalid TEAP fragment flags")
			}
			if flags&lenFlag != 0 {
				expectedLength = binary.BigEndian.Uint32(fragment)
				fragment = fragment[4:]
			}
			received = append(received, fragment...)
			if len(received) > 65535 || flags&moreFlag != 0 && expectedLength == 0 {
				return "", errors.New("invalid TEAP flight length")
			}
			if flags&moreFlag != 0 {
				eap = eapResponse(lastEAPID, teapType, []byte{version})
				continue
			}
			if expectedLength != 0 && int(expectedLength) != len(received) {
				return "", errors.New("TEAP flight does not match its advertised length")
			}
			select {
			case input <- received:
			case <-time.After(5 * time.Second):
				return "", errors.New("TLS peer did not consume a flight")
			}
			received, expectedLength = nil, 0
		}
		var body []byte
		if len(outstanding) == 0 {
			select {
			case outstanding = <-output:
			case <-time.After(5 * time.Second):
				return "", errors.New("TLS peer did not produce a flight")
			}
			if len(outstanding) > 900 {
				body = binary.BigEndian.AppendUint32([]byte{version | lenFlag}, uint32(len(outstanding)))
			}
		}
		if body == nil {
			body = []byte{version}
		}
		n := min(900, len(outstanding))
		if n < len(outstanding) {
			body[0] |= moreFlag
		}
		eap = eapResponse(lastEAPID, teapType, append(body, outstanding[:n]...))
		outstanding = outstanding[n:]
	}
	return "", errors.New("TEAP exceeded test round limit")
}

func main() {
	address := flag.String("server", "127.0.0.1:1812", "isolated fixture RADIUS address")
	ca := flag.String("ca", "", "trust anchor PEM")
	hostname := flag.String("hostname", "usg-home", "verified TLS server name")
	user := flag.String("user", "teapuser@usg.test", "synthetic user identity")
	flag.Parse()
	secret, password := os.Getenv("TEAP_TEST_RADIUS_SECRET"), os.Getenv("TEAP_TEST_PASSWORD")
	if len(secret) == 0 || len(password) == 0 || len(password) > 255 || len(*user) == 0 || len(*user) > 253 {
		fmt.Fprintln(os.Stderr, "set synthetic TEAP_TEST_RADIUS_SECRET and TEAP_TEST_PASSWORD and supply a valid test identity")
		os.Exit(2)
	}
	pem, err := os.ReadFile(*ca)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		fmt.Fprintln(os.Stderr, "could not load fixture trust anchor")
		os.Exit(2)
	}
	config := &tls.Config{RootCAs: roots, ServerName: *hostname, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	for _, bad := range []bool{false, true} {
		hash, err := run(*address, *user, password, []byte(secret), config, bad)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if bad {
			fmt.Printf("PASS TLS 1.3 TEAP / %s rejected a modified Compound MAC with protected failure and no MPPE keys\n", hash)
		} else {
			fmt.Printf("PASS TLS 1.3 TEAP / %s verified both binding directions, EAP-Success and both MPPE keys\n", hash)
		}
	}
}
