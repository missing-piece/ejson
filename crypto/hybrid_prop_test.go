package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"testing"

	"hegel.dev/go/hegel"
)

const (
	lowerHexAlphabet = "0123456789abcdef"
	upperHexAlphabet = "0123456789ABCDEF"
	b64Alphabet      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)

func genHexSID() hegel.Generator[string] {
	return hegel.Text().Alphabet(lowerHexAlphabet).MinSize(32).MaxSize(32)
}

func genAdversarialEnvelope() hegel.Generator[string] {
	validV2 := hegel.Composite(func(tc hegel.TestCase) string {
		sid := hegel.Draw(tc, genHexSID())
		n := hegel.Draw(tc, hegel.Integers[uint64](0, math.MaxUint64))
		ct := hegel.Draw(tc, hegel.Binary(1, 64))
		return string(dumpHybridBoxedMessage(sid, n, ct))
	})
	nonCanonicalV2 := hegel.Composite(func(tc hegel.TestCase) string {
		prefix := hegel.Draw(tc, hegel.SampledFrom([]string{"02", "+2", "002", "-2", "0", "01", "+1"}))
		sid := hegel.Draw(tc, genHexSID())
		counter := hegel.Draw(tc, hegel.SampledFrom([]string{"0", "1", "01", "00", "+1", "-1", ""}))
		ct := hegel.Draw(tc, hegel.Binary(1, 32))
		return "EJ[" + prefix + ":" + sid + ":" + counter + ":" + base64.StdEncoding.EncodeToString(ct) + "]"
	})
	badV2Fields := hegel.Composite(func(tc hegel.TestCase) string {
		sid := hegel.Draw(tc, hegel.OneOf(
			genHexSID(),
			hegel.Text().Alphabet(upperHexAlphabet).MinSize(32).MaxSize(32),
			hegel.Text().Alphabet(lowerHexAlphabet).MinSize(0).MaxSize(31),
			hegel.Text().MaxSize(40),
		))
		counter := hegel.Draw(tc, hegel.OneOf(
			hegel.Map(hegel.Integers[uint64](0, 1000000), func(n uint64) string { return strconv.FormatUint(n, 10) }),
			hegel.Map(hegel.Text().Alphabet("0123456789").MinSize(1).MaxSize(3), func(s string) string { return "0" + s }),
			hegel.Text().MaxSize(12),
		))
		body := hegel.Draw(tc, hegel.OneOf(
			hegel.Text().MaxSize(32),
			hegel.Just("AA\nAA"),
			hegel.Just("AA\rAA"),
			hegel.Just("not-b64!!"),
			hegel.Just(""),
		))
		return "EJ[2:" + sid + ":" + counter + ":" + body + "]"
	})
	legacyLike := hegel.Composite(func(tc hegel.TestCase) string {
		ver := hegel.Draw(tc, hegel.SampledFrom([]string{"0", "1", "2", "9", "01", "+1"}))
		f1 := hegel.Draw(tc, hegel.Text().Alphabet(b64Alphabet).MinSize(43).MaxSize(45))
		f2 := hegel.Draw(tc, hegel.Text().Alphabet(b64Alphabet).MinSize(31).MaxSize(33))
		f3 := hegel.Draw(tc, hegel.Text().MinSize(0).MaxSize(24))
		return "EJ[" + ver + ":" + f1 + ":" + f2 + ":" + f3 + "]"
	})
	return hegel.OneOf(validV2, nonCanonicalV2, badV2Fields, legacyLike, hegel.Text().MaxSize(64))
}

func TestPropBoxedEnvelopeCanonicalParsing(t *testing.T) {
	t.Parallel()
	hegel.Test(t, func(ht *hegel.T) {
		s := hegel.Draw(ht, genAdversarialEnvelope())
		b := []byte(s)

		legacy := isLegacyBoxedMessage(b)
		hybrid := IsHybridBoxedMessage(b)
		if legacy && hybrid {
			ht.Fatalf("legacy and hybrid boxed classifiers overlap on %q", s)
		}
		if IsBoxedMessage(b) != (legacy || hybrid) {
			ht.Fatalf("IsBoxedMessage(%q) != legacy(%v) || hybrid(%v)", s, legacy, hybrid)
		}

		sid, ok := HybridBoxedSessionID(b)
		if ok != hybrid {
			ht.Fatalf("HybridBoxedSessionID(%q) ok=%v, IsHybridBoxedMessage=%v", s, ok, hybrid)
		}
		loadedSID, _, _, loadErr := loadHybridBoxedMessage(b)
		if (loadErr == nil) != hybrid {
			ht.Fatalf("loadHybridBoxedMessage(%q) err=%v, IsHybridBoxedMessage=%v", s, loadErr, hybrid)
		}
		if hybrid && sid != loadedSID {
			ht.Fatalf("session ID mismatch: %q != %q", sid, loadedSID)
		}

		if ver, err := BoxedMessageVersion(b); err == nil {
			if ver < 1 {
				ht.Fatalf("BoxedMessageVersion(%q) returned non-positive version %d", s, ver)
			}
			wantPrefix := "EJ[" + strconv.Itoa(ver) + ":"
			if !strings.HasPrefix(s, wantPrefix) || !strings.HasSuffix(s, "]") {
				ht.Fatalf("BoxedMessageVersion(%q) accepted non-canonical version %d", s, ver)
			}
		} else if hybrid {
			ht.Fatalf("IsHybridBoxedMessage(%q) true but BoxedMessageVersion failed: %v", s, err)
		}
	})
}

func TestPropHybridEnvelopeRoundTripAndNonCanonicalRejection(t *testing.T) {
	t.Parallel()
	hegel.Test(t, func(ht *hegel.T) {
		sid := hegel.Draw(ht, genHexSID())
		n := hegel.Draw(ht, hegel.Integers[uint64](0, math.MaxUint64))
		ct := hegel.Draw(ht, hegel.Binary(1, 128))

		wire := dumpHybridBoxedMessage(sid, n, ct)
		if !IsHybridBoxedMessage(wire) || !IsBoxedMessage(wire) || isLegacyBoxedMessage(wire) {
			ht.Fatalf("unexpected classification for canonical v2 message %q", wire)
		}
		gotSID, gotN, gotCT, err := loadHybridBoxedMessage(wire)
		if err != nil {
			ht.Fatalf("loadHybridBoxedMessage failed: %v", err)
		}
		if gotSID != sid || gotN != n || !bytes.Equal(gotCT, ct) {
			ht.Fatalf("round-trip mismatch: got (%q, %d, %x), want (%q, %d, %x)", gotSID, gotN, gotCT, sid, n, ct)
		}

		// Non-canonical versions must be rejected by every parser.
		for _, badPrefix := range []string{"EJ[02:", "EJ[+2:", "EJ[-2:"} {
			bad := []byte(badPrefix + strings.TrimPrefix(string(wire), "EJ[2:"))
			if IsHybridBoxedMessage(bad) {
				ht.Fatalf("IsHybridBoxedMessage accepted %q", bad)
			}
			if _, ok := HybridBoxedSessionID(bad); ok {
				ht.Fatalf("HybridBoxedSessionID accepted %q", bad)
			}
			if _, err := BoxedMessageVersion(bad); err == nil {
				ht.Fatalf("BoxedMessageVersion accepted %q", bad)
			}
			if _, _, _, err := loadHybridBoxedMessage(bad); err == nil {
				ht.Fatalf("loadHybridBoxedMessage accepted %q", bad)
			}
		}

		// Non-canonical counters, uppercase SIDs, and embedded newlines in base64 must fail.
		b64 := base64.StdEncoding.EncodeToString(ct)
		malformed := []string{
			"EJ[2:" + sid + ":0" + strconv.FormatUint(n, 10) + ":" + b64 + "]",
			"EJ[2:" + sid + ":+" + strconv.FormatUint(n, 10) + ":" + b64 + "]",
			"EJ[2:" + sid + ":" + strconv.FormatUint(n, 10) + ":" + b64[:1] + "\n" + b64[1:] + "]",
			"EJ[2:" + sid + ":" + strconv.FormatUint(n, 10) + ":" + b64[:1] + "\r" + b64[1:] + "]",
		}
		if upper := strings.ToUpper(sid); upper != sid {
			malformed = append(malformed, "EJ[2:"+upper+":"+strconv.FormatUint(n, 10)+":"+b64+"]")
		}
		for _, bad := range malformed {
			if IsHybridBoxedMessage([]byte(bad)) {
				ht.Fatalf("IsHybridBoxedMessage accepted malformed %q", bad)
			}
			if _, _, _, err := loadHybridBoxedMessage([]byte(bad)); err == nil {
				ht.Fatalf("loadHybridBoxedMessage accepted malformed %q", bad)
			}
		}
	})
}

func TestPropHybridKeypairAndSessionInvariants(t *testing.T) {
	t.Parallel()
	basePub, _, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	baseSess, _, err := NewHybridSession(basePub)
	if err != nil {
		t.Fatal(err)
	}
	baseEncB64 := baseSess.EncBase64()

	hegel.Test(t, func(ht *hegel.T) {
		ikm := hegel.Draw(ht, hegel.Binary(32, 64))
		pub, priv, err := DeriveHybridKeypair(ikm)
		if err != nil {
			ht.Fatalf("DeriveHybridKeypair: %v", err)
		}
		pub2, priv2, err := DeriveHybridKeypair(ikm)
		if err != nil {
			ht.Fatalf("DeriveHybridKeypair repeat: %v", err)
		}
		if pub.String() != pub2.String() || priv.String() != priv2.String() || pub.KeyID() != pub2.KeyID() {
			ht.Fatal("DeriveHybridKeypair not deterministic")
		}
		if !strings.HasPrefix(pub.String(), HybridPublicKeyPrefix) || len(pub.Bytes()) != hybridEncapKeyBytes {
			ht.Fatalf("unexpected pubkey format: len=%d", len(pub.Bytes()))
		}
		if !strings.HasPrefix(pub.KeyID(), HybridKeyIDPrefix) || len(pub.KeyID()) != 101 || pub.KeyID() != strings.ToLower(pub.KeyID()) {
			ht.Fatalf("unexpected KeyID %q", pub.KeyID())
		}

		// Public key round-trips canonically and rejects whitespace / embedded newlines.
		parsed, err := ParsePublicKeyString(pub.String())
		if err != nil || parsed.String() != pub.String() || parsed.KeyID() != pub.KeyID() {
			ht.Fatalf("ParsePublicKeyString round-trip failed: %v", err)
		}
		if _, err := ParsePublicKeyString(" " + pub.String()); err == nil {
			ht.Fatal("ParsePublicKeyString accepted leading whitespace")
		}
		if _, err := ParsePublicKeyString(pub.String() + "\n"); err == nil {
			ht.Fatal("ParsePublicKeyString accepted trailing newline")
		}
		if _, err := ParseHybridPublicKeyString(pub.String()[:10] + "\n" + pub.String()[10:]); err == nil {
			ht.Fatal("ParseHybridPublicKeyString accepted embedded newline")
		}
		if _, err := ParseLegacyPublicKeyString(pub.String()); err == nil {
			ht.Fatal("ParseLegacyPublicKeyString accepted v2 public key")
		}

		// Private seed accepts surrounding whitespace and rejects any flipped bit.
		ws := hegel.Draw(ht, hegel.SampledFrom([]string{"", "\n", " \t", "\r\n"}))
		if _, err := ParsePrivateKeyForPublic(pub, []byte(ws+priv.String()+ws)); err != nil {
			ht.Fatalf("ParsePrivateKeyForPublic with whitespace %q failed: %v", ws, err)
		}
		badSeed := priv.Seed()
		bit := hegel.Draw(ht, hegel.Integers(0, len(badSeed)*8-1))
		badSeed[bit/8] ^= 1 << (bit % 8)
		if _, err := ParsePrivateKeyForPublic(pub, []byte(hex.EncodeToString(badSeed))); err == nil {
			ht.Fatal("ParsePrivateKeyForPublic accepted mismatched seed")
		}

		// Session parsing rejects mismatched IDs and embedded newlines.
		badID := hegel.Draw(ht, hegel.Filter(genHexSID(), func(s string) bool { return s != baseSess.ID }))
		if _, err := ParseSession(badID, baseEncB64); err == nil {
			ht.Fatalf("ParseSession accepted mismatched ID %q", badID)
		}
		split := hegel.Draw(ht, hegel.Integers(1, len(baseEncB64)-1))
		if _, err := ParseSession(baseSess.ID, baseEncB64[:split]+"\n"+baseEncB64[split:]); err == nil {
			ht.Fatal("ParseSession accepted embedded newline")
		}
	})
}

func TestPropHybridEncryptDecryptRoundTripAndTamper(t *testing.T) {
	t.Parallel()
	pub, priv, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	otherSess, otherDEK, err := NewHybridSession(pub)
	if err != nil {
		t.Fatal(err)
	}
	otherEnc := &HybridEncrypter{}
	if err := otherEnc.useSession(otherSess, otherDEK); err != nil {
		t.Fatal(err)
	}
	otherAEAD := otherEnc.aead

	plaintextGen := hegel.OneOf(
		hegel.Binary(0, 128),
		hegel.Map(genHexSID(), func(sid string) []byte {
			return []byte("EJ[02:" + sid + ":0:AAAA]")
		}),
		hegel.Map(genHexSID(), func(sid string) []byte {
			return []byte("EJ[+2:" + sid + ":0:AAAA]")
		}),
	)

	hegel.Test(t, func(ht *hegel.T) {
		plaintexts := hegel.Draw(ht, hegel.Lists(plaintextGen).MinSize(1).MaxSize(10))

		enc, err := NewHybridEncrypter(pub)
		if err != nil {
			ht.Fatal(err)
		}
		cts := make([][]byte, len(plaintexts))
		for i, pt := range plaintexts {
			var ct []byte
			if _, err := BoxedMessageVersion(pt); err != nil {
				ct, err = enc.Encrypt(pt)
			} else {
				ct, err = enc.EncryptPlaintext(pt)
			}
			if err != nil {
				ht.Fatalf("encrypt[%d]: %v", i, err)
			}
			cts[i] = ct
		}

		sess, ok := enc.Session()
		if !ok {
			ht.Fatal("expected session after encrypting values")
		}
		dec, err := NewHybridDecrypter(priv, []Session{sess})
		if err != nil {
			ht.Fatal(err)
		}
		// Reuse dec's derived session AEAD for tamper/AAD checks to avoid redundant
		// HPKE decapsulations while exercising full AES-GCM + nonce/AAD checks.
		tamperDec, _ := NewHybridDecrypter(priv, []Session{sess})
		aadDec, _ := NewHybridDecrypter(priv, []Session{sess})
		transplantDec, _ := NewHybridDecrypter(priv, []Session{otherSess})
		transplantDec.aeads[otherSess.ID] = otherAEAD

		seenCounters := make(map[uint64]struct{}, len(cts))
		for i, ct := range cts {
			sid, n, rawCT, err := loadHybridBoxedMessage(ct)
			if err != nil {
				ht.Fatalf("loadHybridBoxedMessage[%d]: %v", i, err)
			}
			if sid != sess.ID {
				ht.Fatalf("ct[%d] sid=%q != session %q", i, sid, sess.ID)
			}
			if _, dup := seenCounters[n]; dup {
				ht.Fatalf("duplicate counter %d within one session", n)
			}
			seenCounters[n] = struct{}{}

			got, err := dec.Decrypt(ct)
			if err != nil {
				ht.Fatalf("decrypt[%d]: %v", i, err)
			}
			if !bytes.Equal(got, plaintexts[i]) {
				ht.Fatalf("decrypt[%d] mismatch: got %x, want %x", i, got, plaintexts[i])
			}
			if i == 0 {
				tamperDec.aeads[sess.ID] = dec.aeads[sess.ID]
				aadDec.aeads[sess.ID] = dec.aeads[sess.ID]
			}

			// Re-decrypting the same (sid, n) must fail with duplicate nonce.
			if _, err := dec.Decrypt(ct); err == nil {
				ht.Fatalf("decrypter accepted duplicate nonce (%s:%d)", sid, n)
			}

			// Flipping one bit in ciphertext must fail authentication.
			bitIdx := hegel.Draw(ht, hegel.Integers(0, len(rawCT)*8-1))
			tampered := append([]byte(nil), rawCT...)
			tampered[bitIdx/8] ^= 1 << (bitIdx % 8)
			if _, err := tamperDec.Decrypt(dumpHybridBoxedMessage(sid, n, tampered)); err != ErrDecryptionFailed {
				ht.Fatalf("tampered ciphertext bit %d: got %v, want ErrDecryptionFailed", bitIdx, err)
			}

			// Changing counter must violate nonce + AAD binding (distinct altN per i).
			altN := n ^ (1 << 63)
			if _, err := aadDec.Decrypt(dumpHybridBoxedMessage(sid, altN, rawCT)); err != ErrDecryptionFailed {
				ht.Fatalf("tampered counter %d->%d: got %v, want ErrDecryptionFailed", n, altN, err)
			}

			// Transplanting value under another valid session must fail authentication.
			if _, err := transplantDec.Decrypt(dumpHybridBoxedMessage(otherSess.ID, n, rawCT)); err != ErrDecryptionFailed {
				ht.Fatalf("transplanted ciphertext[%d]: got %v, want ErrDecryptionFailed", i, err)
			}
		}

		// Truncated ciphertext (< 16-byte GCM tag) is refused by both encrypter and decrypter.
		shortLen := hegel.Draw(ht, hegel.Integers(1, hybridTagSize-1))
		shortWire := dumpHybridBoxedMessage(sess.ID, 0, bytes.Repeat([]byte{0xab}, shortLen))
		truncEnc, _ := NewHybridEncrypter(pub)
		if _, err := truncEnc.Encrypt(shortWire); err == nil {
			ht.Fatalf("encrypter retained %d-byte truncated ciphertext", shortLen)
		}
		if _, ok := truncEnc.Session(); ok {
			ht.Fatal("truncated refusal must not create a session")
		}

		// Retaining all values in a fresh encrypter succeeds once, then rejects any repeat.
		retainer, err := NewHybridEncrypter(pub)
		if err != nil {
			ht.Fatal(err)
		}
		for i, ct := range cts {
			got, err := retainer.Encrypt(ct)
			if err != nil || !bytes.Equal(got, ct) {
				ht.Fatalf("retain[%d]: got %q err=%v", i, got, err)
			}
		}
		if _, ok := retainer.Session(); ok {
			ht.Fatal("retaining existing values must not create a new session")
		}
		dupIdx := hegel.Draw(ht, hegel.Integers(0, len(cts)-1))
		if _, err := retainer.Encrypt(cts[dupIdx]); err == nil {
			ht.Fatalf("encrypter accepted duplicate retained ciphertext[%d]", dupIdx)
		}
	})
}
