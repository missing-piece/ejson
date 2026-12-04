package ejson

import (
	"bytes"
	stdjson "encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/Shopify/ejson/crypto"
	ejsonjson "github.com/Shopify/ejson/json"
	"hegel.dev/go/hegel"
)

const (
	propHexChars   = "0123456789abcdef"
	propB64Chars   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	propLineChars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)

// genSafePlaintext generates arbitrary valid UTF-8 plaintexts including empty
// strings, newlines, quotes, HTML characters, and strings that look similar to
// boxed messages without being canonical EJ[v:...] envelopes.
func genSafePlaintext() hegel.Generator[string] {
	return hegel.Filter(
		hegel.OneOf(
			hegel.Text().MaxSize(32),
			hegel.SampledFrom([]string{
				"",
				"line1\nline2\r\nline3",
				`quoted "text" and \backslash`,
				"<tag>&amp;</tag>",
				"EJ[02:0123456789abcdef0123456789abcdef:0:AAAA]",
				"EJ[+2:0123456789abcdef0123456789abcdef:0:AAAA]",
				"EJ[0:not-canonical]",
				"EJ[1:hunter2]",
			}),
		),
		func(s string) bool {
			_, err := crypto.BoxedMessageVersion([]byte(s))
			return err != nil
		},
	)
}

func stripSessionFields(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if strings.HasPrefix(k, crypto.SessionFieldPrefix) {
			continue
		}
		out[k] = v
	}
	return out
}

func TestPropV2RoundTripNestedDocuments(t *testing.T) {
	t.Parallel()
	v1Key := newTestKey(t, "v1")
	v2Key1 := newTestKey(t, "v2")
	v2Key2 := newTestKey(t, "v2")

	hegel.Test(t, func(ht *hegel.T) {
		hasActiveString := false
		var genVal func(depth int, underUnderscore bool) any
		genVal = func(depth int, underUnderscore bool) any {
			maxKind := 5
			if depth >= 2 {
				maxKind = 3
			}
			switch hegel.Draw(ht, hegel.Integers(0, maxKind)) {
			case 0:
				if !underUnderscore {
					hasActiveString = true
				}
				return hegel.Draw(ht, genSafePlaintext())
			case 1:
				return float64(hegel.Draw(ht, hegel.Integers(-10000, 10000)))
			case 2:
				return hegel.Draw(ht, hegel.Booleans())
			case 3:
				return nil
			case 4:
				n := hegel.Draw(ht, hegel.Integers(0, 4))
				arr := make([]any, n)
				for i := range n {
					arr[i] = genVal(depth+1, underUnderscore)
				}
				return arr
			default:
				n := hegel.Draw(ht, hegel.Integers(0, 3))
				obj := make(map[string]any, n)
				for i := range n {
					u := hegel.Draw(ht, hegel.Booleans())
					prefix := ""
					if u {
						prefix = "_"
					}
					obj[fmt.Sprintf("%sf%d", prefix, i)] = genVal(depth+1, u)
				}
				return obj
			}
		}

		topCount := hegel.Draw(ht, hegel.Integers(0, 6))
		plainObj := make(map[string]any, topCount+1)
		plainObj[ejsonjson.PublicKeyField] = v2Key1.pub
		for i := range topCount {
			u := hegel.Draw(ht, hegel.Booleans())
			prefix := ""
			if u {
				prefix = "_"
			}
			plainObj[fmt.Sprintf("%skey%d", prefix, i)] = genVal(1, u)
		}
		plainBytes, err := stdjson.MarshalIndent(plainObj, "", "  ")
		if err != nil {
			ht.Fatal(err)
		}

		// Optionally exercise raw multiline literals (pasted PEM-style secrets).
		inputBytes := plainBytes
		if hegel.Draw(ht, hegel.Booleans()) {
			ml1 := hegel.Draw(ht, hegel.Text().Alphabet(propLineChars).MinSize(1).MaxSize(12))
			ml2 := hegel.Draw(ht, hegel.Text().Alphabet(propLineChars).MinSize(1).MaxSize(12))
			rawLine := ml1 + "\n" + ml2
			plainObj["multiline_raw"] = rawLine
			hasActiveString = true
			inputBytes = []byte(strings.TrimSuffix(string(plainBytes), "\n}") + ",\n  \"multiline_raw\": \"" + rawLine + "\"\n}")
		}

		// 1. Encrypt.
		var enc1 bytes.Buffer
		if _, err := Encrypt(bytes.NewReader(inputBytes), &enc1); err != nil {
			ht.Fatalf("Encrypt: %v\ninput:\n%s", err, inputBytes)
		}
		if !stdjson.Valid(enc1.Bytes()) {
			ht.Fatalf("Encrypt produced invalid JSON:\n%s", enc1.Bytes())
		}

		// 2. Idempotence: second Encrypt must be a byte-for-byte no-op.
		var enc2 bytes.Buffer
		if _, err := Encrypt(bytes.NewReader(enc1.Bytes()), &enc2); err != nil {
			ht.Fatalf("second Encrypt: %v", err)
		}
		if !bytes.Equal(enc1.Bytes(), enc2.Bytes()) {
			ht.Fatalf("Encrypt not idempotent:\nfirst:\n%s\nsecond:\n%s", enc1.Bytes(), enc2.Bytes())
		}

		// 3. Decrypt recovers exact semantic document (modulo session metadata).
		var dec bytes.Buffer
		if err := Decrypt(bytes.NewReader(enc1.Bytes()), &dec, v2Key1.keydir, ""); err != nil {
			ht.Fatalf("Decrypt: %v", err)
		}
		var gotDec map[string]any
		if err := stdjson.Unmarshal(dec.Bytes(), &gotDec); err != nil {
			ht.Fatal(err)
		}
		if !reflect.DeepEqual(stripSessionFields(gotDec), plainObj) {
			ht.Fatalf("Decrypt mismatch:\ngot:  %#v\nwant: %#v", stripSessionFields(gotDec), plainObj)
		}

		// 4. Reencrypt: rotate v2->v2 or round-trip v2->v1->v2 and verify exact recovery.
		switch hegel.Draw(ht, hegel.Integers(0, 2)) {
		case 0:
			var rotated bytes.Buffer
			if _, err := Reencrypt(bytes.NewReader(enc1.Bytes()), &rotated, v2Key1.keydir, "", v2Key2.pub); err != nil {
				ht.Fatalf("Reencrypt v2->v2: %v", err)
			}
			var decRot bytes.Buffer
			if err := Decrypt(bytes.NewReader(rotated.Bytes()), &decRot, v2Key2.keydir, ""); err != nil {
				ht.Fatalf("Decrypt rotated: %v", err)
			}
			var gotRot map[string]any
			if err := stdjson.Unmarshal(decRot.Bytes(), &gotRot); err != nil {
				ht.Fatal(err)
			}
			wantRot := make(map[string]any, len(plainObj))
			for k, v := range plainObj {
				wantRot[k] = v
			}
			wantRot[ejsonjson.PublicKeyField] = v2Key2.pub
			if !reflect.DeepEqual(stripSessionFields(gotRot), wantRot) {
				ht.Fatalf("Reencrypt decrypt mismatch:\ngot:  %#v\nwant: %#v", stripSessionFields(gotRot), wantRot)
			}
			if hasActiveString {
				if err := Decrypt(bytes.NewReader(rotated.Bytes()), &bytes.Buffer{}, v2Key1.keydir, ""); err == nil {
					ht.Fatal("previous key still decrypted rotated document")
				}
			}
		case 1:
			var asV1 bytes.Buffer
			if _, err := Reencrypt(bytes.NewReader(enc1.Bytes()), &asV1, v2Key1.keydir, "", v1Key.pub); err != nil {
				ht.Fatalf("Reencrypt v2->v1: %v", err)
			}
			if strings.Contains(asV1.String(), crypto.SessionFieldPrefix) {
				ht.Fatalf("v2->v1 left session field behind:\n%s", asV1.String())
			}
			var backV2 bytes.Buffer
			if _, err := Reencrypt(bytes.NewReader(asV1.Bytes()), &backV2, v1Key.keydir, "", v2Key2.pub); err != nil {
				ht.Fatalf("Reencrypt v1->v2: %v", err)
			}
			var decBack bytes.Buffer
			if err := Decrypt(bytes.NewReader(backV2.Bytes()), &decBack, v2Key2.keydir, ""); err != nil {
				ht.Fatalf("Decrypt v1->v2: %v", err)
			}
			var gotBack map[string]any
			if err := stdjson.Unmarshal(decBack.Bytes(), &gotBack); err != nil {
				ht.Fatal(err)
			}
			wantBack := make(map[string]any, len(plainObj))
			for k, v := range plainObj {
				wantBack[k] = v
			}
			wantBack[ejsonjson.PublicKeyField] = v2Key2.pub
			if !reflect.DeepEqual(stripSessionFields(gotBack), wantBack) {
				ht.Fatalf("v2->v1->v2 mismatch:\ngot:  %#v\nwant: %#v", stripSessionFields(gotBack), wantBack)
			}
		}
	})
}

// TestPropV1EncryptBoundaryAndSeparation checks that v1 Encrypt refuses
// structurally valid v2 values, skips legacy-shaped boxed values verbatim, and
// seals + round-trips every other string (including non-canonical EJ[02:...]).
func TestPropV1EncryptBoundaryAndSeparation(t *testing.T) {
	t.Parallel()
	v1Key := newTestKey(t, "v1")
	valGen := hegel.OneOf(
		hegel.Text().MaxSize(32),
		hegel.Composite(func(tc hegel.TestCase) string {
			ver := hegel.Draw(tc, hegel.SampledFrom([]string{"1", "2", "02", "+2", "9", "0", "01"}))
			sid := hegel.Draw(tc, hegel.Text().Alphabet(propHexChars).MinSize(32).MaxSize(32))
			n := hegel.Draw(tc, hegel.SampledFrom([]string{"0", "1", "01", "+1"}))
			b := hegel.Draw(tc, hegel.SampledFrom([]string{"AAAA", "c3ludGhldGlj", "not-b64!!", "AA\nAA", ""}))
			return fmt.Sprintf("EJ[%s:%s:%s:%s]", ver, sid, n, b)
		}),
		hegel.Composite(func(tc hegel.TestCase) string {
			ver := hegel.Draw(tc, hegel.SampledFrom([]string{"0", "1", "2", "9"}))
			f1 := hegel.Draw(tc, hegel.Text().Alphabet(propB64Chars).MinSize(44).MaxSize(44))
			f2 := hegel.Draw(tc, hegel.Text().Alphabet(propB64Chars).MinSize(32).MaxSize(32))
			f3 := hegel.Draw(tc, hegel.Text().Alphabet(propB64Chars).MinSize(1).MaxSize(12))
			return fmt.Sprintf("EJ[%s:%s:%s:%s]", ver, f1, f2, f3)
		}),
	)

	hegel.Test(t, func(ht *hegel.T) {
		val := hegel.Draw(ht, valGen)
		vb, err := stdjson.Marshal(val)
		if err != nil {
			ht.Fatal(err)
		}
		doc := []byte(fmt.Sprintf("{\n  \"_public_key\": %q,\n  \"v\": %s\n}\n", v1Key.pub, vb))

		var enc bytes.Buffer
		_, err = Encrypt(bytes.NewReader(doc), &enc)
		if crypto.IsHybridBoxedMessage([]byte(val)) {
			if err == nil || enc.Len() != 0 {
				ht.Fatalf("v1 Encrypt accepted valid v2 value %q (out=%d, err=%v)", val, enc.Len(), err)
			}
			return
		}
		if err != nil {
			ht.Fatalf("v1 Encrypt failed on %q: %v", val, err)
		}
		var stored map[string]string
		if err := stdjson.Unmarshal(enc.Bytes(), &stored); err != nil {
			ht.Fatal(err)
		}
		if crypto.IsBoxedMessage([]byte(val)) {
			if stored["v"] != val {
				ht.Fatalf("legacy-boxed value %q was modified to %q", val, stored["v"])
			}
			return
		}
		if stored["v"] == val || !strings.HasPrefix(stored["v"], "EJ[1:") {
			ht.Fatalf("plaintext %q was not sealed as v1: %q", val, stored["v"])
		}
		var dec bytes.Buffer
		if err := Decrypt(bytes.NewReader(enc.Bytes()), &dec, v1Key.keydir, ""); err != nil {
			ht.Fatalf("v1 Decrypt failed for %q: %v", val, err)
		}
		var plain map[string]string
		if err := stdjson.Unmarshal(dec.Bytes(), &plain); err != nil {
			ht.Fatal(err)
		}
		if plain["v"] != val {
			ht.Fatalf("v1 round-trip mismatch: got %q, want %q", plain["v"], val)
		}
	})
}

// v2DocStateMachine drives a live v2 EJSON document through Hegel's stateful
// engine (RunStateful), checking JSON validity at every step and exact
// encryption/pruning/reencryption/decryption semantics across sequences.
type v2DocStateMachine struct {
	keys []testKey
	cur  int

	doc             []byte
	activePlain     map[string]string // active key -> expected plaintext
	activeCipher    map[string]string // active key -> ciphertext once encrypted ("" if pending)
	skipped         map[string]string // _-prefixed key -> literal stored string
	skippedBackupPT map[string]string // _-prefixed backup key -> original plaintext
}

func (sm *v2DocStateMachine) sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (sm *v2DocStateMachine) allActiveEncrypted() bool {
	for k := range sm.activePlain {
		if sm.activeCipher[k] == "" {
			return false
		}
	}
	return true
}

func (sm *v2DocStateMachine) setTopLevelStringField(key, value string) error {
	doc, err := ejsonjson.DeleteTopLevelField(sm.doc, key)
	if err != nil {
		return fmt.Errorf("DeleteTopLevelField(%q): %w", key, err)
	}
	kb, err := stdjson.Marshal(key)
	if err != nil {
		return err
	}
	vb, err := stdjson.Marshal(value)
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(string(doc))
	if !strings.HasSuffix(trimmed, "}") {
		return fmt.Errorf("malformed doc: %s", doc)
	}
	body := strings.TrimSuffix(trimmed, "}")
	sm.doc = []byte(body + ",\n  " + string(kb) + ": " + string(vb) + "\n}\n")
	return nil
}

func (sm *v2DocStateMachine) RuleAddOrUpdatePlaintext(tc hegel.TestCase) {
	key := hegel.Draw(tc, hegel.SampledFrom([]string{"a", "b", "c", "d", "e"}))
	val := hegel.Draw(tc, genSafePlaintext())
	if err := sm.setTopLevelStringField(key, val); err != nil {
		tc.Errorf("%v", err)
	}
	sm.activePlain[key] = val
	sm.activeCipher[key] = ""
}

func (sm *v2DocStateMachine) RuleDeleteActiveKey(tc hegel.TestCase) {
	keys := sm.sortedKeys(sm.activePlain)
	if len(keys) == 0 {
		return
	}
	key := hegel.Draw(tc, hegel.SampledFrom(keys))
	doc, err := ejsonjson.DeleteTopLevelField(sm.doc, key)
	if err != nil {
		tc.Errorf("DeleteTopLevelField(%q): %v", key, err)
	}
	sm.doc = doc
	delete(sm.activePlain, key)
	delete(sm.activeCipher, key)
}

func (sm *v2DocStateMachine) RuleRenameActiveToSkipped(tc hegel.TestCase) {
	var candidates []string
	for _, k := range sm.sortedKeys(sm.activePlain) {
		if sm.activeCipher[k] != "" {
			if _, exists := sm.skipped["_"+k]; !exists {
				candidates = append(candidates, k)
			}
		}
	}
	if len(candidates) == 0 {
		return
	}
	key := hegel.Draw(tc, hegel.SampledFrom(candidates))
	ct := sm.activeCipher[key]
	pt := sm.activePlain[key]

	doc, err := ejsonjson.DeleteTopLevelField(sm.doc, key)
	if err != nil {
		tc.Errorf("%v", err)
	}
	sm.doc = doc
	delete(sm.activePlain, key)
	delete(sm.activeCipher, key)

	skippedKey := "_" + key
	if err := sm.setTopLevelStringField(skippedKey, ct); err != nil {
		tc.Errorf("%v", err)
	}
	sm.skipped[skippedKey] = ct
	sm.skippedBackupPT[skippedKey] = pt
}

func (sm *v2DocStateMachine) RulePromoteSkippedBackupToActive(tc hegel.TestCase) {
	var candidates []string
	for _, sk := range sm.sortedKeys(sm.skippedBackupPT) {
		activeKey := strings.TrimPrefix(sk, "_")
		if _, exists := sm.activePlain[activeKey]; !exists {
			candidates = append(candidates, sk)
		}
	}
	if len(candidates) == 0 {
		return
	}
	sk := hegel.Draw(tc, hegel.SampledFrom(candidates))
	activeKey := strings.TrimPrefix(sk, "_")
	ct := sm.skipped[sk]
	pt := sm.skippedBackupPT[sk]

	doc, err := ejsonjson.DeleteTopLevelField(sm.doc, sk)
	if err != nil {
		tc.Errorf("%v", err)
	}
	sm.doc = doc
	delete(sm.skipped, sk)
	delete(sm.skippedBackupPT, sk)

	if err := sm.setTopLevelStringField(activeKey, ct); err != nil {
		tc.Errorf("%v", err)
	}
	sm.activePlain[activeKey] = pt
	sm.activeCipher[activeKey] = ct
}

func (sm *v2DocStateMachine) RuleDeleteSkippedKey(tc hegel.TestCase) {
	keys := sm.sortedKeys(sm.skipped)
	if len(keys) == 0 {
		return
	}
	sk := hegel.Draw(tc, hegel.SampledFrom(keys))
	doc, err := ejsonjson.DeleteTopLevelField(sm.doc, sk)
	if err != nil {
		tc.Errorf("%v", err)
	}
	sm.doc = doc
	delete(sm.skipped, sk)
	delete(sm.skippedBackupPT, sk)
}

func (sm *v2DocStateMachine) RuleAddSkippedComment(tc hegel.TestCase) {
	sk := hegel.Draw(tc, hegel.SampledFrom([]string{"_note", "_example"}))
	if _, isBackup := sm.skippedBackupPT[sk]; isBackup {
		return
	}
	val := hegel.Draw(tc, hegel.SampledFrom([]string{
		"just a plain comment",
		"EJ[2:00000000000000000000000000000000:0:AAAA]",
	}))
	if err := sm.setTopLevelStringField(sk, val); err != nil {
		tc.Errorf("%v", err)
	}
	sm.skipped[sk] = val
}

func (sm *v2DocStateMachine) RuleEncrypt(tc hegel.TestCase) {
	prevCiphers := make(map[string]string, len(sm.activeCipher))
	for k, v := range sm.activeCipher {
		if v != "" {
			prevCiphers[k] = v
		}
	}
	prevSessions, err := ejsonjson.ExtractSessions(sm.doc)
	if err != nil {
		tc.Errorf("ExtractSessions before Encrypt: %v", err)
	}
	hadSessions := make(map[string]struct{}, len(prevSessions))
	for _, s := range prevSessions {
		hadSessions[s.ID] = struct{}{}
	}

	var out bytes.Buffer
	if _, err := Encrypt(bytes.NewReader(sm.doc), &out); err != nil {
		tc.Errorf("Encrypt failed: %v\ndoc:\n%s", err, sm.doc)
	}
	sm.doc = out.Bytes()

	// Idempotence: a second Encrypt must be a byte-for-byte no-op.
	var again bytes.Buffer
	if _, err := Encrypt(bytes.NewReader(sm.doc), &again); err != nil {
		tc.Errorf("second Encrypt failed: %v", err)
	}
	if !bytes.Equal(sm.doc, again.Bytes()) {
		tc.Errorf("Encrypt not idempotent:\nfirst:\n%s\nsecond:\n%s", sm.doc, again.Bytes())
	}

	var parsed map[string]string
	if err := stdjson.Unmarshal(sm.doc, &parsed); err != nil {
		tc.Errorf("invalid JSON after Encrypt: %v", err)
	}

	wantSessions := make(map[string]struct{})
	for k := range sm.activePlain {
		ct, ok := parsed[k]
		if !ok {
			tc.Errorf("active key %q missing after Encrypt", k)
		}
		sid, ok := crypto.HybridBoxedSessionID([]byte(ct))
		if !ok {
			tc.Errorf("active key %q not sealed as v2 ciphertext: %q", k, ct)
		}
		if prev, had := prevCiphers[k]; had && ct != prev {
			tc.Errorf("already-encrypted key %q changed on Encrypt", k)
		}
		sm.activeCipher[k] = ct
		wantSessions[sid] = struct{}{}
	}
	for sk, val := range sm.skipped {
		if parsed[sk] != val {
			tc.Errorf("skipped key %q modified: got %q, want %q", sk, parsed[sk], val)
		}
		if sid, ok := crypto.HybridBoxedSessionID([]byte(val)); ok {
			if _, existed := hadSessions[sid]; existed {
				wantSessions[sid] = struct{}{}
			}
		}
	}

	gotSessions, err := ejsonjson.ExtractSessions(sm.doc)
	if err != nil {
		tc.Errorf("ExtractSessions after Encrypt: %v", err)
	}
	gotSet := make(map[string]struct{}, len(gotSessions))
	for _, s := range gotSessions {
		gotSet[s.ID] = struct{}{}
	}
	if !reflect.DeepEqual(gotSet, wantSessions) {
		tc.Errorf("session set mismatch after Encrypt:\ngot:  %v\nwant: %v\ndoc:\n%s", gotSet, wantSessions, sm.doc)
	}
}

func (sm *v2DocStateMachine) RuleReencrypt(tc hegel.TestCase) {
	if !sm.allActiveEncrypted() {
		return
	}
	rotate := hegel.Draw(tc, hegel.Booleans())
	targetIdx := sm.cur
	newPub := ""
	if rotate {
		targetIdx = (sm.cur + 1) % len(sm.keys)
		newPub = sm.keys[targetIdx].pub
	}

	sessions, err := ejsonjson.ExtractSessions(sm.doc)
	if err != nil {
		tc.Errorf("ExtractSessions: %v", err)
	}
	present := make(map[string]struct{}, len(sessions))
	for _, s := range sessions {
		present[s.ID] = struct{}{}
	}
	var blockingKey, blockingSID string
	for _, sk := range sm.sortedKeys(sm.skipped) {
		if sid, ok := crypto.HybridBoxedSessionID([]byte(sm.skipped[sk])); ok {
			if _, exists := present[sid]; exists {
				blockingKey = sk
				blockingSID = sid
				break
			}
		}
	}

	var out bytes.Buffer
	_, err = Reencrypt(bytes.NewReader(sm.doc), &out, sm.keys[sm.cur].keydir, "", newPub)
	if blockingSID != "" {
		if err == nil {
			tc.Errorf("Reencrypt succeeded despite skipped field %q referencing removed session %s:\n%s", blockingKey, blockingSID, sm.doc)
		}
		if out.Len() != 0 {
			tc.Errorf("refused Reencrypt wrote %d bytes", out.Len())
		}
		return
	}
	if err != nil {
		tc.Errorf("Reencrypt failed unexpectedly: %v\ndoc:\n%s", err, sm.doc)
	}

	sm.doc = out.Bytes()
	sm.cur = targetIdx

	afterSessions, err := ejsonjson.ExtractSessions(sm.doc)
	if err != nil {
		tc.Errorf("ExtractSessions after Reencrypt: %v", err)
	}
	wantCount := 0
	if len(sm.activePlain) > 0 {
		wantCount = 1
	}
	if len(afterSessions) != wantCount {
		tc.Errorf("expected %d session(s) after Reencrypt, got %d", wantCount, len(afterSessions))
	}

	var parsed map[string]string
	if err := stdjson.Unmarshal(sm.doc, &parsed); err != nil {
		tc.Errorf("%v", err)
	}
	for k := range sm.activePlain {
		sm.activeCipher[k] = parsed[k]
	}
}

func (sm *v2DocStateMachine) RuleVerifyAdversarialRefusals(tc hegel.TestCase) {
	if !sm.allActiveEncrypted() || len(sm.activePlain) == 0 {
		return
	}
	k := sm.sortedKeys(sm.activePlain)[0]
	ct := sm.activeCipher[k]
	sid, ok := crypto.HybridBoxedSessionID([]byte(ct))
	if !ok {
		tc.Errorf("active key %q not encrypted", k)
	}

	var mutated []byte
	switch hegel.Draw(tc, hegel.Integers(0, 3)) {
	case 0: // duplicate active ciphertext -> duplicate v2 nonce
		trimmed := strings.TrimSuffix(strings.TrimSpace(string(sm.doc)), "}")
		mutated = []byte(trimmed + fmt.Sprintf(",\n  \"dup_copy\": %q\n}\n", ct))
	case 1: // drop a referenced session record
		var err error
		mutated, err = ejsonjson.DeleteTopLevelField(sm.doc, crypto.SessionFieldPrefix+sid)
		if err != nil {
			tc.Errorf("%v", err)
		}
	case 2: // duplicate _public_key
		mutated = []byte(strings.Replace(string(sm.doc), "{\n", fmt.Sprintf("{\n  \"_public_key\": %q,\n", sm.keys[sm.cur].pub), 1))
	default: // duplicate session field
		sessions, err := ejsonjson.ExtractSessions(sm.doc)
		if err != nil || len(sessions) == 0 {
			return
		}
		mutated = []byte(strings.Replace(string(sm.doc), "{\n", fmt.Sprintf("{\n  %q: %q,\n", sessions[0].FieldName(), sessions[0].EncBase64()), 1))
	}

	var encOut, decOut bytes.Buffer
	if _, err := Encrypt(bytes.NewReader(mutated), &encOut); err == nil || encOut.Len() != 0 {
		tc.Errorf("Encrypt accepted mutated doc (out=%d, err=%v):\n%s", encOut.Len(), err, mutated)
	}
	if err := Decrypt(bytes.NewReader(mutated), &decOut, sm.keys[sm.cur].keydir, ""); err == nil || decOut.Len() != 0 {
		tc.Errorf("Decrypt accepted mutated doc (out=%d, err=%v):\n%s", decOut.Len(), err, mutated)
	}
}

func (sm *v2DocStateMachine) InvariantValidJSON(tc hegel.TestCase) {
	if !stdjson.Valid(sm.doc) {
		tc.Errorf("document is not valid JSON:\n%s", sm.doc)
	}
}

func (sm *v2DocStateMachine) verifyDecrypt(tc hegel.TestCase) {
	var dec bytes.Buffer
	if err := Decrypt(bytes.NewReader(sm.doc), &dec, sm.keys[sm.cur].keydir, ""); err != nil {
		tc.Errorf("Decrypt failed: %v\ndoc:\n%s", err, sm.doc)
	}
	var got map[string]string
	if err := stdjson.Unmarshal(dec.Bytes(), &got); err != nil {
		tc.Errorf("decrypted output invalid JSON: %v", err)
	}
	if got[ejsonjson.PublicKeyField] != sm.keys[sm.cur].pub {
		tc.Errorf("_public_key mismatch after Decrypt")
	}
	for k, want := range sm.activePlain {
		if got[k] != want {
			tc.Errorf("active key %q: decrypted %q, want %q", k, got[k], want)
		}
	}
	for sk, want := range sm.skipped {
		if got[sk] != want {
			tc.Errorf("skipped key %q: got %q, want %q", sk, got[sk], want)
		}
	}
}

func TestPropV2DocumentStateMachine(t *testing.T) {
	t.Parallel()
	keys := []testKey{
		newTestKey(t, "v2"),
		newTestKey(t, "v2"),
		newTestKey(t, "v2"),
	}
	hegel.Test(t, func(ht *hegel.T) {
		sm := &v2DocStateMachine{
			keys:            keys,
			cur:             0,
			doc:             []byte(fmt.Sprintf("{\n  \"_public_key\": %q\n}\n", keys[0].pub)),
			activePlain:     make(map[string]string),
			activeCipher:    make(map[string]string),
			skipped:         make(map[string]string),
			skippedBackupPT: make(map[string]string),
		}
		hegel.RunStateful(ht, sm,
			hegel.WithStatefulStepCount(14),
			hegel.WithAlwaysCheckInvariants("InvariantValidJSON"),
		)
		sm.RuleEncrypt(ht)
		sm.verifyDecrypt(ht)
	})
}

// TestPropV2ConcurrentBranchMerge simulates two independent offline branches
// adding secrets to the same encrypted v2 base document (so both sessions start
// at counter 0), then merging both session records and value sets together.
func TestPropV2ConcurrentBranchMerge(t *testing.T) {
	t.Parallel()
	key := newTestKey(t, "v2")
	const baseSecret = "shared-base-secret"
	basePlain, err := stdjson.MarshalIndent(map[string]string{
		ejsonjson.PublicKeyField: key.pub,
		"base":                   baseSecret,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var baseBuf bytes.Buffer
	if _, err := Encrypt(bytes.NewReader(basePlain), &baseBuf); err != nil {
		t.Fatal(err)
	}
	baseEnc := baseBuf.Bytes()
	baseSessions, err := ejsonjson.ExtractSessions(baseEnc)
	if err != nil || len(baseSessions) != 1 {
		t.Fatal(err)
	}

	hegel.Test(t, func(ht *hegel.T) {
		branchASecrets := hegel.Draw(ht, hegel.Lists(genSafePlaintext()).MinSize(1).MaxSize(3))
		branchBSecrets := hegel.Draw(ht, hegel.Lists(genSafePlaintext()).MinSize(1).MaxSize(3))

		addAndEncrypt := func(prefix string, vals []string) ([]byte, map[string]string) {
			trimmed := strings.TrimSuffix(strings.TrimSpace(string(baseEnc)), "}")
			var b strings.Builder
			b.WriteString(trimmed)
			for i, v := range vals {
				vb, _ := stdjson.Marshal(v)
				fmt.Fprintf(&b, ",\n  %q: %s", fmt.Sprintf("%s_%d", prefix, i), vb)
			}
			b.WriteString("\n}\n")
			var out bytes.Buffer
			if _, err := Encrypt(strings.NewReader(b.String()), &out); err != nil {
				ht.Fatalf("Encrypt branch %s: %v", prefix, err)
			}
			var m map[string]string
			if err := stdjson.Unmarshal(out.Bytes(), &m); err != nil {
				ht.Fatal(err)
			}
			return out.Bytes(), m
		}

		encA, _ := addAndEncrypt("a", branchASecrets)
		encB, mapB := addAndEncrypt("b", branchBSecrets)
		sessionsB, err := ejsonjson.ExtractSessions(encB)
		if err != nil || len(sessionsB) != 2 {
			ht.Fatalf("expected 2 sessions in branch B, got %d (err=%v)", len(sessionsB), err)
		}

		// Merge: start with branch A's document, splice in branch B's new session and new fields.
		var sessB crypto.Session
		for _, s := range sessionsB {
			if s.ID != baseSessions[0].ID {
				sessB = s
			}
		}
		merged, err := ejsonjson.InsertSession(encA, sessB)
		if err != nil {
			ht.Fatalf("InsertSession merge: %v", err)
		}
		trimmed := strings.TrimSuffix(strings.TrimSpace(string(merged)), "}")
		var mb strings.Builder
		mb.WriteString(trimmed)
		for i := range branchBSecrets {
			k := fmt.Sprintf("b_%d", i)
			vb, _ := stdjson.Marshal(mapB[k])
			fmt.Fprintf(&mb, ",\n  %q: %s", k, vb)
		}
		mb.WriteString("\n}\n")
		merged = []byte(mb.String())

		// 1. Encrypt on merged doc is a byte-for-byte no-op (all 3 sessions kept, distinct (sid, 0)).
		var reenc bytes.Buffer
		if _, err := Encrypt(bytes.NewReader(merged), &reenc); err != nil {
			ht.Fatalf("Encrypt merged doc: %v", err)
		}
		if !bytes.Equal(reenc.Bytes(), merged) {
			ht.Fatal("Encrypt modified an already-encrypted merged document")
		}

		// 2. Losing branch B's session during a bad merge causes Encrypt to fail closed naming sessB.ID.
		badMerge, err := ejsonjson.DeleteTopLevelField(merged, sessB.FieldName())
		if err != nil {
			ht.Fatal(err)
		}
		var badOut bytes.Buffer
		if _, err := Encrypt(bytes.NewReader(badMerge), &badOut); err == nil || !strings.Contains(err.Error(), sessB.ID) || badOut.Len() != 0 {
			ht.Fatalf("Encrypt did not refuse bad merge naming %s: out=%d err=%v", sessB.ID, badOut.Len(), err)
		}

		// 3. Either decrypt the 3-session merge directly, or compact 3 -> 1 via Reencrypt and decrypt.
		toDecrypt := merged
		if hegel.Draw(ht, hegel.Booleans()) {
			var compacted bytes.Buffer
			if _, err := Reencrypt(bytes.NewReader(merged), &compacted, key.keydir, "", ""); err != nil {
				ht.Fatalf("Reencrypt merged doc: %v", err)
			}
			compSessions, err := ejsonjson.ExtractSessions(compacted.Bytes())
			if err != nil || len(compSessions) != 1 {
				ht.Fatalf("expected 1 session after compaction, got %d (err=%v)", len(compSessions), err)
			}
			toDecrypt = compacted.Bytes()
		}
		var dec bytes.Buffer
		if err := Decrypt(bytes.NewReader(toDecrypt), &dec, key.keydir, ""); err != nil {
			ht.Fatalf("Decrypt merged doc: %v", err)
		}
		var got map[string]string
		if err := stdjson.Unmarshal(dec.Bytes(), &got); err != nil {
			ht.Fatal(err)
		}
		if got["base"] != baseSecret {
			ht.Fatalf("base mismatch: got %q, want %q", got["base"], baseSecret)
		}
		for i, want := range branchASecrets {
			if got[fmt.Sprintf("a_%d", i)] != want {
				ht.Fatalf("a_%d mismatch: got %q, want %q", i, got[fmt.Sprintf("a_%d", i)], want)
			}
		}
		for i, want := range branchBSecrets {
			if got[fmt.Sprintf("b_%d", i)] != want {
				ht.Fatalf("b_%d mismatch: got %q, want %q", i, got[fmt.Sprintf("b_%d", i)], want)
			}
		}
	})
}
