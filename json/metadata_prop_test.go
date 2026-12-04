package json

import (
	"encoding/base64"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	ejsoncrypto "github.com/Shopify/ejson/crypto"
	"hegel.dev/go/hegel"
)

const (
	lowerAlpha = "abcdefghijklmnopqrstuvwxyz"
	lowerAlnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	hexChars   = "0123456789abcdef"
	b64Chars   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

func genSafeAppKey() hegel.Generator[string] {
	plain := hegel.Composite(func(tc hegel.TestCase) string {
		first := hegel.Draw(tc, hegel.Text().Alphabet(lowerAlpha).MinSize(1).MaxSize(1))
		rest := hegel.Draw(tc, hegel.Text().Alphabet(lowerAlnum+"_").MinSize(0).MaxSize(8))
		return first + rest
	})
	underscore := hegel.Composite(func(tc hegel.TestCase) string {
		// Never collides with _public_key or _ejson_v2_session_.
		second := hegel.Draw(tc, hegel.Text().Alphabet("abcd").MinSize(1).MaxSize(1))
		rest := hegel.Draw(tc, hegel.Text().Alphabet(lowerAlnum).MinSize(0).MaxSize(6))
		return "_" + second + rest
	})
	return hegel.OneOf(plain, underscore)
}

func genSimpleJSONValue() hegel.Generator[any] {
	return hegel.OneOf(
		hegel.Map(hegel.Text().MaxSize(20), func(s string) any { return s }),
		hegel.Map(hegel.Integers(-1000, 1000), func(n int) any { return float64(n) }),
		hegel.Map(hegel.Booleans(), func(b bool) any { return b }),
		hegel.Just[any](nil),
		hegel.Just[any](map[string]any{}),
		hegel.Just[any]([]any{}),
		hegel.Map(hegel.Text().MaxSize(8), func(s string) any { return map[string]any{"k": s} }),
		hegel.Map(hegel.Text().MaxSize(8), func(s string) any { return []any{s, float64(1)} }),
	)
}

func renderDocWithStyle(ht *hegel.T, style string, order []string, fields map[string]any) []byte {
	var open, close, sep, comma string
	switch style {
	case "compact":
		open, close, sep, comma = "{", "}", ":", ","
	case "spaced":
		open, close, sep, comma = "{", "}", ": ", ", "
	case "pretty2":
		open, close, sep, comma = "{\n  ", "\n}\n", ": ", ",\n  "
	case "pretty4_crlf":
		open, close, sep, comma = "{\r\n    ", "\r\n}\r\n", ": ", ",\r\n    "
	case "pretty_tab":
		open, close, sep, comma = "{\n\t", "\n}\n", ": ", ",\n\t"
	case "weird_colon":
		open, close, sep, comma = "{ ", " }\n", " :\n  ", " , "
	default:
		ht.Fatalf("unknown style %q", style)
	}
	var b strings.Builder
	b.WriteString(open)
	for i, k := range order {
		if i > 0 {
			b.WriteString(comma)
		}
		kb, err := stdjson.Marshal(k)
		if err != nil {
			ht.Fatal(err)
		}
		vb, err := stdjson.Marshal(fields[k])
		if err != nil {
			ht.Fatal(err)
		}
		b.Write(kb)
		b.WriteString(sep)
		b.Write(vb)
	}
	b.WriteString(close)
	return []byte(b.String())
}

func TestPropFormatPreservingMetadataEdits(t *testing.T) {
	t.Parallel()
	hegel.Test(t, func(ht *hegel.T) {
		style := hegel.Draw(ht, hegel.SampledFrom([]string{"compact", "spaced", "pretty2", "pretty4_crlf", "pretty_tab", "weird_colon"}))
		appKeys := hegel.Draw(ht, hegel.UniqueLists(genSafeAppKey()).MinSize(0).MaxSize(6))

		model := make(map[string]any, len(appKeys)+4)
		order := make([]string, 0, len(appKeys)+1)
		pkPos := hegel.Draw(ht, hegel.Integers(0, len(appKeys)))
		for i, k := range appKeys {
			if i == pkPos {
				order = append(order, PublicKeyField)
			}
			order = append(order, k)
			model[k] = hegel.Draw(ht, genSimpleJSONValue())
		}
		if pkPos == len(appKeys) {
			order = append(order, PublicKeyField)
		}
		model[PublicKeyField] = "v2:initial"

		doc := renderDocWithStyle(ht, style, order, model)
		if !stdjson.Valid(doc) {
			ht.Fatalf("initial doc invalid JSON: %s", doc)
		}

		var sessionIDs []string
		ops := hegel.Draw(ht, hegel.Integers(1, 8))
		for range ops {
			action := hegel.Draw(ht, hegel.SampledFrom([]string{"insert", "delete_one", "prune", "replace_pk"}))
			var err error
			switch action {
			case "insert":
				sid := hegel.Draw(ht, hegel.Text().Alphabet(hexChars).MinSize(8).MaxSize(8))
				if _, exists := model[ejsoncrypto.SessionFieldPrefix+sid]; exists {
					continue
				}
				enc := hegel.Draw(ht, hegel.Binary(1, 24))
				sess := ejsoncrypto.Session{ID: sid, Enc: enc}
				doc, err = InsertSession(doc, sess)
				if err != nil {
					ht.Fatalf("InsertSession(%s): %v\ndoc:\n%s", sid, err, doc)
				}
				model[sess.FieldName()] = sess.EncBase64()
				sessionIDs = append(sessionIDs, sid)

			case "delete_one":
				if len(sessionIDs) == 0 {
					continue
				}
				idx := hegel.Draw(ht, hegel.Integers(0, len(sessionIDs)-1))
				field := ejsoncrypto.SessionFieldPrefix + sessionIDs[idx]
				doc, err = DeleteTopLevelField(doc, field)
				if err != nil {
					ht.Fatalf("DeleteTopLevelField(%s): %v", field, err)
				}
				delete(model, field)
				sessionIDs = append(sessionIDs[:idx], sessionIDs[idx+1:]...)

			case "prune":
				keep := make(map[string]bool, len(sessionIDs))
				var remaining []string
				for _, sid := range sessionIDs {
					if hegel.Draw(ht, hegel.Booleans()) {
						keep[ejsoncrypto.SessionFieldPrefix+sid] = true
						remaining = append(remaining, sid)
					} else {
						delete(model, ejsoncrypto.SessionFieldPrefix+sid)
					}
				}
				doc, err = DeleteTopLevelFieldsByPrefix(doc, ejsoncrypto.SessionFieldPrefix, func(name string) bool {
					return keep[name]
				})
				if err != nil {
					ht.Fatalf("DeleteTopLevelFieldsByPrefix: %v", err)
				}
				sessionIDs = remaining

			case "replace_pk":
				newPK := "v2:" + hegel.Draw(ht, hegel.Text().Alphabet(b64Chars).MinSize(8).MaxSize(24))
				doc, err = ReplacePublicKey(doc, newPK)
				if err != nil {
					ht.Fatalf("ReplacePublicKey: %v", err)
				}
				model[PublicKeyField] = newPK
			}

			if !stdjson.Valid(doc) {
				ht.Fatalf("invalid JSON after %s:\n%s", action, doc)
			}
			var got map[string]any
			if err := stdjson.Unmarshal(doc, &got); err != nil {
				ht.Fatalf("unmarshal failed after %s: %v\n%s", action, err, doc)
			}
			if !reflect.DeepEqual(got, model) {
				ht.Fatalf("model mismatch after %s:\ngot:  %#v\nwant: %#v\ndoc:\n%s", action, got, model, doc)
			}
		}
	})
}

// TestPropWalkerAndSkippedRefsPartitionAllHybridValues verifies that for
// arbitrary nested JSON documents (with objects, arrays, raw _-prefixed keys,
// escaped \u005f keys, and mixed values), Walker and SkippedHybridSessionRefs
// partition every structurally valid EJ[2:...] value with zero misses, zero
// overlap, and exact path/order parity.
func TestPropWalkerAndSkippedRefsPartitionAllHybridValues(t *testing.T) {
	t.Parallel()
	sidGen := hegel.Text().Alphabet(hexChars).MinSize(32).MaxSize(32)

	hegel.Test(t, func(ht *hegel.T) {
		activeExpected := make(map[string]int)
		var skippedExpected []SkippedSessionRef
		counter := 0

		var genNode func(depth int, isComment bool, path []string) string
		genNode = func(depth int, isComment bool, path []string) string {
			maxKind := 5
			if depth >= 3 {
				maxKind = 3
			}
			kind := hegel.Draw(ht, hegel.Integers(0, maxKind))
			switch kind {
			case 0: // valid EJ[2:...] string
				sid := hegel.Draw(ht, sidGen)
				n := counter
				counter++
				ct := base64.StdEncoding.EncodeToString([]byte{byte(n), 1, 2, 3})
				v := fmt.Sprintf("EJ[2:%s:%d:%s]", sid, n, ct)
				if isComment {
					skippedExpected = append(skippedExpected, SkippedSessionRef{
						Path:      strings.Join(path, "."),
						SessionID: sid,
					})
				} else {
					activeExpected[sid]++
				}
				if hegel.Draw(ht, hegel.Booleans()) {
					return `"\u0045` + v[1:] + `"`
				}
				b, _ := stdjson.Marshal(v)
				return string(b)

			case 1: // non-canonical EJ[02:...] or plain string (never counted)
				if hegel.Draw(ht, hegel.Booleans()) {
					sid := hegel.Draw(ht, sidGen)
					return fmt.Sprintf(`"EJ[02:%s:0:AAAA]"`, sid)
				}
				b, _ := stdjson.Marshal(hegel.Draw(ht, hegel.Text().MaxSize(12)))
				return string(b)

			case 2: // number
				return fmt.Sprintf("%d", hegel.Draw(ht, hegel.Integers(-99, 99)))

			case 3: // bool / null
				return hegel.Draw(ht, hegel.SampledFrom([]string{"true", "false", "null"}))

			case 4: // array: inherits enclosing isComment state and path
				n := hegel.Draw(ht, hegel.Integers(0, 3))
				elems := make([]string, n)
				for i := range n {
					elems[i] = genNode(depth+1, isComment, path)
				}
				return "[" + strings.Join(elems, ", ") + "]"

			default: // object: resets isComment for its own keys
				n := hegel.Draw(ht, hegel.Integers(0, 3))
				parts := make([]string, n)
				for i := range n {
					keyKind := hegel.Draw(ht, hegel.Integers(0, 2))
					var rawKey, decodedKey string
					var childComment bool
					switch keyKind {
					case 0:
						decodedKey = fmt.Sprintf("k%d", i)
						rawKey = fmt.Sprintf(`"%s"`, decodedKey)
						childComment = false
					case 1:
						decodedKey = fmt.Sprintf("_k%d", i)
						rawKey = fmt.Sprintf(`"%s"`, decodedKey)
						childComment = true
					default:
						decodedKey = fmt.Sprintf("_k%d", i)
						rawKey = fmt.Sprintf(`"\u005fk%d"`, i)
						childComment = false
					}
					childPath := append(append([]string(nil), path...), decodedKey)
					parts[i] = rawKey + ": " + genNode(depth+1, childComment, childPath)
				}
				return "{" + strings.Join(parts, ", ") + "}"
			}
		}

		n := hegel.Draw(ht, hegel.Integers(1, 5))
		parts := make([]string, n)
		for i := range n {
			keyKind := hegel.Draw(ht, hegel.Integers(0, 2))
			var rawKey, decodedKey string
			var childComment bool
			switch keyKind {
			case 0:
				decodedKey = fmt.Sprintf("top%d", i)
				rawKey = fmt.Sprintf(`"%s"`, decodedKey)
				childComment = false
			case 1:
				decodedKey = fmt.Sprintf("_top%d", i)
				rawKey = fmt.Sprintf(`"%s"`, decodedKey)
				childComment = true
			default:
				decodedKey = fmt.Sprintf("_top%d", i)
				rawKey = fmt.Sprintf(`"\u005ftop%d"`, i)
				childComment = false
			}
			parts[i] = rawKey + ": " + genNode(1, childComment, []string{decodedKey})
		}
		doc := []byte("{\n  " + strings.Join(parts, ",\n  ") + "\n}\n")
		if !stdjson.Valid(doc) {
			ht.Fatalf("generated invalid JSON:\n%s", doc)
		}

		var mu sync.Mutex
		walkerGot := make(map[string]int)
		w := Walker{Action: func(b []byte) ([]byte, error) {
			if sid, ok := ejsoncrypto.HybridBoxedSessionID(b); ok {
				mu.Lock()
				walkerGot[sid]++
				mu.Unlock()
			}
			return b, nil
		}}
		if _, err := w.Walk(doc); err != nil {
			ht.Fatalf("Walk failed: %v\ndoc:\n%s", err, doc)
		}

		refs, err := SkippedHybridSessionRefs(doc)
		if err != nil {
			ht.Fatalf("SkippedHybridSessionRefs failed: %v\ndoc:\n%s", err, doc)
		}

		if !reflect.DeepEqual(walkerGot, activeExpected) {
			ht.Fatalf("Walker active hybrid refs mismatch:\ngot:  %v\nwant: %v\ndoc:\n%s", walkerGot, activeExpected, doc)
		}
		if !reflect.DeepEqual(refs, skippedExpected) {
			ht.Fatalf("SkippedHybridSessionRefs mismatch:\ngot:  %#v\nwant: %#v\ndoc:\n%s", refs, skippedExpected, doc)
		}
	})
}

func TestPropExtractPublicKeyAndSessionsFailClosed(t *testing.T) {
	t.Parallel()
	v2Pub, _, err := ejsoncrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	v2Pub2, _, err := ejsoncrypto.GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sess1, _, err := ejsoncrypto.NewHybridSession(v2Pub)
	if err != nil {
		t.Fatal(err)
	}
	sess2, _, err := ejsoncrypto.NewHybridSession(v2Pub)
	if err != nil {
		t.Fatal(err)
	}
	v1Pub1 := strings.Repeat("a", 64)
	v1Pub2 := strings.Repeat("b", 64)

	pkSpellings := []string{`"_public_key"`, `"\u005fpublic_key"`, `"_public_\u006bey"`}

	hegel.Test(t, func(ht *hegel.T) {
		// 1. Any duplicate _public_key involving a v2 key fails closed with ErrPublicKeyDuplicate.
		k1 := hegel.Draw(ht, hegel.SampledFrom(pkSpellings))
		k2 := hegel.Draw(ht, hegel.SampledFrom(pkSpellings))
		v1 := hegel.Draw(ht, hegel.SampledFrom([]string{v2Pub.String(), v2Pub2.String(), v1Pub1, "not-a-key"}))
		v2 := hegel.Draw(ht, hegel.SampledFrom([]string{v2Pub.String(), v2Pub2.String(), v1Pub2, "not-a-key"}))
		doc := []byte(fmt.Sprintf(`{%s:%q,%s:%q,"secret":"x"}`, k1, v1, k2, v2))
		hasV2 := strings.HasPrefix(v1, ejsoncrypto.HybridPublicKeyPrefix) || strings.HasPrefix(v2, ejsoncrypto.HybridPublicKeyPrefix)
		gotKey, err := ExtractCryptoPublicKey(doc)
		if hasV2 {
			if !errors.Is(err, ErrPublicKeyDuplicate) {
				ht.Fatalf("ExtractCryptoPublicKey(%s): got (%v, %v), want ErrPublicKeyDuplicate", doc, gotKey, err)
			}
		} else if v2 == "not-a-key" {
			if !errors.Is(err, ErrPublicKeyInvalid) {
				ht.Fatalf("ExtractCryptoPublicKey(%s): got (%v, %v), want ErrPublicKeyInvalid", doc, gotKey, err)
			}
		} else {
			if err != nil || gotKey.String() != v2 {
				ht.Fatalf("pure v1 duplicate _public_key: got (%v, %v), want last key %q", gotKey, err, v2)
			}
			if err := CheckRotationFields(doc, false); !errors.Is(err, ErrPublicKeyDuplicate) {
				ht.Fatalf("CheckRotationFields on v1 duplicate: got %v, want ErrPublicKeyDuplicate", err)
			}
		}

		// Whitespace-padded public keys fail closed for both v1 and v2.
		ws := hegel.Draw(ht, hegel.SampledFrom([]string{" ", "\n", "\t"}))
		for _, rawPub := range []string{ws + v1Pub1, v1Pub1 + ws, ws + v2Pub.String(), v2Pub.String() + ws} {
			wsDoc := []byte(fmt.Sprintf(`{"_public_key":%q}`, rawPub))
			if _, err := ExtractCryptoPublicKey(wsDoc); !errors.Is(err, ErrPublicKeyInvalid) {
				ht.Fatalf("ExtractCryptoPublicKey accepted whitespace-padded key %q: err=%v", rawPub, err)
			}
		}

		// 2. Trailing garbage after a valid JSON object is rejected everywhere.
		garbage := hegel.Draw(ht, hegel.Text().Alphabet(lowerAlnum+"{}[],:").MinSize(1).MaxSize(12))
		trailing := []byte(fmt.Sprintf(`{"_public_key":%q,%q:%q} %s`, v2Pub.String(), sess1.FieldName(), sess1.EncBase64(), garbage))
		if _, err := ExtractCryptoPublicKey(trailing); err == nil {
			ht.Fatalf("ExtractCryptoPublicKey accepted trailing garbage %q", garbage)
		}
		if _, err := ExtractSessions(trailing); err == nil {
			ht.Fatalf("ExtractSessions accepted trailing garbage %q", garbage)
		}
		if _, err := SkippedHybridSessionRefs(trailing); err == nil {
			ht.Fatalf("SkippedHybridSessionRefs accepted trailing garbage %q", garbage)
		}

		// 3. Duplicate session fields (plain or escaped) always fail closed with ErrSessionDuplicate;
		// malformed earlier or later duplicates fail closed with ErrSessionInvalid.
		sName1 := `"` + sess1.FieldName() + `"`
		sNameEsc := `"\u005f` + sess1.FieldName()[1:] + `"`
		n1 := hegel.Draw(ht, hegel.SampledFrom([]string{sName1, sNameEsc}))
		n2 := hegel.Draw(ht, hegel.SampledFrom([]string{sName1, sNameEsc}))
		dupValidDoc := []byte(fmt.Sprintf(`{"_public_key":%q,%s:%q,%s:%q,%q:%q}`,
			v2Pub.String(), n1, sess1.EncBase64(), n2, sess1.EncBase64(), sess2.FieldName(), sess2.EncBase64()))
		if _, err := ExtractSessions(dupValidDoc); !errors.Is(err, ErrSessionDuplicate) {
			ht.Fatalf("ExtractSessions on valid duplicate: got %v, want ErrSessionDuplicate", err)
		}

		invalidFirst := hegel.Draw(ht, hegel.Booleans())
		badVal := hegel.Draw(ht, hegel.SampledFrom([]string{`"not-a-session"`, `123`, `null`, `""`}))
		var badDupDoc []byte
		if invalidFirst {
			badDupDoc = []byte(fmt.Sprintf(`{"_public_key":%q,%s:%s,%s:%q}`, v2Pub.String(), n1, badVal, n2, sess1.EncBase64()))
		} else {
			badDupDoc = []byte(fmt.Sprintf(`{"_public_key":%q,%s:%q,%s:%s}`, v2Pub.String(), n1, sess1.EncBase64(), n2, badVal))
		}
		if _, err := ExtractSessions(badDupDoc); !errors.Is(err, ErrSessionInvalid) {
			ht.Fatalf("ExtractSessions on invalid duplicate: got %v, want ErrSessionInvalid", err)
		}
	})
}
