package accesshttp

import (
	"bytes"
	"encoding/json/jsontext"
	"net/http"
	"net/http/httptest"
	"testing"
)

// FuzzDecodeJSON_strict: RFC 8259 §8.1 and RFC 7493 §2.3, a body is
// accepted only when it is one JSON value in UTF-8 with no repeated member
// name at any depth, as jsontext's default options read it.
func FuzzDecodeJSON_strict(f *testing.F) {
	for _, seed := range []string{
		`{"code":"123456"}`,
		`{"ceremony":"c","assertion":{"id":"a"}}`,
		`{"code":"1","code":"2"}`,
		`{"code":"1","c\u006fde":"2"}`,
		`{"ceremony":"c","assertion":{"id":"a","response":{"signature":"x","signature":"y"}}}`,
		`{"ceremony":"c","assertion":[{"id":"a"},{"id":"a","id":"b"}]}`,
		"{\"code\":\"\xff\"}",
		"{\"code\":\"\xc0\xaf\"}",
		"{\"code\":\"\xed\xa0\x80\"}",
		`{"code":"\ud800"}`,
		`{"code":"\udc00\ud800"}`,
		"{\"ceremony\":\"c\",\"assertion\":{\"\xff\":1}}",
		`{"ceremony":"c","assertion":{"id":"\ud83d\ude00"}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if _, err := decodeJSONUpTo[SecondFactorProof](httptest.NewRecorder(), r, proofBodyCap); err == nil && !jsontext.Value(body).IsValid() {
			t.Fatalf("decode accepted %q, which jsontext refuses as one strict JSON value", body)
		}
	})
}
