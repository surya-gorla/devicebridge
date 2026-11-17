package opcontract

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
)

const sampleApproval = "eyJhbGciOiJFZERTQSIsInR5cCI6ImRldmljZWJyaWRnZSJ9.eyJqdGkiOiJhYmNkZWYifQ.c2lnbmF0dXJl"

func sample() Request {
	return Request{
		Tenant: "tenant-1", Owner: "u_123", Device: "dev_0123456789abcdef0123456789abcdef",
		Workspace: "ws_demoscope", Operation: "read", Path: "notes/info.txt", Approval: sampleApproval,
	}
}

type vector struct {
	Name        string  `json:"name"`
	Request     Request `json:"request"`
	Fingerprint string  `json:"fingerprint"`
	Denied      bool    `json:"denied"`
}

func TestSharedGoldenVectors(t *testing.T) {
	body, err := os.ReadFile("testdata/fingerprint-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []vector
	if err := json.Unmarshal(body, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 10 {
		t.Fatalf("too few adversarial cases: %d", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := tc.Request.Fingerprint()
			if tc.Denied {
				if !errors.Is(err, ErrInvalid) || got != "" {
					t.Fatalf("invalid request accepted: %q %v", got, err)
				}
				return
			}
			if err != nil || got != tc.Fingerprint {
				t.Fatalf("fingerprint mismatch: got=%q, expected=%q, err=%v", got, tc.Fingerprint, err)
			}
		})
	}
}

func TestFieldBindingAndDeterminism(t *testing.T) {
	base := sample()
	original, err := base.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if len(original) != 64 || strings.Contains(original, "eyJ") {
		t.Fatalf("fingerprint leaks approval: %q", original)
	}
	for name, mutate := range map[string]func(*Request){
		"tenant":    func(r *Request) { r.Tenant = "tenant-2" },
		"owner":     func(r *Request) { r.Owner = "u_456" },
		"device":    func(r *Request) { r.Device = "dev_fedcba9876543210fedcba9876543210" },
		"workspace": func(r *Request) { r.Workspace = "ws_other" },
		"operation": func(r *Request) { r.Operation = "list" },
		"path":      func(r *Request) { r.Path = "notes/other.txt" },
		"approval":  func(r *Request) { r.Approval = "eyJhbGciOiJFZERTQSJ9.eyJqdGkiOiJuZXcifQ.bmV3c2ln" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			mutate(&changed)
			if got, err := changed.Fingerprint(); err != nil || got == original {
				t.Fatalf("field did not bind: %q %v", got, err)
			}
		})
	}
	const n = 64
	var wg sync.WaitGroup
	fail := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := base.Fingerprint()
			if err != nil || got != original {
				fail <- got
			}
		}()
	}
	wg.Wait()
	close(fail)
	for bad := range fail {
		t.Fatalf("concurrent fingerprint inconsistency: %s", bad)
	}
}

func TestRejectAmbiguousConcatenatedFields(t *testing.T) {
	a := sample()
	a.Tenant = "abc"
	a.Owner = "def"
	b := sample()
	b.Tenant = "ab"
	b.Owner = "cdef"
	x, e1 := a.Fingerprint()
	y, e2 := b.Fingerprint()
	if e1 != nil || e2 != nil || x == y {
		t.Fatalf("ambiguous fields collide: %q %q %v %v", x, y, e1, e2)
	}
}

func TestRejectNonUTF8PathAndPreserveUnicodeIdentity(t *testing.T) {
	invalid := sample()
	// An untrusted Go string can contain invalid UTF-8 even though JSON
	// serialization replaces those bytes. Accepting it would make the Go
	// fingerprint disagree with a JSON/Python consumer of the same request.
	invalid.Path = "notes/" + string([]byte{0xff, 0xfe}) + ".txt"
	if got, err := invalid.Fingerprint(); !errors.Is(err, ErrInvalid) || got != "" {
		t.Fatalf("invalid UTF-8 path accepted: digest=%q err=%v", got, err)
	}

	// Distinct valid UTF-8 filenames remain distinct. Do NOT normalize
	// Unicode by accident: filesystem semantics differ across OSes.
	precomposed := sample()
	precomposed.Path = "notes/caf\u00e9.txt"
	decomposed := sample()
	decomposed.Path = "notes/cafe\u0301.txt"
	x, errX := precomposed.Fingerprint()
	y, errY := decomposed.Fingerprint()
	if errX != nil || errY != nil || x == y {
		t.Fatalf("Unicode path identity ambiguous: %q %q errors=%v,%v", x, y, errX, errY)
	}
}
