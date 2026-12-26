package jsonconfig

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

type unknownSession struct {
	Prefix string `json:"prefix"`
	Arg    uint32 `json:"session_arg"`
	parsed int    // unexported: encoding/json does not fill it
}

// selfDecoding reads its own keys.
type selfDecoding struct{ raw map[string]any }

func (s *selfDecoding) UnmarshalJSON(data []byte) error { return json.Unmarshal(data, &s.raw) }

// shadow is embedded below a direct field of the same name.
type shadow struct {
	Nested string `json:"nested"`
}

type unknownConfig struct {
	shadow
	Peers  map[string]unknownSession `json:"peers"`
	Custom selfDecoding              `json:"custom"`
	Version
	Family   string           `json:"family"`
	Skipped  string           `json:"-"`
	Sessions []unknownSession `json:"sessions"`
	Fixed    [1]unknownSession
	Labels   map[string]string `json:"labels"`
	Nested   *struct {
		Name string `json:"name"`
	} `json:"nested"`
}

func TestUnknownKeys(t *testing.T) {
	_ = unknownSession{}.parsed
	data := `{"schema_version":1,"FAMILY":"x","famly":"y","-":1,"Skipped":"z","parsed":2,
		"sessions":[{"prefix":"a"},{"prefx":"b","Session_Arg":1}],"fixed":[{"arg":1}],
		"labels":{"any":"thing"},"peers":{"a":{"prefix":"p","adr":1}},"custom":{"its":"own"},"nested":{"name":"n","nmae":"m"}}`
	want := []string{"-", "Skipped", "famly", "fixed[0].arg", "nested.nmae", "parsed", `peers["a"].adr`, "sessions[1].prefx"}
	if got := UnknownKeys([]byte(data), &unknownConfig{}); !reflect.DeepEqual(got, want) {
		t.Fatalf("UnknownKeys = %q, want %q", got, want)
	}
	for _, data := range []string{``, `{`, `[]`, `{"family":"x"}`} {
		if got := UnknownKeys([]byte(data), &unknownConfig{}); len(got) != 0 {
			t.Fatalf("UnknownKeys(%q) = %q, want none", data, got)
		}
	}
}

// The first branch embeds itself and has a deeper match. Both lookups
// must reach the shallower field in the second branch and stop on a miss.
func TestRecursiveEmbedding(t *testing.T) {
	type Deep struct {
		Item string `json:"item"`
	}
	type Recursive struct {
		Deep
		*Recursive
	}
	type Shallow struct {
		Item unknownSession `json:"item"`
	}
	type Config struct {
		Version
		Recursive
		Shallow
	}
	data := []byte(`{"item":{"typo":1}}`)
	if got := UnknownKeys(data, &Config{}); !reflect.DeepEqual(got, []string{"item.typo"}) {
		t.Fatalf("shallower field: %v", got)
	}
	data = []byte(`{"schema_version":1,"missing":1}`)
	if got := UnknownKeys(data, &Config{}); !reflect.DeepEqual(got, []string{"missing"}) {
		t.Fatalf("unknown field: %v", got)
	}
	if err := Decode(data, 1, &Config{}); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("Decode: %v", err)
	}
	if err := Decode([]byte(`{"schema_version":1,"item":{"prefix":"p"}}`), 1, &Config{}); err != nil {
		t.Fatal(err)
	}
}

func TestPointerCycle(t *testing.T) {
	type Link *Link
	type Chain **Chain
	type Config struct {
		Version
		Next  Link
		Links []Chain
	}
	var c Config
	data := []byte(`{"schema_version":1,"Next":null,"Links":[null],"typo":1}`)
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if got := UnknownKeys(data, &c); !reflect.DeepEqual(got, []string{"typo"}) {
		t.Fatalf("UnknownKeys = %v, want only typo", got)
	}
	if err := Decode([]byte(`{"schema_version":1,"Links":[]}`), 1, &c); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		`{"schema_version":1,"Next":{}}`,
		`{"schema_version":1,"Links":[1]}`,
	} {
		if err := Decode([]byte(input), 1, &c); err == nil || !strings.Contains(err.Error(), "pointer cycle") {
			t.Fatalf("Decode(%s) = %v, want pointer cycle error", input, err)
		}
	}
}

// At one embedding depth encoding/json prefers a tagged field over an
// untagged field of the same name. Check the type it actually decodes.
func TestPointerCycleInShadowedField(t *testing.T) {
	type Link *Link
	var c struct {
		Version
		Next  Link
		Value int `json:"Next"`
	}
	data := []byte(`{"schema_version":1,"Next":1}`)
	if err := Decode(data, 1, &c); err != nil || c.Value != 1 {
		t.Errorf("Decode: %v, value %d, want 1", err, c.Value)
	}
	var reverse struct {
		Version
		Next  int
		Value Link `json:"Next"`
	}
	if err := checkKeys(data, reflect.TypeOf(&reverse)); err == nil || !strings.Contains(err.Error(), "pointer cycle") {
		t.Errorf("checkKeys: %v, want pointer cycle error", err)
	}
}
