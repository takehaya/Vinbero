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
