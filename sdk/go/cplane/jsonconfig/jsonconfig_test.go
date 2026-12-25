package jsonconfig_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane/jsonconfig"
)

type config struct {
	jsonconfig.Version
	Name   string   `json:"name"`
	Slot   *uint32  `json:"slot"`
	Values []string `json:"values"`
	Nested *struct {
		On bool `json:"on"`
	} `json:"nested"`
	Items []struct {
		ID int `json:"id"`
	} `json:"items"`
	Free  map[string]any     `json:"free"`
	Peers map[string]peer    `json:"peers"`
	Lists []map[string]*peer `json:"lists"`
	Pair  [2]int             `json:"pair"`
	Grid  [][2]uint8         `json:"grid"`
}

type peer struct {
	Weight int `json:"weight"`
}

// loose decodes itself, so Decode leaves its keys and length to it.
type loose [1]string

func (l *loose) UnmarshalJSON(data []byte) error {
	var all []any
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	l[0] = fmt.Sprint(all...)
	return nil
}

type looseStruct struct {
	Name string `json:"name"`
}

func (l *looseStruct) UnmarshalJSON(data []byte) error {
	var all map[string]string
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	l.Name = all["Name"]
	return nil
}

func TestDecodeLeavesSelfDecodingTypesAlone(t *testing.T) {
	var c struct {
		jsonconfig.Version
		List  loose                  `json:"list"`
		Peers map[string]looseStruct `json:"peers"`
		One   *looseStruct           `json:"one"`
	}
	err := jsonconfig.Decode([]byte(`{"schema_version":1,"list":["a","b"],"peers":{"x":{"Name":"n"}},"one":{"Name":"o"}}`), 1, &c)
	if err != nil {
		t.Fatal(err)
	}
	if c.List[0] != "ab" || c.Peers["x"].Name != "n" || c.One == nil || c.One.Name != "o" {
		t.Fatalf("decoded %+v", c)
	}
}

type selfA struct {
	X int `json:"x"`
}

func (*selfA) UnmarshalJSON([]byte) error { return nil }

type selfB struct {
	Y int `json:"y"`
}

func (*selfB) UnmarshalJSON([]byte) error { return nil }

// Two embedded UnmarshalJSON methods cancel out, so encoding/json decodes the
// outer struct field by field, the embedded fields included, and so does the
// key check.
func TestDecodeChecksFieldsOfEmbeddedSelfDecodingTypes(t *testing.T) {
	type both struct {
		jsonconfig.Version
		selfA
		selfB
	}
	var c both
	if err := jsonconfig.Decode([]byte(`{"schema_version":1,"x":1,"y":2}`), 1, &c); err != nil || c.X != 1 || c.Y != 2 {
		t.Fatalf("Decode = %v, X = %d, Y = %d; want nil, 1, 2", err, c.X, c.Y)
	}
	err := jsonconfig.Decode([]byte(`{"schema_version":1,"X":1}`), 1, &c)
	if err == nil || !strings.Contains(err.Error(), `unknown key "X"`) {
		t.Fatalf("error = %v, want unknown key \"X\"", err)
	}
}

func TestDecodeAcceptsOneVersionedObject(t *testing.T) {
	var c config
	err := jsonconfig.Decode([]byte(` {"schema_version":1,"name":"a","slot":33,"values":["x"],"nested":{"on":true},
		"items":[{"id":1},{"id":2}],"free":{"Any":{"Case":[1]}},"peers":{"a":{"weight":5},"A":{}},
		"lists":[{"x":{"weight":3}}],"pair":[1,2],"grid":[[1],[2,3]]} `+"\n"), 1, &c)
	if err != nil {
		t.Fatal(err)
	}
	if c.SchemaVersion != 1 || c.Name != "a" || c.Slot == nil || *c.Slot != 33 || len(c.Values) != 1 || c.Nested == nil || !c.Nested.On ||
		len(c.Items) != 2 || c.Items[1].ID != 2 || c.Free["Any"] == nil || c.Peers["a"].Weight != 5 || len(c.Peers) != 2 ||
		c.Lists[0]["x"].Weight != 3 || c.Pair != [2]int{1, 2} || len(c.Grid) != 2 || c.Grid[0] != [2]uint8{1, 0} || c.Grid[1] != [2]uint8{2, 3} {
		t.Fatalf("decoded %+v", c)
	}
}

func TestDecodeRejects(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"empty", ``, "configuration must be a JSON object"},
		{"binary", "\x08\x81\xfc\x03", "configuration must be a JSON object"},
		{"array", `[{"schema_version":1}]`, "configuration must be a JSON object"},
		{"scalar", `1`, "configuration must be a JSON object"},
		{"top-level null", `null`, "configuration must be a JSON object"},
		{"missing version", `{"name":"a"}`, "schema_version is required"},
		{"wrong version", `{"schema_version":2}`, "schema_version must be 1 (got 2)"},
		{"string version", `{"schema_version":"1"}`, "schema_version"},
		{"unknown key", `{"schema_version":1,"nmae":"a"}`, `unknown key "nmae"`},
		{"null scalar", `{"schema_version":1,"slot":null}`, "null values are not supported"},
		{"null in array", `{"schema_version":1,"values":[null]}`, "null values are not supported"},
		{"null nested", `{"schema_version":1,"nested":{"on":null}}`, "null values are not supported"},
		{"two objects", `{"schema_version":1}{"schema_version":1}`, "expected one JSON object"},
		{"trailing data", `{"schema_version":1} x`, "expected one JSON object"},
		{"truncated", `{"schema_version":1`, "configuration:"},
		{"wrong type", `{"schema_version":1,"slot":"33"}`, "slot"},
		{"case-mismatched key", `{"schema_version":1,"Name":"a"}`, `unknown key "Name"`},
		{"case-mismatched version", `{"Schema_Version":1}`, `unknown key "Schema_Version"`},
		{"case-mismatched nested key", `{"schema_version":1,"nested":{"On":true}}`, `unknown key "nested.On"`},
		{"case-mismatched key in array", `{"schema_version":1,"items":[{"id":1},{"ID":2}]}`, `unknown key "items[].ID"`},
		{"unknown nested key", `{"schema_version":1,"nested":{"off":true}}`, `unknown key "nested.off"`},
		{"duplicate key", `{"schema_version":1,"name":"a","name":"b"}`, `duplicate key "name"`},
		{"duplicate version", `{"schema_version":1,"schema_version":1}`, `duplicate key "schema_version"`},
		{"duplicate nested object", `{"schema_version":1,"nested":{"on":true},"nested":{}}`, `duplicate key "nested"`},
		{"duplicate nested key", `{"schema_version":1,"nested":{"on":true,"on":false}}`, `duplicate key "nested.on"`},
		{"duplicate key in array", `{"schema_version":1,"items":[{"id":1,"id":2}]}`, `duplicate key "items[].id"`},
		{"duplicate key in map", `{"schema_version":1,"free":{"Any":1,"Any":2}}`, `duplicate key "free.Any"`},
		{"case-mismatched key in map value", `{"schema_version":1,"peers":{"a":{"Weight":9}}}`, `unknown key "peers.a.Weight"`},
		{"case variant after the key in map value", `{"schema_version":1,"peers":{"a":{"weight":5,"Weight":9}}}`, `unknown key "peers.a.Weight"`},
		{"unknown key in map value", `{"schema_version":1,"peers":{"a":{"wieght":5}}}`, `unknown key "peers.a.wieght"`},
		{"case-mismatched key in map value in array", `{"schema_version":1,"lists":[{"x":{"WEIGHT":1}}]}`, `unknown key "lists[].x.WEIGHT"`},
		{"null in map value", `{"schema_version":1,"peers":{"a":{"weight":null}}}`, "null values are not supported"},
		{"array longer than its Go length", `{"schema_version":1,"pair":[1,2,3]}`, `"pair" takes at most 2 elements`},
		{"array of objects longer than its Go length", `{"schema_version":1,"pair":[1,2,{}]}`, `"pair" takes at most 2 elements`},
		{"nested array longer than its Go length", `{"schema_version":1,"grid":[[1,2],[1,2,3]]}`, `"grid[]" takes at most 2 elements`},
		{"duplicate key in object in nested array", `{"schema_version":1,"free":[[{"k":1,"k":2}]]}`, `duplicate key "free[][].k"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c config
			err := jsonconfig.Decode([]byte(tc.input), 1, &c)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.HasPrefix(err.Error(), "configuration") {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
