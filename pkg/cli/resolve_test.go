package cli

import (
	"slices"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func TestResolveAction(t *testing.T) {
	tests := []struct {
		input    string
		expected v1.Srv6LocalAction
		wantErr  bool
	}{
		// Short name
		{"END", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, false},
		{"END_DT4", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, false},
		{"END_X", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X, false},
		{"END_T", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T, false},
		// Full name
		{"SRV6_LOCAL_ACTION_END_DT6", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6, false},
		// Dotted name
		{"End.DT4", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, false},
		{"End.X", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X, false},
		{"End.DX2", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2, false},
		// Case insensitive
		{"end_dt4", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, false},
		{"end.dt4", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, false},
		// Invalid
		{"INVALID", 0, true},
		{"", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := resolveAction(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("resolveAction(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
				return
			}
			if !tt.wantErr && got != tt.expected {
				t.Errorf("resolveAction(%q) = %v, want %v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestResolveMode(t *testing.T) {
	tests := []struct {
		input    string
		expected v1.Srv6HeadendBehavior
		wantErr  bool
	}{
		{"H_ENCAPS", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS, false},
		{"H.Encaps", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS, false},
		{"H_ENCAPS_L2", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2, false},
		{"H.Encaps.L2", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2, false},
		{"SRV6_HEADEND_BEHAVIOR_H_INSERT", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT, false},
		// Reduced SRH modes
		{"H_ENCAPS_RED", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED, false},
		{"H.Encaps.Red", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED, false},
		{"H_ENCAPS_L2_RED", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED, false},
		{"H.Encaps.L2.Red", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED, false},
		{"H_INSERT_RED", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED, false},
		{"H.Insert.Red", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED, false},
		{"INVALID", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := resolveMode(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("resolveMode(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
				return
			}
			if !tt.wantErr && got != tt.expected {
				t.Errorf("resolveMode(%q) = %v, want %v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestResolveFlavor(t *testing.T) {
	tests := []struct {
		input    string
		expected v1.Srv6LocalFlavor
		wantErr  bool
	}{
		{"PSP", v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_PSP, false},
		{"USP", v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_USP, false},
		{"USD", v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_USD, false},
		{"psp", v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_PSP, false},
		{"SRV6_LOCAL_FLAVOR_PSP", v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_PSP, false},
		{"INVALID", 0, true},
		{"", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := resolveFlavor(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("resolveFlavor(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
				return
			}
			if !tt.wantErr && got != tt.expected {
				t.Errorf("resolveFlavor(%q) = %v, want %v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestFormatAction(t *testing.T) {
	tests := []struct {
		input    v1.Srv6LocalAction
		expected string
	}{
		{v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, "END"},
		{v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X, "END_X"},
		{v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, "END_DT4"},
		{v1.Srv6LocalAction_SRV6_LOCAL_ACTION_UNSPECIFIED, ""},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			got := formatAction(tt.input)
			if got != tt.expected {
				t.Errorf("formatAction(%v) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestFormatFlavor(t *testing.T) {
	tests := []struct {
		input    v1.Srv6LocalFlavor
		expected string
	}{
		{v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_PSP, "PSP"},
		{v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_USP, "USP"},
		{v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_USD, "USD"},
		{v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_NONE, ""},
		{v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_UNSPECIFIED, ""},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			got := formatFlavor(tt.input)
			if got != tt.expected {
				t.Errorf("formatFlavor(%v) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestFormatMode(t *testing.T) {
	tests := []struct {
		input    v1.Srv6HeadendBehavior
		expected string
	}{
		{v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS, "H_ENCAPS"},
		{v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT, "H_INSERT"},
		{v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED, "H_ENCAPS_RED"},
		{v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED, "H_ENCAPS_L2_RED"},
		{v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED, "H_INSERT_RED"},
		{v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_UNSPECIFIED, ""},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			got := formatMode(tt.input)
			if got != tt.expected {
				t.Errorf("formatMode(%v) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestResolveProxyInnerType(t *testing.T) {
	cases := []struct {
		in      string
		want    v1.Srv6ProxyInnerType
		wantErr bool
	}{
		{"ipv4", v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4, false},
		{"IPV6", v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6, false},
		{"l2", v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET, false},
		{"ethernet", v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET, false},
		{" eth ", v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET, false},
		{"SRV6_PROXY_INNER_TYPE_IPV4", v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4, false},
		{"garbage", 0, true},
	}
	for _, tc := range cases {
		got, err := resolveProxyInnerType(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("resolveProxyInnerType(%q): expected error, got %v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("resolveProxyInnerType(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("resolveProxyInnerType(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestFormatProxyInnerType(t *testing.T) {
	cases := []struct {
		in   v1.Srv6ProxyInnerType
		want string
	}{
		{v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_UNSPECIFIED, ""},
		{v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4, "ipv4"},
		{v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6, "ipv6"},
		{v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET, "l2"},
	}
	for _, tc := range cases {
		if got := formatProxyInnerType(tc.in); got != tc.want {
			t.Errorf("formatProxyInnerType(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The unknown-value error is the only hint an operator gets at the accepted
// names, so it must list every enum name except UNSPECIFIED, and nothing else.
// The listed names are compared as a set: some are a prefix of others (H_ENCAPS,
// H_ENCAPS_L2), so a substring search would not notice a missing one. The
// names are collected by walking a map in an order that changes from call to
// call; the call is repeated so that stopping at the skipped element, instead
// of continuing past it, does not pass because that element came last.
func TestResolveProtoEnumErrorListsEveryValidName(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		values       map[string]int32
		resolve      func(string) error
	}{
		{"action", "SRV6_LOCAL_ACTION_", v1.Srv6LocalAction_value, func(s string) error { _, err := resolveAction(s); return err }},
		{"mode", "SRV6_HEADEND_BEHAVIOR_", v1.Srv6HeadendBehavior_value, func(s string) error { _, err := resolveMode(s); return err }},
		{"flavor", "SRV6_LOCAL_FLAVOR_", v1.Srv6LocalFlavor_value, func(s string) error { _, err := resolveFlavor(s); return err }},
		{"proxy inner type", "SRV6_PROXY_INNER_TYPE_", v1.Srv6ProxyInnerType_value, func(s string) error { _, err := resolveProxyInnerType(s); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want []string
			for name := range tc.values {
				if short := strings.TrimPrefix(name, tc.prefix); short != "UNSPECIFIED" {
					want = append(want, short)
				}
			}
			slices.Sort(want)
			for i := range 64 {
				err := tc.resolve("no-such-name")
				if err == nil {
					t.Fatal("an unknown name did not return an error")
				}
				list, ok := strings.CutPrefix(err.Error(), "unknown value: no-such-name (valid: ")
				list, closed := strings.CutSuffix(list, ")")
				if !ok || !closed {
					t.Fatalf("call %d: error %q does not name the input and the valid names", i, err)
				}
				got := strings.Split(list, ", ")
				slices.Sort(got)
				if !slices.Equal(got, want) {
					t.Fatalf("call %d: error lists\n %v\nwant\n %v", i, got, want)
				}
			}
		})
	}
}
