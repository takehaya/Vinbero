package ownership_test

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/ownership"
)

func TestQuotaError(t *testing.T) {
	cases := []struct {
		name string
		err  *ownership.QuotaError
		want string
	}{
		{
			name: "one over quota",
			err:  &ownership.QuotaError{What: "local SIDs", Declared: 11, Quota: 10},
			want: "local SIDs: 11 declared, quota 10",
		},
		{
			name: "zero quota",
			err:  &ownership.QuotaError{What: "headend entries", Declared: 1, Quota: 0},
			want: "headend entries: 1 declared, quota 0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.want {
				t.Fatalf("Error() = %q, want %q", got, tc.want)
			}
			if !tc.err.Denied() {
				t.Fatal("Denied() = false, want true")
			}
		})
	}
}
