package config

import "testing"

func TestLoadLocalPrefixCapacity(t *testing.T) {
	for _, tc := range []struct {
		settings string
		want     int
	}{
		{"", 16384},
		{"settings:\n  entries:\n    local_prefix:\n      capacity: 20480\n", 20480},
	} {
		cfg, err := Load("internal:\n  devices: [eth0]\n" + tc.settings)
		if err != nil {
			t.Fatal(err)
		}
		e := cfg.Setting.Entries
		if e.LocalPrefix.Capacity != tc.want || e.Headendv4.Capacity != 1024 || e.Headendv6.Capacity != 1024 {
			t.Errorf("local prefix capacity should be %d independent of route capacities, got %+v", tc.want, e)
		}
	}
}
