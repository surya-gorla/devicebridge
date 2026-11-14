package main

import "testing"

func TestLoopbackListenAddress(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"localhost", true},
		{"0.0.0.0", false},
		{"::", false},
		{"8.8.8.8", false},
		{"example.com", false},
	}
	for _, tc := range cases {
		if got := isLoopback(tc.host); got != tc.want {
			t.Errorf("%q: got %t, want %t", tc.host, got, tc.want)
		}
	}
}
