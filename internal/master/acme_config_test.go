package master

import "testing"

func TestNormalizeCAProviderSeparatesProviders(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "letsencrypt"},
		{"letsencrypt", "letsencrypt"},
		{"Let's Encrypt", "letsencrypt"},
		{"zerossl", "zerossl"},
		{" ZeroSSL ", "zerossl"},
		{"google", "google"},
		{"Google Trust Services", "letsencrypt"},
	}
	for _, tc := range cases {
		if got := NormalizeCAProvider(tc.in); got != tc.want {
			t.Errorf("NormalizeCAProvider(%q)=%q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRequestedDomainValuesMergesAndDeduplicates(t *testing.T) {
	got := requestedDomainValues([]string{" a.example.com ", "b.example.com", "a.example.com", ""}, "c.example.com")
	want := []string{"a.example.com", "b.example.com", "c.example.com"}
	if len(got) != len(want) {
		t.Fatalf("requestedDomainValues()=%v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("requestedDomainValues()=%v, want %v", got, want)
		}
	}
}
