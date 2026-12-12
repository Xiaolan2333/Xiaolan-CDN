package master

import "testing"

func TestParseMoneyCents(t *testing.T) {
	valid := map[string]int64{
		"0":      0,
		"0.00":   0,
		"0.1":    10,
		"0.01":   1,
		".5":     50,
		"1":      100,
		"1.2":    120,
		"1.23":   123,
		"1.2300": 123,
		"12.34":  1234,
	}
	for raw, want := range valid {
		got, err := parseMoneyCents(raw)
		if err != nil || got != want {
			t.Errorf("parseMoneyCents(%q)=(%d,%v), want %d", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "-1", "1.234", "abc", "1e3", "1.2.3", "9223372036854775808"} {
		if _, err := parseMoneyCents(raw); err == nil {
			t.Errorf("parseMoneyCents(%q) should fail", raw)
		}
	}
}
