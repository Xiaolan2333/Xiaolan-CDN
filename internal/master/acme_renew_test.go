package master

import (
	"testing"
)

// TestNormalizeRenewDays 校验续签天数的归一化规则：默认 60、上限截断。
func TestNormalizeRenewDays(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{0, 60},
		{-5, 60},
		{1, 1},
		{30, 30},
		{60, 60},
		{90, 90},
		{365, 365},
		{366, 365},
		{10000, 365},
	}
	for _, c := range cases {
		if got := NormalizeRenewDays(c.in); got != c.want {
			t.Errorf("NormalizeRenewDays(%d)=%d, want %d", c.in, got, c.want)
		}
	}
}

// TestACMERenewDefaults 校验默认配置的续签阈值为 60 天。
func TestACMERenewDefaults(t *testing.T) {
	if defaultACMERenewDays != 60 {
		t.Fatalf("默认续签阈值应为 60，实际 %d", defaultACMERenewDays)
	}
	cfg := ACMEConfig{}
	if got := NormalizeRenewDays(cfg.RenewDays); got != 60 {
		t.Fatalf("未配置时应回落 60，实际 %d", got)
	}
}
