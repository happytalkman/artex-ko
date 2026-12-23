package server

import (
	"testing"
	"time"
)

func TestParseCronRejectsBadExpressions(t *testing.T) {
	for _, expr := range []string{"", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "5-1 * * * *", "*/0 * * * *", "a * * * *", ", * * * *"} {
		if _, err := parseCron(expr); err == nil {
			t.Errorf("parseCron(%q) 는 실패해야 합니다", expr)
		}
	}
}

func TestCronNext(t *testing.T) {
	loc := time.UTC
	base := time.Date(2026, 12, 18, 10, 30, 15, 0, loc) // 금요일
	cases := []struct {
		expr string
		want time.Time
	}{
		{"* * * * *", time.Date(2026, 12, 18, 10, 31, 0, 0, loc)},
		{"*/15 * * * *", time.Date(2026, 12, 18, 10, 45, 0, 0, loc)},
		{"0 2 * * *", time.Date(2026, 12, 19, 2, 0, 0, 0, loc)},
		{"30 10 * * *", time.Date(2026, 12, 19, 10, 30, 0, 0, loc)}, // 같은 분은 '이후'가 아님
		{"0 9 * * 1", time.Date(2026, 12, 21, 9, 0, 0, 0, loc)},     // 다음 월요일
		{"0 9 * * 7", time.Date(2026, 12, 20, 9, 0, 0, 0, loc)},     // 7 = 일요일
		{"0 0 1 * *", time.Date(2027, 1, 1, 0, 0, 0, 0, loc)},
		{"0 0 29 2 *", time.Date(2028, 2, 29, 0, 0, 0, 0, loc)},
		{"0 8-10/2 * * *", time.Date(2026, 12, 19, 8, 0, 0, 0, loc)},
		{"0 0 25 * 1", time.Date(2026, 12, 21, 0, 0, 0, 0, loc)}, // 일·요일 둘 다 제한 → OR
		{"10/20 * * * *", time.Date(2026, 12, 18, 10, 50, 0, 0, loc)},
	}
	for _, c := range cases {
		spec, err := parseCron(c.expr)
		if err != nil {
			t.Fatalf("parseCron(%q): %v", c.expr, err)
		}
		if got := spec.Next(base); !got.Equal(c.want) {
			t.Errorf("Next(%q) = %v, want %v", c.expr, got, c.want)
		}
	}
	spec, _ := parseCron("0 0 31 2 *")
	if got := spec.Next(base); !got.IsZero() {
		t.Errorf("불가능한 식은 zero time 이어야 합니다: %v", got)
	}
}
