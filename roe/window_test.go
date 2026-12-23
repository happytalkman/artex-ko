package roe

import (
	"errors"
	"testing"
	"time"
)

func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestWindowOpen(t *testing.T) {
	from, until := at(t, "2026-12-01T00:00:00Z"), at(t, "2026-12-31T00:00:00Z")
	office := Window{Start: "09:00", End: "18:00", Days: []int{1, 2, 3, 4, 5}, TZ: "Asia/Seoul"}
	night := Window{Start: "22:00", End: "06:00", Days: []int{5}, TZ: "Asia/Seoul"} // Friday night
	for _, c := range []struct {
		name string
		w    Window
		now  string
		want bool
	}{
		{"zero is always open", Window{}, "2026-12-24T00:00:00Z", true},
		{"inside the period", Window{From: &from, Until: &until}, "2026-12-24T00:00:00Z", true},
		{"before the period", Window{From: &from}, "2026-11-30T23:59:59Z", false},
		{"the end is exclusive", Window{Until: &until}, "2026-12-31T00:00:00Z", false},
		// 2026-12-24 is a Thursday; 00:00Z is 09:00 in Seoul.
		{"start is inclusive", office, "2026-12-24T00:00:00Z", true},
		{"a minute early", office, "2026-12-23T23:59:00Z", false},
		{"end is exclusive", office, "2026-12-24T09:00:00Z", false},
		{"saturday in Seoul, friday in UTC", office, "2026-12-25T23:30:00Z", false},
		{"friday night", night, "2026-12-25T14:00:00Z", true},
		{"after midnight still friday's window", night, "2026-12-25T20:00:00Z", true},
		{"friday before dawn is thursday's", night, "2026-12-24T20:00:00Z", false},
		{"days only", Window{Days: []int{4}, TZ: "UTC"}, "2026-12-24T23:59:00Z", true},
		{"unreadable zone is closed", Window{Days: []int{4}, TZ: "Mars/Base"}, "2026-12-24T12:00:00Z", false},
		{"unreadable time is closed", Window{Start: "9am", End: "18:00"}, "2026-12-24T12:00:00Z", false},
	} {
		if got := c.w.Open(at(t, c.now)); got != c.want {
			t.Errorf("%s: open = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestWindowNormalize(t *testing.T) {
	from, until := at(t, "2026-12-31T00:00:00Z"), at(t, "2026-12-01T00:00:00Z")
	for name, w := range map[string]Window{
		"reversed period": {From: &from, Until: &until},
		"start alone":     {Start: "09:00"},
		"equal hours":     {Start: "09:00", End: "09:00"},
		"bad hour":        {Start: "25:00", End: "09:00"},
		"bad day":         {Days: []int{7}},
		"bad zone":        {Days: []int{1}, TZ: "Mars/Base"},
		"server zone":     {Days: []int{1}, TZ: "Local"},
	} {
		if _, err := w.Normalize(); !errors.Is(err, ErrWindow) {
			t.Errorf("%s: err = %v, want ErrWindow", name, err)
		}
	}
	got, err := Window{Days: []int{5, 1, 5}, TZ: "Asia/Seoul"}.Normalize()
	if err != nil || len(got.Days) != 2 || got.Days[0] != 1 {
		t.Errorf("days = %v, %v", got.Days, err)
	}
	if got, err := (Window{TZ: "Asia/Seoul"}).Normalize(); err != nil || got.TZ != "" {
		t.Errorf("a window without limits should become zero: %+v, %v", got, err)
	}
}
