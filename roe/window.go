package roe

import (
	"errors"
	"fmt"
	"slices"
	"time"
	_ "time/tzdata" // zone names must resolve on hosts without a zone database (Windows)
)

// ErrWindow marks an authorization window that cannot be interpreted.
var ErrWindow = errors.New("invalid authorization window")

// Window is the time during which a task may reach its targets. Every part is
// optional and all parts that are set must hold; the zero Window is always open.
type Window struct {
	// From and Until bound the engagement as a whole; Until is exclusive.
	From  *time.Time `json:"from,omitempty"`
	Until *time.Time `json:"until,omitempty"`
	// Start and End ("15:04") bound each day in the zone TZ. An End at or
	// before Start runs past midnight and belongs to the day it started on.
	Start string `json:"start,omitempty"`
	End   string `json:"end,omitempty"`
	// Days limits the window to weekdays, 0 (Sunday) to 6. Empty means every day.
	Days []int `json:"days,omitempty"`
	// TZ is the IANA zone Start, End, and Days are read in. Empty means UTC.
	TZ string `json:"tz,omitempty"`
}

// IsZero reports whether the window restricts nothing.
func (w Window) IsZero() bool {
	return w.From == nil && w.Until == nil && w.Start == "" && w.End == "" && len(w.Days) == 0
}

// Normalize validates the window and returns its canonical form.
func (w Window) Normalize() (Window, error) {
	if w.IsZero() {
		return Window{}, nil
	}
	if w.From != nil && w.Until != nil && !w.From.Before(*w.Until) {
		return Window{}, fmt.Errorf("%w: until is not after from", ErrWindow)
	}
	if (w.Start == "") != (w.End == "") {
		return Window{}, fmt.Errorf("%w: start and end go together", ErrWindow)
	}
	if w.Start != "" {
		start, end, err := w.hours()
		if err != nil {
			return Window{}, err
		}
		if start == end {
			return Window{}, fmt.Errorf("%w: start equals end", ErrWindow)
		}
	}
	for _, d := range w.Days {
		if d < 0 || d > 6 {
			return Window{}, fmt.Errorf("%w: day %d", ErrWindow, d)
		}
	}
	if _, err := w.location(); err != nil {
		return Window{}, err
	}
	w.Days = slices.Compact(slices.Sorted(slices.Values(w.Days)))
	return w, nil
}

// Open reports whether now lies inside the window. A window that cannot be
// interpreted is closed.
func (w Window) Open(now time.Time) bool {
	if w.From != nil && now.Before(*w.From) || w.Until != nil && !now.Before(*w.Until) {
		return false
	}
	if w.Start == "" && w.End == "" && len(w.Days) == 0 {
		return true
	}
	loc, err := w.location()
	if err != nil {
		return false
	}
	local := now.In(loc)
	today := int(local.Weekday())
	if w.Start == "" && w.End == "" {
		return w.onDay(today)
	}
	start, end, err := w.hours()
	if err != nil {
		return false
	}
	minute := local.Hour()*60 + local.Minute()
	if start < end {
		return w.onDay(today) && minute >= start && minute < end
	}
	return w.onDay(today) && minute >= start || w.onDay((today+6)%7) && minute < end
}

func (w Window) onDay(day int) bool { return len(w.Days) == 0 || slices.Contains(w.Days, day) }

func (w Window) location() (*time.Location, error) {
	// "Local" would read the window in whatever zone the server happens to use.
	if w.TZ == "Local" {
		return nil, fmt.Errorf("%w: time zone %q", ErrWindow, w.TZ)
	}
	loc, err := time.LoadLocation(w.TZ)
	if err != nil {
		return nil, fmt.Errorf("%w: time zone %q", ErrWindow, w.TZ)
	}
	return loc, nil
}

// hours returns Start and End in minutes after midnight.
func (w Window) hours() (start, end int, err error) {
	for _, p := range []struct {
		raw string
		out *int
	}{{w.Start, &start}, {w.End, &end}} {
		t, err := time.Parse("15:04", p.raw)
		if err != nil {
			return 0, 0, fmt.Errorf("%w: time %q", ErrWindow, p.raw)
		}
		*p.out = t.Hour()*60 + t.Minute()
	}
	return start, end, nil
}
