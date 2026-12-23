package server

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// cronSpec is a parsed standard 5-field cron expression
// (minute hour day-of-month month day-of-week), evaluated in the server's local
// time zone. Supported syntax per field: "*", "N", "A-B", "A,B,...", and a "/S"
// step on "*" or a range. Day-of-week accepts 0-7 (0 and 7 are Sunday).
// Like Vixie cron, when BOTH day-of-month and day-of-week are restricted a day
// matches if EITHER matches.
type cronSpec struct {
	minute, hour, dom, month, dow uint64 // bit i set = value i allowed
	domStar, dowStar              bool
}

type cronField struct {
	name     string
	min, max int
}

var cronFields = [5]cronField{
	{"분", 0, 59},
	{"시", 0, 23},
	{"일", 1, 31},
	{"월", 1, 12},
	{"요일", 0, 7},
}

// parseCron parses a 5-field cron expression. Errors are Korean because they are
// surfaced verbatim to the API caller.
func parseCron(expr string) (*cronSpec, error) {
	parts := strings.Fields(expr)
	if len(parts) != 5 {
		return nil, fmt.Errorf("cron 식은 공백으로 구분된 5개 필드(분 시 일 월 요일)여야 합니다: %q", expr)
	}
	var bits [5]uint64
	for i, p := range parts {
		b, err := parseCronField(p, cronFields[i])
		if err != nil {
			return nil, err
		}
		bits[i] = b
	}
	// 요일 7 은 일요일(0)과 같다.
	if bits[4]&(1<<7) != 0 {
		bits[4] |= 1
		bits[4] &^= 1 << 7
	}
	return &cronSpec{
		minute: bits[0], hour: bits[1], dom: bits[2], month: bits[3], dow: bits[4],
		domStar: strings.HasPrefix(parts[2], "*"), dowStar: strings.HasPrefix(parts[4], "*"),
	}, nil
}

func parseCronField(s string, f cronField) (uint64, error) {
	var out uint64
	for _, item := range strings.Split(s, ",") {
		if item == "" {
			return 0, fmt.Errorf("cron %s 필드가 비어 있습니다", f.name)
		}
		rng, step := item, 1
		if i := strings.IndexByte(item, '/'); i >= 0 {
			rng = item[:i]
			n, err := strconv.Atoi(item[i+1:])
			if err != nil || n <= 0 {
				return 0, fmt.Errorf("cron %s 필드의 간격 %q 이(가) 올바르지 않습니다", f.name, item[i+1:])
			}
			step = n
		}
		lo, hi := f.min, f.max
		switch {
		case rng == "*":
		case strings.Contains(rng, "-"):
			a, b, _ := strings.Cut(rng, "-")
			var err1, err2 error
			lo, err1 = strconv.Atoi(a)
			hi, err2 = strconv.Atoi(b)
			if err1 != nil || err2 != nil || lo > hi {
				return 0, fmt.Errorf("cron %s 필드의 범위 %q 이(가) 올바르지 않습니다", f.name, rng)
			}
		default:
			n, err := strconv.Atoi(rng)
			if err != nil {
				return 0, fmt.Errorf("cron %s 필드의 값 %q 이(가) 올바르지 않습니다", f.name, rng)
			}
			lo = n
			if step > 1 { // "N/S" = N 부터 최댓값까지 S 간격
				hi = f.max
			} else {
				hi = n
			}
		}
		if lo < f.min || hi > f.max {
			return 0, fmt.Errorf("cron %s 필드 값은 %d~%d 범위여야 합니다: %q", f.name, f.min, f.max, item)
		}
		for v := lo; v <= hi; v += step {
			out |= 1 << uint(v)
		}
	}
	return out, nil
}

func (c *cronSpec) dayMatches(t time.Time) bool {
	domOK := c.dom&(1<<uint(t.Day())) != 0
	dowOK := c.dow&(1<<uint(t.Weekday())) != 0
	switch {
	case c.domStar && c.dowStar:
		return true
	case c.domStar:
		return dowOK
	case c.dowStar:
		return domOK
	default:
		return domOK || dowOK
	}
}

// Next returns the first matching minute strictly after `after`, or the zero
// time when nothing matches within ~5 years (e.g. "0 0 31 2 *").
func (c *cronSpec) Next(after time.Time) time.Time {
	t := time.Date(after.Year(), after.Month(), after.Day(), after.Hour(), after.Minute()+1, 0, 0, after.Location())
	limit := after.AddDate(5, 0, 0)
	for t.Before(limit) {
		if c.month&(1<<uint(t.Month())) == 0 {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !c.dayMatches(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
			continue
		}
		if c.hour&(1<<uint(t.Hour())) == 0 {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, t.Location())
			continue
		}
		if c.minute&(1<<uint(t.Minute())) == 0 {
			t = t.Add(time.Minute)
			continue
		}
		return t
	}
	return time.Time{}
}
