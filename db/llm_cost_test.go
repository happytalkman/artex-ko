package db

import (
	"math"
	"testing"
)

func TestModelPriceCost(t *testing.T) {
	read := 0.5
	u := ModelTokenStat{InputTokens: 1_000_000, OutputTokens: 100_000, CacheReadTokens: 600_000, CacheWriteTokens: 100_000}
	// 300k plain at 5, 600k cached at 0.5, 100k cache writes at the input price, 100k output at 25.
	if got := (ModelPrice{Input: 5, Output: 25, CacheRead: &read}).Cost(u); math.Abs(got-4.8) > 1e-9 {
		t.Errorf("cost = %v, want 4.8", got)
	}
	nan := math.NaN()
	for _, p := range []ModelPrice{{Input: -1}, {Output: MaxLLMPrice + 1}, {Input: nan}, {CacheRead: &nan}} {
		if p.valid() {
			t.Errorf("%+v accepted", p)
		}
	}
}

func TestSpendExceeds(t *testing.T) {
	s := Spend{Tokens: 100, CostUSD: 2}
	for b, want := range map[TaskBudget]bool{{}: false, {USD: 2}: true, {USD: 3}: false, {Tokens: 100}: true, {USD: 3, Tokens: 101}: false, {USD: 3, Tokens: 50}: true} {
		if got := s.Exceeds(b); got != want {
			t.Errorf("%+v = %v, want %v", b, got, want)
		}
	}
}
