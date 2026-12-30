package main

import "testing"

func TestFilterEntries(t *testing.T) {
	entries := []Entry{
		{Title: "GitHub", Username: "rochak@example.com", URL: "https://github.com"},
		{Title: "Gmail", Username: "other@example.com", Note: "recovery codes"},
		{Title: "Bank statement", Username: "", Password: "secret-value"},
	}

	got := filterEntries(entries, "git")
	if len(got) != 1 || got[0].Title != "GitHub" {
		t.Fatalf("unexpected git matches: %#v", got)
	}

	got = filterEntries(entries, "example recovery")
	if len(got) != 1 || got[0].Title != "Gmail" {
		t.Fatalf("unexpected multi-token matches: %#v", got)
	}

	if got := filterEntries(entries, "secret"); len(got) != 0 {
		t.Fatalf("password values should not create matches: %#v", got)
	}
}
