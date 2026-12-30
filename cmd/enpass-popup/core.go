package main

import (
	"sort"
	"strings"
)

type EntryField struct {
	Label      string
	Value      string
	Monospaced bool
}

type Entry struct {
	UUID     string
	Title    string
	Username string
	Password string
	URL      string
	Note     string
	Category string
	Fields   []EntryField
}

func normalizeText(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

// filterEntries keeps every whitespace-separated token matched against the
// searchable fields (title, username, URL, category, notes). Password values
// are never searched. Prefix/title matches rank above substring matches.
func filterEntries(entries []Entry, query string) []Entry {
	tokens := strings.Fields(normalizeText(query))
	type scored struct {
		entry Entry
		score int
	}
	matches := make([]scored, 0, len(entries))
	for _, entry := range entries {
		title := normalizeText(entry.Title)
		username := normalizeText(entry.Username)
		url := normalizeText(entry.URL)
		category := normalizeText(entry.Category)
		note := normalizeText(entry.Note)
		haystack := strings.Join([]string{title, username, url, category, note}, "\n")

		matched := true
		for _, token := range tokens {
			if !strings.Contains(haystack, token) {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}

		score := 6
		if len(tokens) == 0 {
			score = 0
		} else {
			q := strings.Join(tokens, " ")
			switch {
			case title == q:
				score = 0
			case strings.HasPrefix(title, q):
				score = 1
			case strings.Contains(title, q):
				score = 2
			case strings.HasPrefix(username, q):
				score = 3
			case strings.Contains(username, q):
				score = 4
			}
		}
		matches = append(matches, scored{entry: entry, score: score})
	}

	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score < matches[j].score
		}
		return strings.ToLower(matches[i].entry.Title) < strings.ToLower(matches[j].entry.Title)
	})

	const maxResults = 80
	if len(matches) > maxResults {
		matches = matches[:maxResults]
	}
	result := make([]Entry, len(matches))
	for i, match := range matches {
		result[i] = match.entry
	}
	return result
}
