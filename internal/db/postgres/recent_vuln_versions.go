package postgres

import (
	"encoding/json"
	"fmt"
	"strings"
)

type recentRange struct {
	Type         string             `json:"type"`
	Events       []recentRangeEvent `json:"events"`
	Introduced   string             `json:"introduced"`
	Fixed        string             `json:"fixed"`
	LastAffected string             `json:"last_affected"`
}

type recentRangeEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

func summarizeAffectedVersions(versionRangesJSON, versionsJSON string) string {
	if summary := summarizeRangeClauses(versionRangesJSON); summary != "" {
		return summary
	}
	return summarizeExplicitVersions(versionsJSON)
}

func summarizeRangeClauses(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" || raw == "[]" {
		return ""
	}

	var ranges []recentRange
	if err := json.Unmarshal([]byte(raw), &ranges); err != nil {
		return ""
	}

	var clauses []string
	for _, r := range ranges {
		clauses = append(clauses, summarizeRecentRangeEvents(recentRangeEvents(r))...)
	}

	if len(clauses) == 0 {
		return ""
	}
	if len(clauses) == 1 {
		return clauses[0]
	}
	return strings.Join(clauses, " or ")
}

func recentRangeEvents(r recentRange) []recentRangeEvent {
	if len(r.Events) > 0 {
		return r.Events
	}
	if r.Introduced == "" && r.Fixed == "" && r.LastAffected == "" {
		return nil
	}

	events := make([]recentRangeEvent, 0, 3)
	if r.Introduced != "" {
		events = append(events, recentRangeEvent{Introduced: r.Introduced})
	}
	if r.Fixed != "" {
		events = append(events, recentRangeEvent{Fixed: r.Fixed})
	}
	if r.LastAffected != "" {
		events = append(events, recentRangeEvent{LastAffected: r.LastAffected})
	}
	return events
}

func summarizeRecentRangeEvents(events []recentRangeEvent) []string {
	summary := recentRangeSummary{clauses: make([]string, 0, len(events))}
	for _, event := range events {
		summary.addEvent(event)
	}
	if summary.hadIntroduced {
		summary.addClause("", "")
	}
	return summary.clauses
}

type recentRangeSummary struct {
	clauses       []string
	introduced    string
	hadIntroduced bool
}

func (s *recentRangeSummary) addEvent(event recentRangeEvent) {
	if event.Introduced != "" {
		s.introduced = normalizeIntroduced(event.Introduced)
		s.hadIntroduced = true
	}
	if event.Fixed != "" {
		s.addClause(event.Fixed, "")
		s.resetIntroduced()
	}
	if event.LastAffected != "" {
		s.addClause("", event.LastAffected)
		s.resetIntroduced()
	}
}

func (s *recentRangeSummary) addClause(fixed, lastAffected string) {
	if clause := formatAffectedClause(s.introduced, fixed, lastAffected, s.hadIntroduced); clause != "" {
		s.clauses = append(s.clauses, clause)
	}
}

func (s *recentRangeSummary) resetIntroduced() {
	s.introduced = ""
	s.hadIntroduced = false
}

func summarizeExplicitVersions(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" || raw == "[]" {
		return ""
	}

	var versions []string
	if err := json.Unmarshal([]byte(raw), &versions); err != nil {
		return ""
	}

	out := make([]string, 0, len(versions))
	for _, version := range versions {
		version = strings.TrimSpace(version)
		if version != "" {
			out = append(out, version)
		}
	}
	if len(out) == 0 {
		return ""
	}
	if len(out) <= 3 {
		return strings.Join(out, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(out[:3], ", "), len(out)-3)
}

func formatAffectedClause(introduced, fixed, lastAffected string, hadIntroduced bool) string {
	switch {
	case fixed != "":
		if introduced == "" {
			return "< " + fixed
		}
		return ">= " + introduced + ", < " + fixed
	case lastAffected != "":
		if introduced == "" {
			return "<= " + lastAffected
		}
		return ">= " + introduced + ", <= " + lastAffected
	case hadIntroduced && introduced != "":
		return ">= " + introduced
	default:
		return ""
	}
}
