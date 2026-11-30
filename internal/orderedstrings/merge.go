// Package orderedstrings contains operations on ordered string sets.
package orderedstrings

// MergeNonEmpty keeps the first occurrence of each nonempty value in order.
// Whitespace is significant because callers use the original flag text.
func MergeNonEmpty(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, values := range [][]string{a, b} {
		for _, value := range values {
			if value == "" {
				continue
			}
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			out = append(out, value)
		}
	}
	return out
}
