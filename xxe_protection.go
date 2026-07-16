package xmlsig

import (
	"regexp"
	"strings"
)

// entityPattern matches DOCTYPE declarations and ENTITY definitions in XML.
// This is intentionally conservative — it targets the most common XXE vectors.
var (
	doctypePattern = regexp.MustCompile(`(?si)<!\s*DOCTYPE[^>]*>`)
	entityPattern  = regexp.MustCompile(`(?si)<!\s*ENTITY\b[^>]*>`)
)

// SanitizeRawXML removes DOCTYPE declarations and ENTITY definitions from raw XML
// to mitigate XML External Entity (XXE) injection attacks before the document
// is parsed by etree. Call this on untrusted XML input before passing it to
// etree.NewDocument().ReadFromString().
//
// This is a defense-in-depth measure. etree does not natively disable entity
// resolution, so sanitizing at the string layer is the recommended approach.
//
// Warning: This function is not a silver bullet. It mitigates the most common
// XXE vectors but may not cover all edge cases (e.g., external subset DOCTYPE
// declarations split across lines). For maximum security, use a parser with
// built-in XXE protection such as expat or libxml2.
func SanitizeRawXML(input string) string {
	result := doctypePattern.ReplaceAllString(input, "")
	result = entityPattern.ReplaceAllString(result, "")
	return strings.TrimSpace(result)
}
