package rule

import (
	"fmt"
	"regexp"
)

// Compiled is a validated rule with its regular expressions ready to run.
type Compiled struct {
	Rule    *Rule
	Regexps []*regexp.Regexp
}

// Compile validates and compiles a rule.
func Compile(r *Rule) (*Compiled, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	compiled := &Compiled{Rule: r}
	if r.Type == TypeRegex || r.Type == TypeLiteral {
		regexps, err := r.CompilePatterns()
		if err != nil {
			return nil, err
		}
		compiled.Regexps = regexps
	}
	return compiled, nil
}

// String implements fmt.Stringer.
func (c *Compiled) String() string {
	if c == nil || c.Rule == nil {
		return "rule(<nil>)"
	}
	return fmt.Sprintf("%s (%s)", c.Rule.ID, c.Rule.Severity)
}
