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
