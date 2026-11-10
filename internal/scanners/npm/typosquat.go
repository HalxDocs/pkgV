package npm

import (
	"sort"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
	"github.com/HalxDocs/pkgV/internal/scanner"
)

// popularPackages is intentionally small: it catches cheap lookalikes without
// pretending to be a complete registry popularity database.
var popularPackages = []string{
	"@angular/core", "@babel/core", "@eslint/js", "@types/node", "@types/react",
	"ajv", "axios", "babel", "body-parser", "chalk", "chokidar", "commander",
	"compression", "cookie-parser", "cors", "cross-env", "crypto-js", "csv-parse",
	"debug", "dotenv", "electron", "esbuild", "eslint", "event-stream", "express",
	"fastify", "glob", "helmet", "jest", "jose", "jquery", "jsonwebtoken", "lodash",
	"minimist", "mkdirp", "moment", "mongoose", "nanoid", "next", "node-fetch",
	"nodemon", "npm", "nuxt", "passport", "playwright", "prettier", "prisma",
	"puppeteer", "react", "react-dom", "redis", "rimraf", "rxjs", "semver",
	"sharp", "socket.io", "tailwindcss", "ts-node", "typescript", "uuid", "vite",
	"vitest", "vue", "webpack", "yaml", "yargs", "zod", "zustand",
	"@solana/web3.js", "@supabase/supabase-js", "ethers", "web3", "wagmi", "viem",
	"hardhat", "truffle", "ganache", "openai", "langchain", "ai",
}

var popularSet = func() map[string]struct{} {
	out := make(map[string]struct{}, len(popularPackages))
	for _, name := range popularPackages {
		out[name] = struct{}{}
	}
	return out
}()

func analyzeTyposquatting(pkg *manifest, data []byte, result *scanner.Result) {
	for name := range pkg.allDependencies() {
		match, distance := closestPopular(name)
		if match == "" {
			continue
		}
		line := lineOfKey(data, name)
		confidence := "medium"
		if distance > 1 {
			confidence = "low"
		}
		finding := newFinding(
			"npm/typosquat-dependency",
			"dependency resembles a popular package",
			model.SeverityHigh,
			pkg.Path,
			line,
			"Dependency "+name+" is one edit away from the popular package "+match+". Confirm this is intentional and not a typosquat.",
		)
		finding.Confidence = confidence
		result.Findings = append(result.Findings, finding)
	}
}

func closestPopular(name string) (string, int) {
	unscoped := name
	if i := strings.LastIndex(name, "/"); i >= 0 && strings.HasPrefix(name, "@") {
		unscoped = name[i+1:]
	}
	if _, ok := popularSet[name]; ok {
		return "", 0
	}
	if _, ok := popularSet[unscoped]; ok {
		return "", 0
	}
	normalized := normalizeLookalike(unscoped)
	candidates := make([]string, 0, len(popularPackages))
	for _, popular := range popularPackages {
		popularBase := popular
		if i := strings.LastIndex(popular, "/"); i >= 0 && strings.HasPrefix(popular, "@") {
			popularBase = popular[i+1:]
		}
		candidates = append(candidates, popularBase)
	}
	sort.Strings(candidates)
	for _, candidate := range candidates {
		if candidate == unscoped || len(candidate) < 4 || len(unscoped) < 4 {
			continue
		}
		if normalizeLookalike(candidate) == normalized && candidate != unscoped {
			return candidate, 1
		}
		if abs(len(candidate)-len(unscoped)) <= 1 {
			if distance := levenshtein(candidate, unscoped); distance == 1 {
				return candidate, 1
			} else if distance == 2 && len(candidate) >= 8 {
				return candidate, 2
			}
		}
	}
	return "", 0
}

func normalizeLookalike(value string) string {
	replacer := strings.NewReplacer(
		"0", "o", "1", "l", "3", "e", "5", "s", "7", "t", "@", "a",
		"rn", "m", "vv", "w", "cl", "d",
	)
	return replacer.Replace(strings.ToLower(value))
}

func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	previous := make([]int, len(b)+1)
	current := make([]int, len(b)+1)
	for j := 0; j <= len(b); j++ {
		previous[j] = j
	}
	for i := 1; i <= len(a); i++ {
		current[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			current[j] = min(current[j-1]+1, previous[j]+1, previous[j-1]+cost)
		}
		previous, current = current, previous
	}
	return previous[len(b)]
}

func abs(value int) int {
	if value < 0 {
		return -value
	}
	return value
}
