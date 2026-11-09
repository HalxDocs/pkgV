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
