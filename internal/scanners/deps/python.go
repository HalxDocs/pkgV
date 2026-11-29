package deps

import (
	"regexp"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

var pythonPopular = []string{
	"requests", "django", "flask", "numpy", "pandas", "pillow", "pytest", "boto3",
	"fastapi", "sqlalchemy", "pydantic", "celery", "redis", "gunicorn", "httpx",
	"aiohttp", "tornado", "scrapy", "invoke", "setuptools", "wheel", "pip",
	"jinja2", "werkzeug", "click", "rich", "tqdm", "packaging", "urllib3",
	"certifi", "charset-normalizer", "idna", "six", "python-dateutil", "pytz",
	"openai", "langchain", "transformers", "torch", "tensorflow", "scikit-learn",
	"matplotlib", "seaborn", "plotly", "streamlit", "gradio", "uvicorn", "starlette",
}

func pythonTyposquat(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "_", "-")
	for _, pop := range pythonPopular {
		pop = strings.TrimSpace(pop)
		if pop == name {
			return ""
		}
	}
	for _, pop := range pythonPopular {
		pop = strings.TrimSpace(pop)
		if len(pop) >= 5 && len(name) >= 5 && abs(len(pop)-len(name)) <= 1 {
			d := levenshtein(pop, name)
			if d == 1 || (d == 2 && len(pop) >= 7 && pop[0] == name[0]) {
				return pop
			}
		}
	}
	return ""
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

var (
	reReqName   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]*)`)
	reSetupExec = regexp.MustCompile(`\b(eval|exec)\s*\(|os\.system\s*\(|subprocess\.(call|Popen|run)\s*\(|urlopen\s*\(|urllib\.request\.urlopen`)
)

func analyzeRequirements(path string, data []byte) []model.Finding {
	var findings []model.Finding
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// strip inline comment
		if idx := strings.Index(line, " #"); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(line, "-e ") || strings.Contains(lower, "git+http") || strings.Contains(lower, "git+https"):
			sev := model.SeverityMedium
			if strings.Contains(lower, "git+http://") {
				sev = model.SeverityHigh
			}
			findings = append(findings, newFinding("deps/vcs-dependency", sev, path, i+1,
				"pip requirement is installed directly from version control: "+truncate(line, 140)))
			continue
		case strings.HasPrefix(line, "--index-url") && strings.Contains(lower, "http://"):
			findings = append(findings, newFinding("deps/insecure-index-url", model.SeverityHigh, path, i+1,
				"--index-url uses plaintext HTTP: "+truncate(line, 140)))
			continue
		case strings.HasPrefix(line, "-r ") || strings.HasPrefix(line, "--requirement"):
			continue
		case strings.HasPrefix(line, "-"):
			continue // other pip options
		}
		m := reReqName.FindString(line)
		if m == "" {
			continue
		}
		name := m
		// find version spec after optional extras
		spec := line[len(name):]
		if open := strings.Index(spec, "["); open >= 0 {
			if closeIdx := strings.Index(spec, "]"); closeIdx > open {
				spec = spec[closeIdx+1:]
			}
		}
		spec = strings.TrimSpace(spec)
		if strings.HasPrefix(spec, "@") {
			url := strings.TrimSpace(spec[1:])
			sev := model.SeverityMedium
			if strings.HasPrefix(strings.ToLower(url), "http://") {
				sev = model.SeverityHigh
			}
			findings = append(findings, newFinding("deps/direct-url-dependency", sev, path, i+1,
				"pip direct-reference (PEP 508 @ URL) bypasses the index: "+truncate(line, 140)))
		} else if spec == "" {
			findings = append(findings, newFinding("deps/unpinned-dependency", model.SeverityLow, path, i+1,
				"Python dependency has no version constraint and will float: "+truncate(line, 120)))
		}
		if pop := pythonTyposquat(name); pop != "" {
			findings = append(findings, newFinding("deps/typosquat-dependency", model.SeverityHigh, path, i+1,
				"Python dependency "+name+" is one edit from popular package "+pop+". Confirm it is intentional."))
		}
	}
	return findings
}

func analyzePythonMeta(path string, data []byte) []model.Finding {
	var findings []model.Finding
	inSetup := strings.HasSuffix(strings.ToLower(path), "setup.py")
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if name, ok := strings.CutPrefix(trimmed, "Name:"); ok {
			pkg := strings.TrimSpace(name)
			if pop := pythonTyposquat(pkg); pop != "" {
				findings = append(findings, newFinding("deps/typosquat-dependency", model.SeverityHigh, path, i+1,
					"Installed Python package "+pkg+" resembles popular package "+pop+"."))
			}
		}
		if inSetup && reSetupExec.MatchString(line) {
			findings = append(findings, newFinding("deps/setup-exec", model.SeverityHigh, path, i+1,
				"setup.py executes code at install time: "+truncate(trimmed, 140)))
		}
		if strings.Contains(trimmed, "install_requires") && strings.Contains(trimmed, "http") {
			findings = append(findings, newFinding("deps/remote-tarball", model.SeverityMedium, path, i+1,
				"setup.py declares a remote dependency URL."))
		}
	}
	return findings
}
