package binscan

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

// capabilitySet is a named group of API/string indicators; having several
// members of one capability set in a single binary is far stronger evidence
// than any single string.
type capabilitySet struct {
	Rule  string
	Title string
	Sev   model.Severity
	Need  int
	APIs  []string
}

var capabilitySets = []capabilitySet{
	{
		Rule: "binary/capability-process-injection", Title: "binary combines process-injection APIs", Sev: model.SeverityCritical, Need: 3,
		APIs: []string{"virtualalloc", "virtualprotect", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "queueuserapc", "setthreadcontext", "openprocess", "rtlcreateuserthread"},
	},
	{
		Rule: "binary/capability-network-exec", Title: "binary combines networking and execution (reverse-shell shape)", Sev: model.SeverityCritical, Need: 4,
		APIs: []string{"socket", "connect", "bind", "listen", "sendall", "wsastartup", "execve", "system", "popen", "shellexecute", "createprocess", "fork"},
	},
	{
		Rule: "binary/capability-credential-access", Title: "binary combines credential-access indicators", Sev: model.SeverityHigh, Need: 3,
		APIs: []string{"lsass", "sekurlsa", "mimikatz", "kerberos", "ticket", "/etc/shadow", "ntds.dit", "sam", "credman", "vaultcmd"},
	},
	{
		Rule: "binary/capability-persistence", Title: "binary combines persistence mechanisms", Sev: model.SeverityMedium, Need: 2,
		APIs: []string{"regsetvalue", "currentversion\\run", "schtasks", "createservice", "systemctl", "crontab", "launchd", "\\startup\\"},
	},
	{
		Rule: "binary/capability-anti-analysis", Title: "binary combines anti-analysis/evasion checks", Sev: model.SeverityMedium, Need: 2,
		APIs: []string{"isdebuggerpresent", "checkremotedebuggerpresent", "outputdebugstring", "vmtoolsd", "sandbox", "wireshark", "procmon", "x64dbg"},
	},
	{
		Rule: "binary/capability-keylogging", Title: "binary combines keylogging APIs", Sev: model.SeverityHigh, Need: 2,
		APIs: []string{"setwindowshookex", "getasynckeystate", "getkeystate", "wh_keyboard", "getforegroundwindow"},
	},
}

// CapabilityFindings evaluates capability sets against joined binary strings.
func CapabilityFindings(displayPath, joinedLower string) []model.Finding {
	var findings []model.Finding
	for _, set := range capabilitySets {
		var hits []string
		for _, api := range set.APIs {
			if strings.Contains(joinedLower, api) {
				hits = append(hits, api)
			}
		}
		// network+exec needs presence in both halves of its API list.
		ok := len(hits) >= set.Need
		if set.Rule == "binary/capability-network-exec" && ok {
			netHit, execHit := false, false
			for _, h := range hits {
				switch h {
				case "socket", "connect", "bind", "listen", "sendall", "wsastartup":
					netHit = true
				default:
					execHit = true
				}
			}
			ok = netHit && execHit
		}
		if !ok {
			continue
		}
		findings = append(findings, model.Finding{
			RuleID: set.Rule, Title: set.Title, Severity: set.Sev, Category: "binary",
			Confidence: "high", Scanner: "repo", File: displayPath,
			Message: fmt.Sprintf("Binary strings contain %d indicators of one capability: %s.", len(hits), strings.Join(hits, ", ")),
		})
	}
	return findings
}

// --- PE section analysis ---------------------------------------------------

type peSection struct {
	Name            string
	Entropy         float64
	RawSize         uint32
	Characteristics uint32
}

// peSections parses PE section headers with strict bounds checking.
// Returns nil for non-PE or malformed input.
func peSections(data []byte) []peSection {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil
	}
	lfanew := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if lfanew < 0 || lfanew+24 > len(data) {
		return nil
	}
	if string(data[lfanew:lfanew+4]) != "PE\x00\x00" {
		return nil
	}
	coff := lfanew + 4
	numSections := int(binary.LittleEndian.Uint16(data[coff+2 : coff+4]))
	optSize := int(binary.LittleEndian.Uint16(data[coff+16 : coff+18]))
	secOff := coff + 20 + optSize
	var out []peSection
	for i := 0; i < numSections; i++ {
		off := secOff + i*40
		if off+40 > len(data) {
			break
		}
		nameBytes := data[off : off+8]
		name := string(bytesTrimZero(nameBytes))
		rawSize := binary.LittleEndian.Uint32(data[off+16 : off+20])
		rawPtr := binary.LittleEndian.Uint32(data[off+20 : off+24])
		chars := binary.LittleEndian.Uint32(data[off+36 : off+40])
		sec := peSection{Name: name, RawSize: rawSize, Characteristics: chars}
		if rawPtr > 0 && rawSize > 0 && int(rawPtr) < len(data) {
			end := int(rawPtr) + int(rawSize)
			if end > len(data) {
				end = len(data)
			}
			sec.Entropy = Entropy(data[rawPtr:end])
		}
		out = append(out, sec)
	}
	return out
}

func bytesTrimZero(b []byte) []byte {
	for i, v := range b {
		if v == 0 {
			return b[:i]
		}
	}
	return b
}

const charExecWrite = 0xC0000000 // MEM_EXECUTE | MEM_WRITE in section characteristics

// PESectionFindings flags packed-looking and writable+executable PE sections.
func PESectionFindings(displayPath string, data []byte) []model.Finding {
	var findings []model.Finding
	for _, sec := range peSections(data) {
		if sec.RawSize >= 4096 && sec.Entropy >= 7.3 {
			findings = append(findings, model.Finding{
				RuleID: "binary/packed-section", Title: "PE section looks packed/encrypted", Severity: model.SeverityMedium,
				Category: "binary", Confidence: "medium", Scanner: "repo", File: displayPath,
				Message: fmt.Sprintf("PE section %q has entropy %.1f bits/byte over %d bytes (packed or encrypted payload).", sec.Name, sec.Entropy, sec.RawSize),
			})
		}
		if sec.Characteristics&charExecWrite == charExecWrite {
			findings = append(findings, model.Finding{
				RuleID: "binary/writable-executable-section", Title: "PE section is both writable and executable", Severity: model.SeverityMedium,
				Category: "binary", Confidence: "high", Scanner: "repo", File: displayPath,
				Message: fmt.Sprintf("PE section %q is MEM_EXECUTE|MEM_WRITE, used by self-modifying/injector code.", sec.Name),
			})
		}
	}
	return findings
}
