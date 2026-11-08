package output

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/model"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription,omitempty"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

func writeSARIF(report *model.Report, opts Options) error {
	rules := make([]sarifRule, 0)
	ruleIndex := make(map[string]int)
	resources := make(map[string]model.Finding)
	for _, finding := range report.Findings {
		if _, ok := ruleIndex[finding.RuleID]; ok {
			continue
		}
		ruleIndex[finding.RuleID] = len(rules)
		resources[finding.RuleID] = finding
		rule := sarifRule{
			ID:                   finding.RuleID,
			Name:                 finding.RuleID,
			ShortDescription:     sarifText{Text: finding.Title},
			FullDescription:      sarifText{Text: finding.Title},
			DefaultConfiguration: sarifConfig{Level: sarifLevel(finding.Severity)},
			Properties: map[string]any{
				"tags":     finding.Tags,
				"category": finding.Category,
				"scanner":  finding.Scanner,
			},
		}
		if len(finding.References) > 0 && strings.HasPrefix(finding.References[0], "http") {
			rule.HelpURI = finding.References[0]
		}
		rules = append(rules, rule)
	}
	results := make([]sarifResult, 0, len(report.Findings))
	for _, finding := range report.Findings {
		location := sarifLocation{PhysicalLocation: sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: filepath.ToSlash(finding.File)},
		}}
		if finding.Line > 0 {
			location.PhysicalLocation.Region = &sarifRegion{
				StartLine:   finding.Line,
				StartColumn: finding.Column,
			}
		}
		result := sarifResult{
			RuleID:    finding.RuleID,
			RuleIndex: ruleIndex[finding.RuleID],
			Level:     sarifLevel(finding.Severity),
			Message:   sarifText{Text: finding.Message},
			Locations: []sarifLocation{location},
			PartialFingerprints: map[string]string{
				"pkgv/v1": finding.Fingerprint,
			},
			Properties: map[string]any{
				"scanner":    finding.Scanner,
				"confidence": finding.Confidence,
			},
		}
		results = append(results, result)
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "pkgV",
				Version:        report.Version,
				InformationURI: "https://github.com/HalxDocs/pkgV",
				Rules:          rules,
			}},
			Invocations: []sarifInvocation{{ExecutionSuccessful: true}},
			Results:     results,
		}},
	}
	encoder := json.NewEncoder(opts.Writer)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(log); err != nil {
		return fmt.Errorf("encode sarif: %w", err)
	}
	return nil
}

func sarifLevel(severity model.Severity) string {
	switch severity {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
