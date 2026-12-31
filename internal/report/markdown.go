package report

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/klaudtrace/klaudtrace/internal/model"
)

// RenderMarkdown formats the incident summary into an executive-ready GitHub-flavored Markdown report.
func RenderMarkdown(summary *model.IncidentSummary) string {
	var b strings.Builder

	b.WriteString("# KlaudTrace Incident Reconstruction Report\n\n")

	// Overview
	b.WriteString("## Executive Summary\n\n")
	b.WriteString(mdf("> **Assessment:** %s\n\n", summary.AssessmentStatement))

	b.WriteString("| Metric | Value |\n")
	b.WriteString("| :--- | :--- |\n")
	if !summary.TimeWindowStart.IsZero() {
		dur := summary.TimeWindowEnd.Sub(summary.TimeWindowStart).Round(time.Second)
		b.WriteString(mdf("| **Time Window** | `%s` to `%s` (%s) |\n",
			summary.TimeWindowStart.UTC().Format(time.RFC3339),
			summary.TimeWindowEnd.UTC().Format(time.RFC3339),
			dur))
	}
	b.WriteString(mdf("| **Total Log Records** | `%d` |\n", summary.TotalEvents))
	b.WriteString(mdf("| **Error / Denied Events** | `%d` |\n", summary.ErrorEvents))
	b.WriteString(mdf("| **Identities Tracked** | `%d` |\n", len(summary.Identities)))
	b.WriteString(mdf("| **Classified Assets Affected** | `%d` |\n\n", len(summary.AffectedAssets)))

	// Identities Table
	b.WriteString("## Identified Principals & Sessions\n\n")
	if len(summary.Identities) == 0 {
		b.WriteString("_No identities identified in evidence._\n\n")
	} else {
		b.WriteString("| Principal / Session | Type | Account ID | Session Issuer | Lineage Confidence |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
		for _, id := range summary.Identities {
			issuer := "-"
			if id.SessionIssuerName != "" {
				issuer = id.SessionIssuerName
			}
			conf := id.CorrelationConfidence
			if conf == "" {
				conf = model.ConfidenceObserved
			}
			b.WriteString(mdf("| `%s` | %s | `%s` | `%s` | **%s** |\n",
				id.DisplayName(), id.Type, id.AccountID, issuer, conf))
		}
		b.WriteString("\n")
	}

	// Affected Assets
	b.WriteString("## Affected Classified Assets\n\n")
	if len(summary.AffectedAssets) == 0 {
		b.WriteString("_No classified sensitive assets identified._\n\n")
	} else {
		b.WriteString("| Resource | Type | Domain | Asset Type | Sensitivity |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
		for _, a := range summary.AffectedAssets {
			domain := "-"
			assetType := "-"
			sens := "-"
			if a.Classification != nil {
				domain = a.Classification.Domain
				assetType = a.Classification.AssetType
				sens = string(a.Classification.Sensitivity)
			}
			b.WriteString(mdf("| `%s` | `%s` | %s | `%s` | **%s** |\n",
				a.Name, a.Type, domain, assetType, sens))
		}
		b.WriteString("\n")
	}

	// Observed Attack Paths with Mermaid Flowchart
	b.WriteString("## Observed Activity & Attack Paths\n\n")
	if len(summary.Paths) == 0 {
		b.WriteString("_No multi-step activity paths established._\n\n")
	} else {
		for _, p := range summary.Paths {
			b.WriteString(mdf("### %s\n\n", p.Title))
			b.WriteString(mdf("**Confidence Level:** `%s`  \n", p.Confidence))
			b.WriteString(mdf("**Summary:** %s\n\n", p.Summary))

			// Mermaid diagram
			b.WriteString("```mermaid\nflowchart TD\n")
			for i, node := range p.Nodes {
				nodeID := fmt.Sprintf("N%d_%s", i, sanitizeForMermaid(node.Label))
				cleanLabel := strings.ReplaceAll(node.Label, `"`, `'`)
				if node.Detail != "" {
					cleanDetail := strings.ReplaceAll(node.Detail, `"`, `'`)
					b.WriteString(mdf("    %s[\"%s<br/><small>%s</small>\"]\n", nodeID, cleanLabel, cleanDetail))
				} else {
					b.WriteString(mdf("    %s[\"%s\"]\n", nodeID, cleanLabel))
				}
				if i > 0 {
					prevID := fmt.Sprintf("N%d_%s", i-1, sanitizeForMermaid(p.Nodes[i-1].Label))
					b.WriteString(mdf("    %s --> %s\n", prevID, nodeID))
				}
			}
			b.WriteString("```\n\n")
		}
	}

	// Findings
	b.WriteString("## Impact Findings\n\n")
	if len(summary.Findings) == 0 {
		b.WriteString("_No high-severity impact findings triggered._\n\n")
	} else {
		for _, f := range summary.Findings {
			b.WriteString(mdf("### [%s] %s\n\n", f.Severity, f.Title))
			b.WriteString(mdf("- **Description:** %s\n", f.Description))
			b.WriteString(mdf("- **Evidence Basis:** %s\n", f.EvidenceBasis))
			b.WriteString(mdf("- **Confidence:** `%s`\n", f.Confidence))
			b.WriteString(mdf("- **Limitations:** %s\n\n", f.Limitations))
		}
	}

	return b.String()
}

var nonWord = regexp.MustCompile(`[^A-Za-z0-9_]`)

func sanitizeForMermaid(s string) string {
	s = nonWord.ReplaceAllString(s, "_") // e.g. "@" in a login name breaks the diagram
	if len(s) > 20 {
		s = s[:20]
	}
	return s
}
