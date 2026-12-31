package analysis

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/klaudtrace/klaudtrace/internal/correlation"
	"github.com/klaudtrace/klaudtrace/internal/model"
	"github.com/klaudtrace/klaudtrace/internal/timeline"
)

// EvaluateImpact generates concrete, evidence-backed findings from correlated sessions.
func EvaluateImpact(events []*model.NormalizedEvent, paths []model.ObservedPath, groups []*correlation.SessionGroup) []model.ImpactFinding {
	var findings []model.ImpactFinding
	findingIndex := 1

	// 1. Check for sensitive data reads (S3)
	var sensitiveReadEvents []*model.NormalizedEvent
	var sensitiveAssets []model.ResourceRef
	assetSeen := make(map[string]bool)

	for _, e := range events {
		if e.Action.Service == "s3" && e.Action.IsDataRead && !e.IsError() {
			for _, r := range e.Resources {
				if r.Classification != nil && (r.Classification.Sensitivity == model.SensitivityCritical || r.Classification.Sensitivity == model.SensitivityHigh) {
					sensitiveReadEvents = append(sensitiveReadEvents, e)
					if !assetSeen[r.Name] {
						assetSeen[r.Name] = true
						sensitiveAssets = append(sensitiveAssets, r)
					}
				}
			}
		}
	}

	if len(sensitiveReadEvents) > 0 {
		var evRefs []model.EvidenceRef
		var idRefs []model.IdentityRef
		idSeen := make(map[string]bool)

		for _, e := range sensitiveReadEvents {
			evRefs = append(evRefs, e.SourceRef)
			idName := e.Identity.Lineage()
			if !idSeen[idName] {
				idSeen[idName] = true
				idRefs = append(idRefs, e.Identity)
			}
		}

		assetNames := make([]string, 0, len(sensitiveAssets))
		for _, a := range sensitiveAssets {
			assetNames = append(assetNames, fmt.Sprintf("%s (%s / %s)", a.Name, a.Classification.AssetType, a.Classification.Sensitivity))
		}

		findings = append(findings, model.ImpactFinding{
			ID:          fmt.Sprintf("impact-%d", findingIndex),
			Title:       "Observed Access to Sensitive Fintech Data",
			Description: fmt.Sprintf("CloudTrail evidence confirms access to sensitive resources: %s.", strings.Join(assetNames, ", ")),
			Severity:    model.SensitivityCritical,
			Confidence:  model.ConfidenceObserved,
			AffectedResources: sensitiveAssets,
			Identities:        idRefs,
			Evidence:          evRefs,
			EvidenceBasis:     "Direct s3:GetObject API calls recorded with success response.",
			Limitations:       "The supplied CloudTrail evidence establishes resource access. It does not by itself establish data exfiltration beyond the AWS environment.",
		})
		findingIndex++
	}

	// 2. Check for KMS Decryption on payment/cryptographic keys
	var kmsEvents []*model.NormalizedEvent
	var kmsKeys []model.ResourceRef
	kmsSeen := make(map[string]bool)

	for _, e := range events {
		if e.Action.Normalized == "kms:Decrypt" && !e.IsError() {
			kmsEvents = append(kmsEvents, e)
			for _, r := range e.Resources {
				if !kmsSeen[r.Name] {
					kmsSeen[r.Name] = true
					kmsKeys = append(kmsKeys, r)
				}
			}
		}
	}

	if len(kmsEvents) > 0 {
		var evRefs []model.EvidenceRef
		var idRefs []model.IdentityRef
		idSeen := make(map[string]bool)

		for _, e := range kmsEvents {
			evRefs = append(evRefs, e.SourceRef)
			idName := e.Identity.Lineage()
			if !idSeen[idName] {
				idSeen[idName] = true
				idRefs = append(idRefs, e.Identity)
			}
		}

		findings = append(findings, model.ImpactFinding{
			ID:                fmt.Sprintf("impact-%d", findingIndex),
			Title:             "Observed Cryptographic Decryption of Sensitive Keys",
			Description:       fmt.Sprintf("CloudTrail evidence records %d kms:Decrypt operations involving cryptographic keys.", len(kmsEvents)),
			Severity:          model.SensitivityCritical,
			Confidence:        model.ConfidenceObserved,
			AffectedResources: kmsKeys,
			Identities:        idRefs,
			Evidence:          evRefs,
			EvidenceBasis:     "Direct kms:Decrypt API call successfully processed.",
			Limitations:       "Evidence confirms decryption was performed; decrypted plain-text content is not stored in CloudTrail logs.",
		})
		findingIndex++
	}

	// 3. Check for Administrative Privilege Escalation & Persistence
	var iamMutationEvents []*model.NormalizedEvent
	for _, e := range events {
		if (e.Action.Normalized == "iam:CreateRole" || e.Action.Normalized == "iam:PutRolePolicy" || e.Action.Normalized == "iam:AttachRolePolicy" || e.Action.Normalized == "iam:CreateUser" || e.Action.Normalized == "iam:CreateAccessKey" || e.Action.Normalized == "iam:UpdateAssumeRolePolicy") && !e.IsError() {
			iamMutationEvents = append(iamMutationEvents, e)
		}
	}

	if len(iamMutationEvents) > 0 {
		var evRefs []model.EvidenceRef
		var idRefs []model.IdentityRef
		var resList []model.ResourceRef
		idSeen := make(map[string]bool)

		for _, e := range iamMutationEvents {
			evRefs = append(evRefs, e.SourceRef)
			idName := e.Identity.Lineage()
			if !idSeen[idName] {
				idSeen[idName] = true
				idRefs = append(idRefs, e.Identity)
			}
			resList = append(resList, e.Resources...)
		}

		findings = append(findings, model.ImpactFinding{
			ID:                fmt.Sprintf("impact-%d", findingIndex),
			Title:             "Observed Administrative Role / Policy Creation",
			Description:       "IAM configuration changes creating or escalating roles and policies were observed in the event stream.",
			Severity:          model.SensitivityHigh,
			Confidence:        model.ConfidenceObserved,
			AffectedResources: resList,
			Identities:        idRefs,
			Evidence:          evRefs,
			EvidenceBasis:     "Direct IAM administrative API calls recorded with success.",
			Limitations:       "Activity is consistent with administrative configuration changes or persistence; compromise cannot be asserted without credential authorization context.",
		})
		findingIndex++
	}

	// 4. Check for Deletions (e.g. DeleteTrail)
	var destructiveEvents []*model.NormalizedEvent
	for _, e := range events {
		if e.Action.IsDestructive && strings.HasPrefix(e.Action.Verb, "Delete") && !e.IsError() {
			destructiveEvents = append(destructiveEvents, e)
		}
	}

	if len(destructiveEvents) > 0 {
		var evRefs []model.EvidenceRef
		var idRefs []model.IdentityRef
		var resList []model.ResourceRef
		idSeen := make(map[string]bool)

		for _, e := range destructiveEvents {
			evRefs = append(evRefs, e.SourceRef)
			idName := e.Identity.Lineage()
			if !idSeen[idName] {
				idSeen[idName] = true
				idRefs = append(idRefs, e.Identity)
			}
			resList = append(resList, e.Resources...)
		}

		findings = append(findings, model.ImpactFinding{
			ID:                fmt.Sprintf("impact-%d", findingIndex),
			Title:             "Observed Audit Trail / Resource Deletion",
			Description:       "Destructive operations impacting audit visibility or resources were observed.",
			Severity:          model.SensitivityCritical,
			Confidence:        model.ConfidenceObserved,
			AffectedResources: resList,
			Identities:        idRefs,
			Evidence:          evRefs,
			EvidenceBasis:     "Destructive API call recorded with success.",
			Limitations:       "Logs establish that trail/resource was deleted; subsequent unlogged activity may have occurred after logging ceased.",
		})
		findingIndex++
	}

	// 5. Check for Cross-Bucket Data Movement
	for _, group := range groups {
		var readBuckets []string
		var writeBuckets []string
		var movementEvidence []model.EvidenceRef

		for _, e := range group.Events {
			if e.IsError() {
				continue
			}
			switch e.Action.Normalized {
			case "s3:GetObject":
				for _, r := range e.Resources {
					bucket := extractBucketFromResource(r)
					if bucket != "" {
						readBuckets = append(readBuckets, bucket)
						movementEvidence = append(movementEvidence, e.SourceRef)
					}
				}
			case "s3:PutObject":
				for _, r := range e.Resources {
					bucket := extractBucketFromResource(r)
					if bucket != "" {
						writeBuckets = append(writeBuckets, bucket)
						movementEvidence = append(movementEvidence, e.SourceRef)
					}
				}
			}
		}

		// Detect distinct source and destination bucket in same session
		if len(readBuckets) > 0 && len(writeBuckets) > 0 {
			diffBucket := false
			for _, rb := range readBuckets {
				for _, wb := range writeBuckets {
					if rb != wb {
						diffBucket = true
						break
					}
				}
			}

			if diffBucket {
				findings = append(findings, model.ImpactFinding{
					ID:          fmt.Sprintf("impact-%d", findingIndex),
					Title:       "Observed Cross-Bucket Data Movement",
					Description: fmt.Sprintf("Identity %s performed s3:GetObject followed by s3:PutObject across distinct S3 buckets within the same session.", group.Identity.DisplayName()),
					Severity:    model.SensitivityHigh,
					Confidence:  model.ConfidenceCorrelated,
					Identities:  []model.IdentityRef{group.Identity},
					Evidence:    movementEvidence,
					EvidenceBasis: "Paired s3:GetObject and s3:PutObject API calls executed within the same session lineage.",
					Limitations:   "Cross-bucket data movement is evidenced. External network exfiltration is not established from CloudTrail alone.",
				})
				findingIndex++
			}
		}
	}

	// 6. Check for logging or keys being disabled without a deletion
	disrupted := timeline.Filter(events, func(e *model.NormalizedEvent) bool {
		return e.Action.IsDestructive && !strings.HasPrefix(e.Action.Verb, "Delete") && !e.IsError()
	})
	add := func(matched []*model.NormalizedEvent, f model.ImpactFinding) {
		if len(matched) == 0 {
			return
		}
		f.ID = fmt.Sprintf("impact-%d", findingIndex)
		findingIndex++
		f.Confidence = model.ConfidenceObserved
		seen := make(map[string]bool)
		for _, e := range matched {
			f.Evidence = append(f.Evidence, e.SourceRef)
			if key := e.Identity.Lineage(); !seen[key] {
				seen[key] = true
				f.Identities = append(f.Identities, e.Identity)
			}
			for _, r := range e.Resources {
				if key := "resource " + r.Name; !seen[key] {
					seen[key] = true
					f.AffectedResources = append(f.AffectedResources, r)
				}
			}
		}
		findings = append(findings, f)
	}
	add(disrupted, model.ImpactFinding{
		Title:         "Observed Logging or Key Disruption",
		Description:   fmt.Sprintf("Calls that change or stop audit logging, or disable or schedule deletion of keys, were observed: %s.", actionList(disrupted)),
		Severity:      model.SensitivityCritical,
		EvidenceBasis: "API calls recorded with success.",
		Limitations:   "Logs establish that the calls succeeded. If logging was reduced, later activity may be missing from this evidence.",
	})

	// 7. Check for secrets being read
	secretReads := timeline.Filter(events, func(e *model.NormalizedEvent) bool {
		return e.Action.Normalized == "secretsmanager:GetSecretValue" && !e.IsError()
	})
	add(secretReads, model.ImpactFinding{
		Title:         "Observed Secret Retrieval",
		Description:   fmt.Sprintf("Secrets were retrieved: %s.", resourceList(secretReads)),
		Severity:      model.SensitivityHigh,
		EvidenceBasis: "Direct secretsmanager:GetSecretValue API calls recorded with success.",
		Limitations:   "Applications read secrets routinely. The evidence does not show whether a secret was later used elsewhere.",
	})

	// 8. Check for resources opened to other accounts or the public
	var grantees []string
	shared := timeline.Filter(events, func(e *model.NormalizedEvent) bool {
		if e.IsError() || !changesAccess(e.Action.Normalized) {
			return false
		}
		outside := outsideGrantees(e)
		grantees = append(grantees, outside...)
		return len(outside) > 0
	})
	slices.Sort(grantees)
	add(shared, model.ImpactFinding{
		Title:         "Observed Resource Opened Beyond This Account",
		Description:   fmt.Sprintf("Policy or sharing changes on %s name: %s.", resourceList(shared), strings.Join(slices.Compact(grantees), ", ")),
		Severity:      model.SensitivityHigh,
		EvidenceBasis: "Accounts named in the recorded request parameters of successful API calls.",
		Limitations:   "Policy conditions are not evaluated, so effective access may be narrower. Use of the new access is not established.",
	})

	// 9. Check for denied attempts on sensitive assets
	denied := timeline.Filter(events, func(e *model.NormalizedEvent) bool {
		return isDenied(e) && slices.ContainsFunc(e.Resources, func(r model.ResourceRef) bool {
			return r.Classification != nil && (r.Classification.Sensitivity == model.SensitivityCritical || r.Classification.Sensitivity == model.SensitivityHigh)
		})
	})
	add(denied, model.ImpactFinding{
		Title:         "Denied Attempts on Sensitive Assets",
		Description:   fmt.Sprintf("%d call(s) were denied on: %s.", len(denied), resourceList(denied)),
		Severity:      model.SensitivityMedium,
		EvidenceBasis: "API calls recorded with an access denied error.",
		Limitations:   "These calls did not succeed. A denial can also come from a misconfigured workload; intent is not established.",
	})

	return findings
}

func isDenied(e *model.NormalizedEvent) bool {
	code := strings.ToLower(e.ErrorCode)
	return strings.Contains(code, "denied") || strings.Contains(code, "unauthorized")
}

// changesAccess reports whether a call can open a resource to other accounts.
func changesAccess(action string) bool {
	switch action {
	case "iam:CreateRole", "iam:UpdateAssumeRolePolicy", "s3:PutBucketPolicy", "kms:PutKeyPolicy", "secretsmanager:PutResourcePolicy",
		"ec2:ModifySnapshotAttribute", "ec2:ModifyImageAttribute",
		"rds:ModifyDBSnapshotAttribute", "rds:ModifyDBClusterSnapshotAttribute":
		return true
	}
	return false
}

func actionList(events []*model.NormalizedEvent) string {
	var names []string
	for _, e := range events {
		names = append(names, e.Action.Normalized)
	}
	return sortedList(names)
}

func resourceList(events []*model.NormalizedEvent) string {
	var names []string
	for _, e := range events {
		for _, r := range e.Resources {
			names = append(names, r.Name)
		}
	}
	return sortedList(names)
}

func sortedList(names []string) string {
	slices.Sort(names)
	return strings.Join(slices.Compact(names), ", ")
}

func extractBucketFromResource(r model.ResourceRef) string {
	if r.Type == model.ResourceTypeS3Bucket {
		return r.Name
	}
	if r.Details != nil && r.Details["bucket"] != "" {
		return r.Details["bucket"]
	}
	if strings.HasPrefix(r.Name, "arn:aws:s3:::") {
		trimmed := strings.TrimPrefix(r.Name, "arn:aws:s3:::")
		parts := strings.Split(trimmed, "/")
		return parts[0]
	}
	parts := strings.Split(r.Name, "/")
	if len(parts) > 0 {
		return parts[0]
	}
	return ""
}

// GenerateIncidentSummary builds the final deterministic incident summary.
func GenerateIncidentSummary(events []*model.NormalizedEvent, paths []model.ObservedPath, findings []model.ImpactFinding) *model.IncidentSummary {
	start, end := timeline.TimeWindow(events)

	// Collect unique identities deterministically
	identityMap := make(map[string]model.IdentityRef)
	for _, e := range events {
		for id := &e.Identity; id != nil; id = id.ParentIdentity {
			if _, exists := identityMap[id.Lineage()]; !exists {
				identityMap[id.Lineage()] = *id
			}
		}
	}

	var identities []model.IdentityRef
	for _, id := range identityMap {
		identities = append(identities, id)
	}
	slices.SortFunc(identities, func(a, b model.IdentityRef) int {
		return cmp.Or(cmp.Compare(a.DisplayName(), b.DisplayName()), cmp.Compare(a.Lineage(), b.Lineage()))
	})

	// Collect unique affected classified assets
	assetMap := make(map[string]model.ResourceRef)
	for _, e := range events {
		if e.IsError() {
			continue // a failed call did not affect the asset
		}
		for _, r := range e.Resources {
			if r.Classification != nil {
				key := r.Name
				if _, exists := assetMap[key]; !exists {
					assetMap[key] = r
				}
			}
		}
	}

	var affectedAssets []model.ResourceRef
	for _, a := range assetMap {
		affectedAssets = append(affectedAssets, a)
	}
	sort.Slice(affectedAssets, func(i, j int) bool {
		return affectedAssets[i].Name < affectedAssets[j].Name
	})

	errorCount := 0
	for _, e := range events {
		if e.IsError() {
			errorCount++
		}
	}

	// Generate conservative assessment statement
	statement := generateAssessmentStatement(identities, affectedAssets, findings)

	return &model.IncidentSummary{
		TimeWindowStart:     start,
		TimeWindowEnd:       end,
		TotalEvents:         len(events),
		ParsedEvents:        len(events),
		ErrorEvents:         errorCount,
		Identities:          identities,
		AffectedAssets:      affectedAssets,
		Paths:               paths,
		Findings:            findings,
		AssessmentStatement: statement,
	}
}

func generateAssessmentStatement(identities []model.IdentityRef, assets []model.ResourceRef, findings []model.ImpactFinding) string {
	if len(findings) == 0 {
		return "The supplied evidence triggered no findings. This does not establish that the activity was authorized or harmless: KlaudTrace checks a limited set of API calls, and activity that CloudTrail did not record cannot be ruled out."
	}

	var parts []string
	var idNames []string
	for _, id := range identities {
		idNames = append(idNames, id.DisplayName())
	}

	idNames = slices.Compact(idNames) // sorted, so same-named sessions are adjacent

	parts = append(parts, fmt.Sprintf("CloudTrail evidence establishes activity involving identities [%s].", strings.Join(idNames, ", ")))

	if len(assets) > 0 {
		var assetDetails []string
		for _, a := range assets {
			assetDetails = append(assetDetails, fmt.Sprintf("%s (%s / %s)", a.Name, a.Classification.AssetType, a.Classification.Sensitivity))
		}
		parts = append(parts, fmt.Sprintf("Access or modification to classified resources was observed: [%s].", strings.Join(assetDetails, ", ")))
	}

	parts = append(parts, "The supplied CloudTrail evidence by itself does not establish that data was exfiltrated beyond the AWS environment.")

	return strings.Join(parts, " ")
}
