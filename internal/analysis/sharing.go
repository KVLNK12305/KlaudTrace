package analysis

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/klaudtrace/klaudtrace/internal/model"
)

var accountPattern = regexp.MustCompile(`^(?:arn:aws[\w-]*:(?:iam|sts)::)?(\d{12})(?::.*)?$`)

// outsideGrantees lists the accounts other than the resource owner's, or "everyone",
// that a policy or sharing change names. It does not evaluate the policy.
func outsideGrantees(e *model.NormalizedEvent) []string {
	owner := e.SourceRef.FieldEvidence["recipientAccountId"]
	if owner == "" {
		owner = e.Identity.AccountID
	}
	if owner == "" {
		return nil // without knowing the owner, "outside" cannot be established
	}

	var found []string
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch v := v.(type) {
		case map[string]any:
			if effect, _ := v["Effect"].(string); effect == "Deny" {
				return
			}
			for k, child := range v {
				if k != "remove" && k != "valuesToRemove" && k != "Condition" {
					walk(k, child)
				}
			}
		case []any:
			for _, child := range v {
				walk(key, child)
			}
		case string:
			var doc map[string]any
			if strings.HasPrefix(strings.TrimSpace(v), "{") && json.Unmarshal([]byte(v), &doc) == nil {
				walk(key, doc) // IAM and KMS record the policy as a JSON string
				return
			}
			public := v == "*" && (key == "Principal" || key == "AWS") || v == "all" && (key == "group" || key == "valuesToAdd")
			if public {
				found = append(found, "everyone")
			} else if m := accountPattern.FindStringSubmatch(v); m != nil && m[1] != owner {
				found = append(found, m[1])
			}
		}
	}
	walk("", e.RequestParameters)

	slices.Sort(found)
	return slices.Compact(found)
}
