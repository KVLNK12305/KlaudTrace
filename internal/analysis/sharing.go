package analysis

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/klaudtrace/klaudtrace/internal/model"
)

var accountPattern = regexp.MustCompile(`^(?:arn:aws[\w-]*:(?:iam|sts)::)?(\d{12})(?::.*)?$`)

// outsideGrantees lists who a policy or sharing change names beyond the resource owner's
// account. It does not evaluate the policy. Principals it cannot place are listed as
// unrecognised rather than dropped.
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
			for k, child := range v {
				if effect, _ := child.(string); strings.EqualFold(k, "Effect") && effect == "Deny" {
					return
				}
			}
			for k, child := range v {
				switch k = strings.ToLower(k); k {
				case "remove", "valuestoremove", "condition":
				case "notprincipal":
					found = append(found, "everyone except listed principals")
				default:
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
			switch key {
			case "principal", "aws", "userid", "group", "valuestoadd":
				if v == "*" || v == "all" {
					found = append(found, "everyone")
				} else if m := accountPattern.FindStringSubmatch(v); m == nil {
					found = append(found, "unrecognised principal "+v)
				} else if m[1] != owner {
					found = append(found, m[1])
				}
			case "federated":
				found = append(found, "identity provider "+v)
			case "canonicaluser":
				found = append(found, "canonical user "+v)
			case "organizationarn", "organizationalunitarn":
				found = append(found, v)
			}
		}
	}
	walk("", e.RequestParameters)

	slices.Sort(found)
	return slices.Compact(found)
}
