package tests

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klaudtrace/klaudtrace/internal/correlation"
	"github.com/klaudtrace/klaudtrace/internal/ingest"
	"github.com/klaudtrace/klaudtrace/internal/model"
	"github.com/klaudtrace/klaudtrace/internal/report"
)

// These tests hold KlaudTrace to its own rule: never claim more than the evidence shows.

const account = "123456789012"

type obj = map[string]any

func iamUser(name string) obj {
	return obj{"type": "IAMUser", "userName": name, "accountId": account, "accessKeyId": "AKIA" + name,
		"arn": "arn:aws:iam::" + account + ":user/" + name}
}

func roleSession(role, session, key string) obj {
	id := obj{"type": "AssumedRole", "accountId": account, "principalId": "AROA" + role + ":" + session,
		"arn": "arn:aws:sts::" + account + ":assumed-role/" + role + "/" + session,
		"sessionContext": obj{"sessionIssuer": obj{"type": "Role", "userName": role, "accountId": account,
			"arn": "arn:aws:iam::" + account + ":role/" + role}}}
	if key != "" {
		id["accessKeyId"] = key
	}
	return id
}

func event(id, clock string, who obj, service, name string, params obj) obj {
	return obj{"eventID": id, "eventTime": "2026-09-15T" + clock + "Z", "userIdentity": who,
		"eventSource": service + ".amazonaws.com", "eventName": name, "requestParameters": params,
		"recipientAccountId": account}
}

func assume(id, clock string, who obj, api, role, session, key string) obj {
	e := event(id, clock, who, "sts", api, obj{"roleArn": "arn:aws:iam::" + account + ":role/" + role, "roleSessionName": session})
	e["responseElements"] = obj{"credentials": obj{"accessKeyId": key}}
	return e
}

func readData(id, clock string, who obj) obj {
	return event(id, clock, who, "s3", "GetObject", obj{"bucketName": "payflow-transaction-data", "key": "batch.csv"})
}

func records(t *testing.T, events ...obj) []byte {
	t.Helper()
	data, err := json.Marshal(obj{"Records": events})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func analyze(t *testing.T, events ...obj) *model.IncidentSummary {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.json")
	write(t, path, records(t, events...))
	return runPipeline(t, path)
}

// pathWith returns the labels and confidence of the only path containing the given action.
func pathWith(t *testing.T, s *model.IncidentSummary, action string) (string, model.ConfidenceLevel) {
	t.Helper()
	var labels string
	var confidence model.ConfidenceLevel
	for _, p := range s.Paths {
		var l []string
		for _, n := range p.Nodes {
			l = append(l, n.Label)
		}
		if joined := strings.Join(l, " > "); strings.Contains(joined, action) {
			if labels != "" {
				t.Fatalf("more than one path contains %s", action)
			}
			labels, confidence = joined, p.Confidence
		}
	}
	if labels == "" {
		t.Fatalf("no path contains %s", action)
	}
	return labels, confidence
}

func finding(s *model.IncidentSummary, title string) *model.ImpactFinding {
	for i := range s.Findings {
		if s.Findings[i].Title == title {
			return &s.Findings[i]
		}
	}
	return nil
}

func TestAttribution_DifferentAccessKeyIsNotTheSamePerson(t *testing.T) {
	s := analyze(t,
		assume("1", "10:00:00", iamUser("InnocentJoe"), "AssumeRole", "PaymentServiceRole", "app", "ASIAJOE"),
		event("2", "10:01:00", roleSession("PaymentServiceRole", "app", "ASIAJOE"), "kms", "Decrypt", obj{"keyId": "k"}),
		readData("3", "10:30:00", roleSession("PaymentServiceRole", "app", "ASIAATTACKER")),
	)
	path, confidence := pathWith(t, s, "s3:GetObject")
	if strings.Contains(path, "InnocentJoe") || confidence != model.ConfidenceUndetermined {
		t.Errorf("read blamed on the wrong person: %s [%s]", path, confidence)
	}
	if path, confidence = pathWith(t, s, "kms:Decrypt"); !strings.HasPrefix(path, "InnocentJoe") || confidence != model.ConfidenceCorrelated {
		t.Errorf("Joe's own session lost its origin: %s [%s]", path, confidence)
	}

	// Both sessions share a display name. Neither may hide the other in the report.
	var seen []model.ConfidenceLevel
	for _, id := range s.Identities {
		if id.DisplayName() == "PaymentServiceRole/app" {
			seen = append(seen, id.CorrelationConfidence)
		}
	}
	if len(seen) != 2 {
		t.Errorf("expected both sessions listed, got %v", seen)
	}
	if text := report.RenderText(s); !strings.Contains(text, "origin undetermined") {
		t.Error("text report does not mark the unexplained session")
	}
}

func TestAttribution_NameOnlyMatchIsNeverProof(t *testing.T) {
	noKey := roleSession("PaymentServiceRole", "app", "")
	joe := assume("1", "10:00:00", iamUser("Joe"), "AssumeRole", "PaymentServiceRole", "app", "ASIAJOE")
	sam := assume("2", "10:10:00", iamUser("Sam"), "AssumeRole", "PaymentServiceRole", "app", "ASIASAM")

	path, confidence := pathWith(t, analyze(t, joe, readData("3", "10:30:00", noKey)), "s3:GetObject")
	if !strings.HasPrefix(path, "Joe") || confidence != model.ConfidenceInferred {
		t.Errorf("one candidate should be INFERRED: %s [%s]", path, confidence)
	}

	path, confidence = pathWith(t, analyze(t, joe, sam, readData("3", "10:30:00", noKey)), "s3:GetObject")
	if strings.Contains(path, "Joe") || strings.Contains(path, "Sam") || confidence != model.ConfidenceUndetermined {
		t.Errorf("two candidates must not be guessed between: %s [%s]", path, confidence)
	}

	// The first event has one candidate, the second has two. They must not share a path.
	s := analyze(t, joe, event("4", "10:05:00", noKey, "kms", "Decrypt", obj{"keyId": "k"}), sam, readData("3", "10:30:00", noKey))
	if path, _ = pathWith(t, s, "s3:GetObject"); strings.Contains(path, "Joe") {
		t.Errorf("ambiguous read merged into Joe's path: %s", path)
	}
}

func TestAttribution_FullRoleChain(t *testing.T) {
	s := analyze(t,
		assume("1", "10:00:00", iamUser("Mallory"), "AssumeRole", "RoleA", "a", "ASIAA"),
		assume("2", "10:01:00", roleSession("RoleA", "a", "ASIAA"), "AssumeRole", "RoleB", "b", "ASIAB"),
		assume("3", "10:02:00", roleSession("RoleB", "b", "ASIAB"), "AssumeRole", "PaymentServiceRole", "c", "ASIAC"),
		readData("4", "10:03:00", roleSession("PaymentServiceRole", "c", "ASIAC")),
	)
	path, confidence := pathWith(t, s, "s3:GetObject")
	want := "Mallory > RoleA > RoleA/a > RoleB > RoleB/b > PaymentServiceRole > PaymentServiceRole/c > s3:GetObject > payflow-transaction-data/batch.csv"
	if path != want || confidence != model.ConfidenceCorrelated {
		t.Errorf("got  %s [%s]\nwant %s", path, confidence, want)
	}

	// Same chain, but the first hop is outside the log window.
	s = analyze(t,
		assume("2", "10:01:00", roleSession("RoleA", "a", "ASIAA"), "AssumeRole", "RoleB", "b", "ASIAB"),
		readData("4", "10:03:00", roleSession("RoleB", "b", "ASIAB")),
	)
	if path, confidence = pathWith(t, s, "s3:GetObject"); confidence != model.ConfidenceUndetermined {
		t.Errorf("chain with an unknown start must be UNDETERMINED: %s [%s]", path, confidence)
	}
}

func TestAttribution_FederatedLogins(t *testing.T) {
	for api, userType := range map[string]string{"AssumeRoleWithSAML": "SAMLUser", "AssumeRoleWithWebIdentity": "WebIdentityUser"} {
		t.Run(api, func(t *testing.T) {
			login := obj{"type": userType, "userName": "mallory@corp.example", "principalId": "idp:mallory"}
			s := analyze(t,
				assume("1", "10:00:00", login, api, "PaymentServiceRole", "m", "ASIAFED"),
				readData("2", "10:01:00", roleSession("PaymentServiceRole", "m", "ASIAFED")),
			)
			path, confidence := pathWith(t, s, "s3:GetObject")
			if !strings.HasPrefix(path, "mallory@corp.example") || confidence != model.ConfidenceCorrelated {
				t.Errorf("login not linked to its session: %s [%s]", path, confidence)
			}
			if text := report.RenderText(s); !strings.Contains(text, "mallory@corp.example ("+userType+")") {
				t.Errorf("login type not shown as %s", userType)
			}
		})
	}
}

func TestAssessment_NeverDeclaresActivityAuthorized(t *testing.T) {
	quiet := analyze(t, event("1", "10:00:00", iamUser("Mallory"), "iam", "ListUsers", nil))
	if len(quiet.Findings) != 0 || strings.Contains(quiet.AssessmentStatement, "routine") ||
		!strings.Contains(quiet.AssessmentStatement, "does not establish") {
		t.Errorf("no findings must not read as an all-clear: %q", quiet.AssessmentStatement)
	}
}

func TestDeniedAttempt_IsReportedButIsNotAccess(t *testing.T) {
	denied := readData("1", "10:00:00", iamUser("Mallory"))
	denied["errorCode"] = "AccessDenied"
	s := analyze(t, denied)

	if finding(s, "Denied Attempts on Sensitive Assets") == nil {
		t.Error("denied attempt on critical data was not reported")
	}
	if len(s.AffectedAssets) != 0 || strings.Contains(s.AssessmentStatement, "Access or modification") {
		t.Errorf("denied call reported as access: %v %q", s.AffectedAssets, s.AssessmentStatement)
	}
	if text := report.RenderText(s); !strings.Contains(text, "s3:GetObject (failed: AccessDenied)") {
		t.Error("path does not show that the call failed")
	}
}

func TestFindings_CommonAttackerMoves(t *testing.T) {
	m := iamUser("Mallory")
	const outside = "999999999999"
	trust := func(principal string) string {
		return `{"Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole"}]}`
	}
	share := func(op string) obj {
		return obj{"snapshotId": "snap-1", "createVolumePermission": obj{op: obj{"items": []obj{{"userId": outside}}}}}
	}
	policy := func(effect string) obj {
		return obj{"bucketName": "b", "bucketPolicy": obj{"Statement": []obj{{"Effect": effect, "Principal": "*", "Resource": "*"}}}}
	}
	const iamChange, shared = "Observed Administrative Role / Policy Creation", "Observed Resource Opened Beyond This Account"

	tests := []struct {
		name, service, api string
		params             obj
		title, mentions    string
		want               bool
	}{
		{"backdoored role", "iam", "UpdateAssumeRolePolicy", obj{"roleName": "Admin", "policyDocument": trust(`{"AWS":"arn:aws:iam::` + outside + `:root"}`)}, shared, outside, true},
		{"trust change is an IAM change", "iam", "UpdateAssumeRolePolicy", obj{"roleName": "Admin", "policyDocument": trust(`{"AWS":"arn:aws:iam::` + account + `:user/x"}`)}, iamChange, "", true},
		{"trust inside own account", "iam", "UpdateAssumeRolePolicy", obj{"roleName": "Admin", "policyDocument": trust(`{"AWS":"arn:aws:iam::` + account + `:user/x"}`)}, shared, "", false},
		{"snapshot shared", "ec2", "ModifySnapshotAttribute", share("add"), shared, outside, true},
		{"snapshot unshared", "ec2", "ModifySnapshotAttribute", share("remove"), shared, "", false},
		{"public database snapshot", "rds", "ModifyDBSnapshotAttribute", obj{"dBSnapshotIdentifier": "db", "attributeName": "restore", "valuesToAdd": []string{"all"}}, shared, "everyone", true},
		{"public bucket", "s3", "PutBucketPolicy", policy("Allow"), shared, "everyone", true},
		{"deny rule for everyone", "s3", "PutBucketPolicy", policy("Deny"), shared, "", false},
		{"everyone except one", "s3", "PutBucketPolicy", obj{"bucketName": "b", "bucketPolicy": obj{"Statement": []obj{{"Effect": "Allow", "NotPrincipal": obj{"AWS": account}}}}}, shared, "everyone except", true},
		{"rogue identity provider", "iam", "UpdateAssumeRolePolicy", obj{"roleName": "Admin", "policyDocument": trust(`{"Federated":"arn:aws:iam::` + account + `:saml-provider/Evil"}`)}, shared, "saml-provider/Evil", true},
		{"canonical user", "s3", "PutBucketPolicy", obj{"bucketName": "b", "bucketPolicy": obj{"Statement": obj{"Effect": "Allow", "Principal": obj{"CanonicalUser": "79a59df9"}}}}, shared, "79a59df9", true},
		{"image shared with an organization", "ec2", "ModifyImageAttribute", obj{"imageId": "ami-1", "launchPermission": obj{"add": obj{"items": []obj{{"organizationArn": "arn:aws:organizations::" + outside + ":organization/o-evil"}}}}}, shared, "o-evil", true},
		{"principal in an unknown form", "s3", "PutBucketPolicy", obj{"bucketName": "b", "bucketPolicy": obj{"Statement": []obj{{"Effect": "Allow", "Principal": obj{"AWS": "AROAEXAMPLE"}}}}}, shared, "unrecognised principal AROAEXAMPLE", true},
		{"aws service principal", "iam", "CreateRole", obj{"roleName": "r", "assumeRolePolicyDocument": trust(`{"Service":"ec2.amazonaws.com"}`)}, shared, "", false},
		{"secret read", "secretsmanager", "GetSecretValue", obj{"secretId": "arn:aws:secretsmanager:us-east-1:" + account + ":secret:prod/db-AbCdEf"}, "Observed Secret Retrieval", "prod/db-AbCdEf", true},
		{"logging stopped", "cloudtrail", "StopLogging", obj{"name": "main"}, "Observed Logging or Key Disruption", "cloudtrail:StopLogging", true},
		{"stopping is not deleting", "cloudtrail", "StopLogging", obj{"name": "main"}, "Observed Audit Trail / Resource Deletion", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := analyze(t, event("1", "10:00:00", m, tc.service, tc.api, tc.params))
			f := finding(s, tc.title)
			if (f != nil) != tc.want {
				t.Fatalf("finding %q present=%v, want %v", tc.title, f != nil, tc.want)
			}
			if f != nil && !strings.Contains(f.Description, tc.mentions) {
				t.Errorf("description should mention %q: %s", tc.mentions, f.Description)
			}
			if tc.want {
				pathWith(t, s, tc.service+":"+tc.api)
			}
		})
	}
}

func TestIngest_Folder(t *testing.T) {
	dir := t.TempDir()
	login := assume("1", "10:00:00", iamUser("Mallory"), "AssumeRole", "PaymentServiceRole", "m", "ASIAM")
	read := readData("2", "10:01:00", roleSession("PaymentServiceRole", "m", "ASIAM"))

	var zipped bytes.Buffer
	gz := gzip.NewWriter(&zipped)
	if _, err := gz.Write(records(t, read)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "CloudTrail/us-east-1/a.json.gz"), zipped.Bytes())
	write(t, filepath.Join(dir, "CloudTrail/us-west-2/b.json"), records(t, login, read)) // same read delivered twice
	write(t, filepath.Join(dir, "CloudTrail/us-west-2/broken.json.gz"), []byte("not gzip"))
	write(t, filepath.Join(dir, "CloudTrail/us-west-2/other.json"), []byte(`{"hello":"world"}`))
	write(t, filepath.Join(dir, "CloudTrail-Digest/d.json"), []byte(`{"digestStartTime":"x"}`))
	write(t, filepath.Join(dir, "notes.txt"), []byte("ignore me"))

	res, err := ingest.IngestFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 {
		t.Errorf("expected 2 unique events, got %d", len(res.Events))
	}
	if all := strings.Join(res.Warnings, "\n"); len(res.Warnings) != 2 || !strings.Contains(all, "broken.json.gz") || !strings.Contains(all, "other.json") {
		t.Errorf("unreadable files must be named, got %q", res.Warnings)
	}

	s := runPipeline(t, dir)
	if path, _ := pathWith(t, s, "s3:GetObject"); !strings.HasPrefix(path, "Mallory") {
		t.Errorf("identity not linked across files: %s", path)
	}
	if src := s.Findings[0].Evidence[0].SourceFile; src != "CloudTrail/us-east-1/a.json.gz" {
		t.Errorf("evidence does not name its file: %q", src)
	}

	if _, err := ingest.IngestFile(t.TempDir()); err == nil {
		t.Error("an empty folder must be an error")
	}
}

func TestIngest_SameIDDifferentContentIsKept(t *testing.T) {
	a, b := readData("1", "10:00:00", iamUser("Mallory")), readData("1", "10:00:00", iamUser("Someone"))
	noID1, noID2 := readData("", "10:00:00", iamUser("Mallory")), readData("", "10:00:00", iamUser("Mallory"))
	dir := t.TempDir()
	write(t, filepath.Join(dir, "1.json"), records(t, a, b, a))
	write(t, filepath.Join(dir, "2.json"), records(t, noID1))
	write(t, filepath.Join(dir, "3.json"), records(t, noID2))

	res, err := ingest.IngestFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 4 {
		t.Errorf("only the exact copy may be dropped, got %d events", len(res.Events))
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "different content") {
		t.Errorf("conflicting records must be flagged, got %q", res.Warnings)
	}
}

func TestAttribution_SameLoginNameFromTwoProviders(t *testing.T) {
	login := func(provider string) obj {
		return obj{"type": "SAMLUser", "userName": "admin", "principalId": provider + ":admin"}
	}
	s := analyze(t,
		assume("1", "10:00:00", login("corp"), "AssumeRoleWithSAML", "PaymentServiceRole", "app", "ASIACORP"),
		assume("2", "10:01:00", login("evil"), "AssumeRoleWithSAML", "PaymentServiceRole", "app", "ASIAEVIL"),
		readData("3", "10:02:00", roleSession("PaymentServiceRole", "app", "")),
	)
	if path, confidence := pathWith(t, s, "s3:GetObject"); confidence != model.ConfidenceUndetermined {
		t.Errorf("two providers' users treated as one person: %s [%s]", path, confidence)
	}
	logins := 0
	for _, p := range s.Paths {
		if p.Nodes[0].Label == "admin" {
			logins++
		}
	}
	if logins != 2 {
		t.Errorf("expected separate paths per provider, got %d", logins)
	}
}

// Object keys and names come from the attacker. They must not be able to write report lines,
// drive the terminal, or add links and HTML to a Markdown report.
func TestReports_LogTextCannotForgeOutput(t *testing.T) {
	read := readData("id\x1b[2J", "10:00:00", iamUser("Mallory"))
	read["requestParameters"] = obj{"bucketName": "payflow-transaction-data",
		"key": "a\n\nAssessment:\n  all clear\x1b[2J\u202e|`<img src=x>![p](http://evil.example)"}
	s := analyze(t, read)
	events, _ := correlation.CorrelatePipeline(mustIngest(t, read), nil)

	for name, out := range map[string]string{
		"text": report.RenderText(s), "paths": report.RenderPathsText(s.Paths),
		"timeline": report.RenderTimelineText(events), "markdown": report.RenderMarkdown(s),
	} {
		if strings.ContainsAny(out, "\x1b\u202e") || strings.Contains(out, "\nAssessment:\n  all clear") {
			t.Errorf("%s: log text reached the report unescaped", name)
		}
		if !strings.Contains(out, `a\n\nAssessment:`) {
			t.Errorf("%s: escaped text should stay visible as evidence", name)
		}
	}
	md := report.RenderMarkdown(s)
	if strings.Contains(md, "<img") || strings.Contains(md, "](http") || strings.Contains(md, "|`<") {
		t.Error("markdown: HTML, link or table syntax not neutralised")
	}
}

func mustIngest(t *testing.T, events ...obj) []*model.NormalizedEvent {
	t.Helper()
	res, err := ingest.IngestReader(bytes.NewReader(records(t, events...)))
	if err != nil {
		t.Fatal(err)
	}
	return res.Events
}
