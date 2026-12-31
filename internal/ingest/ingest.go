package ingest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/klaudtrace/klaudtrace/internal/model"
	"github.com/klaudtrace/klaudtrace/internal/parser"
)

// IngestionResult contains the parsed events along with any warnings or malformed record details.
type IngestionResult struct {
	Events   []*model.NormalizedEvent `json:"events"`
	Warnings []string                 `json:"warnings,omitempty"`
	TotalRaw int                      `json:"total_raw"`
}

// IngestFile parses a CloudTrail log file (.json, .jsonl or .gz), or every one below a folder.
func IngestFile(path string) (*IngestionResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file %q: %w", path, err)
	}
	var result *IngestionResult
	if info.IsDir() {
		result, err = ingestDir(path)
	} else {
		result, err = ingestOne(path)
	}
	if err != nil {
		return result, err
	}
	dropCopies(result)
	return result, nil
}

// ingestDir reads every CloudTrail log below a folder. Files that cannot be read become
// warnings, so one bad file does not hide the rest and is not silently skipped.
func ingestDir(root string) (*IngestionResult, error) {
	merged := &IngestionResult{}
	files := 0
	err := fs.WalkDir(os.DirFS(root), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			merged.Warnings = append(merged.Warnings, fmt.Sprintf("%s: %v", name, err))
			return nil
		}
		if d.IsDir() {
			// AWS stores these beside the logs, but they do not hold API call records.
			if d.Name() == "CloudTrail-Digest" || d.Name() == "CloudTrail-Insight" {
				return fs.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(name)) {
		case ".json", ".jsonl", ".gz":
		default:
			return nil
		}
		files++
		res, err := ingestOne(filepath.Join(root, name))
		if err != nil {
			merged.Warnings = append(merged.Warnings, fmt.Sprintf("%s: skipped: %v", name, err))
			return nil
		}
		for _, e := range res.Events {
			e.SourceRef.SourceFile = name
		}
		for _, w := range res.Warnings {
			merged.Warnings = append(merged.Warnings, name+": "+w)
		}
		merged.Events = append(merged.Events, res.Events...)
		merged.TotalRaw += res.TotalRaw
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to read folder %q: %w", root, err)
	}
	if files == 0 {
		return nil, fmt.Errorf("no .json, .jsonl or .gz files found in %q", root)
	}
	return merged, nil
}

// dropCopies removes repeated deliveries of the same event. Records that share an ID but
// differ in content are both kept and flagged, since evidence must not vanish silently.
func dropCopies(result *IngestionResult) {
	byID := make(map[string][]*model.NormalizedEvent, len(result.Events))
	kept := result.Events[:0]
	for _, e := range result.Events {
		// "gen-" IDs were made up by the parser because the record had none.
		if earlier := byID[e.ID]; len(earlier) > 0 && !strings.HasPrefix(e.ID, "gen-") {
			if slices.ContainsFunc(earlier, func(prev *model.NormalizedEvent) bool { return sameJSON(prev.RawJSON, e.RawJSON) }) {
				continue
			}
			result.Warnings = append(result.Warnings, fmt.Sprintf("Event %s appears more than once with different content; both kept", e.ID))
		}
		byID[e.ID] = append(byID[e.ID], e)
		kept = append(kept, e)
	}
	result.Events = kept
}

func sameJSON(a, b []byte) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

func ingestOne(path string) (*IngestionResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file %q: %w", path, err)
	}
	defer f.Close()

	var reader io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gzReader, err := gzip.NewReader(f)
		if err != nil {
			return nil, fmt.Errorf("failed to create gzip reader for %q: %w", path, err)
		}
		defer gzReader.Close()
		reader = gzReader
	}

	return IngestReader(reader)
}

// IngestReader decodes CloudTrail events from an io.Reader, supporting:
// 1. Standard CloudTrail export format: {"Records": [ ... ]}
// 2. Direct JSON array: [ ... ]
// 3. Newline-delimited JSON (JSONL): { ... }\n{ ... }
// 4. Single JSON event: { ... }
func IngestReader(r io.Reader) (*IngestionResult, error) {
	// Read full content or use buffered reader to inspect first non-whitespace byte
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read input stream: %w", err)
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return &IngestionResult{}, nil
	}

	result := &IngestionResult{
		Events:   make([]*model.NormalizedEvent, 0),
		Warnings: make([]string, 0),
	}

	// Case 1 & 2: Starts with '{' or '['
	if trimmed[0] == '{' {
		// Attempt standard CloudTrail {"Records": [...]} envelope
		var envelope struct {
			Records []json.RawMessage `json:"Records"`
		}
		if err := json.Unmarshal(trimmed, &envelope); err == nil && envelope.Records != nil {
			result.TotalRaw = len(envelope.Records)
			for i, rawMsg := range envelope.Records {
				parseSingleRawMessage(rawMsg, i, result)
			}
			return result, nil
		}

		// Attempt single JSON event
		var singleRaw parser.RawCloudTrailEvent
		if err := json.Unmarshal(trimmed, &singleRaw); err == nil && (singleRaw.EventName != "" || singleRaw.EventSource != "") {
			singleRaw.Raw = trimmed
			result.TotalRaw = 1
			norm, err := parser.ParseRawEvent(&singleRaw, 0)
			if err != nil {
				result.Warnings = append(result.Warnings, fmt.Sprintf("Record #0: failed to normalize: %v", err))
			} else {
				result.Events = append(result.Events, norm)
			}
			return result, nil
		}
	}

	if trimmed[0] == '[' {
		var rawArray []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawArray); err == nil {
			result.TotalRaw = len(rawArray)
			for i, rawMsg := range rawArray {
				parseSingleRawMessage(rawMsg, i, result)
			}
			return result, nil
		}
	}

	// Case 3: Line-delimited JSON (JSONL)
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	// Allow large lines (e.g. 10MB) for big CloudTrail events
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 10*1024*1024)

	lineIndex := 0
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		lineIndex++
		result.TotalRaw++
		parseSingleRawMessage(line, lineIndex-1, result)
	}

	if err := scanner.Err(); err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("Scanner error: %v", err))
	}

	if len(result.Events) == 0 && len(result.Warnings) > 0 {
		return result, fmt.Errorf("no valid CloudTrail events could be parsed (%d warnings)", len(result.Warnings))
	}

	return result, nil
}

func parseSingleRawMessage(msg json.RawMessage, index int, result *IngestionResult) {
	var raw parser.RawCloudTrailEvent
	if err := json.Unmarshal(msg, &raw); err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("Record #%d: malformed JSON: %v", index, err))
		return
	}
	if raw.EventName == "" && raw.EventSource == "" {
		result.Warnings = append(result.Warnings, fmt.Sprintf("Record #%d: not a CloudTrail event", index))
		return
	}
	raw.Raw = msg
	norm, err := parser.ParseRawEvent(&raw, index)
	if err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("Record #%d: normalization error: %v", index, err))
		return
	}
	result.Events = append(result.Events, norm)
}
