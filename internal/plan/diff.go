package plan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pmezard/go-difflib/difflib"
	"sigs.k8s.io/yaml"
)

// Diff renders the change between two JSON objects as a unified diff of
// YAML. Either side may be nil (create, delete). Server-managed noise is
// dropped and Secret values are replaced by short digests, so a changed
// value still shows as a change without the plan holding the secret.
func Diff(before, after []byte) (string, error) {
	a, err := render(before)
	if err != nil {
		return "", fmt.Errorf("rendering current object: %w", err)
	}
	b, err := render(after)
	if err != nil {
		return "", fmt.Errorf("rendering dry-run result: %w", err)
	}
	if a == b {
		return "", nil
	}
	return difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
		A:        lines(a),
		B:        lines(b),
		FromFile: "current",
		ToFile:   "planned",
		Context:  3,
	})
}

// lines splits text for diffing; an absent side has no lines at all.
func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.SplitAfter(strings.TrimSuffix(s, "\n"), "\n")
}

func render(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", err
	}
	if meta, ok := obj["metadata"].(map[string]any); ok {
		// These change on every write and say nothing about intent.
		for _, k := range []string{"managedFields", "resourceVersion", "generation", "uid", "creationTimestamp"} {
			delete(meta, k)
		}
	}
	if obj["kind"] == "Secret" {
		redact(obj, "data")
		redact(obj, "stringData")
	}
	out, err := yaml.Marshal(obj)
	return string(out), err
}

func redact(obj map[string]any, field string) {
	values, ok := obj[field].(map[string]any)
	if !ok {
		return
	}
	for k, v := range values {
		sum := sha256.Sum256(fmt.Append(nil, v))
		values[k] = "<redacted sha256:" + hex.EncodeToString(sum[:4]) + ">"
	}
}
