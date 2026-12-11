//go:build record

package collector

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest"
)

// TestRecord records two sandboxes, GitLab.com groups kept with known
// settings, to testdata/recordings/gitlab-compliant.json and
// gitlab-noncompliant.json for the collectortest suite. Each reads its
// group's path from SANDBOX_GITLAB_GROUP and its token from GITLAB_TOKEN,
// and skips when either is not set. Both read the same variables, so record
// one group at a time:
//
//	SANDBOX_GITLAB_GROUP=... GITLAB_TOKEN=... \
//	  go test -tags record -run 'TestRecord/^gitlab-compliant$' -count=1 ./internal/collector/
//
// The recordings name the group by the kit's, and the value of any other
// SANDBOX_ variable becomes a stable fake, such as the noncompliant group's
// developer. GitLab's responses also carry user, group, project, key, and
// hook IDs, usernames, and people's names, which resolve to the group or a
// person through GitLab's API, so the test records again with each one found
// replaced by a fake, until a recording holds none it did not replace.
// recordScrubPatterns remove git object IDs, and nothing is written while
// unscrubbed finds anything.
func TestRecord(t *testing.T) {
	for _, target := range []struct {
		name   string
		config map[string]any
	}{
		{"gitlab-compliant", map[string]any{"level": "audit"}},
		{"gitlab-noncompliant", map[string]any{"level": "audit", "exclude_patterns": []any{"scratch-*"}}},
	} {
		t.Run(target.name, func(t *testing.T) {
			group, token := os.Getenv("SANDBOX_GITLAB_GROUP"), os.Getenv("GITLAB_TOKEN")
			if group == "" || token == "" {
				t.Skip("set SANDBOX_GITLAB_GROUP and GITLAB_TOKEN to record")
			}
			// Record replaces the group's path wherever its text appears.
			if strings.Contains("gitlab.com", strings.ToLower(group)) {
				t.Fatal("SANDBOX_GITLAB_GROUP is part of GitLab's host name, so replacing it would change every URL")
			}
			config := maps.Clone(target.config)
			config["group"] = group
			opts := collectortest.RecordOptions{
				Spec:    Spec("record", "collectortest"),
				Run:     Run,
				Config:  config,
				Secrets: map[string]string{"GITLAB_TOKEN": token},
				Scrub: collectortest.ScrubRules{
					Identifiers: collectortest.EnvIdentifiers("SANDBOX_", map[string]string{
						"SANDBOX_GITLAB_GROUP":     kitGroup,
						"SANDBOX_GITLAB_DEVELOPER": kitDeveloper,
					}),
					Patterns: recordScrubPatterns,
				},
			}
			report, raw := recordUntilScrubbed(t, opts)
			if report.ExitCode != 0 {
				t.Errorf("the recorded run exited %d: %+v", report.ExitCode, report.Failure)
			}
			out := filepath.Join("testdata", "recordings", target.name+".json")
			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(out, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			t.Logf("recorded %d responses", report.Responses)
		})
	}
}

// maxRecordPasses bounds the passes recordUntilScrubbed makes: the first finds
// the identifiers, the second replaces them, and a third covers a group that
// changed between the two.
const maxRecordPasses = 3

// recordUntilScrubbed records into a temporary file until a recording holds
// no identifier tenantIdentifiers finds that the pass did not replace, then
// returns it once unscrubbed finds nothing in it.
func recordUntilScrubbed(t *testing.T, opts collectortest.RecordOptions) (collectortest.RecordReport, []byte) {
	t.Helper()
	identifiers := maps.Clone(opts.Scrub.Identifiers)
	for pass := 1; pass <= maxRecordPasses; pass++ {
		opts.Out = filepath.Join(t.TempDir(), "recording.json")
		opts.Scrub.Identifiers = identifiers
		report, err := collectortest.Record(opts)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		sc, err := collectortest.LoadScenario(opts.Out)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		found, err := tenantIdentifiers(sc, identifiers)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		if len(found) > 0 {
			t.Logf("pass %d found %d identifiers to replace", pass, len(found))
			maps.Copy(identifiers, found)
			continue
		}
		raw, err := os.ReadFile(opts.Out)
		if err != nil {
			t.Fatal(err)
		}
		if problems := unscrubbed(raw, identifiers); len(problems) > 0 {
			t.Fatalf("the recording still holds what it must not, so nothing was written:\n%s", strings.Join(problems, "\n"))
		}
		return report, raw
	}
	t.Fatalf("each of %d passes found identifiers the one before had not, so nothing was written; record again", maxRecordPasses)
	return collectortest.RecordReport{}, nil
}
