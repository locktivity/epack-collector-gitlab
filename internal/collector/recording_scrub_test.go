package collector

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest"
)

// zeroSHA stands in for a git object ID.
const zeroSHA = "0000000000000000000000000000000000000000"

// zeroDigest stands in for a SHA-256 digest.
var zeroDigest = strings.Repeat("0", 64)

// recordScrubPatterns remove from a recording what the collector never reads
// and a public repository must not hold: git object IDs, which GitLab's
// search finds in public projects; SHA-256 digests, such as the hash of an
// email address in a Gravatar URL; and ETags, which hash a response that
// names the tenant. tenantIdentifiers handles IDs, usernames, and names,
// which requests carry too.
var recordScrubPatterns = []collectortest.ScrubPattern{
	{Pattern: hexDigest, Replace: zeroDigest},
	{Pattern: gitObjectID, Replace: zeroSHA},
	{Pattern: etag, Replace: `${1}"etag"`},
	{Pattern: sshPublicKey, Replace: "${1} " + examplePublicKey},
	{Pattern: md5Fingerprint, Replace: zeroFingerprint},
}

// examplePublicKey and zeroFingerprint stand in for a deploy key, whose real
// key and fingerprint would find the sandbox's key wherever else it is used.
const (
	examplePublicKey = "AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE"
	zeroFingerprint  = "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00"
)

var (
	gitObjectID = regexp.MustCompile(`\b[0-9a-f]{40}\b`)
	hexDigest   = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	etag        = regexp.MustCompile(`^(W/)?"[0-9a-f]+"$`)
	// sshPublicKey drops the key's comment too, which names its maker.
	sshPublicKey   = regexp.MustCompile(`(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+) AAAA[A-Za-z0-9+/]+=*(?: [^"\\]*)?`)
	md5Fingerprint = regexp.MustCompile(`\b[0-9a-f]{2}(?::[0-9a-f]{2}){15}\b`)
)

// rateLimitReset finds the Unix time at which GitLab's rate limit resets,
// which unscrubbed leaves alone: it names a moment, not the tenant.
var rateLimitReset = regexp.MustCompile(`"Ratelimit-Reset":\s*\[\s*"[0-9]+"`)

// minID is the fewest digits a GitLab ID has that tenantIdentifiers
// replaces. GitLab.com's user, group, project, key, and hook IDs run to
// seven digits and more, and shorter numbers are counts and sizes.
const minID = 6

// gidID finds the IDs in GraphQL global IDs, such as gid://gitlab/Project/1.
var gidID = regexp.MustCompile(`gid://gitlab/[A-Za-z:]+/([0-9]+)`)

// pathID finds the IDs GitLab writes into URLs: API paths and uploads.
var pathID = regexp.MustCompile(`/([0-9]{6,})(?:[/?"]|$)`)

// digitRun finds runs of digits for unscrubbed.
var digitRun = regexp.MustCompile(`[0-9]+`)

// identityKeys name the JSON members whose string values name a person or
// an account: a username, a bot's username, or a display name next to a
// username.
var identityKeys = map[string]string{
	"username": "username",
	"name":     "name",
}

// tenantIdentifiers finds what in a recording names the tenant or a person
// and may be carried by the recording's requests too: GitLab IDs of six
// digits or more, usernames, and the display names of users. It maps each
// one not already in known, as an identifier or a fake, to a fake of its
// own: digits of the same length for an ID, member-N for a username,
// group_9_bot_N or project_9_bot_N for an access token's bot user, so the
// collector still leaves it out of the members, and Example Name N for a
// name. A bot's name is its token's, which names no one, so it stays. An identifier too short to replace safely is an
// error, which never names the value.
func tenantIdentifiers(sc collectortest.Scenario, known map[string]string) (map[string]string, error) {
	f := identifierFinder{known: map[string]bool{}, found: map[string]string{}}
	for value, fake := range known {
		f.known[strings.ToLower(value)], f.known[strings.ToLower(fake)] = true, true
	}
	for _, r := range sc.Responses {
		for _, text := range []string{r.URL, r.RequestBody, r.Body} {
			f.text(text)
		}
		for _, values := range r.Header {
			for _, v := range values {
				f.text(v)
			}
		}
		var doc any
		if err := json.Unmarshal([]byte(r.Body), &doc); err == nil {
			f.walk(doc)
		}
	}
	return f.fakes()
}

type identifierFinder struct {
	known map[string]bool   // lowercase values and fakes
	found map[string]string // value to kind: id, username, or name
	short bool
}

func (f *identifierFinder) add(v, kind string) {
	if v == "" || f.known[strings.ToLower(v)] || isFake(v) {
		return
	}
	if kind != "id" && len(v) < 4 {
		f.short = true
		return
	}
	f.found[v] = kind
}

func (f *identifierFinder) text(s string) {
	for _, m := range gidID.FindAllStringSubmatch(s, -1) {
		f.id(m[1])
	}
	for _, m := range pathID.FindAllStringSubmatch(s, -1) {
		f.id(m[1])
	}
}

func (f *identifierFinder) id(v string) {
	if len(v) >= minID {
		f.add(v, "id")
	}
}

// walk reads IDs from members whose name is id or ends in _id, and names
// from objects that also hold a username, which marks them as a user.
func (f *identifierFinder) walk(v any) {
	switch x := v.(type) {
	case map[string]any:
		username, isUser := x["username"].(string)
		isBot := isUser && botUsername.MatchString(username)
		for k, child := range x {
			switch c := child.(type) {
			case float64:
				if k == "id" || strings.HasSuffix(k, "_id") {
					f.id(strconv.FormatInt(int64(c), 10))
				}
			case string:
				if (k == "id" || strings.HasSuffix(k, "_id")) && isDigits(c) {
					f.id(c)
				}
				switch kind := identityKeys[k]; {
				case kind == "username" && botUsername.MatchString(c):
					f.add(c, "bot")
				case kind == "username", kind == "name" && isUser && !isBot:
					f.add(c, kind)
				}
			}
			f.walk(child)
		}
	case []any:
		for _, child := range x {
			f.walk(child)
		}
	}
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// fakes numbers what it found in a stable order.
func (f *identifierFinder) fakes() (map[string]string, error) {
	if f.short {
		return nil, fmt.Errorf("a username or name in the recording is shorter than four characters, too short to replace wherever its text appears")
	}
	values := make([]string, 0, len(f.found))
	for v := range f.found {
		values = append(values, v)
	}
	sort.Strings(values)
	out := map[string]string{}
	counts := map[string]int{}
	for _, v := range values {
		kind := f.found[v]
		counts[kind]++
		n := counts[kind]
		switch kind {
		case "id":
			out[v] = fakeID(n, len(v))
		case "username":
			out[v] = fmt.Sprintf("member-%d", n)
		case "bot":
			kind, _, _ := strings.Cut(v, "_")
			out[v] = fmt.Sprintf("%s_9_bot_%d", kind, n)
		case "name":
			out[v] = fmt.Sprintf("Example Name %d", n)
		}
	}
	return out, nil
}

// fakeID is the nth fake ID with digits digits: 9, then zeros, then n.
func fakeID(n, digits int) string {
	s := strconv.Itoa(n)
	return "9" + strings.Repeat("0", max(digits-1-len(s), 0)) + s
}

// fakeIDForm matches a fake ID, and the zeros recordScrubPatterns leave in
// place of a digest, which pathID finds in a Gravatar URL.
// A fake keeps at least three zeros after its 9, since real IDs can begin
// with 90 too.
var fakeIDForm = regexp.MustCompile(`^(9000+[1-9][0-9]{0,2}|0+)$`)

var fakeTextForm = regexp.MustCompile(`^(member-[0-9]+|Example Name [0-9]+|(group|project)_9_bot_[0-9]+)$`)

func isFake(v string) bool {
	return fakeIDForm.MatchString(v) || fakeTextForm.MatchString(v) || v == kitGroup || v == kitDeveloper
}

// unscrubbed lists what a recording still holds that it must not: a run of
// seven digits or more that is not a fake, outside rate-limit reset times,
// a SHA-256 digest, or a git object ID. known holds the identifiers the record test replaced, whose values must
// not appear.
func unscrubbed(raw []byte, known map[string]string) []string {
	var problems []string
	text := string(raw)
	for value := range known {
		if value != "" && strings.Contains(strings.ToLower(text), strings.ToLower(value)) {
			problems = append(problems, "an identifier the record test replaced is still in the recording")
			break
		}
	}
	stripped := rateLimitReset.ReplaceAllString(gitObjectID.ReplaceAllString(hexDigest.ReplaceAllString(text, ""), ""), "")
	seen := map[string]bool{}
	for _, at := range digitRun.FindAllStringIndex(stripped, -1) {
		run := stripped[at[0]:at[1]]
		if len(run) < minID+1 || fakeIDForm.MatchString(run) {
			continue
		}
		problem := fmt.Sprintf("a run of %d digits that is not a fake ID, after %s", len(run), digitContext(stripped[:at[0]]))
		if !seen[problem] {
			seen[problem] = true
			problems = append(problems, problem)
		}
	}
	if hexDigest.MatchString(strings.ReplaceAll(text, zeroDigest, "")) {
		problems = append(problems, "a SHA-256 digest")
	}
	if gitObjectID.MatchString(strings.ReplaceAll(text, zeroSHA, "")) {
		problems = append(problems, "a git object ID")
	}
	return problems
}

// digitContext quotes the 40 characters before a run of digits, with every
// digit masked, so a failed recording says where its runs are without
// printing them.
func digitContext(before string) string {
	start := max(len(before)-40, 0)
	return strconv.Quote(digitRun.ReplaceAllStringFunc(before[start:], func(d string) string {
		return strings.Repeat("#", len(d))
	}))
}

// kitDeveloper stands in for the gitlab-noncompliant developer's username.
const kitDeveloper = "developer-user"

func TestRecordingsScrubbed(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "recordings", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if problems := unscrubbed(raw, nil); len(problems) > 0 {
			t.Errorf("%s:\n%s", path, strings.Join(problems, "\n"))
		}
		sc, err := collectortest.LoadScenario(path)
		if err != nil {
			t.Fatal(err)
		}
		found, err := tenantIdentifiers(sc, nil)
		if err != nil {
			t.Errorf("%s: %v", path, err)
		}
		if len(found) > 0 {
			t.Errorf("%s holds %d identifiers no fake replaced", path, len(found))
		}
	}
}

func TestTenantIdentifiers(t *testing.T) {
	sc := collectortest.Scenario{Responses: []collectortest.Response{
		{URL: "https://gitlab.com/api/v4/groups/12345678/members/all", Body: `[{"id":23456789,"username":"real-owner","name":"Real Person","access_level":50}]`},
		{URL: "https://gitlab.com/api/v4/projects/34567890/hooks", Body: `[{"id":4567890,"project_id":34567890,"url":"https://hooks.example.com/gitlab"}]`},
		{URL: "https://gitlab.com/api/graphql", Body: `{"data":{"projects":{"nodes":[{"id":"gid://gitlab/Project/34567890","name":"web-app"}]}}}`},
		{URL: "https://gitlab.com/api/v4/groups/acme", Body: `{"id":12345678,"name":"acme","path":"acme","statistics":{"storage_size":512}}`},
		{URL: "https://gitlab.com/api/v4/groups/12345678/members/all?page=2", Body: `[{"id":5678901,"username":"group_12345678_bot_3f2a9c","name":"epack-collector","access_level":50}]`},
		{URL: "https://gitlab.com/api/v4/user", Body: `{"id":23456789,"username":"real-owner","avatar_url":"https://secure.gravatar.com/avatar/` + zeroDigest + `?s=80"}`},
	}}
	got, err := tenantIdentifiers(sc, map[string]string{"real-group": kitGroup})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"12345678":                  "90000001",
		"23456789":                  "90000002",
		"34567890":                  "90000003",
		"4567890":                   "9000004",
		"5678901":                   "9000005",
		"real-owner":                "member-1",
		"group_12345678_bot_3f2a9c": "group_9_bot_1",
		"Real Person":               "Example Name 1",
	}
	if len(got) != len(want) {
		t.Fatalf("found %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%q became %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got["epack-collector"]; ok {
		t.Error("a bot's name is its token's, so it stays")
	}
	if _, ok := got["web-app"]; ok {
		t.Error("a project's name is not a person's, so it stays")
	}
}

func TestRecordScrubPatterns(t *testing.T) {
	for in, want := range map[string]string{
		`W/"9baecbf1ed2a4567db8d0123456789ab"`: `W/"etag"`,
		`"0123456789abcdef"`:                   `"etag"`,
		`https://secure.gravatar.com/avatar/` + strings.Repeat("0123456789abcdef", 4): `https://secure.gravatar.com/avatar/` + zeroDigest,
		`"key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBla0skzjl+Z/x= real-maker"`:     `"key":"ssh-ed25519 ` + examplePublicKey + `"`,
		`"fingerprint":"0a:4e:0f:e5:e3:79:19:93:25:90:a5:29:41:a2:96:a4"`:             `"fingerprint":"` + zeroFingerprint + `"`,
	} {
		got := in
		for _, p := range recordScrubPatterns {
			got = p.Pattern.ReplaceAllString(got, p.Replace)
		}
		if got != want {
			t.Errorf("%s became %s, want %s", in, got, want)
		}
	}
}

func TestUnscrubbed(t *testing.T) {
	clean := []byte(`{"id":90000001,"created_at":"2026-12-11T10:00:00.000Z","sha":"` + zeroSHA + `","avatar_url":"https://secure.gravatar.com/avatar/` + zeroDigest + `"}`)
	if p := unscrubbed(clean, nil); len(p) > 0 {
		t.Errorf("a clean recording reads as %v", p)
	}
	dirty := []byte(`{"id":81234567,"sha":"0123456789abcdef0123456789abcdef01234567"}`)
	if p := unscrubbed(dirty, nil); len(p) != 2 {
		t.Errorf("found %v, want an ID and a git object ID", p)
	}
	if p := unscrubbed([]byte(`{"id":90197723}`), nil); len(p) != 1 {
		t.Errorf("found %v, want a real ID that begins with 90", p)
	}
	avatar := []byte(`{"avatar_url":"https://secure.gravatar.com/avatar/` + strings.Repeat("0123456789abcdef", 4) + `?s=80"}`)
	if p := unscrubbed(avatar, nil); len(p) != 1 {
		t.Errorf("found %v, want a SHA-256 digest", p)
	}
	reset := []byte(`{"header":{"Ratelimit-Reset":["1797001234"]}}`)
	if p := unscrubbed(reset, nil); len(p) > 0 {
		t.Errorf("a rate-limit reset time reads as %v", p)
	}
	if p := unscrubbed([]byte(`{"path":"real-group"}`), map[string]string{"real-group": kitGroup}); len(p) != 1 {
		t.Errorf("found %v, want the replaced identifier", p)
	}
}
