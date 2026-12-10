package gitlab

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/locktivity/epack/componentsdk"
)

// itemCheck names what a list item lacks that the collector needs, or ""
// when it has everything. It reads the item as GitLab sent it, so a field
// GitLab left out is told apart from one it sent as false, 0, or "".
type itemCheck func(item map[string]json.RawMessage) string

// requireFields checks that each field is present and not null. A field is
// a key, a path of keys such as "details/name", or a list's items such as
// "scopes/*". "list/+" also checks that the list is not empty.
func requireFields(fields ...string) itemCheck {
	return func(item map[string]json.RawMessage) string {
		for _, field := range fields {
			if !present(item, strings.Split(field, "/")) {
				return "lists an item with no " + strings.TrimSuffix(field, "/+")
			}
		}
		return ""
	}
}

func present(item map[string]json.RawMessage, path []string) bool {
	raw, ok := item[path[0]]
	if !ok || isNull(raw) {
		return false
	}
	if len(path) == 1 {
		return true
	}
	if path[1] != "*" && path[1] != "+" {
		var nested map[string]json.RawMessage
		return json.Unmarshal(raw, &nested) == nil && present(nested, path[1:])
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil || (path[1] == "+" && len(list) == 0) {
		return false
	}
	for _, entry := range list {
		if len(path) == 2 {
			if isNull(entry) {
				return false
			}
			continue
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(entry, &nested) != nil || !present(nested, path[2:]) {
			return false
		}
	}
	return true
}

func isNull(raw json.RawMessage) bool {
	return strings.TrimSpace(string(raw)) == "null"
}

// checkItems runs check on each item of one page of a list. A problem fails
// the read, with an error that names the call.
func checkItems(op string, resp *http.Response, body []json.RawMessage, check itemCheck) error {
	for _, raw := range body {
		var item map[string]json.RawMessage
		if err := json.Unmarshal(raw, &item); err != nil {
			return componentsdk.ResponseError(resp, invalidResponse(op, "lists an item that is not an object"))
		}
		if problem := check(item); problem != "" {
			return componentsdk.ResponseError(resp, invalidResponse(op, problem))
		}
	}
	return nil
}

// Answer is the call a value came from. Its Missing method returns the
// error for a field that call left out, naming the call, so the gap the
// collector records for the values the field feeds names the call too.
type Answer struct {
	op   string
	resp *http.Response
}

// Missing returns the error for a field the answer left out.
func (a Answer) Missing(field string) error {
	err := componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("the response to %s has no %s", cmp.Or(a.op, "the call"), field))
	return componentsdk.ResponseError(a.resp, err)
}

func (a *Answer) setAnswer(answer Answer) { *a = answer }

// answered is a value that keeps the call it came from.
type answered interface{ setAnswer(Answer) }
