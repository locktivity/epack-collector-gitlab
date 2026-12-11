package collector

import (
	"errors"
	"io/fs"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
)

var kitOperations = []string{
	"gitlab.groups.get",
	"gitlab.projects.list",
	"gitlab.protected_branches.list",
	"gitlab.approval_settings.get",
	"gitlab.approval_rules.list",
	"gitlab.group_members.list",
	"gitlab.billable_members.list",
	"gitlab.member_roles.list",
	"gitlab.group_hooks.list",
	"gitlab.project_hooks.list",
	"gitlab.deploy_keys.list",
	"gitlab.group_runners.list",
	"gitlab.group_audit_events.list",
	"gitlab.group_access_tokens.list",
	"gitlab.project_access_tokens.list",
	"gitlab.push_rules.get",
	"gitlab.group_integrations.list",
	"gitlab.project_integrations.list",
	"gitlab.graphql.security_scanners",
	"gitlab.graphql.vulnerabilities",
}

// kitSemantics declares the 401 the access token lists answer a token
// without the role they need with. The sign-in already worked, so the gap
// is permission_denied.
var kitSemantics = []collectortest.Semantic{
	{Operation: "gitlab.group_access_tokens.list", Fault: "401", Meaning: "the token's role cannot list the group's access tokens"},
	{Operation: "gitlab.project_access_tokens.list", Fault: "401", Meaning: "the token's role cannot list the project's access tokens"},
}

const kitWaiverExpires = "2027-12-10"

// kitRepeatsGaps is why the diagnostics and unavailable_sources may change
// under a fault: a fault adds a warning by design, and the normalized
// artifact repeats them in unavailable_sources.
const kitRepeatsGaps = "The diagnostics and unavailable_sources repeat the run's gaps in text, so a fault changes them as it should."

// kitWaivers keeps the diagnostics that readers parse out of the value
// comparison.
func kitWaivers() []collectortest.Waiver {
	return []collectortest.Waiver{
		{Check: collectortest.WaiveIgnore, Subject: DetailedPath + " /diagnostics", Reason: kitRepeatsGaps, Expires: kitWaiverExpires},
		{Check: collectortest.WaiveIgnore, Subject: NormalizedPath + " /unavailable_sources", Reason: kitRepeatsGaps, Expires: kitWaiverExpires},
	}
}

// The docs pages the omissions and populations cite.
const (
	docsMembers      = "https://docs.gitlab.com/api/members/"
	docsAccessTokens = "https://docs.gitlab.com/api/group_access_tokens/"
	docsDeployKeys   = "https://docs.gitlab.com/api/deploy_keys/"
	docsProjects     = "https://docs.gitlab.com/api/projects/"
	docsBranches     = "https://docs.gitlab.com/api/protected_branches/"
	docsApprovals    = "https://docs.gitlab.com/api/merge_request_approvals/"
	docsAuditEvents  = "https://docs.gitlab.com/api/audit_events/"
	docsGraphQL      = "https://docs.gitlab.com/api/graphql/reference/"
	docsPushRules    = "https://docs.gitlab.com/api/project_push_rules/"
	docsIntegrations = "https://docs.gitlab.com/api/project_integrations/"
)

// kitOmissions are the fields GitLab leaves out, or sends as null, to mean
// a value.
var kitOmissions = []collectortest.Omission{
	{Operation: "gitlab.group_members.list", Field: "/*/two_factor_enabled", Reason: "GitLab shows two_factor_enabled only to the group's Owners, from GitLab 19.4, so the collector leaves the MFA counts out with a gap that says why: " + docsMembers},
	{Operation: "gitlab.group_members.list", Field: "/*/group_saml_identity", Reason: "GitLab sends group_saml_identity only for a member linked to the group's SAML provider, and only to Owners: " + docsMembers},
	{Operation: "gitlab.group_members.list", Field: "/*/group_scim_identity", Reason: "GitLab sends group_scim_identity only for a member provisioned by the group's SCIM provider, and only to Owners: " + docsMembers},
	{Operation: "gitlab.billable_members.list", Field: "/*/last_activity_on", Reason: "GitLab sends last_activity_on as null for a user with no activity recorded, who counts as inactive: " + docsMembers},
	{Operation: "gitlab.group_access_tokens.list", Field: "/*/expires_at", Reason: "GitLab sends expires_at as null for a token that never expires: " + docsAccessTokens},
	{Operation: "gitlab.group_access_tokens.list", Field: "/*/last_used_at", Reason: "GitLab sends last_used_at as null for a token never used: " + docsAccessTokens},
	{Operation: "gitlab.project_access_tokens.list", Field: "/*/expires_at", Reason: "GitLab sends expires_at as null for a token that never expires: " + docsAccessTokens},
	{Operation: "gitlab.deploy_keys.list", Field: "/*/expires_at", Reason: "GitLab sends expires_at as null for a deploy key that never expires: " + docsDeployKeys},
	{Operation: "gitlab.deploy_keys.list", Field: "/*/last_used_at", Reason: "GitLab sends last_used_at as null for a deploy key never used: " + docsDeployKeys},
	{Operation: "gitlab.projects.list", Field: "/*/default_branch", Reason: "GitLab sends default_branch as null for a project whose repository is empty, which has no branch to protect: " + docsProjects},
	{Operation: "gitlab.projects.list", Field: "/*/secret_push_protection_enabled", Reason: "GitLab sends secret_push_protection_enabled only with Ultimate, to the Developer role and above, so the collector leaves the share out with a gap that says why: " + docsProjects},
	{Operation: "gitlab.protected_branches.list", Field: "/*/code_owner_approval_required", Reason: "GitLab sends code_owner_approval_required only with Premium and Ultimate, where code owner approval exists, so without it no branch requires it: " + docsBranches},
	{Operation: "gitlab.approval_rules.list", Field: "/*/protected_branches", Reason: "An approval rule with no protected branches applies to every branch of the project: " + docsApprovals},
	{Operation: "gitlab.push_rules.get", Field: "/reject_unsigned_commits", Reason: "GitLab sends reject_unsigned_commits as null when the push rule allows unsigned commits: " + docsPushRules},
	{Operation: "gitlab.group_audit_events.list", Field: "/*/details/custom_message", Reason: "GitLab writes custom_message only for the audit events that have one, and the rest count under unknown: " + docsAuditEvents},
	{Operation: "gitlab.graphql.vulnerabilities", Field: "/data/group/vulnerabilitySeveritiesCount", Reason: "GitLab sends vulnerabilitySeveritiesCount as null when the token cannot read the group's vulnerability report, so the collector leaves the findings out with a gap that says why: " + docsGraphQL},
}

// kitPopulations are the lists GitLab answers in full, so an empty one
// means there are none.
var kitPopulations = []collectortest.Population{
	{Operation: "gitlab.projects.list", List: "/", Reason: "GitLab lists every project in the group and its subgroups, so an empty list is a group with no projects: " + docsProjects},
	{Operation: "gitlab.protected_branches.list", List: "/", Reason: "GitLab lists every protected branch of the project, so an empty list is a project with none: " + docsBranches},
	{Operation: "gitlab.approval_rules.list", List: "/", Reason: "GitLab lists every approval rule of the project, so an empty list is a project with none: " + docsApprovals},
	{Operation: "gitlab.approval_rules.list", List: "/*/protected_branches", Reason: "An approval rule with no protected branches applies to every branch of the project: " + docsApprovals},
	{Operation: "gitlab.group_members.list", List: "/", Reason: "GitLab lists every member of the group, inherited ones included, so an empty list is a group with no members: " + docsMembers},
	{Operation: "gitlab.billable_members.list", List: "/", Reason: "GitLab lists every billable user of the top-level group, so an empty list is a group where no one holds a billable role: " + docsMembers},
	{Operation: "gitlab.member_roles.list", List: "/", Reason: "GitLab lists every custom role of the group, so an empty list is a group with none: " + docsMembers},
	{Operation: "gitlab.group_hooks.list", List: "/", Reason: "GitLab lists every webhook of the group, so an empty list is a group with none."},
	{Operation: "gitlab.project_hooks.list", List: "/", Reason: "GitLab lists every webhook of the project, so an empty list is a project with none."},
	{Operation: "gitlab.deploy_keys.list", List: "/", Reason: "GitLab lists every deploy key enabled in the project, so an empty list is a project with none: " + docsDeployKeys},
	{Operation: "gitlab.group_access_tokens.list", List: "/", Reason: "GitLab lists every active access token of the group, so an empty list is a group with none: " + docsAccessTokens},
	{Operation: "gitlab.project_access_tokens.list", List: "/", Reason: "GitLab lists every active access token of the project, so an empty list is a project with none: " + docsAccessTokens},
	{Operation: "gitlab.group_integrations.list", List: "/", Reason: "GitLab lists every active integration of the group, so an empty list is a group with none: https://docs.gitlab.com/api/group_integrations/"},
	{Operation: "gitlab.project_integrations.list", List: "/", Reason: "GitLab lists every active integration of the project, so an empty list is a project with none: " + docsIntegrations},
	{Operation: "gitlab.group_runners.list", List: "/", Reason: "GitLab lists every group runner available to the group, so an empty list is a group with none."},
	{Operation: "gitlab.group_audit_events.list", List: "/", Reason: "GitLab lists every audit event in the window, so an empty list is a week with none: " + docsAuditEvents},
	{Operation: "gitlab.graphql.security_scanners", List: "/data/projects/nodes/*/securityScanners/pipelineRun", Reason: "pipelineRun lists the scanners whose jobs succeeded in the latest default branch pipeline, so an empty list is a project where none ran: " + docsGraphQL},
	{Operation: "gitlab.graphql.vulnerabilities", List: "/data/group/vulnerabilities/nodes", Reason: "GitLab lists every open vulnerability the query asks for, so an empty list is a group with none: " + docsGraphQL},
}

// kitSelfManagedReason is why the self-managed suite runs no fault matrix:
// its calls are the GitLab.com suite's, at another host.
const kitSelfManagedReason = "A self-managed instance answers the same calls as GitLab.com, so the fault matrix runs once, in TestCollectorKit."

// kitResultPath is where the kit's runs write their collector result.
const kitResultPath = "artifacts/gitlab.collector-result.json"

func kitConfig() map[string]any {
	return map[string]any{
		"group":            kitGroup,
		"exclude_patterns": []any{"sandbox-*"},
		"level":            "internal",
	}
}

func kitSecrets() map[string]string {
	return map[string]string{"GITLAB_TOKEN": kitToken}
}

func TestCollectorKit(t *testing.T) {
	collectortest.Run(t, collectortest.Suite{
		Spec:    Spec("test", "collectortest"),
		Run:     Run,
		Config:  kitConfig(),
		Secrets: kitSecrets(),
		Clock:   kitNow,
		Scenarios: append([]collectortest.Scenario{
			{
				Name:      "clean",
				Responses: kitResponses(kitCleanTenant(), kitBase),
				Expect: map[string]map[string]any{
					DetailedPath: {
						"/scope/projects_coverage":                        80,
						"/scope/included_project_count":                   4,
						"/posture/branch_protection_coverage":             50,
						"/posture/security_features_coverage":             62,
						"/branch_protection_rules/merge_request_required": 25,
						"/branch_protection_rules/approving_reviews":      50,
						"/branch_protection_rules/no_force_push":          25,
						"/branch_protection_rules/signed_commits":         25,
						"/security_features/secret_push_protection":       75,
						"/members/per_member/3/two_factor_enabled":        nil,
						"/webhooks/project_count":                         2,
						"/deploy_keys/read_write_count":                   1,
						"/audit_log/count_by_action/unknown":              1,
					},
					NormalizedPath: {
						"/repo_coverage_pct":                       80,
						"/branch_protection/approving_reviews_pct": 50,
						"/branch_protection/signed_commits_pct":    25,
						"/org_security/two_factor_required":        true,
						"/security_features/vuln_alerts_pct":       25,
						"/security_features/code_scanning_pct":     50,
						"/security_features/secret_scanning_pct":   50,
					},
					// frank holds a role only on a project, so the group's member
					// list has no SAML identity or two-factor authentication for him.
					AccessPath: {
						"/sign_in/mfa_required":                true,
						"/sign_in/sso_configured":              true,
						"/sign_in/scim_enabled":                true,
						"/sign_in/sso_required":                collectortest.Absent,
						"/members/member_count":                5,
						"/members/sso_coverage_pct":            collectortest.Absent,
						"/members/local_member_count":          5,
						"/members/local_mfa_coverage_pct":      collectortest.Absent,
						"/members/inactive_member_count":       3,
						"/members/inactive_pct":                60,
						"/members/external_members_present":    collectortest.Absent,
						"/admins/admin_count":                  2,
						"/admins/admin_share_pct":              40,
						"/admins/local_admins_present":         true,
						"/admins/local_admin_mfa_coverage_pct": 50,
						"/credentials/credential_count":        5,
						"/credentials/never_expiring_pct":      40,
						"/credentials/unused_pct":              60,
						"/credentials/unrestricted_pct":        20,
						"/credentials/write_access_pct":        60,
						"/credentials/rotation_overdue_pct":    60,
						"/root/root_accounts_present":          false,
						"/root/root_account_count":             0,
						"/root/root_mfa_account_count":         0,
						"/root/root_mfa_coverage_pct":          nil,
						"/root/root_access_keys_present":       false,
						"/connected_apps/apps_present":         true,
						"/connected_apps/app_count":            3,
					},
					VulnPath: {
						"/scanners/0/scanner":                "dependency_scanning",
						"/scanners/0/coverage_pct":           25,
						"/scanners/0/open_critical_count":    1,
						"/scanners/0/overdue_critical_count": 1,
						"/scanners/0/overdue_present":        true,
						"/scanners/1/enabled":                true,
						"/scanners/1/coverage_pct":           50,
						"/scanners/1/open_critical_present":  false,
						"/scanners/1/open_high_count":        1,
						"/scanners/1/overdue_high_count":     1,
						"/scanners/2/coverage_pct":           50,
						"/scanners/2/open_critical_present":  true,
						"/scanners/2/overdue_present":        false,
					},
				},
			},
			{
				Name:          "token rejected",
				ExpectFailure: componentsdk.CodeAuthFailed,
				Responses: []collectortest.Response{{
					URL:    kitBase + "/groups/" + kitGroup,
					Status: http.StatusUnauthorized,
					Body:   `{"message":"401 Unauthorized"}`,
				}},
			},
			{
				Name:      "empty group",
				Responses: kitResponses(kitEmptyTenant(), kitBase),
				Expect: map[string]map[string]any{
					DetailedPath: {
						"/scope/project_count":                       0,
						"/scope/projects_coverage":                   nil,
						"/branch_protection_rules/approving_reviews": nil,
						"/projects/per_project":                      []any{},
						"/webhooks/project_count":                    0,
						"/deploy_keys/total_count":                   0,
						"/audit_log/events":                          []any{},
					},
					NormalizedPath: {
						"/repositories_present":                           false,
						"/repo_coverage_pct":                              nil,
						"/scanned_repository_count":                       0,
						"/branch_protection/pr_required_pct":              nil,
						"/branch_protection/pr_required_repository_count": 0,
					},
					AccessPath: {
						"/members/members_present":             false,
						"/members/sso_coverage_pct":            nil,
						"/members/inactive_pct":                nil,
						"/members/inactive_member_count":       0,
						"/members/local_members_present":       false,
						"/admins/admins_present":               false,
						"/admins/local_admin_mfa_coverage_pct": nil,
						"/credentials/credentials_present":     false,
						"/credentials/credential_count":        0,
						"/credentials/never_expiring_pct":      nil,
						"/root/root_accounts_present":          false,
						"/connected_apps/apps_present":         false,
						"/connected_apps/app_count":            0,
					},
					VulnPath: {
						"/scanners/0/resources_present":     false,
						"/scanners/0/enabled":               false,
						"/scanners/0/coverage_pct":          nil,
						"/scanners/0/open_critical_present": false,
						"/scanners/0/open_critical_count":   0,
					},
				},
			},
			{
				Name:      "no open vulnerabilities",
				Responses: kitResponses(kitNoFindingsTenant(), kitBase),
				Expect: map[string]map[string]any{
					VulnPath: {
						"/scanners/0/coverage_pct":          100,
						"/scanners/1/coverage_pct":          100,
						"/scanners/2/coverage_pct":          100,
						"/scanners/0/open_critical_present": false,
						"/scanners/1/open_high_present":     false,
						"/scanners/2/overdue_present":       false,
						"/scanners/2/open_low_count":        0,
					},
				},
			},
			{
				// GitLab lists the billable members only to Owners, so
				// whether anyone holds a role only in a subgroup or a
				// project is unknown, and the member count is left out.
				Name:      "token with the Maintainer role",
				Responses: kitMaintainerResponses(),
				Expect: map[string]map[string]any{
					AccessPath: {
						"/sign_in/mfa_required":                true,
						"/sign_in/sso_configured":              collectortest.Absent,
						"/members/members_present":             true,
						"/members/member_count":                collectortest.Absent,
						"/members/local_members_present":       true,
						"/members/local_mfa_coverage_pct":      collectortest.Absent,
						"/members/inactive_pct":                collectortest.Absent,
						"/admins/admins_present":               true,
						"/admins/local_admins_present":         true,
						"/admins/local_admin_mfa_coverage_pct": collectortest.Absent,
						"/credentials/credentials_present":     true,
						"/credentials/credential_count":        collectortest.Absent,
					},
					VulnPath: {
						"/scanners/0/coverage_pct":          25,
						"/scanners/0/open_critical_present": collectortest.Absent,
					},
				},
			},
			{
				Name:          "group not found",
				ExpectFailure: componentsdk.CodeConfigInvalid,
				Responses: []collectortest.Response{{
					URL:    kitBase + "/groups/" + kitGroup,
					Status: http.StatusNotFound,
					Body:   `{"message":"404 Group Not Found"}`,
				}},
			},
			{
				Name:      "project list redirects to another host",
				Responses: kitRedirectResponses(kitMirror),
				Expect: map[string]map[string]any{
					DetailedPath: {
						"/scope/included_project_count":       nil,
						"/posture/branch_protection_coverage": nil,
						"/webhooks/group_count":               1,
					},
					NormalizedPath: {
						"/repo_coverage_pct": nil,
					},
					AccessPath: {
						"/sign_in/mfa_required":            true,
						"/members/member_count":            5,
						"/credentials/credentials_present": true,
						"/credentials/credential_count":    collectortest.Absent,
					},
					VulnPath: {
						"/scanners/0/coverage_pct":          collectortest.Absent,
						"/scanners/0/open_critical_present": collectortest.Absent,
					},
				},
			},
			{
				Name:      "GitLab Free edition",
				Responses: kitFreeEditionResponses(),
				Expect: map[string]map[string]any{
					DetailedPath: {
						"/branch_protection_rules/approving_reviews":      nil,
						"/branch_protection_rules/merge_request_required": 25,
						"/webhooks/group_count":                           nil,
						"/audit_log":                                      nil,
						"/branch_protection_rules/signed_commits":         nil,
					},
					NormalizedPath: {
						"/branch_protection/signed_commits_pct":              collectortest.Absent,
						"/branch_protection/signed_commits_repository_count": collectortest.Absent,
					},
				},
			},
			{
				Name:      "GitLab Premium edition",
				Responses: kitResponses(kitPremiumTenant(), kitBase),
				Expect: map[string]map[string]any{
					DetailedPath: {
						"/security_features/secret_push_protection": nil,
						"/security_features/pipeline_required":      50,
						"/posture/security_features_coverage":       nil,
					},
					NormalizedPath: {
						"/branch_protection/status_checks_pct": 50,
					},
					VulnPath: {
						"/scanners/0/coverage_pct":          25,
						"/scanners/0/open_critical_present": collectortest.Absent,
						"/scanners/1/open_high_count":       collectortest.Absent,
					},
				},
			},
			{
				Name:      "subgroup",
				Responses: kitResponses(kitSubgroupTenant(), kitBase),
				Expect: map[string]map[string]any{
					AccessPath: {
						"/sign_in/mfa_required":                true,
						"/members/member_count":                4,
						"/members/inactive_pct":                collectortest.Absent,
						"/admins/local_admin_mfa_coverage_pct": 50,
						"/credentials/never_expiring_pct":      40,
						"/credentials/unrestricted_pct":        collectortest.Absent,
					},
					VulnPath: {
						"/scanners/0/open_critical_count": 1,
					},
				},
			},
			{
				Name:      "group restricted by IP address",
				Responses: kitResponses(kitIPRestrictedTenant(), kitBase),
				Expect: map[string]map[string]any{
					AccessPath: {
						"/credentials/credential_count":              5,
						"/credentials/unrestricted_credential_count": 0,
						"/credentials/unrestricted_pct":              0,
						"/credentials/write_access_pct":              60,
					},
				},
			},
			{
				// bob's custom role can manage the group's members, so he
				// counts as an admin beside the two Owners.
				Name:      "custom role that manages members",
				Responses: kitResponses(kitMemberManagerTenant(), kitBase),
				Expect: map[string]map[string]any{AccessPath: {
					"/admins/admin_count":       3,
					"/admins/admin_share_pct":   60,
					"/admins/local_admin_count": 3,
				}},
			},
			{
				Name:      "Guest on GitLab Ultimate",
				Responses: kitResponses(kitUltimateGuestTenant(), kitBase),
				Expect: map[string]map[string]any{
					AccessPath: {
						"/members/member_count":           6,
						"/members/inactive_member_count":  collectortest.Absent,
						"/members/inactive_pct":           collectortest.Absent,
						"/members/local_mfa_coverage_pct": collectortest.Absent,
					},
				},
			},
			{
				Name:      "inventories over their caps",
				Responses: kitOverTheCapsResponses(),
				// The project list stops at the cap, below the projects the
				// run assessed, so the project targets are not complete.
				Expect: map[string]map[string]any{
					DetailedPath: {
						"/projects/total_count": MaxProjects + 1,
						"/projects/truncated":   true,
						"/members/total_count":  MaxMembers + 1,
						"/members/truncated":    true,
					},
					kitResultPath: {
						"/targets/1/kind":     "project",
						"/targets/1/count":    MaxProjects,
						"/targets/1/complete": false,
					},
				},
			},
		}, kitRecordings(t, "gitlab-compliant", "gitlab-noncompliant")...),
		Required:    []string{"gitlab.groups.get"},
		Semantics:   kitSemantics,
		Waivers:     kitWaivers(),
		Omissions:   kitOmissions,
		Populations: kitPopulations,
		Operations:  kitOperations,
		// Checks that each gap a fault leaves records the faulted call.
		GapOperations: true,
	})
}

// TestCollectorKitSelfManaged checks a self-managed instance at a host and
// port of its own: the calls go there, and a redirect never carries the token
// anywhere else. The fault matrix runs once, in the GitLab.com suite, since
// the calls are the same.
func TestCollectorKitSelfManaged(t *testing.T) {
	config := kitConfig()
	config["base_url"] = "https://gitlab.example.com:8443/"
	collectortest.Run(t, collectortest.Suite{
		Spec:    Spec("test", "collectortest"),
		Name:    "gitlab-self-managed",
		Run:     Run,
		Config:  config,
		Secrets: kitSecrets(),
		Clock:   kitNow,
		Scenarios: []collectortest.Scenario{
			{Name: "clean", Responses: kitResponses(kitCleanTenant(), kitSelfManagedBase)},
			{
				Name:          "token rejected",
				ExpectFailure: componentsdk.CodeAuthFailed,
				Responses: []collectortest.Response{{
					URL:    kitSelfManagedBase + "/groups/" + kitGroup,
					Status: http.StatusUnauthorized,
					Body:   `{"error":"invalid_token","error_description":"Token is expired. You can either do re-authorization or token refresh."}`,
				}},
			},
		},
		Required:   []string{"gitlab.groups.get"},
		Semantics:  kitSemantics,
		Operations: kitOperations,
		Waivers: append(kitWaivers(),
			collectortest.Waiver{Check: "faults", Reason: kitSelfManagedReason, Expires: kitWaiverExpires},
			collectortest.Waiver{Check: "field_faults", Reason: kitSelfManagedReason, Expires: kitWaiverExpires},
			collectortest.Waiver{Check: "sensitivity", Reason: kitSelfManagedReason, Expires: kitWaiverExpires},
		),
	})
}

// kitRecordings loads the scenarios TestRecord in record_test.go records
// from the gitlab sandboxes, and logs each one not recorded yet.
func kitRecordings(t *testing.T, names ...string) []collectortest.Scenario {
	t.Helper()
	var out []collectortest.Scenario
	for _, name := range names {
		path := filepath.Join("testdata", "recordings", name+".json")
		sc, err := collectortest.LoadScenario(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			t.Logf("no recording at %s yet", path)
		case err != nil:
			t.Fatal(err)
		default:
			out = append(out, sc)
		}
	}
	return out
}
