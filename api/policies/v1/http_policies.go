package v1

import (
	"fmt"
	"maps"
	"net/url"
	"slices"

	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// TODO
// The http:// and https:// policy modules are deprecated. When the support is
// removed from policy-server, delete this file and its callers.

const httpPolicyWarning = "the http:// and https:// schemes are deprecated. " +
	`The PolicyServer loads the module only if its env sets KUBEWARDEN_ENABLE_HTTP_POLICIES to "true". ` +
	"Move the policy to an OCI registry and use registry:// instead"

func httpPolicyWarnings(policy Policy) admission.Warnings {
	return httpModuleWarnings(field.NewPath("spec", "module"), policy.GetModule())
}

func httpPolicyGroupWarnings(policyGroup PolicyGroup) admission.Warnings {
	var warnings admission.Warnings
	members := policyGroup.GetPolicyGroupMembersWithContext()
	for _, name := range slices.Sorted(maps.Keys(members)) {
		modulePath := field.NewPath("spec", "policies").Key(name).Child("module")
		warnings = append(warnings, httpModuleWarnings(modulePath, members[name].Module)...)
	}

	return warnings
}

func httpModuleWarnings(modulePath *field.Path, module string) admission.Warnings {
	// A module that does not parse is not an http(s) module, and policy-server
	// reports the parse error.
	moduleURL, err := url.Parse(module)
	if err != nil || (moduleURL.Scheme != "http" && moduleURL.Scheme != "https") {
		return nil
	}

	return admission.Warnings{fmt.Sprintf("%s: %s", modulePath, httpPolicyWarning)}
}
