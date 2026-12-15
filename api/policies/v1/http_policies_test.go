package v1

import (
	"context"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

func TestHTTPPolicyWarnings(t *testing.T) {
	tests := []struct {
		name     string
		module   string
		warnings admission.Warnings
	}{
		{"http", "http://example.com/policy.wasm", admission.Warnings{"spec.module: " + httpPolicyWarning}},
		{"https", "https://example.com/policy.wasm", admission.Warnings{"spec.module: " + httpPolicyWarning}},
		{"https upper case", "HTTPS://example.com/policy.wasm", admission.Warnings{"spec.module: " + httpPolicyWarning}},
		{"registry", "registry://ghcr.io/kubewarden/tests/pod-privileged:v0.2.5", nil},
		{"no scheme", "ghcr.io/kubewarden/tests/pod-privileged:v0.2.5", nil},
		{"file", "file:///policies/policy.wasm", nil},
		{"not a URL", "https://example.com/%zz", nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy := NewClusterAdmissionPolicyFactory().Build()
			policy.Spec.Module = test.module

			assert.Equal(t, test.warnings, httpPolicyWarnings(policy))
		})
	}
}

func TestHTTPPolicyGroupWarnings(t *testing.T) {
	policyGroup := NewClusterAdmissionPolicyGroupFactory().Build()
	policyGroup.Spec.Policies["b_https"] = PolicyGroupMemberWithContext{
		PolicyGroupMember: PolicyGroupMember{Module: "https://example.com/b.wasm"},
	}
	policyGroup.Spec.Policies["a_http"] = PolicyGroupMemberWithContext{
		PolicyGroupMember: PolicyGroupMember{Module: "http://example.com/a.wasm"},
	}

	assert.Equal(t, admission.Warnings{
		"spec.policies[a_http].module: " + httpPolicyWarning,
		"spec.policies[b_https].module: " + httpPolicyWarning,
	}, httpPolicyGroupWarnings(policyGroup))
}

func TestHTTPPolicyWarningsFromValidators(t *testing.T) {
	const module = "https://example.com/policy.wasm"
	policyWarning := admission.Warnings{"spec.module: " + httpPolicyWarning}
	memberWarning := admission.Warnings{"spec.policies[" + podPrivilegedPolicyName + "].module: " + httpPolicyWarning}

	admissionPolicy := NewAdmissionPolicyFactory().Build()
	admissionPolicy.Spec.Module = module
	clusterAdmissionPolicy := NewClusterAdmissionPolicyFactory().Build()
	clusterAdmissionPolicy.Spec.Module = module
	admissionPolicyGroup := NewAdmissionPolicyGroupFactory().Build()
	admissionPolicyGroup.Spec.Policies[podPrivilegedPolicyName] = PolicyGroupMember{Module: module}
	clusterAdmissionPolicyGroup := NewClusterAdmissionPolicyGroupFactory().Build()
	clusterAdmissionPolicyGroup.Spec.Policies = PolicyGroupMembersWithContext{
		podPrivilegedPolicyName: {PolicyGroupMember: PolicyGroupMember{Module: module}},
	}
	clusterAdmissionPolicyGroup.Spec.Expression = podPrivilegedPolicyName + "()"

	tests := []struct {
		name     string
		validate func(ctx context.Context) (admission.Warnings, error)
		warnings admission.Warnings
	}{
		{"AdmissionPolicy create", func(ctx context.Context) (admission.Warnings, error) {
			validator := admissionPolicyValidator{logger: logr.Discard()}
			return validator.ValidateCreate(ctx, admissionPolicy)
		}, policyWarning},
		{"AdmissionPolicy update", func(ctx context.Context) (admission.Warnings, error) {
			validator := admissionPolicyValidator{logger: logr.Discard()}
			return validator.ValidateUpdate(ctx, admissionPolicy, admissionPolicy)
		}, policyWarning},
		{"ClusterAdmissionPolicy create", func(ctx context.Context) (admission.Warnings, error) {
			validator := clusterAdmissionPolicyValidator{logger: logr.Discard()}
			return validator.ValidateCreate(ctx, clusterAdmissionPolicy)
		}, policyWarning},
		{"ClusterAdmissionPolicy update", func(ctx context.Context) (admission.Warnings, error) {
			validator := clusterAdmissionPolicyValidator{logger: logr.Discard()}
			return validator.ValidateUpdate(ctx, clusterAdmissionPolicy, clusterAdmissionPolicy)
		}, policyWarning},
		{"AdmissionPolicyGroup create", func(ctx context.Context) (admission.Warnings, error) {
			validator := admissionPolicyGroupValidator{logger: logr.Discard()}
			return validator.ValidateCreate(ctx, admissionPolicyGroup)
		}, memberWarning},
		{"AdmissionPolicyGroup update", func(ctx context.Context) (admission.Warnings, error) {
			validator := admissionPolicyGroupValidator{logger: logr.Discard()}
			return validator.ValidateUpdate(ctx, admissionPolicyGroup, admissionPolicyGroup)
		}, memberWarning},
		{"ClusterAdmissionPolicyGroup create", func(ctx context.Context) (admission.Warnings, error) {
			validator := clusterAdmissionPolicyGroupValidator{logger: logr.Discard()}
			return validator.ValidateCreate(ctx, clusterAdmissionPolicyGroup)
		}, memberWarning},
		{"ClusterAdmissionPolicyGroup update", func(ctx context.Context) (admission.Warnings, error) {
			validator := clusterAdmissionPolicyGroupValidator{logger: logr.Discard()}
			return validator.ValidateUpdate(ctx, clusterAdmissionPolicyGroup, clusterAdmissionPolicyGroup)
		}, memberWarning},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			warnings, err := test.validate(t.Context())
			require.NoError(t, err)
			assert.Equal(t, test.warnings, warnings)
		})
	}
}

func TestHTTPPolicyWarningsWithValidationErrors(t *testing.T) {
	validator := clusterAdmissionPolicyValidator{logger: logr.Discard()}
	policy := NewClusterAdmissionPolicyFactory().WithPolicyServer("").Build()
	policy.Spec.Module = "https://example.com/policy.wasm"
	policy.Spec.Rules = nil

	warnings, err := validator.ValidateCreate(t.Context(), policy)
	require.Error(t, err)
	assert.Equal(t, admission.Warnings{"spec.module: " + httpPolicyWarning}, warnings)
}
