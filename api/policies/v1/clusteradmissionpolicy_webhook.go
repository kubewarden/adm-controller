/*
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1

import (
	"context"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/go-logr/logr"
	"github.com/kubewarden/adm-controller/internal/constants"
)

// SetupWebhookWithManager registers the ClusterAdmissionPolicy webhook with the controller manager.
func (r *ClusterAdmissionPolicy) SetupWebhookWithManager(mgr ctrl.Manager) error {
	logger := mgr.GetLogger().WithName("clusteradmissionpolicy-webhook")

	err := ctrl.NewWebhookManagedBy(mgr, r).
		WithDefaulter(&clusterAdmissionPolicyDefaulter{
			logger: logger,
		}).
		WithValidator(&clusterAdmissionPolicyValidator{
			logger: logger,
		}).
		Complete()
	if err != nil {
		return fmt.Errorf("failed enrolling webhook with manager: %w", err)
	}

	return nil
}

//+kubebuilder:webhook:path=/mutate-policies-kubewarden-io-v1-clusteradmissionpolicy,mutating=true,failurePolicy=fail,sideEffects=None,groups=policies.kubewarden.io,resources=clusteradmissionpolicies,verbs=create;update,versions=v1,name=mclusteradmissionpolicy.kb.io,admissionReviewVersions={v1,v1beta1}

// clusterAdmissionPolicyDefaulter sets default values of ClusterAdmissionPolicy objects when they are created or updated.
type clusterAdmissionPolicyDefaulter struct {
	logger logr.Logger
}

// Default implements webhook.CustomDefaulter so a webhook will be registered for the type.
func (d *clusterAdmissionPolicyDefaulter) Default(_ context.Context, clusterAdmissionPolicy *ClusterAdmissionPolicy) error {
	d.logger.Info("Defaulting ClusterAdmissionPolicy", "name", clusterAdmissionPolicy.GetName())

	if clusterAdmissionPolicy.Spec.PolicyServer == "" {
		clusterAdmissionPolicy.Spec.PolicyServer = constants.DefaultPolicyServer
	}

	return nil
}

//+kubebuilder:webhook:path=/validate-policies-kubewarden-io-v1-clusteradmissionpolicy,mutating=false,failurePolicy=fail,sideEffects=None,groups=policies.kubewarden.io,resources=clusteradmissionpolicies,verbs=create;update,versions=v1,name=vclusteradmissionpolicy.kb.io,admissionReviewVersions={v1,v1beta1}

// clusterAdmissionPolicyValidator validates ClusterAdmissionPolicy objects when they are created, updated, or deleted.
type clusterAdmissionPolicyValidator struct {
	logger logr.Logger
}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type.
func (v *clusterAdmissionPolicyValidator) ValidateCreate(_ context.Context, clusterAdmissionPolicy *ClusterAdmissionPolicy) (admission.Warnings, error) {
	v.logger.Info("Validating ClusterAdmissionPolicy creation", "name", clusterAdmissionPolicy.GetName())

	warnings := httpPolicyWarnings(clusterAdmissionPolicy)
	allErrors := validatePolicyCreate(clusterAdmissionPolicy)
	if len(allErrors) != 0 {
		return warnings, prepareInvalidAPIError(clusterAdmissionPolicy, allErrors)
	}

	return warnings, nil
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type.
func (v *clusterAdmissionPolicyValidator) ValidateUpdate(_ context.Context, oldClusterAdmissionPolicy, newClusterAdmissionPolicy *ClusterAdmissionPolicy) (admission.Warnings, error) {
	v.logger.Info("Validating ClusterAdmissionPolicy update", "name", newClusterAdmissionPolicy.GetName())

	warnings := httpPolicyWarnings(newClusterAdmissionPolicy)
	allErrors := validatePolicyUpdate(oldClusterAdmissionPolicy, newClusterAdmissionPolicy)
	if len(allErrors) != 0 {
		return warnings, prepareInvalidAPIError(newClusterAdmissionPolicy, allErrors)
	}

	return warnings, nil
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type.
func (v *clusterAdmissionPolicyValidator) ValidateDelete(_ context.Context, clusterAdmissionPolicy *ClusterAdmissionPolicy) (admission.Warnings, error) {
	v.logger.Info("Validating ClusterAdmissionPolicy delete", "name", clusterAdmissionPolicy.GetName())

	return nil, nil
}
