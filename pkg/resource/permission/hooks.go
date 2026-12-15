// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"). You may
// not use this file except in compliance with the License. A copy of the
// License is located at
//
//     http://aws.amazon.com/apache2.0/
//
// or in the "license" file accompanying this file. This file is distributed
// on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
// express or implied. See the License for the specific language governing
// permissions and limitations under the License.

package permission

import (
	"context"
	"errors"

	ackcompare "github.com/aws-controllers-k8s/runtime/pkg/compare"
	ackerr "github.com/aws-controllers-k8s/runtime/pkg/errors"
	"github.com/aws/aws-sdk-go-v2/aws"
	svcsdk "github.com/aws/aws-sdk-go-v2/service/lakeformation"
	svcsdktypes "github.com/aws/aws-sdk-go-v2/service/lakeformation/types"

	svcapitypes "github.com/aws-controllers-k8s/lakeformation-controller/apis/v1alpha1"
	"github.com/aws-controllers-k8s/lakeformation-controller/pkg/permission"
)

func (rm *resourceManager) customUpdatePermission(
	ctx context.Context,
	desired *resource,
	latest *resource,
	delta *ackcompare.Delta,
) (*resource, error) {
	target, err := grantTargetFor(desired.ko)
	if err != nil {
		return nil, err
	}
	err = permission.UpdatePermissions(
		ctx, rm.sdkapi, rm.metrics, target,
		desired.ko.Spec.Permissions, latest.ko.Spec.Permissions,
		desired.ko.Spec.PermissionsWithGrantOption, latest.ko.Spec.PermissionsWithGrantOption,
	)
	if err != nil {
		return nil, err
	}

	ko := desired.ko.DeepCopy()
	rm.setStatusDefaults(ko)
	return &resource{ko}, nil
}

// selectGrant narrows the response before the generated mapper copies its first
// row. The resource-only filter can return many pages of other principals.
func (rm *resourceManager) selectGrant(
	ctx context.Context,
	desired *svcapitypes.Permission,
	input *svcsdk.ListPermissionsInput,
	resp *svcsdk.ListPermissionsOutput,
) error {
	principal := *desired.Spec.Principal.DataLakePrincipalIdentifier
	page := resp
	for {
		grant, found := permission.MatchPrincipal(page.PrincipalResourcePermissions, principal)
		if found {
			// Only the default IAM_ALLOWED_PRINCIPALS grant may bypass adoption.
			if desired.Status.ACKResourceMetadata == nil && principal == "IAM_ALLOWED_PRINCIPALS" &&
				desired.Spec.Condition == nil && grant.Condition == nil &&
				permission.PermissionsCovered(desired.Spec.Permissions, permission.SDKPermissionsToStrings(grant.Permissions)) &&
				permission.PermissionsCovered(desired.Spec.PermissionsWithGrantOption, permission.SDKPermissionsToStrings(grant.PermissionsWithGrantOption)) {
				return ackerr.NotFound
			}
			// Keep the requested identity even when AWS fills in a default catalog ID.
			grant.Resource = input.Resource
			resp.PrincipalResourcePermissions = []svcsdktypes.PrincipalResourcePermissions{grant}
			return nil
		}
		if aws.ToString(page.NextToken) == "" {
			return ackerr.NotFound
		}
		if aws.ToString(input.NextToken) == *page.NextToken {
			return errors.New("ListPermissions returned a repeated pagination token")
		}
		input.NextToken = page.NextToken
		next, err := rm.sdkapi.ListPermissions(ctx, input)
		rm.metrics.RecordAPICall("READ_MANY", "ListPermissions", err)
		if err != nil {
			return err
		}
		page = next
	}
}

// grantTargetFor uses the same explicit grant identity for reads and updates.
func grantTargetFor(ko *svcapitypes.Permission) (permission.GrantTarget, error) {
	if ko.Spec.Resource == nil || ko.Spec.Resource.Database == nil || aws.ToString(ko.Spec.Resource.Database.Name) == "" {
		return permission.GrantTarget{}, ackerr.NewTerminalError(errors.New("spec.resource.database.name is required"))
	}
	if ko.Spec.Principal == nil || aws.ToString(ko.Spec.Principal.DataLakePrincipalIdentifier) == "" {
		return permission.GrantTarget{}, ackerr.NewTerminalError(errors.New("spec.principal.dataLakePrincipalIdentifier is required"))
	}
	db := ko.Spec.Resource.Database
	target := permission.GrantTarget{
		CatalogID: ko.Spec.CatalogID,
		Principal: svcsdktypes.DataLakePrincipal{
			DataLakePrincipalIdentifier: ko.Spec.Principal.DataLakePrincipalIdentifier,
		},
		Resource: svcsdktypes.Resource{
			Database: &svcsdktypes.DatabaseResource{
				CatalogId: db.CatalogID,
				Name:      db.Name,
			},
		},
	}
	if ko.Spec.Condition != nil {
		target.Condition = &svcsdktypes.Condition{
			Expression: ko.Spec.Condition.Expression,
		}
	}
	return target, nil
}
