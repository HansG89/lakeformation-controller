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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	ackv1alpha1 "github.com/aws-controllers-k8s/runtime/apis/core/v1alpha1"
	ackerr "github.com/aws-controllers-k8s/runtime/pkg/errors"
	ackmetrics "github.com/aws-controllers-k8s/runtime/pkg/metrics"
	"github.com/aws/aws-sdk-go-v2/aws"
	svcsdk "github.com/aws/aws-sdk-go-v2/service/lakeformation"
	svcsdktypes "github.com/aws/aws-sdk-go-v2/service/lakeformation/types"

	svcapitypes "github.com/aws-controllers-k8s/lakeformation-controller/apis/v1alpha1"
)

func strSlice(vals ...string) []*string {
	out := make([]*string, 0, len(vals))
	for _, v := range vals {
		out = append(out, aws.String(v))
	}
	return out
}

func testPermissionManager(t *testing.T, handler http.HandlerFunc) *resourceManager {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return &resourceManager{
		sdkapi: svcsdk.New(svcsdk.Options{
			Region: "eu-central-1", Credentials: aws.AnonymousCredentials{}, BaseEndpoint: aws.String(server.URL),
		}),
		metrics: ackmetrics.NewMetrics("lakeformation"),
	}
}

func databasePermission(principal string) *resource {
	return &resource{ko: &svcapitypes.Permission{Spec: svcapitypes.PermissionSpec{
		Principal:   &svcapitypes.DataLakePrincipal{DataLakePrincipalIdentifier: aws.String(principal)},
		Resource:    &svcapitypes.Resource{Database: &svcapitypes.DatabaseResource{Name: aws.String("analytics")}},
		Permissions: strSlice("DESCRIBE"),
	}}}
}

func TestPermissionReadFindsExplicitDatabaseGrantOnLaterPage(t *testing.T) {
	rm := testPermissionManager(t, func(w http.ResponseWriter, r *http.Request) {
		var input svcsdk.ListPermissionsInput
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if input.Principal != nil || aws.ToString(input.CatalogId) != "123456789012" ||
			input.Resource == nil || input.Resource.Database == nil ||
			aws.ToString(input.Resource.Database.CatalogId) != "210987654321" ||
			aws.ToString(input.Resource.Database.Name) != "analytics" {
			t.Errorf("expected a resource-only database lookup, got %+v", input)
		}
		switch aws.ToString(input.NextToken) {
		case "":
			_, _ = w.Write([]byte(`{"NextToken":"page2","PrincipalResourcePermissions":[
				{"Principal":{"DataLakePrincipalIdentifier":"other"},"Permissions":["ALL"]}]}`))
		case "page2":
			_, _ = w.Write([]byte(`{"PrincipalResourcePermissions":[
				{"Principal":{"DataLakePrincipalIdentifier":"analyst"},"Permissions":["DESCRIBE"]}]}`))
		default:
			t.Errorf("unexpected pagination token: %s", *input.NextToken)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	desired := databasePermission("analyst")
	desired.ko.Spec.CatalogID = aws.String("123456789012")
	desired.ko.Spec.Resource.Database.CatalogID = aws.String("210987654321")
	observed, err := rm.sdkFind(t.Context(), desired)
	if err != nil {
		t.Fatal(err)
	}
	if delta := newResourceDelta(desired, observed); delta.DifferentAt("Spec") {
		t.Fatalf("unexpected grant delta: %v", delta)
	}
}

func TestPermissionReadRejectsIncompleteIdentity(t *testing.T) {
	db := &svcapitypes.Resource{Database: &svcapitypes.DatabaseResource{Name: aws.String("analytics")}}
	principal := &svcapitypes.DataLakePrincipal{DataLakePrincipalIdentifier: aws.String("analyst")}
	for name, spec := range map[string]svcapitypes.PermissionSpec{
		"empty resource":   {Resource: &svcapitypes.Resource{}, Principal: principal},
		"unnamed database": {Resource: &svcapitypes.Resource{Database: &svcapitypes.DatabaseResource{}}, Principal: principal},
		"empty principal":  {Resource: db, Principal: &svcapitypes.DataLakePrincipal{}},
	} {
		t.Run(name, func(t *testing.T) {
			rm := &resourceManager{}
			_, err := rm.sdkFind(t.Context(), &resource{ko: &svcapitypes.Permission{Spec: spec}})
			var terminal *ackerr.TerminalError
			if !errors.As(err, &terminal) {
				t.Fatalf("expected a terminal error before calling AWS, got %v", err)
			}
		})
	}
}

func TestSelectGrantAdoption(t *testing.T) {
	const iam = "IAM_ALLOWED_PRINCIPALS"
	for _, tc := range []struct {
		name      string
		principal string
		granted   svcsdktypes.Permission
		managed   bool
		condition *svcapitypes.Condition
	}{
		{name: "default IAM grant requires adoption", principal: iam, granted: svcsdktypes.PermissionAll},
		{name: "creator requires adoption", principal: "arn:aws:iam::123456789012:role/creator", granted: svcsdktypes.PermissionAll},
		{name: "insufficient grant", principal: iam, granted: svcsdktypes.PermissionAlter},
		{name: "already managed", principal: iam, granted: svcsdktypes.PermissionAll, managed: true},
		{name: "conditional grant", principal: iam, granted: svcsdktypes.PermissionAll, condition: &svcapitypes.Condition{Expression: aws.String("tag=value")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			desired := databasePermission(tc.principal)
			desired.ko.Spec.Condition = tc.condition
			if tc.managed {
				desired.ko.Status.ACKResourceMetadata = &ackv1alpha1.ResourceMetadata{}
			}
			rm := testPermissionManager(t, func(w http.ResponseWriter, r *http.Request) {
				resp := svcsdk.ListPermissionsOutput{
					PrincipalResourcePermissions: []svcsdktypes.PrincipalResourcePermissions{{
						Principal:   &svcsdktypes.DataLakePrincipal{DataLakePrincipalIdentifier: &tc.principal},
						Permissions: []svcsdktypes.Permission{tc.granted},
					}},
				}
				if err := json.NewEncoder(w).Encode(resp); err != nil {
					t.Error(err)
				}
			})
			observed, err := rm.ReadOne(t.Context(), desired)
			if err != nil {
				t.Fatal(err)
			}
			if got := rm.concreteResource(observed).ko.Spec.Permissions; len(got) != 1 || aws.ToString(got[0]) != string(tc.granted) {
				t.Fatalf("expected the existing %s grant, got %v", tc.granted, aws.ToStringSlice(got))
			}
		})
	}
}

// Deleting the Glue database first leaves ListPermissions with an empty
// result (verified live), so the finalizer can be removed without a revoke.
func TestPermissionReadDeletedDatabaseIsNotFound(t *testing.T) {
	rm := testPermissionManager(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"PrincipalResourcePermissions":[]}`))
	})
	if _, err := rm.ReadOne(t.Context(), databasePermission("analyst")); err != ackerr.NotFound {
		t.Fatalf("expected ACK NotFound, got %v", err)
	}
}
