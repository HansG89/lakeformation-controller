# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License"). You may
# not use this file except in compliance with the License. A copy of the
# License is located at
#
#	 http://aws.amazon.com/apache2.0/
#
# or in the "license" file accompanying this file. This file is distributed
# on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
# express or implied. See the License for the specific language governing
# permissions and limitations under the License.

"""Integration tests for the Lake Formation Permission resource.
"""

import logging
import time

import pytest
from acktest.k8s import condition
from acktest.k8s import resource as k8s
from acktest.resources import random_suffix_name
from e2e import CRD_GROUP, CRD_VERSION, load_lakeformation_resource, service_marker
from e2e.bootstrap_resources import get_bootstrap_resources
from e2e.replacement_values import REPLACEMENT_VALUES

RESOURCE_PLURAL = "permissions"

CREATE_WAIT_AFTER_SECONDS = 10
UPDATE_WAIT_AFTER_SECONDS = 10
DELETE_WAIT_AFTER_SECONDS = 10


def get_database_permissions(lakeformation_client, principal_arn: str, database_name: str):
    """Returns the explicit database permissions and grantable permissions
    granted to a principal, as two sets.

    The list is filtered by resource only. With a Principal filter,
    ListPermissions returns effective permissions, which include the
    database's IAM_ALLOWED_PRINCIPALS grant.
    """
    permissions, grantable = set(), set()
    kwargs = {
        "Resource": {"Database": {"Name": database_name}},
    }
    while True:
        resp = lakeformation_client.list_permissions(**kwargs)
        for entry in resp.get("PrincipalResourcePermissions", []):
            if entry.get("Principal", {}).get("DataLakePrincipalIdentifier") != principal_arn:
                continue
            if entry.get("Resource", {}).get("Database", {}).get("Name") != database_name:
                continue
            permissions.update(entry.get("Permissions", []))
            grantable.update(entry.get("PermissionsWithGrantOption", []))
        token = resp.get("NextToken")
        if not token:
            return permissions, grantable
        kwargs["NextToken"] = token


@pytest.fixture(scope="module")
def database_permission():
    resources = get_bootstrap_resources()
    permission_name = random_suffix_name("database-permission", 32)

    replacements = REPLACEMENT_VALUES.copy()
    replacements["PERMISSION_NAME"] = permission_name
    replacements["PRINCIPAL_ARN"] = resources.PrincipalRole.arn
    replacements["DATABASE_NAME"] = resources.Database.name

    resource_data = load_lakeformation_resource(
        "permission",
        additional_replacements=replacements,
    )
    logging.debug(resource_data)

    ref = k8s.CustomResourceReference(
        CRD_GROUP, CRD_VERSION, RESOURCE_PLURAL,
        permission_name, namespace="default",
    )
    k8s.create_custom_resource(ref, resource_data)
    time.sleep(CREATE_WAIT_AFTER_SECONDS)
    cr = k8s.wait_resource_consumed_by_controller(ref)

    assert cr is not None
    assert k8s.get_resource_exists(ref)

    yield ref, cr

    if k8s.get_resource_exists(ref):
        _, deleted = k8s.delete_custom_resource(ref, 3, DELETE_WAIT_AFTER_SECONDS)
        assert deleted


@service_marker
@pytest.mark.canary
class TestPermission:
    def test_create_update_delete(self, lakeformation_client, database_permission):
        ref, _ = database_permission
        resources = get_bootstrap_resources()
        principal_arn = resources.PrincipalRole.arn
        database_name = resources.Database.name

        assert k8s.wait_on_condition(ref, condition.CONDITION_TYPE_RESOURCE_SYNCED, "True", wait_periods=5)
        permissions, grantable = get_database_permissions(
            lakeformation_client, principal_arn, database_name)
        assert permissions == {"DESCRIBE"}
        assert grantable == set()

        k8s.patch_custom_resource(ref, {"spec": {"permissions": ["ALTER", "DESCRIBE"]}})
        time.sleep(UPDATE_WAIT_AFTER_SECONDS)
        assert k8s.wait_on_condition(ref, condition.CONDITION_TYPE_RESOURCE_SYNCED, "True", wait_periods=5)
        permissions, grantable = get_database_permissions(
            lakeformation_client, principal_arn, database_name)
        assert permissions == {"ALTER", "DESCRIBE"}
        assert grantable == set()

        k8s.patch_custom_resource(ref, {"spec": {"permissions": ["DESCRIBE"]}})
        time.sleep(UPDATE_WAIT_AFTER_SECONDS)
        assert k8s.wait_on_condition(ref, condition.CONDITION_TYPE_RESOURCE_SYNCED, "True", wait_periods=5)
        permissions, _ = get_database_permissions(
            lakeformation_client, principal_arn, database_name)
        assert permissions == {"DESCRIBE"}

        _, deleted = k8s.delete_custom_resource(ref, 3, DELETE_WAIT_AFTER_SECONDS)
        assert deleted
        permissions, grantable = get_database_permissions(
            lakeformation_client, principal_arn, database_name)
        assert permissions == set()
        assert grantable == set()
