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

"""Declares the structure of the bootstrapped resources and provides a loader
for them.
"""

import logging
import time
from dataclasses import dataclass, field

import boto3
from acktest import resources
from acktest.bootstrapping import Bootstrappable, Resources
from acktest.bootstrapping.iam import Role
from e2e import bootstrap_directory

DATA_LAKE_ADMIN_PROPAGATION_SECONDS = 10


def _caller_role_arn(region: str) -> str:
    caller_arn = boto3.client("sts", region_name=region).get_caller_identity()["Arn"]
    if ":assumed-role/" not in caller_arn:
        return caller_arn
    role_name = caller_arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return boto3.client("iam", region_name=region).get_role(RoleName=role_name)["Role"]["Arn"]


@dataclass
class DataLakeAdmin(Bootstrappable):
    """Registers the test role as a Lake Formation data lake administrator so
    the controller, which runs with the same role, can grant and revoke
    database permissions. The registration is removed on cleanup only if this
    bootstrap added it.
    """
    # Outputs
    principal_arn: str = field(default="", init=False)
    added: bool = field(default=False, init=False)

    @property
    def lakeformation_client(self):
        return boto3.client("lakeformation", region_name=self.region)

    def bootstrap(self):
        super().bootstrap()
        self.principal_arn = _caller_role_arn(self.region)
        settings = self.lakeformation_client.get_data_lake_settings()["DataLakeSettings"]
        admins = settings.get("DataLakeAdmins", [])
        if any(a["DataLakePrincipalIdentifier"] == self.principal_arn for a in admins):
            logging.info(f"{self.principal_arn} is already a data lake administrator")
            return
        settings["DataLakeAdmins"] = admins + [{"DataLakePrincipalIdentifier": self.principal_arn}]
        self.lakeformation_client.put_data_lake_settings(DataLakeSettings=settings)
        self.added = True
        time.sleep(DATA_LAKE_ADMIN_PROPAGATION_SECONDS)

    def cleanup(self):
        super().cleanup()
        if not self.added:
            return
        settings = self.lakeformation_client.get_data_lake_settings()["DataLakeSettings"]
        settings["DataLakeAdmins"] = [
            a for a in settings.get("DataLakeAdmins", [])
            if a["DataLakePrincipalIdentifier"] != self.principal_arn
        ]
        self.lakeformation_client.put_data_lake_settings(DataLakeSettings=settings)
        self.added = False


@dataclass
class GlueDatabase(Bootstrappable):
    # Inputs
    name_prefix: str

    # Outputs
    name: str = field(init=False)

    def __post_init__(self):
        self.name = resources.random_suffix_name(self.name_prefix, 48, delimiter="_")

    @property
    def glue_client(self):
        return boto3.client("glue", region_name=self.region)

    def bootstrap(self):
        super().bootstrap()
        self.glue_client.create_database(DatabaseInput={
            "Name": self.name,
            "Description": "Created by the ACK Lake Formation controller e2e tests",
        })

    def cleanup(self):
        super().cleanup()
        try:
            self.glue_client.delete_database(Name=self.name)
        except self.glue_client.exceptions.EntityNotFoundException:
            pass


@dataclass
class BootstrapResources(Resources):
    # Field order matters: cleanup runs in reverse, so the admin registration
    # is removed after the database.
    Admin: DataLakeAdmin
    Database: GlueDatabase
    PrincipalRole: Role

_bootstrap_resources = None

def get_bootstrap_resources(bootstrap_file_name: str = "bootstrap.pkl") -> BootstrapResources:
    global _bootstrap_resources
    if _bootstrap_resources is None:
        _bootstrap_resources = BootstrapResources.deserialize(bootstrap_directory, bootstrap_file_name=bootstrap_file_name)
    return _bootstrap_resources
