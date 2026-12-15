# ACK service controller for AWS Lake Formation

This repository contains source code for the AWS Controllers for Kubernetes
(ACK) service controller for AWS Lake Formation.

Please [log issues][ack-issues] and feedback on the main AWS Controllers for
Kubernetes Github project.

[ack-issues]: https://github.com/aws/aws-controllers-k8s/issues

## Lake Formation permissions

`Permission` manages an explicit grant to a principal. Currently the only
supported target is a named database:

```yaml
apiVersion: lakeformation.services.k8s.aws/v1alpha1
kind: Permission
metadata:
  name: analytics-describe
spec:
  principal:
    dataLakePrincipalIdentifier: arn:aws:iam::123456789012:role/analyst
  resource:
    database:
      name: analytics
  permissions:
    - DESCRIBE
```

Use one `Permission` per principal and database in a catalog. Put all grants
for that pair in the same object. Separate objects can revoke each other's
permissions. Only the permission lists can be updated in place. The principal
and resource are immutable, and the optional `spec.catalogID` and
`spec.condition` cannot be added, changed or removed after creation.

ACK requires explicit adoption of existing grants, including the default
`ALL` grant for `IAM_ALLOWED_PRINCIPALS`. Once ACK manages that grant,
requesting only `DESCRIBE` can remove `ALL`, and deleting the object normally
revokes the grant. Leave it unmanaged to preserve IAM-only access.

Kubernetes RBAC applies to `permissions`, not to the target inside
`spec.resource`. An [IAMRoleSelector](https://aws-controllers-k8s.github.io/docs/guides/cross-account)
can select the controller's AWS role by namespace or labels, but it does not
inspect `spec.resource`. The role's permissions determine which AWS operations
are allowed.

## Contributing

We welcome community contributions and pull requests.

See our [contribution guide](/CONTRIBUTING.md) for more information on how to
report issues, set up a development environment, and submit code.

We adhere to the [Amazon Open Source Code of Conduct][coc].

You can also learn more about our [Governance](/GOVERNANCE.md) structure.

[coc]: https://aws.github.io/code-of-conduct

## License

This project is [licensed](/LICENSE) under the Apache-2.0 License.
