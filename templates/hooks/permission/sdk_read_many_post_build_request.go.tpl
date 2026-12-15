// Setting Principal as well would return effective, not explicit, grants.
// Never issue an unfiltered list for an unsupported or missing resource.
target, err := grantTargetFor(r.ko)
if err != nil {
	return nil, err
}
input.Resource = &target.Resource
