if err := rm.selectGrant(ctx, r.ko, input, resp); err != nil {
	return nil, err
}
