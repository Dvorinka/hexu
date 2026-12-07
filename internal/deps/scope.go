package deps

// scopeEdge is one dependency edge of a lockfile graph. Optional edges come
// from optionalDependencies.
type scopeEdge struct {
	to       string
	optional bool
}

// scopeRoot is a package an importer or workspace declares directly, with
// the scope of the section that declares it.
type scopeRoot struct {
	node  string
	scope string
}

// propagateScopes gives every package reachable from roots the strongest
// scope (runtime > peer > optional > development > build) of any path to
// it. An optional edge caps a path at optional, so a development root keeps
// its whole subtree development. Packages that no path reaches are absent.
func propagateScopes(roots []scopeRoot, edges map[string][]scopeEdge) map[string]string {
	best := map[string]string{}
	var queue []string
	visit := func(node, scope string) {
		if pnpmScopeRank(scope) > pnpmScopeRank(best[node]) {
			best[node] = scope
			queue = append(queue, node)
		}
	}
	for _, root := range roots {
		visit(root.node, root.scope)
	}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		for _, edge := range edges[node] {
			scope := best[node]
			if edge.optional && pnpmScopeRank(scope) > pnpmScopeRank(ScopeOptional) {
				scope = ScopeOptional
			}
			visit(edge.to, scope)
		}
	}
	return best
}
