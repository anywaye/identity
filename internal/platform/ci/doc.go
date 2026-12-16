// Package ci holds the framework and source-shape invariants that are checked
// once in the CI-only tier (bin/ci-invariant), not on every local behaviour
// run. Every test file here is behind the ci_invariant build tag; this file is
// untagged so the package still exists when the tier is compiled out.
package ci
