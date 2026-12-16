// Package ci holds the framework and source-shape invariants that are checked
// once in the verification tier (bin/verify), not on every local behaviour
// run. Every test file here is behind the ci_invariant build tag; this file is
// untagged so the package still exists when the tier is compiled out.
package ci
