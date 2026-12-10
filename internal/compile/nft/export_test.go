package nft

import "testing"

// WalkCheck, when set, is run on every table the compiler's tests compile: the simulator's walker
// sets it, so each line a test makes is one the walker reads (A-2263).
var WalkCheck func(*testing.T, *Output)
