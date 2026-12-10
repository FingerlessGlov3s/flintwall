// Package nfgen reads nf_tables' ruleset generation: a number the kernel moves on every change to the
// ruleset, of any table, by any process. A reader that keeps what it last read of the ruleset can keep it
// while the generation stands (A-4605, A-4606).
package nfgen

import "errors"

// ErrNotLinux is the answer where there is no nf_tables.
var ErrNotLinux = errors.New("nf_tables' generation is read on Linux only")
