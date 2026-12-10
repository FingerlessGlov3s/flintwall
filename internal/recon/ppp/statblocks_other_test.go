//go:build !unix

package ppp

import "os"

func statBlocks(os.FileInfo) int64 { return 0 }
