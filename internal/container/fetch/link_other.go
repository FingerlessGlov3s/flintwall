//go:build !unix

package fetch

import "os"

const noFollow = 0
const nonBlock = 0

func singleLink(os.FileInfo) bool { return true }
