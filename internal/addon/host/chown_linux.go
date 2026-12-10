package host

import "os"

// defaultChown gives a path to a user.
var defaultChown = os.Lchown
