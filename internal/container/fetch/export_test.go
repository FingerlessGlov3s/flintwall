package fetch

// BeforeBlobOpen sets the hook that runs just before the proxy opens a blob, for a test that swaps the
// file as a child could. It returns what puts the old one back.
func BeforeBlobOpen(f func(name string)) (restore func()) {
	old := beforeBlobOpen
	beforeBlobOpen = f
	return func() { beforeBlobOpen = old }
}

// MaxAnswer is the limit for one answer.
const MaxAnswer = maxAnswer
