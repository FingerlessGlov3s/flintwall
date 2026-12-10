//go:build !linux

package ha

func kernelAddrs(string) map[string]string { return map[string]string{} }

func kernelMAC(string) string { return "" }

func tentativeAddr(string) bool { return false }
