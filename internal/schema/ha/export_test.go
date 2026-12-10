package ha

func HashCacheSize() int {
	hashCache.Lock()
	defer hashCache.Unlock()
	return len(hashCache.sums)
}
