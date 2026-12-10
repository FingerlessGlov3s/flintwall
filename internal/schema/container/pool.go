package container

import "strings"

// osPool is the box's own ZFS pool. Everything under it that is not the container area is the box's
// state: boot environments, configuration, logs, metrics, addons, updates.
const osPool = "zroot"

// poolArea is the one place on the box's own pool a pool-dataset may be: the default, or a sibling
// whose name starts with the default's name and a dash.
const poolAreaSibling = DefaultPool + "-"

// PoolProblem says why a pool-dataset can't be used, or "" when it can. The value is where the
// manager makes its datasets and what `uninstall purge-data` and `total-quota` act on, so it must
// not be a dataset the box itself uses, nor one above it. On a pool other than the box's own the
// dataset is the operator's, and the manager only ever makes and destroys its own children.
func PoolProblem(ds string) string {
	for _, seg := range strings.Split(ds, "/") {
		if seg == "." || seg == ".." || seg == "" {
			return "has an empty, . or .. part"
		}
	}
	pool, _, _ := strings.Cut(ds, "/")
	if !strings.Contains(ds, "/") {
		return "is a whole pool: name a dataset below it"
	}
	if pool == osPool {
		if ds == DefaultPool {
			return ""
		}
		if strings.HasPrefix(ds, poolAreaSibling) && !strings.Contains(strings.TrimPrefix(ds, DefaultPool), "/") {
			return ""
		}
		return "is on the box's own pool, where datasets hold its state: use " + DefaultPool + ", a name that starts with " + poolAreaSibling + ", or a dataset on another pool"
	}
	return ""
}

// PurgeSet are the datasets `uninstall purge-data` destroys: the three the manager makes below
// pool-dataset. The dataset itself, and anything else in it, is not the manager's to destroy.
func PurgeSet(pool string) []string {
	return []string{pool + "/ct", pool + "/image", pool + "/fetch"}
}
