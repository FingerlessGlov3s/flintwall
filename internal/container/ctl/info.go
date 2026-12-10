package ctl

import "time"

// Info is what the manager reads of its pool, the store and the runtime, for the status of the containers
// objects. The core asks for it at most every few seconds. Datasets are named without the pool in front.
type Info struct {
	Pool        string `json:"pool"`
	CrunVersion string `json:"crun-version"`
	// SeccompHash is the SHA-256 of the default seccomp profile as the manager sends it to crun.
	SeccompHash string `json:"seccomp-profile-hash"`
	PoolUsed    int64  `json:"pool-used"`
	// Used is the space each dataset below the pool uses, ZFS `used`, in bytes, by its name below the pool.
	Used   map[string]int64     `json:"used"`
	Images map[string]ImageInfo `json:"images"`
}

// ImageInfo is one image of the store: its record, and the state of its dataset.
type ImageInfo struct {
	Reference      string         `json:"reference,omitempty"`
	PlatformDigest string         `json:"platform-digest,omitempty"`
	Size           int64          `json:"size"`
	Unpacked       int64          `json:"unpacked-size"`
	Architecture   string         `json:"architecture,omitempty"`
	Signature      string         `json:"signature-state,omitempty"`
	SignedBy       string         `json:"signed-by,omitempty"`
	SignatureWhy   string         `json:"signature-why,omitempty"`
	PulledAt       time.Time      `json:"pulled-at,omitzero"`
	Dropped        map[string]int `json:"xattrs-dropped,omitempty"`
	Config         map[string]any `json:"image-config,omitempty"`
	// State is ready (a record and a dataset with its ready snapshot), or unpacking (a dataset with no
	// record: a pull that is under way, or one that left it).
	State string `json:"state"`
}
