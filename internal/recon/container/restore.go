package container

import (
	"context"
	"errors"
	"fmt"
	"time"

	"flintwall.org/flintwall/internal/backup/dataset"
	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// Volume finds a /container/mount row of the config that is a dataset, and the dataset behind it
// (<pool>/ct/<container id>/vol/<mount id>), for the backup of container volumes (BACKUP-CT-1).
func (s *Subsystem) Volume(cfg *schema.Effective, mountID string) (dataset.Volume, error) {
	m, ok := cfg.Row(ct.MountPath, mountID)
	if !ok {
		return dataset.Volume{MountID: mountID}, errors.New("there is no such mount in the config")
	}
	v := dataset.Volume{MountID: mountID, MountName: m.Get("name").Str(), ContainerID: m.Get("container").Str()}
	if m.Get("type").Str() == "tmpfs" {
		return v, errors.New("the mount is memory and has no dataset")
	}
	c, ok := cfg.Row(ct.Path, v.ContainerID)
	if !ok {
		return v, errors.New("the mount's container is not in the config")
	}
	v.Container = c.Get("name").Str()
	s.namesMu.Lock()
	pool := s.ctPool
	s.namesMu.Unlock()
	if pool == "" {
		return v, errors.New("the container manager has not been set up on this box")
	}
	v.Dataset = pool + "/ct/" + v.ContainerID + "/vol/" + mountID
	// Where the host mounts it, so a restore onto a box that has never started the container can
	// make the volume as the host would (A-2720).
	if d, ok := s.o.OS.(volumeDirs); ok {
		v.MountPoint = d.VolumeDir(v.ContainerID, mountID)
	}
	return v, nil
}

// Datasets are the containers' dataset trees by name: <pool>/ct/<id>, with the root clone and each
// volume below it. The snapshot view shows a container as that one tree (A-1744).
func (s *Subsystem) Datasets() map[string]string {
	s.namesMu.Lock()
	defer s.namesMu.Unlock()
	out := map[string]string{}
	if s.ctPool == "" {
		return out
	}
	for name, id := range s.idsByName {
		out[name] = s.ctPool + "/ct/" + id
	}
	return out
}

func (s *Subsystem) idOf(name string) (string, bool) {
	s.namesMu.Lock()
	defer s.namesMu.Unlock()
	id, ok := s.idsByName[name]
	return id, ok
}

func (s *Subsystem) stateOf(id string) (string, error) {
	resp, err := s.o.Manager.Call(ctl.Request{Op: "status"})
	if err != nil {
		return "", err
	}
	for _, st := range resp.Statuses {
		if st.ID == id {
			return st.State, nil
		}
	}
	return "", nil
}

// StopForRestore stops a container that is running or starting and waits until it is down, so its
// datasets can be rolled back. It says whether it was active: one that was stopped, held or disabled
// is left as it was, and StartAfterRestore leaves it so.
func (s *Subsystem) StopForRestore(ctx context.Context, name string) (bool, error) {
	id, ok := s.idOf(name)
	if !ok {
		return false, fmt.Errorf("no container %q", name)
	}
	if !s.o.OS.ManagerRunning() {
		return false, nil
	}
	// A container that is stopping is waited for, and then looked at again: one on its way to a restart is
	// running again by then and is stopped here; one an operator stopped is down and is left so.
	active := false
	deadline := time.Now().Add(2 * time.Minute)
	for {
		st, err := s.stateOf(id)
		if err != nil {
			return active, err
		}
		switch st {
		case "running", "starting", "unhealthy":
			if _, err := s.o.Manager.Call(ctl.Request{Op: "action", ID: id, Action: "stop"}); err != nil {
				return true, err
			}
			active = true
		case "stopping":
		default:
			return active, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return active, fmt.Errorf("container %s did not stop", name)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// StartAfterRestore starts a container StopForRestore stopped, which clears its hold.
func (s *Subsystem) StartAfterRestore(ctx context.Context, name string) error {
	id, ok := s.idOf(name)
	if !ok {
		return fmt.Errorf("no container %q", name)
	}
	_, err := s.o.Manager.Call(ctl.Request{Op: "action", ID: id, Action: "start"})
	return err
}

// volumeDirs is an OS that knows where the container host mounts a volume.
type volumeDirs interface {
	VolumeDir(container, mount string) string
}
