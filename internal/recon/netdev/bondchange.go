package netdev

import (
	"errors"
	"fmt"
)

// bondSteps are the kernel calls that change an attribute only an empty bond takes.
type bondSteps struct {
	down    func() error                   // take the bond down
	release func(LinkInfo) error           // take one member out
	write   func() error                   // write the attribute
	rejoin  func(members []LinkInfo) error // put these members back
}

// changeEmptied changes a bond that has to be empty, and never leaves it half done. The
// bond goes down first, so it stops carrying traffic before its members leave. Members are
// released one by one, and every one that was released is put back whatever happens next,
// including a release that fails part way and a write the kernel refuses. A member whose release
// failed is still in the bond and is left alone. If the bond cannot be taken down, nothing else
// is touched. The first error is returned, with the others joined to it.
func changeEmptied(members []LinkInfo, st bondSteps) error {
	if err := st.down(); err != nil {
		return err
	}
	var errs []error
	var released []LinkInfo
	for _, m := range members {
		if err := st.release(m); err != nil {
			errs = append(errs, fmt.Errorf("releasing %s: %w", m.Name, err))
			break
		}
		released = append(released, m)
	}
	if len(errs) == 0 {
		if err := st.write(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(released) > 0 {
		if err := st.rejoin(released); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
