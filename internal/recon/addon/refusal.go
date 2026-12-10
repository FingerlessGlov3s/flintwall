package addon

import (
	"errors"

	"flintwall.org/flintwall/internal/addon/host"
	"flintwall.org/flintwall/internal/recon"
)

// hostRefusal says whose fault an error of the addon host is, where it has said so itself: the
// approval, the kept data and the signing key are what the caller sent or has not yet agreed to.
// Anything else the host returns stays as it is.
func hostRefusal(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, host.ErrApproval):
		return recon.BadArg("approve", "E-ADDON-7", "%v", err)
	case errors.Is(err, host.ErrReplaceData):
		return recon.BadArg("replace-data", "E-ADDON-8", "%v", err)
	case errors.Is(err, host.ErrKeyChanged):
		return recon.BadArg("accept-key-change", "E-ADDON-9", "%v", err)
	}
	return err
}
