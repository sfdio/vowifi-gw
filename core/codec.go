package mobilecore

import (
	"os"

	"github.com/sfdio/vowifi-gw/core/internal/vowifi/imscore"
)

// AMRNBAvailable reports whether the AMR-NB codec is compiled into this
// binary. When it is, the SDP offer adds AMR mode 7 after the preferred PCMA.
func AMRNBAvailable() bool { return imscore.AMRNBAvailable() }

// AMRWBEnabled requires both native codecs. Set VOWIFID_AMRWB=0 at
// startup to retain the original narrowband offer on a particular host.
func AMRWBEnabled() bool {
	return os.Getenv("VOWIFID_AMRWB") != "0" && imscore.AMRNBAvailable() && imscore.AMRWBAvailable()
}
