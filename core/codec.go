package mobilecore

import "github.com/sfdio/vowifi-gw/core/internal/vowifi/imscore"

// AMRNBAvailable reports whether the AMR-NB codec is compiled into this
// binary. When it is, the SDP offer adds AMR mode 7 after the preferred PCMA.
func AMRNBAvailable() bool { return imscore.AMRNBAvailable() }
