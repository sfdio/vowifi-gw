package mobilecore

import "github.com/sfdio/vowifi-gw/core/internal/vowifi/imscore"

// AMRNBAvailable reports whether the AMR-NB codec is compiled into this
// binary. When it is, the SDP offer adds AMR mode 7 after the preferred PCMA.
func AMRNBAvailable() bool { return imscore.AMRNBAvailable() }

// AMRWBAvailable reports whether the 16 kHz AMR-WB codec is compiled into this
// binary. When it is, the SDP offer adds AMR-WB/16000 ahead of AMR-NB/G.711.
func AMRWBAvailable() bool { return imscore.AMRWBAvailable() }
