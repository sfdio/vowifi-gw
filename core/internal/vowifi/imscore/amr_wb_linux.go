//go:build linux && cgo && !noamrcodec

package imscore

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>

static void *(*enc_init)(void);
static void *(*dec_init)(void);
static int (*enc_frame)(void *, int, const short *, unsigned char *, int);
static void (*dec_frame)(void *, const unsigned char *, short *, int);
static void (*enc_exit)(void *);
static void (*dec_exit)(void *);

// Resolve both halves once. Successful handles live for the process lifetime.
static int wb_load(void) {
	void *e = dlopen("libvo-amrwbenc.so.0", RTLD_NOW | RTLD_LOCAL);
	void *d = dlopen("libopencore-amrwb.so.0", RTLD_NOW | RTLD_LOCAL);
	if (e && d) {
		enc_init = dlsym(e, "E_IF_init");
		enc_frame = dlsym(e, "E_IF_encode");
		enc_exit = dlsym(e, "E_IF_exit");
		dec_init = dlsym(d, "D_IF_init");
		dec_frame = dlsym(d, "D_IF_decode");
		dec_exit = dlsym(d, "D_IF_exit");
		if (enc_init && enc_frame && enc_exit && dec_init && dec_frame && dec_exit) return 1;
	}
	if (d) dlclose(d);
	if (e) dlclose(e);
	return 0;
}
static void *wb_encoder(void) { return enc_init(); }
static void *wb_decoder(void) { return dec_init(); }
static void wb_close(void *e, void *d) {
	if (e) enc_exit(e);
	if (d) dec_exit(d);
}
static int wb_encode(void *e, int mode, short *pcm, unsigned char *out) {
	return enc_frame(e, mode, pcm, out, 0);
}
static void wb_decode(void *d, unsigned char *in, short *pcm) {
	dec_frame(d, in, pcm, 0);
}
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"sync"
	"unsafe"
)

var loadAMRWB = sync.OnceValue(func() bool { return C.wb_load() == 1 })

func AMRWBAvailable() bool { return loadAMRWB() }

type amrWBCodec struct {
	mu      sync.Mutex
	encoder unsafe.Pointer
	decoder unsafe.Pointer
}

func newAMRWBCodec() (*amrWBCodec, error) {
	if !AMRWBAvailable() {
		return nil, errWBUnavailable
	}
	c := &amrWBCodec{encoder: C.wb_encoder(), decoder: C.wb_decoder()}
	if c.encoder == nil || c.decoder == nil {
		c.close()
		return nil, errWBUnavailable
	}
	return c, nil
}

func (c *amrWBCodec) close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	C.wb_close(c.encoder, c.decoder)
	c.encoder, c.decoder = nil, nil
}

func (c *amrWBCodec) encode(pcm []byte, mode int, aligned bool) ([]byte, error) {
	if len(pcm) != 640 || mode < 0 || mode > 8 {
		return nil, errors.New("imscore: invalid AMR-WB frame or mode")
	}
	var samples [320]C.short
	for i := range samples {
		samples[i] = C.short(binary.LittleEndian.Uint16(pcm[i*2:]))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.encoder == nil {
		return nil, errWBUnavailable
	}
	var frame [64]byte
	n := int(C.wb_encode(c.encoder, C.int(mode), &samples[0], (*C.uchar)(&frame[0])))
	if n != 1+(wbSpeechBits[mode]+7)/8 || frame[0] != byte(mode<<3|4) {
		return nil, errors.New("imscore: invalid AMR-WB encoder output")
	}
	return packWB(frame[:n], aligned), nil
}

func (c *amrWBCodec) decode(payload []byte, aligned bool) ([]byte, error) {
	frame, err := unpackWB(payload, aligned)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.decoder == nil {
		return nil, errWBUnavailable
	}
	var samples [320]C.short
	C.wb_decode(c.decoder, (*C.uchar)(&frame[0]), &samples[0])
	pcm := make([]byte, 640)
	for i, sample := range samples {
		binary.LittleEndian.PutUint16(pcm[i*2:], uint16(sample))
	}
	return pcm, nil
}
