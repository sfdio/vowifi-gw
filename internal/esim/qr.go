package esim

import (
	"bytes"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"strings"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

// DecodeQRImage decodes a QR code image (PNG/JPEG/GIF) and parses the SGP.22
// LPA activation code payload.
func DecodeQRImage(data []byte) (ActivationCode, error) {
	if len(data) == 0 {
		return ActivationCode{}, fmt.Errorf("image data is empty")
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return ActivationCode{}, fmt.Errorf("failed to decode image: %w", err)
	}
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return ActivationCode{}, fmt.Errorf("failed to prepare QR bitmap: %w", err)
	}
	reader := qrcode.NewQRCodeReader()
	hints := map[gozxing.DecodeHintType]interface{}{
		gozxing.DecodeHintType_TRY_HARDER: true,
	}
	res, err := reader.Decode(bmp, hints)
	if err != nil {
		return ActivationCode{}, fmt.Errorf("no QR code found in image: %w", err)
	}
	text := strings.TrimSpace(res.GetText())
	ac, err := ParseActivationCode(text)
	if err != nil {
		preview := text
		if len(preview) > 120 {
			preview = preview[:120] + "..."
		}
		return ActivationCode{}, fmt.Errorf("QR decoded (%q) but is not a valid LPA activation code: %w", preview, err)
	}
	return ac, nil
}
