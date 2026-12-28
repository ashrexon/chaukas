package evidence

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"os"
)

const (
	MaxImageBytes = 4 << 20
	MaxTotalBytes = 12 << 20
	MaxImageSide  = 6000
	MaxPixels     = 12_000_000
)

type Image struct {
	Bytes     []byte
	MediaType string
}

func LoadImage(path string, alreadyStored int64) (Image, error) {
	if alreadyStored < 0 || alreadyStored > MaxTotalBytes {
		return Image{}, errors.New("existing evidence is larger than the allowed total")
	}
	file, err := os.Open(path)
	if err != nil {
		return Image{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Image{}, err
	}
	if !info.Mode().IsRegular() {
		return Image{}, errors.New("evidence must be a regular PNG or JPEG image file")
	}
	if info.Size() < 1 || info.Size() > MaxImageBytes {
		return Image{}, fmt.Errorf("image must be between 1 byte and %d MiB", MaxImageBytes>>20)
	}
	if alreadyStored+info.Size() > MaxTotalBytes {
		return Image{}, fmt.Errorf("all attached images together must be no larger than %d MiB", MaxTotalBytes>>20)
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxImageBytes+1))
	if err != nil {
		return Image{}, err
	}
	return DecodeImage(data, alreadyStored)
}

// DecodeImage validates image bytes supplied directly by the owner. Callers
// must only pass bytes selected by the owner, never search local files.
func DecodeImage(data []byte, alreadyStored int64) (Image, error) {
	if alreadyStored < 0 || alreadyStored > MaxTotalBytes {
		return Image{}, errors.New("existing evidence is larger than the allowed total")
	}
	if len(data) > MaxImageBytes {
		return Image{}, fmt.Errorf("image is larger than %d MiB", MaxImageBytes>>20)
	}
	if len(data) == 0 {
		return Image{}, errors.New("image must not be empty")
	}
	if alreadyStored+int64(len(data)) > MaxTotalBytes {
		return Image{}, fmt.Errorf("all attached images together must be no larger than %d MiB", MaxTotalBytes>>20)
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") {
		return Image{}, errors.New("evidence must be a valid PNG or JPEG image")
	}
	if config.Width < 1 || config.Height < 1 || config.Width > MaxImageSide || config.Height > MaxImageSide || int64(config.Width)*int64(config.Height) > MaxPixels {
		return Image{}, errors.New("image dimensions are larger than the supported limit")
	}
	decoded, decodedFormat, err := image.Decode(bytes.NewReader(data))
	if err != nil || decodedFormat != format || decoded.Bounds().Dx() != config.Width || decoded.Bounds().Dy() != config.Height {
		return Image{}, errors.New("image data is incomplete or invalid")
	}
	mediaType := "image/png"
	if format == "jpeg" {
		mediaType = "image/jpeg"
	}
	return Image{Bytes: data, MediaType: mediaType}, nil
}
