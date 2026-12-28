package evidence

import (
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadImageAcceptsOnlySelectedSmallPNGOrJPEG(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proof.png")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 240, A: 255})
	if err := png.Encode(file, img); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := LoadImage(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.MediaType != "image/png" || len(got.Bytes) == 0 {
		t.Fatalf("unexpected image result: type %q, bytes %d", got.MediaType, len(got.Bytes))
	}
	if _, err := LoadImage(path, MaxTotalBytes); err == nil {
		t.Fatal("exceeded total evidence size")
	}

	textPath := filepath.Join(t.TempDir(), "proof.txt")
	if err := os.WriteFile(textPath, []byte("not an image"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadImage(textPath, 0); err == nil {
		t.Fatal("accepted a non-image")
	}
}
