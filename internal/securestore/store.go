package securestore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/crypto/argon2"
)

const (
	fileMagic      = "CHAU-KAS-STORE"
	fileVersion    = 1
	argonTime      = 3
	argonMemoryKiB = 64 * 1024
	argonParallel  = 2
	argonKeySize   = 32
	maxStoredFile  = 32 << 20
	maxPlaintext   = 24 << 20
	maxPassphrase  = 127
)

type envelope struct {
	Magic      string `json:"magic"`
	Version    int    `json:"version"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func ValidatePassphrase(passphrase string) error {
	if len(passphrase) < 12 {
		return errors.New("passphrase must be at least 12 bytes")
	}
	if len(passphrase) > maxPassphrase {
		return fmt.Errorf("passphrase must be no more than %d bytes", maxPassphrase)
	}
	return nil
}

func Encrypt(passphrase string, plaintext []byte) ([]byte, error) {
	if err := ValidatePassphrase(passphrase); err != nil {
		return nil, err
	}
	if len(plaintext) > maxPlaintext {
		return nil, fmt.Errorf("checkup data exceeds the %d MiB storage limit", maxPlaintext>>20)
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemoryKiB, argonParallel, argonKeySize)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nonce, plaintext, associatedData(fileVersion))
	result, err := json.Marshal(envelope{
		Magic:      fileMagic,
		Version:    fileVersion,
		Salt:       base64.RawStdEncoding.EncodeToString(salt),
		Nonce:      base64.RawStdEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawStdEncoding.EncodeToString(sealed),
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func Decrypt(passphrase string, data []byte) ([]byte, error) {
	if len(data) > maxStoredFile {
		return nil, errors.New("encrypted checkup file is larger than the supported limit")
	}
	if err := ValidatePassphrase(passphrase); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var saved envelope
	if err := decoder.Decode(&saved); err != nil {
		return nil, errors.New("checkup file is not a valid encrypted Chaukas file")
	}
	if saved.Magic != fileMagic || saved.Version != fileVersion {
		return nil, errors.New("unsupported checkup file format")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("checkup file has unexpected trailing data")
	}
	salt, err := base64.RawStdEncoding.DecodeString(saved.Salt)
	if err != nil || len(salt) != 16 {
		return nil, errors.New("checkup file has an invalid salt")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(saved.Nonce)
	if err != nil {
		return nil, errors.New("checkup file has an invalid nonce")
	}
	sealed, err := base64.RawStdEncoding.DecodeString(saved.Ciphertext)
	if err != nil || len(sealed) > maxPlaintext+(1<<20) {
		return nil, errors.New("checkup file has invalid encrypted data")
	}

	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemoryKiB, argonParallel, argonKeySize)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, errors.New("checkup file has an invalid nonce")
	}
	plaintext, err := aead.Open(nil, nonce, sealed, associatedData(saved.Version))
	if err != nil {
		return nil, errors.New("could not unlock checkup: wrong passphrase or damaged file")
	}
	return plaintext, nil
}

func Save(path, passphrase string, plaintext []byte) error {
	data, err := Encrypt(passphrase, plaintext)
	if err != nil {
		return err
	}
	return WriteAtomic(path, data, 0o600)
}

func Load(path, passphrase string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("checkup path is not a regular file")
	}
	if info.Size() > maxStoredFile {
		return nil, errors.New("encrypted checkup file is larger than the supported limit")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Decrypt(passphrase, data)
}

func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".chaukas-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tempName)
		}
	}()
	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		return err
	}
	keep = true
	if runtime.GOOS != "windows" {
		if folder, err := os.Open(dir); err == nil {
			_ = folder.Sync()
			_ = folder.Close()
		}
	}
	return nil
}

func associatedData(version int) []byte {
	return []byte(fmt.Sprintf("%s:%d", fileMagic, version))
}
