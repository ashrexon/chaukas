// Package manageddata tracks Chaukas files written outside its private data directory.
package manageddata

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/ashrexon/chaukas/internal/securestore"
)

const (
	appDirectory = "Chaukas"
	indexName    = ".managed-files.json"
	maxIndexSize = 1 << 20
	maxFiles     = 4096
)

type index struct {
	Version int      `json:"version"`
	Files   []string `json:"files"`
}

func AppDir(configDir string) string { return filepath.Join(configDir, appDirectory) }

// Register records a regular file Chaukas will create or use outside its app directory.
// Directories and symbolic links are refused so cleanup can remove only a known file.
func Register(configDir, path string) error {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, '\x00') {
		return errors.New("managed Chaukas file path is empty or invalid")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	absolute = filepath.Clean(absolute)
	root := AppDir(configDir)
	inside, err := insideDirectory(root, absolute)
	if err != nil {
		return err
	}
	if inside {
		return nil
	}
	if err := rejectSymlinkAncestors(root, absolute); err != nil {
		return err
	}
	if info, err := os.Lstat(absolute); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("managed Chaukas path must be a regular file")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := ensureAppDir(root); err != nil {
		return err
	}
	entries, err := readIndex(root)
	if err != nil {
		return err
	}
	for _, entry := range entries.Files {
		if samePath(entry, absolute) {
			return nil
		}
	}
	if len(entries.Files) >= maxFiles {
		return errors.New("Chaukas managed-file list is full")
	}
	entries.Files = append(entries.Files, absolute)
	sort.Strings(entries.Files)
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	if err := securestore.WriteAtomic(filepath.Join(root, indexName), data, 0o600); err != nil {
		return fmt.Errorf("save Chaukas managed-file list: %w", err)
	}
	return nil
}

// Cleanup removes tracked regular files, Chaukas's private data directory, and the
// caller's platform expiry tasks. It never traverses a user file or directory.
func Cleanup(configDir string, cancelTasks func() error) error {
	var taskFailure error
	if cancelTasks != nil {
		if err := cancelTasks(); err != nil {
			taskFailure = fmt.Errorf("remove Chaukas expiry tasks: %w", err)
		}
	}
	root := AppDir(configDir)
	info, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return taskFailure
	}
	if err != nil {
		return errors.Join(taskFailure, fmt.Errorf("inspect Chaukas data directory: %w", err))
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.Join(taskFailure, errors.New("Chaukas data path is not a real directory; left it untouched"))
	}
	entries, err := readIndex(root)
	if err != nil {
		return errors.Join(taskFailure, fmt.Errorf("cannot safely read Chaukas managed-file list; data was left in place: %w", err))
	}
	var dataFailures []error
	for _, path := range entries.Files {
		inside, err := insideDirectory(root, path)
		if err != nil {
			dataFailures = append(dataFailures, fmt.Errorf("check managed Chaukas path %q: %w", path, err))
			continue
		}
		if inside {
			continue
		}
		if err := rejectSymlinkAncestors(root, path); err != nil {
			dataFailures = append(dataFailures, fmt.Errorf("check managed Chaukas path %q: %w", path, err))
			continue
		}
		fileInfo, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			dataFailures = append(dataFailures, fmt.Errorf("inspect managed Chaukas file %q: %w", path, err))
			continue
		}
		if !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 {
			dataFailures = append(dataFailures, fmt.Errorf("managed Chaukas path %q is no longer a regular file; left it untouched", path))
			continue
		}
		if err := os.Remove(path); err != nil {
			dataFailures = append(dataFailures, fmt.Errorf("delete managed Chaukas file %q: %w", path, err))
		}
	}
	if len(dataFailures) != 0 {
		return errors.Join(append([]error{taskFailure}, dataFailures...)...)
	}
	if err := os.RemoveAll(root); err != nil {
		return errors.Join(taskFailure, fmt.Errorf("delete Chaukas data directory: %w", err))
	}
	return taskFailure
}

func ensureAppDir(root string) error {
	if info, err := os.Lstat(root); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("Chaukas data path is not a real directory")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		return os.Chmod(root, 0o700)
	}
	return nil
}

func readIndex(root string) (index, error) {
	path := filepath.Join(root, indexName)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return index{Version: 1, Files: []string{}}, nil
	}
	if err != nil {
		return index{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > maxIndexSize {
		return index{}, errors.New("managed-file list is not a small regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return index{}, err
	}
	var saved index
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&saved); err != nil {
		return index{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return index{}, errors.New("managed-file list has trailing data")
	}
	if saved.Version != 1 || len(saved.Files) > maxFiles {
		return index{}, errors.New("managed-file list version or count is invalid")
	}
	for _, path := range saved.Files {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, '\x00') {
			return index{}, errors.New("managed-file list contains an invalid path")
		}
	}
	return saved, nil
}

func insideDirectory(root, path string) (bool, error) {
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return false, err
	}
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	relative, err := filepath.Rel(filepath.Clean(absoluteRoot), filepath.Clean(absolutePath))
	if err != nil {
		return false, err
	}
	if relative == "." {
		return true, nil
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)), nil
}

func rejectSymlinkAncestors(root, path string) error {
	current := filepath.Clean(path)
	for {
		info, err := os.Lstat(current)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path includes symbolic link %q", current)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	rootPath, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	info, err := os.Lstat(rootPath)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("Chaukas data directory is a symbolic link")
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func samePath(first, second string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(first), filepath.Clean(second))
	}
	return filepath.Clean(first) == filepath.Clean(second)
}
