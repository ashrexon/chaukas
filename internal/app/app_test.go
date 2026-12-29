package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	pdfjet "github.com/edragoev1/pdfjet/v9/src"

	"github.com/ashrexon/chaukas/internal/manageddata"
	"github.com/ashrexon/chaukas/internal/model"
	"github.com/ashrexon/chaukas/internal/questionnaire"
	"github.com/ashrexon/chaukas/internal/securestore"
)

const integrationPassphrase = "mango-river-office-2026"

func TestAskChoiceMapsAllFiveAnswers(t *testing.T) {
	cases := []struct {
		input string
		want  model.Answer
	}{
		{"1\n", model.Yes},
		{"2\n", model.Partly},
		{"3\n", model.No},
		{"4\n", model.DontKnow},
		{"5\n", model.NotApplicable},
	}
	for _, test := range cases {
		reader := bufio.NewReader(strings.NewReader(test.input))
		got, err := askChoice(reader, io.Discard, model.English, "")
		if err != nil {
			t.Fatalf("input %q: %v", test.input, err)
		}
		if got != test.want {
			t.Errorf("input %q mapped to %q, want %q", test.input, got, test.want)
		}
	}
}

func TestRunHindiCheckupSavesEncryptedEvidenceAndPDF(t *testing.T) {
	dir := t.TempDir()
	configDir := filepath.Join(dir, "config")
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	imagePath := filepath.Join(dir, "selected-proof.png")
	if err := writeTinyPNG(imagePath); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(dir, "private", "checkup.enc")
	pdfPath := filepath.Join(dir, "private", "report.pdf")
	var input strings.Builder
	input.WriteString("Sample Clinic\n2026-12-20\n")
	for _, question := range questionnaire.All() {
		input.WriteString("1\n")
		if question.Important {
			if question.ID == "NES.1" {
				input.WriteString("2026-12-19\n" + imagePath + "\n")
			} else {
				input.WriteString("\n\n")
			}
		}
	}
	var stdout, stderr bytes.Buffer
	passwordCalls := 0
	err := Run([]string{"run", "--lang", "hi", "--data", dataPath, "--pdf", pdfPath}, strings.NewReader(input.String()), &stdout, &stderr, func(confirm bool) (string, error) {
		if !confirm {
			t.Fatal("new checkup did not request passphrase confirmation")
		}
		passwordCalls++
		return integrationPassphrase, nil
	})
	if err != nil {
		t.Fatalf("run failed: %v\nstderr: %s", err, stderr.String())
	}
	if passwordCalls != 1 || !strings.Contains(stdout.String(), "पहला नतीजा") || !strings.Contains(stdout.String(), "Sample Clinic") {
		t.Fatalf("unexpected questionnaire output: %s", stdout.String())
	}
	if strings.Contains(string(mustRead(t, dataPath)), "Sample Clinic") || strings.Contains(string(mustRead(t, dataPath)), imagePath) {
		t.Fatal("encrypted checkup contains readable owner data or original image path")
	}
	plain, err := securestore.Load(dataPath, integrationPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	var assessment model.Assessment
	if err := json.Unmarshal(plain, &assessment); err != nil {
		t.Fatal(err)
	}
	if len(assessment.Responses) != 45 {
		t.Fatalf("got %d saved answers", len(assessment.Responses))
	}
	if assessment.Responses[2].ControlID != "NES.1" || len(assessment.Responses[2].Evidence.Image) == 0 || assessment.Responses[2].Evidence.Date != "2026-12-19" {
		t.Fatal("selected date and image evidence were not stored")
	}
	pdfBytes := mustRead(t, pdfPath)
	if strings.Contains(string(pdfBytes), "Sample Clinic") || strings.Contains(string(pdfBytes), " फ़ायरवॉल") {
		t.Fatal("encrypted PDF contains readable report text")
	}
	if _, err := pdfjet.NewPDFReader().ReadWithPassword(pdfBytes, integrationPassphrase); err != nil {
		t.Fatalf("could not open report with passphrase: %v", err)
	}
	if _, err := pdfjet.NewPDFReader().ReadWithPassword(pdfBytes, "wrong-mango-river-office"); err == nil {
		t.Fatal("report opened with an incorrect passphrase")
	}
	if runtime.GOOS != "windows" {
		if runtimeMode, err := os.Stat(dataPath); err != nil {
			t.Fatal(err)
		} else if runtimeMode.Mode().Perm() != 0o600 {
			t.Fatalf("data file mode = %04o, want 0600", runtimeMode.Mode().Perm())
		}
	}

	secondPDF := filepath.Join(dir, "private", "again.pdf")
	stdout.Reset()
	if err := Run([]string{"report", "--data", dataPath, "--out", secondPDF}, strings.NewReader(""), &stdout, &stderr, func(confirm bool) (string, error) {
		if confirm {
			t.Fatal("report export should not ask for a new passphrase")
		}
		return integrationPassphrase, nil
	}); err != nil {
		t.Fatalf("report export failed: %v", err)
	}
	if _, err := os.Stat(secondPDF); err != nil {
		t.Fatal(err)
	}

	if err := Run([]string{"run", "--lang", "hi", "--data", dataPath, "--pdf", pdfPath}, strings.NewReader(""), &stdout, &stderr, func(bool) (string, error) { return integrationPassphrase, nil }); err == nil {
		t.Fatal("run replaced an existing checkup")
	}
}

func TestCleanupCommandDeletesManagedDataAndTasksImmediately(t *testing.T) {
	configDir := t.TempDir()
	root := filepath.Join(configDir, "Chaukas")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "default-checkup.enc"), []byte("fake encrypted data"), 0o600); err != nil {
		t.Fatal(err)
	}
	externalDir := t.TempDir()
	external := filepath.Join(externalDir, "fake-report.pdf")
	if err := os.WriteFile(external, []byte("fake encrypted PDF"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manageddata.Register(configDir, external); err != nil {
		t.Fatal(err)
	}
	untouched := filepath.Join(externalDir, "owner-notes.txt")
	if err := os.WriteFile(untouched, []byte("not Chaukas data"), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	var output bytes.Buffer
	if err := runCleanupAt(nil, configDir, func() error { called = true; return nil }, &output); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("expiry-task cleanup was not called before the data directory was removed")
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("Chaukas data directory still exists: %v", err)
	}
	if _, err := os.Lstat(external); !os.IsNotExist(err) {
		t.Fatalf("tracked external Chaukas file still exists: %v", err)
	}
	if data, err := os.ReadFile(untouched); err != nil || string(data) != "not Chaukas data" {
		t.Fatalf("cleanup changed an untracked file: %q, %v", data, err)
	}
	if output.String() != "Deleted Chaukas data and this user's scheduled cleanup tasks.\n" {
		t.Fatalf("unexpected cleanup result: %q", output.String())
	}
}

func TestCleanupCommandReportsTaskFailureAfterDeletingData(t *testing.T) {
	configDir := t.TempDir()
	root := filepath.Join(configDir, "Chaukas")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sample.enc"), []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := runCleanupAt(nil, configDir, func() error { return errors.New("fake scheduler unavailable") }, &output)
	if err == nil || !strings.Contains(output.String(), "fake scheduler unavailable") {
		t.Fatalf("scheduler failure was hidden: error=%v output=%q", err, output.String())
	}
	if _, statErr := os.Lstat(root); !os.IsNotExist(statErr) {
		t.Fatalf("local data remained after task cancellation failed: %v", statErr)
	}
}

func TestCleanupCommandRejectsArgumentsBeforeDeleting(t *testing.T) {
	configDir := t.TempDir()
	root := filepath.Join(configDir, "Chaukas")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	called := false
	var output bytes.Buffer
	err := runCleanupAt([]string{"all"}, configDir, func() error { called = true; return nil }, &output)
	if err == nil || called {
		t.Fatalf("cleanup accepted arguments or ran tasks: err=%v called=%t", err, called)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("invalid cleanup command removed data: %v", err)
	}
}

func TestHubDoesNotTrackAnInvalidExistingUserFile(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)
	dataPath := filepath.Join(t.TempDir(), "not-a-chaukas-audit.enc")
	original := []byte("fake unrelated user file")
	if err := os.WriteFile(dataPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := Run([]string{"hub", "--data", dataPath, "--no-open"}, strings.NewReader(""), &output, &output, func(confirm bool) (string, error) {
		if confirm {
			t.Fatal("existing file was treated as a new Chaukas audit")
		}
		return integrationPassphrase, nil
	})
	if err == nil {
		t.Fatal("hub accepted an unrelated fake encrypted file")
	}
	if data, readErr := os.ReadFile(dataPath); readErr != nil || !bytes.Equal(data, original) {
		t.Fatalf("invalid custom file was changed: %q, %v", data, readErr)
	}
	if _, statErr := os.Lstat(filepath.Join(configDir, "Chaukas", ".managed-files.json")); !os.IsNotExist(statErr) {
		t.Fatalf("invalid custom file was registered for destructive cleanup: %v", statErr)
	}
}

func writeTinyPNG(path string) error {
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 230, A: 255})
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := png.Encode(file, img); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
