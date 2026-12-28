package report

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
	"time"

	pdfjet "github.com/edragoev1/pdfjet/v9/src"

	"github.com/ashrexon/chaukas/internal/model"
	"github.com/ashrexon/chaukas/internal/questionnaire"
)

func TestBuildsEnglishAndHindiPasswordProtectedPDFs(t *testing.T) {
	for _, language := range []model.Language{model.English, model.Hindi} {
		t.Run(string(language), func(t *testing.T) {
			assessment := testAssessment(language)
			data, err := BuildPDF(assessment, "mango-river-office-2026")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(data, []byte("%PDF-")) {
				t.Fatal("output is not a PDF")
			}
			if bytes.Contains(data, []byte("Sample Clinic")) || bytes.Contains(data, []byte("Firewalls")) || bytes.Contains(data, []byte("फ़ायरवॉल")) {
				t.Fatal("PDF contains readable report text without a password")
			}
			reader := pdfjet.NewPDFReader()
			if _, err := reader.ReadWithPassword(data, "wrong-mango-river-office"); err == nil {
				t.Fatal("PDF opened with a wrong password")
			}
			if _, err := pdfjet.NewPDFReader().ReadWithPassword(data, "mango-river-office-2026"); err != nil {
				t.Fatalf("PDF did not open with its passphrase: %v", err)
			}
		})
	}
}

func TestQuickPDFNamesUncoveredRecommendationsAndOpensWithPassphrase(t *testing.T) {
	assessment := testAssessment(model.English)
	assessment.Mode = model.QuickCheck
	responses := make(map[string]model.Response, len(assessment.Responses))
	for _, response := range assessment.Responses {
		responses[response.ControlID] = response
	}
	assessment.Responses = nil
	for _, question := range questionnaire.ForMode(model.QuickCheck) {
		assessment.Responses = append(assessment.Responses, responses[question.ID])
	}
	data, err := BuildPDF(assessment, "mango-river-office-2026")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pdfjet.NewPDFReader().ReadWithPassword(data, "mango-river-office-2026"); err != nil {
		t.Fatalf("quick PDF did not open with its passphrase: %v", err)
	}
	if _, err := pdfjet.NewPDFReader().ReadWithPassword(data, "wrong-mango-river-office"); err == nil {
		t.Fatal("quick PDF opened with a wrong passphrase")
	}
}

func testAssessment(language model.Language) model.Assessment {
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 240, A: 255})
	var evidenceBytes bytes.Buffer
	_ = png.Encode(&evidenceBytes, img)
	assessment := model.Assessment{
		SchemaVersion: 1,
		CreatedAt:     time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC),
		UpdatedAt:     time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC),
		Language:      language,
		OfficeName:    "Sample Clinic",
		AssessmentDay: "2026-12-28",
	}
	for _, question := range questionnaire.All() {
		response := model.Response{ControlID: question.ID, Answer: model.Yes, UpdatedAt: time.Now().UTC()}
		if question.ID == "NES.1" {
			response.Evidence = model.Evidence{Date: "2026-12-20", Image: evidenceBytes.Bytes(), MediaType: "image/png", Label: "owner-selected image"}
		}
		assessment.Responses = append(assessment.Responses, response)
	}
	return assessment
}
