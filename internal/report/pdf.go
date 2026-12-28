package report

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	_ "github.com/edragoev1/pdfjet/harfbuzz/v9"
	_ "github.com/edragoev1/pdfjet/v9/resources/fonts/world"
	pdfjet "github.com/edragoev1/pdfjet/v9/src"
	"github.com/edragoev1/pdfjet/v9/src/IBMPlexSans"
	"github.com/edragoev1/pdfjet/v9/src/NotoSansDevanagari"
	"github.com/edragoev1/pdfjet/v9/src/encryption"
	"github.com/edragoev1/pdfjet/v9/src/letter"

	"github.com/ashrexon/chaukas/internal/model"
	"github.com/ashrexon/chaukas/internal/questionnaire"
	"github.com/ashrexon/chaukas/internal/securestore"
)

const (
	pageLeft   = float32(48)
	pageTop    = float32(48)
	pageWidth  = float32(516)
	pageBottom = float32(744)
)

func WritePDF(path string, assessment model.Assessment, passphrase string) error {
	if err := securestore.ValidatePassphrase(passphrase); err != nil {
		return err
	}
	data, err := BuildPDF(assessment, passphrase)
	if err != nil {
		return err
	}
	return securestore.WriteAtomic(path, data, 0o600)
}

func BuildPDF(assessment model.Assessment, passphrase string) ([]byte, error) {
	mode := assessment.Mode
	if mode == "" {
		mode = model.FullCheck
	}
	questions := questionnaire.ForMode(mode)
	if len(assessment.Responses) != len(questions) {
		return nil, errors.New("cannot make a report from an incomplete questionnaire")
	}
	var out bytes.Buffer
	writer := bufio.NewWriter(&out)
	doc := pdfjet.NewPDF(writer)
	doc.SetTitle(text(assessment.Language, "Chaukas checkup report", "चौकस जाँच रिपोर्ट"))
	doc.SetAuthor("Chaukas")
	if assessment.Language == model.Hindi {
		doc.SetLanguage("hi-IN")
	} else {
		doc.SetLanguage("en-IN")
	}
	ownerPassword, err := randomOwnerPassword()
	if err != nil {
		return nil, err
	}
	passwords := encryption.NewPasswords().SetUserPassword(passphrase).SetOwnerPassword(ownerPassword)
	permissions := encryption.NewPermissions()
	permissions.Grant(encryption.Print | encryption.PrintHighQuality | encryption.CopyContents)
	enc, err := pdfjet.NewEncryption(doc, passwords, permissions)
	if err != nil {
		return nil, err
	}
	doc.SetEncryption(enc)

	latin := pdfjet.NewFontFromFile(doc, IBMPlexSans.Regular)
	devanagari := pdfjet.NewFontFromFile(doc, NotoSansDevanagari.Regular)
	latin.SetSize(10)
	devanagari.SetSize(10)
	page := pdfjet.NewPage(doc, letter.Portrait())
	y := pageTop
	cover := []string{
		text(assessment.Language, "Chaukas | चौकस", "चौकस | Chaukas"),
		text(assessment.Language, "Local security self-check report", "स्थानीय साइबर सुरक्षा स्वयं-जाँच रिपोर्ट"),
		text(assessment.Language, "Office: ", "कार्यालय: ") + assessment.OfficeName,
		text(assessment.Language, "Checkup date: ", "जाँच की तारीख: ") + assessment.AssessmentDay,
		"",
	}
	if mode == model.QuickCheck {
		cover = append(cover, text(assessment.Language,
			"Quick checkup: 15 of 45 recommendations were asked. The remaining 30 are listed in this report as not covered, not passed.",
			"त्वरित जाँच: 45 में से 15 सुझाव पूछे गए। बाकी 30 सुझाव इस रिपोर्ट में शामिल नहीं किए गए बताए गए हैं, पास नहीं।"))
	}
	for i, line := range cover {
		font := latin
		if assessment.Language == model.Hindi {
			font = devanagari
		}
		size := float32(11)
		if i == 0 {
			size = 20
		} else if i == 1 {
			size = 14
		}
		end, err := drawText(page, font, latin, assessment.Language, line, pageLeft, y, pageWidth, size)
		if err != nil {
			return nil, err
		}
		y = end + 12
	}
	counts, outcomes, gaps := summarize(assessment)
	summary := []string{
		text(assessment.Language, "First result", "पहला नतीजा"),
		fmt.Sprintf(text(assessment.Language, "Yes: %d   Partly: %d   No: %d   Don't know: %d   Not applicable: %d", "हाँ: %d   कुछ हद तक: %d   नहीं: %d   पता नहीं: %d   लागू नहीं: %d"), counts[model.Yes], counts[model.Partly], counts[model.No], counts[model.DontKnow], counts[model.NotApplicable]),
		fmt.Sprintf(text(assessment.Language, "Gaps (partly/no/don't know): %d", "कमियाँ (कुछ हद तक/नहीं/पता नहीं): %d"), len(gaps)),
		fmt.Sprintf(text(assessment.Language, "Proof shown: %d   Only claimed: %d   Could not check: %d", "सबूत दिया: %d   केवल दावा: %d   जाँच नहीं हो सकी: %d"), outcomes[model.ProofShown], outcomes[model.OnlyClaimed], outcomes[model.CouldNotCheck]),
		text(assessment.Language, "Owner-submitted proof is not independently verified. This is a self-check, not an official CERT-In audit or certificate.", "मालिक द्वारा दिया गया सबूत अलग से सत्यापित नहीं है। यह स्वयं-जाँच है, आधिकारिक CERT-In ऑडिट या प्रमाणपत्र नहीं।"),
	}
	for i, line := range summary {
		font := latin
		if assessment.Language == model.Hindi {
			font = devanagari
		}
		size := float32(11)
		if i == 0 {
			size = 14
		}
		end, err := drawText(page, font, latin, assessment.Language, line, pageLeft, y, pageWidth, size)
		if err != nil {
			return nil, err
		}
		y = end + 9
	}

	responses := make(map[string]model.Response, len(assessment.Responses))
	for _, response := range assessment.Responses {
		responses[response.ControlID] = response
	}
	if mode == model.QuickCheck {
		page = pdfjet.NewPage(doc, letter.Portrait())
		y = pageTop
		heading := text(assessment.Language, "Not covered by the quick checkup", "त्वरित जाँच में शामिल नहीं")
		font := latin
		if assessment.Language == model.Hindi {
			font = devanagari
		}
		if end, err := drawText(page, font, latin, assessment.Language, heading, pageLeft, y, pageWidth, 15); err != nil {
			return nil, err
		} else {
			y = end + 12
		}
		uncovered := questionnaire.Uncovered(mode)
		for index, question := range uncovered {
			questionText := question.English
			if assessment.Language == model.Hindi {
				questionText = question.Hindi
			}
			line := question.ID + " — " + questionText
			font := latin
			if assessment.Language == model.Hindi {
				font = devanagari
			}
			end, err := drawText(page, font, latin, assessment.Language, line, pageLeft, y, pageWidth, 8.5)
			if err != nil {
				return nil, err
			}
			y = end + 7
			if y > pageBottom-28 && index < len(uncovered)-1 {
				page = pdfjet.NewPage(doc, letter.Portrait())
				y = pageTop
				if _, err := drawText(page, font, latin, assessment.Language, heading, pageLeft, y, pageWidth, 15); err != nil {
					return nil, err
				}
				y += 28
			}
		}
	}

	for _, question := range questions {
		response, ok := responses[question.ID]
		if !ok {
			return nil, fmt.Errorf("report is missing control %s", question.ID)
		}
		if page == nil || y > pageBottom-80 {
			page = pdfjet.NewPage(doc, letter.Portrait())
			y = pageTop
			heading := text(assessment.Language, "Control-by-control answers", "हर नियंत्रण का जवाब")
			font := latin
			if assessment.Language == model.Hindi {
				font = devanagari
			}
			end, err := drawText(page, font, latin, assessment.Language, heading, pageLeft, y, pageWidth, 15)
			if err != nil {
				return nil, err
			}
			y = end + 14
		}
		questionText := question.English
		answerText := answerName(response.Answer, model.English)
		outcomeText := string(response.Outcome())
		if assessment.Language == model.Hindi {
			questionText = question.Hindi
			answerText = answerName(response.Answer, model.Hindi)
			outcomeText = outcomeName(response.Outcome(), model.Hindi)
		}
		proof := text(assessment.Language, "No proof attached", "कोई सबूत संलग्न नहीं")
		if response.Evidence.Date != "" || len(response.Evidence.Image) > 0 {
			var details []string
			if response.Evidence.Date != "" {
				details = append(details, text(assessment.Language, "date ", "तारीख ")+response.Evidence.Date)
			}
			if len(response.Evidence.Image) > 0 {
				details = append(details, text(assessment.Language, "image attached", "तस्वीर संलग्न"))
			}
			proof = strings.Join(details, "; ")
		}
		blockText := fmt.Sprintf("%s — %s\n%s: %s\n%s: %s\n%s: %s",
			question.ID, questionText,
			text(assessment.Language, "Answer", "जवाब"), answerText,
			text(assessment.Language, "Result", "नतीजा"), outcomeText,
			text(assessment.Language, "Owner evidence", "मालिक का सबूत"), proof)
		font := latin
		if assessment.Language == model.Hindi {
			font = devanagari
		}
		block := makeTextBlock(font, latin, assessment.Language, blockText, pageWidth, 9.5)
		measure := block.DrawOn(nil)
		blockHeight := measure[1]
		imageHeight := float32(0)
		var attachedImage *pdfjet.Image
		if len(response.Evidence.Image) > 0 {
			attachedImage, err = pdfjet.ReadImage(doc, bytes.NewReader(response.Evidence.Image))
			if err != nil {
				return nil, fmt.Errorf("control %s contains an invalid report image: %w", question.ID, err)
			}
			attachedImage.SetAltDescription(text(assessment.Language,
				"Owner-submitted evidence image for control "+question.ID+"; not independently verified.",
				"मालिक द्वारा नियंत्रण "+question.ID+" के लिए दिया गया सबूत; अलग से सत्यापित नहीं।"))
			scale := min(float64(450/attachedImage.GetWidth()), float64(180/attachedImage.GetHeight()), 1.0)
			attachedImage.ScaleBy(float32(scale))
			imageHeight = attachedImage.GetHeight() + 8
		}
		if y+blockHeight+imageHeight+14 > pageBottom {
			page = pdfjet.NewPage(doc, letter.Portrait())
			y = pageTop
			heading := text(assessment.Language, "Control-by-control answers", "हर नियंत्रण का जवाब")
			if _, err := drawText(page, font, latin, assessment.Language, heading, pageLeft, y, pageWidth, 15); err != nil {
				return nil, err
			}
			y += 34
		}
		block.SetLocation(pageLeft, y).DrawOn(page)
		y += blockHeight + 12
		if attachedImage != nil {
			attachedImage.SetLocation(pageLeft+12, y).DrawOn(page)
			y += attachedImage.GetHeight() + 12
		}
	}

	if err := doc.Complete(); err != nil {
		return nil, err
	}
	if err := writer.Flush(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func drawText(page *pdfjet.Page, font, fallback *pdfjet.Font, language model.Language, value string, x, y, width, size float32) (float32, error) {
	if strings.TrimSpace(value) == "" {
		return y, nil
	}
	block := makeTextBlock(font, fallback, language, value, width, size)
	end := block.SetLocation(x, y).DrawOn(page)
	if math.IsNaN(float64(end[1])) || math.IsInf(float64(end[1]), 0) {
		return 0, errors.New("PDF layout returned an invalid text position")
	}
	return end[1], nil
}

func makeTextBlock(font, fallback *pdfjet.Font, language model.Language, value string, width, size float32) *pdfjet.TextBlock {
	block := pdfjet.NewTextBlock(font, value).SetFallbackFont(fallback).SetWidth(width).SetFontSize(size).SetFallbackFontSize(size).SetLineSpacing(1.2)
	if language == model.Hindi {
		block.SetLanguage("hi")
	}
	return block
}

func summarize(assessment model.Assessment) (map[model.Answer]int, map[model.Outcome]int, []string) {
	counts := make(map[model.Answer]int)
	outcomes := make(map[model.Outcome]int)
	var gaps []string
	for _, response := range assessment.Responses {
		counts[response.Answer]++
		outcomes[response.Outcome()]++
		if response.IsGap() {
			gaps = append(gaps, response.ControlID)
		}
	}
	return counts, outcomes, gaps
}

func answerName(answer model.Answer, language model.Language) string {
	if language == model.Hindi {
		switch answer {
		case model.Yes:
			return "हाँ"
		case model.Partly:
			return "कुछ हद तक"
		case model.No:
			return "नहीं"
		case model.DontKnow:
			return "पता नहीं"
		case model.NotApplicable:
			return "लागू नहीं"
		}
	}
	return string(answer)
}

func outcomeName(outcome model.Outcome, language model.Language) string {
	if language == model.Hindi {
		switch outcome {
		case model.ProofShown:
			return "सबूत दिया (अलग से जाँचा नहीं)"
		case model.OnlyClaimed:
			return "केवल दावा (अलग से जाँचा नहीं)"
		case model.CouldNotCheck:
			return "जाँच नहीं हो सकी"
		}
	}
	return string(outcome)
}

func text(language model.Language, english, hindi string) string {
	if language == model.Hindi {
		return hindi
	}
	return english
}

func randomOwnerPassword() (string, error) {
	value := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
