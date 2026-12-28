package questionnaire

import (
	"testing"

	"github.com/ashrexon/chaukas/internal/model"
)

func TestCatalogHasAll45ControlsInSourceOrder(t *testing.T) {
	expected := []string{
		"EAM.1", "EAM.2", "NES.1", "NES.2", "NES.3", "NES.4", "EMS.1", "EMS.2", "EMS.3", "EMS.4",
		"SC.1", "SC.2", "SC.3", "PM.1", "PM.2", "IM.1", "IM.2", "IM.3", "LM.1", "LM.2", "LM.3",
		"AT.1", "AT.2", "TPRM.1", "TPRM.2", "DPBP.1", "DPBP.2", "DPBP.3", "DPBP.4", "GC.1", "GC.2", "GC.3", "GC.4",
		"RPP.1", "RPP.2", "RPP.3", "RPP.4", "ACIM.1", "ACIM.2", "ACIM.3", "ACIM.4", "PS.1", "PS.2", "VAA.1", "VAA.2",
	}
	questions := All()
	if len(questions) != len(expected) {
		t.Fatalf("got %d questions, want %d", len(questions), len(expected))
	}
	important := 0
	for i, question := range questions {
		if question.ID != expected[i] {
			t.Errorf("question %d is %s, want %s", i, question.ID, expected[i])
		}
		if question.English == "" || question.Hindi == "" {
			t.Errorf("%s is missing one language", question.ID)
		}
		if question.Important {
			important++
		}
	}
	if important != 22 {
		t.Fatalf("got %d questions that ask for evidence, want 22", important)
	}
}

func TestAllReturnsIndependentSlice(t *testing.T) {
	copyOfQuestions := All()
	copyOfQuestions[0].English = "changed"
	if All()[0].English == "changed" {
		t.Fatal("caller modified the question catalog")
	}
}

func TestQuickCheckHas15UniqueMappedQuestionsAnd30Uncovered(t *testing.T) {
	quick := ForMode(model.QuickCheck)
	if len(quick) != 15 {
		t.Fatalf("quick check has %d questions, want 15", len(quick))
	}
	seen := make(map[string]bool, len(quick))
	for _, question := range quick {
		if seen[question.ID] {
			t.Errorf("duplicate quick control %s", question.ID)
		}
		seen[question.ID] = true
		if _, ok := ByID(question.ID); !ok {
			t.Errorf("quick control %s is not in the source map", question.ID)
		}
	}
	uncovered := Uncovered(model.QuickCheck)
	if len(uncovered) != 30 {
		t.Fatalf("quick check leaves %d controls uncovered, want 30", len(uncovered))
	}
	for _, question := range uncovered {
		if seen[question.ID] {
			t.Errorf("quick control %s is also listed as uncovered", question.ID)
		}
	}
	if len(ForMode(model.FullCheck)) != 45 || len(Uncovered(model.FullCheck)) != 0 {
		t.Fatal("full check does not cover exactly all 45 mapped recommendations")
	}
}
