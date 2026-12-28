package questionnaire

import "testing"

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
