package model

import "testing"

func TestOutcomeAndGapRules(t *testing.T) {
	cases := []struct {
		name    string
		answer  Answer
		proof   bool
		outcome Outcome
		gap     bool
	}{
		{"yes with date", Yes, true, ProofShown, false},
		{"yes without evidence", Yes, false, OnlyClaimed, false},
		{"partly", Partly, false, OnlyClaimed, true},
		{"no", No, false, OnlyClaimed, true},
		{"unknown", DontKnow, false, CouldNotCheck, true},
		{"not applicable", NotApplicable, false, OnlyClaimed, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			response := Response{Answer: test.answer}
			if test.proof {
				response.Evidence.Date = "2026-12-01"
			}
			if got := response.Outcome(); got != test.outcome {
				t.Errorf("outcome = %q, want %q", got, test.outcome)
			}
			if got := response.IsGap(); got != test.gap {
				t.Errorf("gap = %v, want %v", got, test.gap)
			}
		})
	}
}
