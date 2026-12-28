package model

import "time"

type Language string

const (
	English Language = "en"
	Hindi   Language = "hi"
)

type Answer string

const (
	Yes           Answer = "yes"
	Partly        Answer = "partly"
	No            Answer = "no"
	DontKnow      Answer = "dont_know"
	NotApplicable Answer = "not_applicable"
)

type CheckupMode string

const (
	QuickCheck CheckupMode = "quick"
	FullCheck  CheckupMode = "full"
)

type Evidence struct {
	Date      string `json:"date,omitempty"`
	Image     []byte `json:"image,omitempty"`
	MediaType string `json:"media_type,omitempty"`
	Label     string `json:"label,omitempty"`
}

type Response struct {
	ControlID string    `json:"control_id"`
	Answer    Answer    `json:"answer"`
	Evidence  Evidence  `json:"evidence,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Assessment struct {
	SchemaVersion int         `json:"schema_version"`
	Mode          CheckupMode `json:"mode,omitempty"`
	CreatedAt     time.Time   `json:"created_at"`
	UpdatedAt     time.Time   `json:"updated_at"`
	Language      Language    `json:"language"`
	OfficeName    string      `json:"office_name"`
	AssessmentDay string      `json:"assessment_day"`
	Responses     []Response  `json:"responses"`
}

type Outcome string

const (
	ProofShown    Outcome = "proof shown"
	OnlyClaimed   Outcome = "only claimed"
	CouldNotCheck Outcome = "could not check"
)

func (r Response) Outcome() Outcome {
	switch r.Answer {
	case DontKnow:
		return CouldNotCheck
	case NotApplicable:
		// M1 has no independent check. Keep the owner's N/A claim visible and
		// separate from a pass or an ordinary gap.
		return OnlyClaimed
	case Yes, Partly, No:
		if r.Evidence.Date != "" || len(r.Evidence.Image) > 0 {
			return ProofShown
		}
		return OnlyClaimed
	default:
		return CouldNotCheck
	}
}

func (r Response) IsGap() bool {
	return r.Answer == Partly || r.Answer == No || r.Answer == DontKnow
}
