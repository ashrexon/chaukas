package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/ashrexon/chaukas/internal/securestore"
)

const (
	MaxSavedResults  = 256
	DefaultRetention = 30 * 24 * time.Hour
)

type AuditDetails struct {
	Office        string    `json:"office"`
	Auditor       string    `json:"auditor"`
	Scope         string    `json:"scope"`
	PermissionRef string    `json:"permission_ref"`
	Created       time.Time `json:"created"`
	RetainUntil   time.Time `json:"retain_until,omitempty"`
	KeepForever   bool      `json:"keep_forever"`
}

type savedAudit struct {
	Version int          `json:"version"`
	Details AuditDetails `json:"details"`
	Results []Pending    `json:"results"`
}

// Store keeps complete hub result state in a single authenticated encrypted file.
type Store struct {
	mu         sync.Mutex
	path       string
	passphrase string
	details    AuditDetails
	results    []Pending
}

func OpenStore(path, passphrase string, details AuditDetails) (*Store, error) {
	if path == "" {
		return nil, errors.New("encrypted audit result path is required")
	}
	if err := securestore.ValidatePassphrase(passphrase); err != nil {
		return nil, err
	}
	s := &Store{path: path, passphrase: passphrase, details: details, results: []Pending{}}
	data, err := securestore.Load(path, passphrase)
	if err == nil {
		var saved savedAudit
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if err := d.Decode(&saved); err != nil {
			return nil, errors.New("encrypted audit state is invalid")
		}
		var extra any
		if err := d.Decode(&extra); err != io.EOF || saved.Version != 1 || len(saved.Results) > MaxSavedResults {
			return nil, errors.New("encrypted audit state is invalid")
		}
		for _, p := range saved.Results {
			if err := ValidateResult(p.Result); err != nil || len(p.ID) != 16 {
				return nil, errors.New("encrypted audit result is invalid")
			}
		}
		s.details, s.results = saved.Details, saved.Results
		if !s.details.KeepForever && !s.details.RetainUntil.IsZero() && !time.Now().Before(s.details.RetainUntil) {
			_ = os.Remove(path)
			s.results = nil
		}
		return s, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if !details.Created.IsZero() {
		if details.KeepForever {
			details.RetainUntil = time.Time{}
			s.details = details
		} else if details.RetainUntil.IsZero() {
			details.RetainUntil = details.Created.Add(30 * 24 * time.Hour)
			s.details = details
		}
		if err := s.saveLocked(nil); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) Details() AuditDetails { s.mu.Lock(); defer s.mu.Unlock(); return s.details }
func (s *Store) Results() []Pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Pending, len(s.results))
	copy(out, s.results)
	return out
}

func (s *Store) Append(p Pending) error {
	if len(p.ID) != 16 || ValidateResult(p.Result) != nil {
		return errors.New("invalid pending audit result")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if retentionExpired(s.details, time.Now()) {
		return errors.New("audit retention has expired")
	}
	if len(s.results) >= MaxSavedResults {
		return errors.New("audit has reached the result limit")
	}
	next := append(append([]Pending(nil), s.results...), p)
	if err := s.saveLocked(next); err != nil {
		return err
	}
	s.results = next
	return nil
}

func (s *Store) Decide(id string, confirmed bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if retentionExpired(s.details, time.Now()) {
		return errors.New("audit retention has expired")
	}
	index := -1
	for i := range s.results {
		if s.results[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return errors.New("result not found")
	}
	next := append([]Pending(nil), s.results...)
	if !confirmed {
		next = append(next[:index], next[index+1:]...)
	} else {
		next[index].Confirmed = true
	}
	if err := s.saveLocked(next); err != nil {
		return err
	}
	s.results = next
	return nil
}

func (s *Store) SetKeepForever(keep bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.details
	if keep && retentionExpired(old, time.Now()) {
		return errors.New("expired audit results cannot be retained")
	}
	s.details.KeepForever = keep
	if keep {
		s.details.RetainUntil = time.Time{}
	} else if old.KeepForever || s.details.RetainUntil.IsZero() {
		s.details.RetainUntil = time.Now().UTC().Add(DefaultRetention)
	}
	if err := s.saveLocked(s.results); err != nil {
		s.details = old
		return err
	}
	return nil
}

func (s *Store) Expire(now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.details.KeepForever || s.details.RetainUntil.IsZero() || now.Before(s.details.RetainUntil) {
		return false, nil
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	s.results = nil
	return true, nil
}

func retentionExpired(details AuditDetails, now time.Time) bool {
	return !details.KeepForever && !details.RetainUntil.IsZero() && !now.Before(details.RetainUntil)
}

func (s *Store) DeleteNow() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.results = nil
	return nil
}

func (s *Store) saveLocked(results []Pending) error {
	data, err := json.Marshal(savedAudit{Version: 1, Details: s.details, Results: results})
	if err != nil {
		return err
	}
	return securestore.Save(s.path, s.passphrase, data)
}
