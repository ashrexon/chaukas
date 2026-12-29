package web

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ashrexon/chaukas/internal/evidence"
	"github.com/ashrexon/chaukas/internal/model"
	"github.com/ashrexon/chaukas/internal/questionnaire"
	"github.com/ashrexon/chaukas/internal/report"
	"github.com/ashrexon/chaukas/internal/securestore"
)

const (
	cookieName = "chaukas_local_session"
	maxRequest = 5 << 20
)

type Config struct {
	DataPath      string
	Open          bool
	TrackDataPath func(string) error
}

type session struct {
	mu         sync.Mutex
	csrf       string
	assessment model.Assessment
	passphrase string
	active     bool
	language   model.Language
	index      int
}

type Server struct {
	mu            sync.Mutex
	sessions      map[string]*session
	dataPath      string
	trackDataPath func(string) error
	host          string
	origin        string
	server        *http.Server
}

type screenData struct {
	Language      model.Language
	English       bool
	Title         string
	Office        string
	Day           string
	ModeName      string
	ModeCount     int
	Index         int
	Total         int
	Percent       int
	QuestionID    string
	Question      string
	Answers       []answerChoice
	Selected      model.Answer
	Important     bool
	Error         string
	Token         string
	HasDraft      bool
	Priorities    []priority
	Uncovered     []questionnaire.Question
	CoveredCount  int
	ControlCount  int
	AnsweredCount int
}

type answerChoice struct {
	Value model.Answer
	Label string
}

type priority struct {
	ControlID string
	Question  string
	Reason    string
}

type savedDraft struct {
	Version     int              `json:"version"`
	CurrentPage int              `json:"current_page"`
	Assessment  model.Assessment `json:"assessment"`
}

func Start(cfg Config) (*Server, string, error) {
	if cfg.DataPath == "" {
		return nil, "", errors.New("encrypted draft path is required")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	address := listener.Addr().(*net.TCPAddr)
	host := net.JoinHostPort("127.0.0.1", strconv.Itoa(address.Port))
	instance := &Server{
		sessions:      make(map[string]*session),
		dataPath:      cfg.DataPath,
		trackDataPath: cfg.TrackDataPath,
		host:          host,
		origin:        "http://" + host,
	}
	instance.server = &http.Server{
		Handler:           instance,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() { _ = instance.server.Serve(listener) }()
	addressURL := instance.origin + "/"
	if cfg.Open {
		if err := openBrowser(addressURL); err != nil {
			_ = instance.Close()
			return nil, "", err
		}
	}
	return instance, addressURL, nil
}

func (s *Server) Close() error { return s.server.Close() }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if r.Host != s.host || r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("Forwarded") != "" {
		http.Error(w, "This local page only accepts its original 127.0.0.1 address.", http.StatusMisdirectedRequest)
		return
	}
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(remote) == nil || !net.ParseIP(remote).IsLoopback() {
		http.Error(w, "Local connections only.", http.StatusForbidden)
		return
	}
	sessionID, current := s.getSession(w, r)
	if current == nil {
		http.Error(w, "Could not create a local session.", http.StatusInternalServerError)
		return
	}
	current.mu.Lock()
	defer current.mu.Unlock()

	if r.Method == http.MethodPost {
		origin := r.Header.Get("Origin")
		if (origin != s.origin && origin != "null") || (r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin") {
			http.Error(w, "Request must come from this local Chaukas page.", http.StatusForbidden)
			return
		}
		if r.ContentLength > maxRequest {
			http.Error(w, "Request is too large.", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequest)
		if err := r.ParseMultipartForm(maxRequest); err != nil && !errors.Is(err, http.ErrNotMultipart) {
			http.Error(w, "Could not read this form.", http.StatusBadRequest)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Could not read this form.", http.StatusBadRequest)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(current.csrf)) != 1 {
			http.Error(w, "This page expired. Reload it and try again.", http.StatusForbidden)
			return
		}
	}

	switch r.URL.Path {
	case "/":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
			return
		}
		s.home(w, current, "")
	case "/start":
		if !requirePost(w, r) {
			return
		}
		s.startCheckup(w, current, r)
	case "/resume":
		if !requirePost(w, r) {
			return
		}
		s.resumeCheckup(w, current, r)
	case "/answer":
		if !requirePost(w, r) {
			return
		}
		s.answer(w, current, r)
	case "/pause":
		if !requirePost(w, r) {
			return
		}
		s.pause(w, current, r)
	case "/back":
		if !requirePost(w, r) {
			return
		}
		if current.active && current.index > 0 {
			oldIndex := current.index
			current.index--
			if err := s.save(current); err != nil {
				current.index = oldIndex
				s.question(w, current, "Could not save this page encrypted: "+err.Error())
				return
			}
		}
		s.redirect(w, "/question")
	case "/language":
		if !requirePost(w, r) {
			return
		}
		if r.FormValue("language") == string(model.English) || r.FormValue("language") == string(model.Hindi) {
			current.language = model.Language(r.FormValue("language"))
			if current.active {
				current.assessment.Language = current.language
				current.assessment.UpdatedAt = time.Now().UTC()
				_ = s.save(current)
			}
		}
		if current.active && current.index >= len(questionnaire.ForMode(current.assessment.Mode)) {
			s.redirect(w, "/result")
		} else if current.active {
			s.redirect(w, "/question")
		} else {
			s.redirect(w, "/")
		}
	case "/save":
		if !requirePost(w, r) {
			return
		}
		if current.active {
			if err := s.save(current); err != nil {
				s.question(w, current, err.Error())
				return
			}
			current.active = false
			current.passphrase = ""
			current.assessment = model.Assessment{}
		}
		s.saved(w, current)
	case "/question":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
			return
		}
		s.question(w, current, "")
	case "/result":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
			return
		}
		s.result(w, current)
	case "/report.pdf":
		if !requirePost(w, r) {
			return
		}
		s.pdf(w, current)
	default:
		http.NotFound(w, r)
	}
	_ = sessionID
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) (string, *session) {
	if cookie, err := r.Cookie(cookieName); err == nil {
		s.mu.Lock()
		current := s.sessions[cookie.Value]
		s.mu.Unlock()
		if current != nil {
			return cookie.Value, current
		}
	}
	id, err := randomToken()
	if err != nil {
		return "", nil
	}
	csrf, err := randomToken()
	if err != nil {
		return "", nil
	}
	current := &session{csrf: csrf}
	s.mu.Lock()
	s.sessions[id] = current
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 86400})
	return id, current
}

func randomToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; img-src 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func requirePost(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func (s *Server) home(w http.ResponseWriter, current *session, message string) {
	hasDraft := fileExists(s.dataPath)
	language := current.language
	if language != model.Hindi {
		language = model.English
	}
	data := screenData{Language: language, English: language == model.English, Token: current.csrf, HasDraft: hasDraft, Error: message, Title: "Start your office checkup"}
	if current.active {
		if len(current.assessment.Responses) == len(questionnaire.ForMode(current.assessment.Mode)) {
			s.redirect(w, "/result")
			return
		}
		s.redirect(w, "/question")
		return
	}
	s.render(w, "home", data)
}

func (s *Server) startCheckup(w http.ResponseWriter, current *session, r *http.Request) {
	if fileExists(s.dataPath) {
		s.home(w, current, "A saved checkup already exists. Continue it or remove its encrypted file before starting another.")
		return
	}
	language := model.Language(r.FormValue("language"))
	mode := model.CheckupMode(r.FormValue("mode"))
	office := strings.TrimSpace(r.FormValue("office"))
	day := strings.TrimSpace(r.FormValue("day"))
	passphrase := r.FormValue("passphrase")
	if language != model.English && language != model.Hindi {
		s.home(w, current, "Choose English or हिन्दी.")
		return
	}
	if mode != model.QuickCheck && mode != model.FullCheck {
		s.home(w, current, "Choose the quick or full checkup.")
		return
	}
	if err := validateOwnerText(office, 120); err != nil || office == "" {
		s.home(w, current, "Enter an office name with no line breaks (up to 120 characters).")
		return
	}
	if day == "" {
		day = time.Now().Format("2006-01-02")
	}
	if _, err := time.Parse("2006-01-02", day); err != nil {
		s.home(w, current, "Enter a date in YYYY-MM-DD format.")
		return
	}
	if err := securestore.ValidatePassphrase(passphrase); err != nil {
		s.home(w, current, "Choose a passphrase with at least 12 characters.")
		return
	}
	if passphrase != r.FormValue("passphrase_again") {
		s.home(w, current, "The passphrases do not match.")
		return
	}
	assessment := model.Assessment{SchemaVersion: 1, Mode: mode, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(), Language: language, OfficeName: office, AssessmentDay: day, Responses: []model.Response{}}
	current.assessment = assessment
	current.passphrase = passphrase
	current.active = true
	current.language = language
	current.index = 0
	if err := s.save(current); err != nil {
		current.active = false
		current.passphrase = ""
		s.home(w, current, "Could not save the encrypted checkup: "+err.Error())
		return
	}
	s.redirect(w, "/question")
}

func (s *Server) resumeCheckup(w http.ResponseWriter, current *session, r *http.Request) {
	passphrase := r.FormValue("passphrase")
	plain, err := securestore.Load(s.dataPath, passphrase)
	if err != nil {
		s.home(w, current, "Could not open the saved checkup. Check the passphrase and try again.")
		return
	}
	var draft savedDraft
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&draft); err != nil || !validDraft(draft) {
		s.home(w, current, "The saved checkup is damaged or has an unsupported format.")
		return
	}
	if s.trackDataPath != nil {
		if err := s.trackDataPath(s.dataPath); err != nil {
			s.home(w, current, "Could not register this saved checkup for cleanup.")
			return
		}
	}
	current.assessment = draft.Assessment
	current.passphrase = passphrase
	current.active = true
	current.language = draft.Assessment.Language
	current.index = draft.CurrentPage
	if current.index >= len(questionnaire.ForMode(draft.Assessment.Mode)) {
		s.redirect(w, "/result")
	} else {
		s.redirect(w, "/question")
	}
}

func validDraft(draft savedDraft) bool {
	assessment := draft.Assessment
	if draft.Version != 1 || assessment.SchemaVersion != 1 || (assessment.Language != model.English && assessment.Language != model.Hindi) || (assessment.Mode != model.QuickCheck && assessment.Mode != model.FullCheck) || strings.TrimSpace(assessment.OfficeName) == "" {
		return false
	}
	questions := questionnaire.ForMode(assessment.Mode)
	if len(assessment.Responses) > len(questions) || draft.CurrentPage < 0 || draft.CurrentPage > len(assessment.Responses) {
		return false
	}
	for i, response := range assessment.Responses {
		if response.ControlID != questions[i].ID {
			return false
		}
		switch response.Answer {
		case model.Yes, model.Partly, model.No, model.DontKnow, model.NotApplicable:
		default:
			return false
		}
	}
	return true
}

func (s *Server) answer(w http.ResponseWriter, current *session, r *http.Request) {
	if err := s.recordAnswer(current, r); err != nil {
		s.question(w, current, err.Error())
		return
	}
	if current.index == len(questionnaire.ForMode(current.assessment.Mode)) {
		s.redirect(w, "/result")
	} else {
		s.redirect(w, "/question")
	}
}

func (s *Server) pause(w http.ResponseWriter, current *session, r *http.Request) {
	if !current.active {
		s.home(w, current, "Start or continue a saved checkup first.")
		return
	}
	if r.FormValue("answer") != "" {
		if err := s.recordAnswer(current, r); err != nil {
			s.question(w, current, err.Error())
			return
		}
	} else if err := s.save(current); err != nil {
		s.question(w, current, "Could not save this checkup encrypted: "+err.Error())
		return
	}
	current.active = false
	current.passphrase = ""
	current.assessment = model.Assessment{}
	current.index = 0
	s.saved(w, current)
}

func (s *Server) recordAnswer(current *session, r *http.Request) error {
	if !current.active {
		return errors.New("Start or continue a saved checkup first.")
	}
	questions := questionnaire.ForMode(current.assessment.Mode)
	index := current.index
	if index >= len(questions) {
		return errors.New("This checkup is already complete.")
	}
	answer := model.Answer(r.FormValue("answer"))
	switch answer {
	case model.Yes, model.Partly, model.No, model.DontKnow, model.NotApplicable:
	default:
		return errors.New("Choose one of the five answers.")
	}
	question := questions[index]
	response := model.Response{ControlID: question.ID, Answer: answer, UpdatedAt: time.Now().UTC()}
	total := int64(0)
	prior := min(index, len(current.assessment.Responses))
	for _, old := range current.assessment.Responses[:prior] {
		total += int64(len(old.Evidence.Image))
	}
	if question.Important && answer != model.DontKnow && answer != model.NotApplicable {
		date := strings.TrimSpace(r.FormValue("evidence_date"))
		if date != "" {
			if _, err := time.Parse("2006-01-02", date); err != nil {
				return errors.New("Evidence date must use YYYY-MM-DD.")
			}
			response.Evidence.Date = date
		}
		file, _, err := r.FormFile("evidence_image")
		if err == nil {
			defer file.Close()
			data, readErr := io.ReadAll(io.LimitReader(file, evidence.MaxImageBytes+1))
			if readErr != nil {
				return errors.New("Could not read that image.")
			}
			imageFile, imageErr := evidence.DecodeImage(data, total)
			if imageErr != nil {
				return imageErr
			}
			response.Evidence.Image = imageFile.Bytes
			response.Evidence.MediaType = imageFile.MediaType
			response.Evidence.Label = "owner-selected image"
		} else if !errors.Is(err, http.ErrMissingFile) && !errors.Is(err, http.ErrNotMultipart) {
			return errors.New("Could not read that image.")
		}
	}
	oldResponses := append([]model.Response(nil), current.assessment.Responses...)
	if index < len(current.assessment.Responses) {
		current.assessment.Responses = append(current.assessment.Responses[:index], response)
	} else {
		current.assessment.Responses = append(current.assessment.Responses, response)
	}
	current.index = index + 1
	current.assessment.UpdatedAt = time.Now().UTC()
	if err := s.save(current); err != nil {
		current.assessment.Responses = oldResponses
		current.index = index
		return fmt.Errorf("Could not save this answer encrypted: %w", err)
	}
	return nil
}

func (s *Server) question(w http.ResponseWriter, current *session, message string) {
	if !current.active {
		s.home(w, current, "Continue your saved checkup to return to its questions.")
		return
	}
	questions := questionnaire.ForMode(current.assessment.Mode)
	index := current.index
	if index >= len(questions) {
		s.redirect(w, "/result")
		return
	}
	q := questions[index]
	language := current.assessment.Language
	questionText := q.English
	if language == model.Hindi {
		questionText = q.Hindi
	}
	data := screenData{Language: language, English: language == model.English, Token: current.csrf, Title: q.ID, Office: current.assessment.OfficeName, Day: current.assessment.AssessmentDay, Index: index + 1, Total: len(questions), Percent: ((index + 1) * 100) / len(questions), QuestionID: q.ID, Question: questionText, Answers: choices(language), Important: q.Important, Error: message, ModeName: modeName(current.assessment.Mode, language)}
	if index < len(current.assessment.Responses) {
		data.Selected = current.assessment.Responses[index].Answer
	}
	s.render(w, "question", data)
}

func (s *Server) result(w http.ResponseWriter, current *session) {
	if !current.active || current.index != len(questionnaire.ForMode(current.assessment.Mode)) || len(current.assessment.Responses) != current.index {
		s.question(w, current, "")
		return
	}
	assessment := current.assessment
	language := assessment.Language
	priorities := makePriorities(assessment)
	data := screenData{Language: language, English: language == model.English, Token: current.csrf, Title: "Your first result", Office: assessment.OfficeName, Day: assessment.AssessmentDay, ModeName: modeName(assessment.Mode, language), ModeCount: len(assessment.Responses), CoveredCount: len(assessment.Responses), ControlCount: len(questionnaire.All()), Priorities: priorities}
	if assessment.Mode == model.QuickCheck {
		data.Uncovered = questionnaire.Uncovered(assessment.Mode)
	}
	s.render(w, "result", data)
}

func makePriorities(assessment model.Assessment) []priority {
	type ranked struct {
		value priority
		rank  int
		index int
	}
	var all []ranked
	for index, response := range assessment.Responses {
		q, ok := questionnaire.ByID(response.ControlID)
		if !ok || response.Answer == model.NotApplicable {
			continue
		}
		rank := 5
		reasonEN, reasonHI := "", ""
		switch response.Answer {
		case model.No:
			rank, reasonEN, reasonHI = 0, "You answered no.", "आपने ‘नहीं’ जवाब दिया।"
		case model.DontKnow:
			rank, reasonEN, reasonHI = 1, "This is not known yet, so treat it as a gap.", "यह अभी पता नहीं है, इसलिए इसे कमी मानें।"
		case model.Partly:
			rank, reasonEN, reasonHI = 2, "You answered partly.", "आपने ‘कुछ हद तक’ जवाब दिया।"
		case model.Yes:
			if response.Outcome() == model.OnlyClaimed {
				rank, reasonEN, reasonHI = 3, "You said yes, but no proof was attached.", "आपने ‘हाँ’ कहा, लेकिन सबूत नहीं जोड़ा।"
			}
		}
		if rank == 5 {
			continue
		}
		questionText := q.English
		if assessment.Language == model.Hindi {
			questionText = q.Hindi
		}
		reason := reasonEN
		if assessment.Language == model.Hindi {
			reason = reasonHI
		}
		all = append(all, ranked{value: priority{ControlID: q.ID, Question: questionText, Reason: reason}, rank: rank, index: index})
	}
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if all[j].rank < all[i].rank || (all[j].rank == all[i].rank && all[j].index < all[i].index) {
				all[i], all[j] = all[j], all[i]
			}
		}
	}
	if len(all) > 3 {
		all = all[:3]
	}
	result := make([]priority, len(all))
	for i := range all {
		result[i] = all[i].value
	}
	return result
}

func (s *Server) pdf(w http.ResponseWriter, current *session) {
	if !current.active || len(current.assessment.Responses) != len(questionnaire.ForMode(current.assessment.Mode)) {
		http.Error(w, "Finish the checkup before exporting a report.", http.StatusConflict)
		return
	}
	data, err := report.BuildPDF(current.assessment, current.passphrase)
	if err != nil {
		http.Error(w, "Could not create the encrypted report.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", "attachment; filename=chaukas-checkup-report.pdf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) save(current *session) error {
	if s.trackDataPath != nil {
		if err := s.trackDataPath(s.dataPath); err != nil {
			return fmt.Errorf("register the checkup for cleanup: %w", err)
		}
	}
	plain, err := json.Marshal(savedDraft{Version: 1, CurrentPage: current.index, Assessment: current.assessment})
	if err != nil {
		return err
	}
	return securestore.Save(s.dataPath, current.passphrase, plain)
}

func (s *Server) saved(w http.ResponseWriter, current *session) {
	language := current.language
	if language != model.Hindi {
		language = model.English
	}
	s.render(w, "saved", screenData{Language: language, English: language == model.English, Title: "Your checkup is saved", Token: current.csrf})
}

func (s *Server) redirect(w http.ResponseWriter, path string) {
	http.Redirect(w, &http.Request{URL: &url.URL{Path: path}}, path, http.StatusSeeOther)
}

func (s *Server) render(w http.ResponseWriter, name string, data screenData) {
	page, ok := pages[name]
	if !ok {
		http.Error(w, "Page unavailable.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, data); err != nil {
		return
	}
}

func choices(language model.Language) []answerChoice {
	if language == model.Hindi {
		return []answerChoice{{model.Yes, "हाँ"}, {model.Partly, "कुछ हद तक"}, {model.No, "नहीं"}, {model.DontKnow, "पता नहीं"}, {model.NotApplicable, "लागू नहीं"}}
	}
	return []answerChoice{{model.Yes, "Yes"}, {model.Partly, "Partly"}, {model.No, "No"}, {model.DontKnow, "Don't know"}, {model.NotApplicable, "Not applicable"}}
}

func modeName(mode model.CheckupMode, language model.Language) string {
	if language == model.Hindi {
		if mode == model.QuickCheck {
			return "त्वरित जाँच"
		}
		return "पूरी जाँच"
	}
	if mode == model.QuickCheck {
		return "Quick checkup"
	}
	return "Full checkup"
}

func validateOwnerText(value string, max int) error {
	if len([]rune(value)) > max {
		return errors.New("too long")
	}
	for _, r := range value {
		if r < 32 || r == 127 {
			return errors.New("control character")
		}
	}
	return nil
}

func fileExists(path string) bool { _, err := os.Lstat(path); return err == nil }

func (s *Server) String() string { return fmt.Sprintf("Chaukas local page at http://%s", s.host) }

func openBrowser(address string) error {
	var command string
	var args []string
	switch runtime.GOOS {
	case "linux":
		command, args = "xdg-open", []string{address}
	case "darwin":
		command, args = "open", []string{address}
	case "windows":
		command, args = "rundll32", []string{"url.dll,FileProtocolHandler", address}
	default:
		return errors.New("automatic browser opening is not supported on this operating system; use the printed local address")
	}
	if _, err := exec.LookPath(command); err != nil {
		return fmt.Errorf("cannot open a browser automatically: %w", err)
	}
	process := exec.Command(command, args...)
	if err := process.Start(); err != nil {
		return fmt.Errorf("open browser: %w", err)
	}
	go func() { _ = process.Wait() }()
	return nil
}
