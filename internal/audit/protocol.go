package audit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	ProtocolVersion  = 1
	MaxResultBytes   = 32 << 10
	MaxChecks        = 32
	MaxTextBytes     = 512
	MaxHostnameBytes = 255
	FixedCheckCount  = 13
	MaxActiveInvites = 256
	InviteLifetime   = 10 * time.Minute
	TokenLifetime    = 10 * time.Minute
)

type Check struct {
	ID            string    `json:"id"`
	Status        string    `json:"status"`
	Detail        string    `json:"detail,omitempty"`
	Source        string    `json:"source"`
	ReadAt        time.Time `json:"read_at"`
	AdminRequired bool      `json:"admin_required"`
}

// Result is an untrusted wire object. Its fields are validated before use.
type Result struct {
	Version   int     `json:"version"`
	Hostname  string  `json:"hostname"`
	OS        string  `json:"os"`
	Privilege string  `json:"privilege"`
	Checks    []Check `json:"checks"`
}

type Pending struct {
	ID        string    `json:"id"`
	Result    Result    `json:"result"`
	Received  time.Time `json:"received"`
	Confirmed bool      `json:"confirmed"`
}

type invite struct {
	expires time.Time
	used    bool
}
type token struct {
	expires time.Time
	used    bool
}

// Broker consumes invites atomically and accepts exactly one bounded result per token.
type Broker struct {
	mu           sync.Mutex
	invites      map[[32]byte]invite
	tokens       map[[32]byte]token
	results      []Pending
	now          func() time.Time
	appendResult func(Pending) error
	decideResult func(string, bool) error
}

func NewBroker() *Broker {
	return &Broker{invites: map[[32]byte]invite{}, tokens: map[[32]byte]token{}, now: time.Now}
}

func (b *Broker) SetResultSink(appendResult func(Pending) error, decideResult func(string, bool) error, initial []Pending) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.appendResult, b.decideResult = appendResult, decideResult
	b.results = append([]Pending(nil), initial...)
}

func (b *Broker) NewInvite() (secret string, expires time.Time, err error) {
	buf := make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, buf); err != nil {
		return "", time.Time{}, err
	}
	secret = base64.RawURLEncoding.EncodeToString(buf)
	hash := sha256.Sum256([]byte(secret))
	expires = b.now().Add(InviteLifetime)
	b.mu.Lock()
	b.pruneLocked(b.now())
	if len(b.invites) >= MaxActiveInvites {
		b.mu.Unlock()
		return "", time.Time{}, errors.New("too many active invitations")
	}
	b.invites[hash] = invite{expires: expires}
	b.mu.Unlock()
	return secret, expires, nil
}

func (b *Broker) Invalidate() {
	b.mu.Lock()
	clear(b.invites)
	clear(b.tokens)
	b.mu.Unlock()
}

func (b *Broker) pruneLocked(now time.Time) {
	for hash, item := range b.invites {
		if item.used || !now.Before(item.expires) {
			delete(b.invites, hash)
		}
	}
	for hash, item := range b.tokens {
		if item.used || !now.Before(item.expires) {
			delete(b.tokens, hash)
		}
	}
}

func (b *Broker) consume(secret string) (string, error) {
	if len(secret) != 43 {
		return "", errors.New("invalid invitation")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("invalid invitation")
	}
	hash := sha256.Sum256([]byte(secret))
	b.mu.Lock()
	defer b.mu.Unlock()
	i, ok := b.invites[hash]
	if !ok || i.used || !b.now().Before(i.expires) {
		return "", errors.New("invitation is invalid, expired, or already used")
	}
	i.used = true
	b.invites[hash] = i
	value, err := randomToken()
	if err != nil {
		return "", err
	}
	b.tokens[sha256.Sum256([]byte(value))] = token{expires: b.now().Add(TokenLifetime)}
	return value, nil
}

func (b *Broker) Submit(value string, result Result) (Pending, error) {
	if err := ValidateResult(result); err != nil {
		return Pending{}, err
	}
	hash := sha256.Sum256([]byte(value))
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.tokens[hash]
	if !ok || t.used || !b.now().Before(t.expires) {
		return Pending{}, errors.New("result token is invalid, expired, or already used")
	}
	t.used = true
	b.tokens[hash] = t
	id, err := randomToken()
	if err != nil {
		return Pending{}, err
	}
	p := Pending{ID: id[:16], Result: result, Received: b.now().UTC()}
	if b.appendResult != nil {
		if err := b.appendResult(p); err != nil {
			return Pending{}, err
		}
	}
	b.results = append(b.results, p)
	return p, nil
}

func (b *Broker) Results() []Pending {
	b.mu.Lock()
	defer b.mu.Unlock()
	copyOf := make([]Pending, len(b.results))
	copy(copyOf, b.results)
	return copyOf
}

func (b *Broker) Confirm(id string, confirmed bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.results {
		if b.results[i].ID != id {
			continue
		}
		if b.decideResult != nil {
			if err := b.decideResult(id, confirmed); err != nil {
				return false
			}
		}
		if !confirmed {
			b.results = append(b.results[:i], b.results[i+1:]...)
			return true
		}
		b.results[i].Confirmed = true
		return true
	}
	return false
}

func ValidateResult(r Result) error {
	expected := ExpectedCheckIDs(r.OS)
	if r.Version != ProtocolVersion || len(r.Checks) != len(expected) || len(r.Checks) > MaxChecks {
		return errors.New("invalid result version or check count")
	}
	if r.Hostname == "" || r.OS == "" || !validText(r.Hostname, MaxHostnameBytes) || !validText(r.OS, MaxTextBytes) {
		return errors.New("invalid hostname or OS text")
	}
	if r.Privilege != "normal" && r.Privilege != "root" && r.Privilege != "administrator" {
		return errors.New("invalid privilege mode")
	}
	seen := make(map[string]bool, len(r.Checks))
	for _, c := range r.Checks {
		if !validCheckID(c.ID) || !containsCheckID(expected, c.ID) || seen[c.ID] {
			return errors.New("invalid or duplicate check ID")
		}
		seen[c.ID] = true
		if c.Status != "observed" && c.Status != "could_not_check" {
			return errors.New("invalid check status")
		}
		if !validText(c.Detail, MaxTextBytes) {
			return errors.New("invalid check detail")
		}
		if !validText(c.Source, 256) || c.Source == "" || c.ReadAt.IsZero() {
			return errors.New("check is missing source or read time")
		}
		if c.AdminRequired != CheckRequiresAdmin(r.OS, c.ID) {
			return errors.New("check has incorrect administrator-requirement metadata")
		}
	}
	for _, id := range expected {
		if !seen[id] {
			return errors.New("fixed result is missing a check")
		}
	}
	return nil
}

// CheckRequiresAdmin is the fixed per-platform permission label shown with every check.
func CheckRequiresAdmin(osLabel, id string) bool {
	if !strings.HasPrefix(strings.ToLower(osLabel), "windows") {
		return false
	}
	switch id {
	case "antivirus", "firewall", "disk_encryption", "accounts", "password_lock_policy", "shares":
		return true
	default:
		return false
	}
}

var fixedCheckIDs = []string{"os_release", "update_metadata", "support_status", "automatic_updates", "admin_accounts", "unused_accounts", "ssh_settings", "listening_ports", "disk_encryption", "firewall", "screen_lock", "shares", "selected_services"}

var fixedWindowsCheckIDs = []string{"updates", "supported_version", "antivirus", "firewall", "disk_encryption", "accounts", "password_lock_policy", "remote_desktop", "shares", "autorun", "software_risk", "wifi_security"}

// ExpectedCheckIDs returns a copy of the fixed catalog for the reported OS.
// The OS label is untrusted; it selects only one of two built-in catalogs.
func ExpectedCheckIDs(osLabel string) []string {
	if strings.HasPrefix(strings.ToLower(osLabel), "windows") {
		return append([]string(nil), fixedWindowsCheckIDs...)
	}
	return append([]string(nil), fixedCheckIDs...)
}

func containsCheckID(expected []string, id string) bool {
	for _, known := range expected {
		if id == known {
			return true
		}
	}
	return false
}

func DecodeResult(body io.Reader) (Result, error) {
	var result Result
	data, err := io.ReadAll(io.LimitReader(body, MaxResultBytes+1))
	if err != nil {
		return result, err
	}
	if len(data) > MaxResultBytes {
		return result, errors.New("result is too large")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return result, errors.New("result JSON contains duplicate or invalid fields")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return result, errors.New("invalid result JSON")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return result, errors.New("unexpected trailing result data")
	}
	return result, ValidateResult(result)
}

func rejectDuplicateJSONKeys(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := consumeJSONValue(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func consumeJSONValue(d *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON nesting is too deep")
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			keyToken, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not text")
			}
			key = strings.ToLower(key)
			if seen[key] {
				return errors.New("duplicate object key")
			}
			seen[key] = true
			if err := consumeJSONValue(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("invalid JSON object")
		}
	case '[':
		for d.More() {
			if err := consumeJSONValue(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("invalid JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func (b *Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ping", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 1024 {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		data, err := io.ReadAll(r.Body)
		if err != nil || len(data) > 1024 || rejectDuplicateJSONKeys(data) != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		var req struct {
			Secret string `json:"secret"`
		}
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if err := d.Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		var extra any
		if err := d.Decode(&extra); err != io.EOF {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		value, err := b.consume(req.Secret)
		if err != nil {
			http.Error(w, "invitation rejected", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Token string `json:"token"`
		}{value})
	})
	mux.HandleFunc("POST /v1/result", func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > MaxResultBytes {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		value := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		result, err := DecodeResult(http.MaxBytesReader(w, r.Body, MaxResultBytes))
		if err != nil {
			http.Error(w, "invalid result", http.StatusBadRequest)
			return
		}
		pending, err := b.Submit(value, result)
		if err != nil {
			http.Error(w, "result rejected", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(struct {
			ID string `json:"id"`
		}{pending.ID})
	})
	return mux
}

func randomToken() (string, error) {
	data := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func Fingerprint(certificateDER []byte) string {
	sum := sha256.Sum256(certificateDER)
	return hex.EncodeToString(sum[:])
}

func validCheckID(value string) bool {
	if len(value) < 1 || len(value) > 48 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func validText(value string, max int) bool {
	if len(value) > max {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func InviteCode(address, fingerprint, secret string) (string, error) {
	if len(fingerprint) != 64 {
		return "", fmt.Errorf("invalid hub fingerprint")
	}
	return "https://" + address + "#" + fingerprint + "." + secret, nil
}
