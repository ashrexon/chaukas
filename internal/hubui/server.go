// Package hubui serves the local owner interface and owns the temporary agent listener.
package hubui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ashrexon/chaukas/internal/audit"
	"github.com/ashrexon/chaukas/internal/report"
	"github.com/ashrexon/chaukas/internal/retention"
)

const maxFormBytes = 16 << 10

type Config struct {
	DataPath, Passphrase string
	Open                 bool
	Retention            retention.Manager
}
type Server struct {
	mu                         sync.Mutex
	host, origin, csrf, cookie string
	dataPath, passphrase       string
	store                      *audit.Store
	retention                  retention.Manager
	listener                   *audit.Listener
	server                     *http.Server
	stop                       chan struct{}
	closeOnce                  sync.Once
	expired                    bool
	cleanupError               string
}
type view struct {
	Token        string
	Interfaces   []ifaceView
	Details      audit.AuditDetails
	Results      []audit.Pending
	HasAudit     bool
	Active       bool
	Address      string
	Fingerprint  string
	Invite       string
	InviteExpiry string
	Error        string
	Expired      bool
	CleanupError string
}
type ifaceView struct{ Name, Address string }

func Start(cfg Config) (*Server, string, error) {
	if cfg.DataPath == "" {
		return nil, "", errors.New("encrypted audit result path is required")
	}
	if len(cfg.Passphrase) < 12 {
		return nil, "", errors.New("audit passphrase must be at least 12 bytes")
	}
	absolutePath, err := filepath.Abs(cfg.DataPath)
	if err != nil {
		return nil, "", err
	}
	cfg.DataPath = absolutePath
	if cfg.Retention == nil {
		cfg.Retention = retention.New()
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	tcp := ln.Addr().(*net.TCPAddr)
	host := net.JoinHostPort("127.0.0.1", strconv.Itoa(tcp.Port))
	csrfBytes, err := randomBytes(32)
	if err != nil {
		_ = ln.Close()
		return nil, "", err
	}
	cookieBytes, err := randomBytes(32)
	if err != nil {
		_ = ln.Close()
		return nil, "", err
	}
	s := &Server{host: host, origin: "http://" + host, csrf: base64.RawURLEncoding.EncodeToString(csrfBytes), cookie: base64.RawURLEncoding.EncodeToString(cookieBytes), dataPath: cfg.DataPath, passphrase: cfg.Passphrase, retention: cfg.Retention, stop: make(chan struct{})}
	if _, statErr := os.Stat(cfg.DataPath); statErr == nil {
		store, openErr := audit.OpenStore(cfg.DataPath, cfg.Passphrase, audit.AuditDetails{})
		if openErr != nil {
			_ = ln.Close()
			return nil, "", openErr
		}
		if _, statAgain := os.Stat(cfg.DataPath); statAgain == nil {
			s.store = store
			details := store.Details()
			if details.KeepForever {
				if err := s.retention.Cancel(cfg.DataPath); err != nil {
					s.cleanupError = "The old automatic cleanup task could not be removed. Check the local task permissions."
				}
			} else if err := s.retention.Schedule(cfg.DataPath, details.RetainUntil); err != nil {
				s.cleanupError = "Could not restore the automatic 30-day cleanup task. Keep Chaukas open until this is fixed or delete the audit now."
			}
		} else if errors.Is(statAgain, os.ErrNotExist) {
			s.expired = true
			if err := s.retention.Cancel(cfg.DataPath); err != nil {
				s.cleanupError = "Expired data is gone, but its old cleanup task could not be removed."
			}
		} else {
			_ = ln.Close()
			return nil, "", statAgain
		}
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		_ = ln.Close()
		return nil, "", statErr
	}
	s.server = &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() { _ = s.server.Serve(ln) }()
	go s.expiryLoop()
	address := s.origin + "/"
	if cfg.Open {
		if err := openBrowser(address); err != nil {
			_ = s.Close()
			return nil, "", err
		}
	}
	return s, address, nil
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() { close(s.stop) })
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}
	if s.server != nil {
		return s.server.Close()
	}
	return nil
}

func (s *Server) expiryLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			s.expireDueLocked(now)
			s.mu.Unlock()
		}
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	if r.Host != s.host || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-Host") != "" {
		http.Error(w, "Local page only.", http.StatusMisdirectedRequest)
		return
	}
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(remote) == nil || !net.ParseIP(remote).IsLoopback() {
		http.Error(w, "Local connections only.", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost {
		origin := r.Header.Get("Origin")
		if (origin != s.origin && origin != "null") || (r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin") {
			http.Error(w, "Request must come from the local Chaukas page.", http.StatusForbidden)
			return
		}
		if r.ContentLength > maxFormBytes {
			http.Error(w, "Request too large.", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Could not read request.", http.StatusBadRequest)
			return
		}
		cookie, err := r.Cookie("chaukas_hub_session")
		if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.cookie)) != 1 || subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.csrf)) != 1 {
			http.Error(w, "This page expired. Reload and try again.", http.StatusForbidden)
			return
		}
	}
	if r.Method == http.MethodGet && r.URL.Path == "/audit.pdf" {
		cookie, err := r.Cookie("chaukas_hub_session")
		if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.cookie)) != 1 {
			http.Error(w, "Local Chaukas session required.", http.StatusForbidden)
			return
		}
	} else if r.Method == http.MethodGet {
		http.SetCookie(w, &http.Cookie{Name: "chaukas_hub_session", Value: s.cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: false, MaxAge: 3600})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireDueLocked(time.Now())
	switch r.URL.Path {
	case "/":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed.", 405)
			return
		}
		s.render(w, s.makeView(""))
	case "/audit.pdf":
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
			return
		}
		s.auditPDF(w)
	case "/start":
		if !postOnly(w, r) {
			return
		}
		s.start(w, r)
	case "/invite":
		if !postOnly(w, r) {
			return
		}
		s.invite(w)
	case "/confirm":
		if !postOnly(w, r) {
			return
		}
		s.confirm(w, r)
	case "/keep":
		if !postOnly(w, r) {
			return
		}
		s.keep(w, r)
	case "/end":
		if !postOnly(w, r) {
			return
		}
		if s.listener != nil {
			_ = s.listener.Close()
			s.listener = nil
		}
		s.render(w, s.makeView("Audit listener closed."))
	case "/delete":
		if !postOnly(w, r) {
			return
		}
		s.delete(w)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) expireDueLocked(now time.Time) {
	if s.store == nil {
		return
	}
	details := s.store.Details()
	if details.KeepForever || details.RetainUntil.IsZero() || now.Before(details.RetainUntil) {
		return
	}
	expired, err := s.store.Expire(now)
	if err != nil {
		s.cleanupError = "The expired encrypted result file could not be deleted. Check the local file permissions and use Delete now."
		if s.listener != nil {
			_ = s.listener.Close()
			s.listener = nil
		}
		return
	}
	if expired {
		if s.listener != nil {
			_ = s.listener.Close()
			s.listener = nil
		}
		s.store = nil
		s.expired = true
		if err := s.retention.Cancel(s.dataPath); err != nil {
			s.cleanupError = "Expired data is gone, but its old cleanup task could not be removed."
		}
	}
}

func (s *Server) auditPDF(w http.ResponseWriter) {
	if s.store == nil {
		http.Error(w, "No saved audit.", http.StatusNotFound)
		return
	}
	data, err := report.BuildAuditPDF(s.store.Details(), s.store.Results(), s.passphrase)
	if err != nil {
		http.Error(w, "Could not build the encrypted report.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="chaukas-linux-audit.pdf"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) makeView(message string) view {
	v := view{Token: s.csrf, Interfaces: interfaces(), Error: message, Expired: s.expired, CleanupError: s.cleanupError}
	if s.store != nil {
		v.HasAudit = true
		v.Details = s.store.Details()
		v.Results = s.store.Results()
	}
	if s.listener != nil {
		v.Active = true
		v.Address = s.listener.Address
		v.Fingerprint = s.listener.Fingerprint
	}
	return v
}

func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	if s.store != nil {
		s.render(w, s.makeView("Delete the previous audit before starting another."))
		return
	}
	get := func(key string, max int) string {
		value := strings.TrimSpace(r.FormValue(key))
		if len(value) > max {
			return ""
		}
		return value
	}
	office, auditor, scope, permission := get("office", 120), get("auditor", 120), get("scope", 500), get("permission", 300)
	if office == "" || auditor == "" || scope == "" || permission == "" || r.FormValue("owner_confirm") != "yes" {
		s.render(w, s.makeView("Enter the exact scope and written permission reference, then confirm owner permission."))
		return
	}
	address := get("interface", 64)
	ip := net.ParseIP(address)
	if !interfaceHasAddress(address) {
		s.render(w, s.makeView("Choose an up, non-loopback interface address shown on this page."))
		return
	}
	now := time.Now().UTC()
	keep := r.FormValue("keep") == "yes"
	details := audit.AuditDetails{Office: office, Auditor: auditor, Scope: scope, PermissionRef: permission, Created: now, KeepForever: keep}
	if !keep {
		details.RetainUntil = now.Add(audit.DefaultRetention)
	}
	store, err := audit.OpenStore(s.dataPath, s.passphrase, details)
	if err != nil {
		s.render(w, s.makeView("Could not create encrypted audit storage."))
		return
	}
	if keep {
		if err := s.retention.Cancel(s.dataPath); err != nil {
			_ = store.DeleteNow()
			s.render(w, s.makeView("Could not remove an old automatic cleanup task."))
			return
		}
	} else if err := s.retention.Schedule(s.dataPath, details.RetainUntil); err != nil {
		_ = store.DeleteNow()
		s.render(w, s.makeView("Could not schedule automatic deletion. Choose owner-controlled retention or resolve the host scheduler issue before starting."))
		return
	}
	listener, err := audit.StartListener(ip)
	if err != nil {
		_ = s.retention.Cancel(s.dataPath)
		_ = store.DeleteNow()
		s.render(w, s.makeView("Could not open the selected interface listener: "+err.Error()))
		return
	}
	listener.Broker.SetResultSink(store.Append, store.Decide, store.Results())
	s.store, s.listener = store, listener
	s.render(w, s.makeView("Owner permission recorded. The TLS listener is open only on the selected address while this audit is active."))
}

func (s *Server) invite(w http.ResponseWriter) {
	if s.listener == nil {
		s.render(w, s.makeView("Start an approved audit before making an invite."))
		return
	}
	invite, err := s.listener.NewInvite()
	if err != nil {
		s.render(w, s.makeView("Could not create an invite."))
		return
	}
	v := s.makeView("Invite expires at " + invite.Expires.Format(time.RFC3339) + " and works for one agent once.")
	v.Invite = invite.Code
	v.InviteExpiry = invite.Expires.Format(time.RFC3339)
	s.render(w, v)
}

func (s *Server) confirm(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		s.render(w, s.makeView("No saved audit."))
		return
	}
	id := r.FormValue("id")
	decision := r.FormValue("decision")
	if decision != "confirm" && decision != "reject" && decision != "delete" {
		s.render(w, s.makeView("Choose confirm, reject, or delete for this PC result."))
		return
	}
	confirmed := decision == "confirm"
	ok := false
	if s.listener != nil {
		ok = s.listener.Broker.Confirm(id, confirmed)
	} else if err := s.store.Decide(id, confirmed); err == nil {
		ok = true
	}
	message := "Result not found or encrypted save failed."
	if ok && confirmed {
		message = "PC name confirmed; result now counts."
	}
	if ok && !confirmed {
		message = "Pending result deleted."
	}
	if ok && decision == "delete" {
		message = "PC result deleted."
	}
	s.render(w, s.makeView(message))
}

func (s *Server) keep(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		s.render(w, s.makeView("No saved audit."))
		return
	}
	keep := r.FormValue("value") == "keep"
	old := s.store.Details()
	if keep {
		if err := s.retention.Cancel(s.dataPath); err != nil {
			s.render(w, s.makeView("Could not remove the automatic cleanup task; the retention choice was not changed."))
			return
		}
	}
	if err := s.store.SetKeepForever(keep); err != nil {
		if !old.KeepForever && keep {
			_ = s.retention.Schedule(s.dataPath, old.RetainUntil)
		}
		s.render(w, s.makeView("Could not save the retention choice."))
		return
	}
	if !keep {
		details := s.store.Details()
		if err := s.retention.Schedule(s.dataPath, details.RetainUntil); err != nil {
			if old.KeepForever {
				_ = s.store.SetKeepForever(true)
			}
			s.render(w, s.makeView("Could not schedule automatic deletion; the previous retention choice was restored."))
			return
		}
	}
	message := "Results will be deleted after 30 days."
	if keep {
		message = "Automatic 30-day deletion was cancelled. Results will remain until the owner deletes them."
	}
	s.render(w, s.makeView(message))
}

func (s *Server) delete(w http.ResponseWriter) {
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}
	if s.store != nil {
		if err := s.store.DeleteNow(); err != nil {
			s.render(w, s.makeView("Could not delete encrypted audit data."))
			return
		}
		s.store = nil
	}
	if err := s.retention.Cancel(s.dataPath); err != nil {
		s.cleanupError = "Encrypted results are deleted, but their empty OS cleanup task could not be removed."
	} else {
		s.cleanupError = ""
	}
	s.expired = false
	s.render(w, s.makeView("Encrypted audit data deleted now."))
}

func (s *Server) render(w http.ResponseWriter, v view) {
	w.Header().Set("Cache-Control", "no-store")
	if err := page.Execute(w, v); err != nil {
		http.Error(w, "Page could not be rendered.", 500)
	}
}
func postOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return false
	}
	return true
}
func interfaces() []ifaceView {
	list, _ := net.Interfaces()
	out := []ifaceView{}
	for _, item := range list {
		if item.Flags&net.FlagUp == 0 || item.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, _ := item.Addrs()
		for _, entry := range addresses {
			var ip net.IP
			switch value := entry.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if selectableInterfaceIP(ip) {
				out = append(out, ifaceView{Name: item.Name, Address: ip.String()})
			}
		}
	}
	return out
}

func selectableInterfaceIP(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast()
}

func interfaceHasAddress(want string) bool {
	for _, entry := range interfaces() {
		if entry.Address == want {
			return true
		}
	}
	return false
}
func randomBytes(n int) ([]byte, error) {
	out := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, out)
	return out, err
}
func secureHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(),microphone=(),geolocation=()")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}
func openBrowser(address string) error {
	var command string
	var args []string
	switch runtime.GOOS {
	case "linux":
		command = "xdg-open"
		args = []string{address}
	case "darwin":
		command = "open"
		args = []string{address}
	case "windows":
		command = "rundll32"
		args = []string{"url.dll,FileProtocolHandler", address}
	default:
		return fmt.Errorf("open the local page manually: %s", address)
	}
	return exec.Command(command, args...).Start()
}

var page = template.Must(template.New("hub").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Chaukas audit hub</title><style>
body{margin:0;background:#f3f7f8;color:#183241;font:18px/1.5 system-ui,sans-serif}.wrap{max-width:900px;margin:0 auto;padding:24px 16px 56px}.card{background:white;border:1px solid #d5e0e4;border-radius:16px;padding:24px;margin:16px 0}h1{font-size:32px;margin:8px 0}h2{font-size:22px}label{display:block;font-weight:700;margin:12px 0}input,textarea,select{display:block;width:100%;box-sizing:border-box;font:inherit;padding:11px;border:1px solid #9eb2bb;border-radius:9px;margin-top:5px}textarea{min-height:75px}button,.button{font:inherit;font-weight:700;border:0;border-radius:10px;padding:13px 18px;background:#1264d8;color:white;cursor:pointer;margin:8px 5px 0 0;text-decoration:none;display:inline-block}button.secondary{background:#e6eef2;color:#183241}.alert{background:#fff4da;border-left:4px solid #bf7b00;padding:12px}.code{overflow-wrap:anywhere;font-family:ui-monospace,monospace;background:#edf3f5;padding:12px;border-radius:9px}.result{border:1px solid #d5e0e4;border-radius:10px;padding:14px;margin:12px 0}.small{color:#536975;font-size:15px}
</style></head><body><main class="wrap"><header><strong>Chaukas · Audit hub</strong><p class="small">Browser screens are available only on 127.0.0.1. The agent listener is separate.</p></header>{{if .Error}}<p class="alert" role="status">{{.Error}}</p>{{end}}{{if .Expired}}<p class="alert">The encrypted audit expired and was deleted. Start a new audit if needed.</p>{{end}}{{if .CleanupError}}<p class="alert" role="alert">{{.CleanupError}}</p>{{end}}
{{if not .HasAudit}}<section class="card"><h1>Record permission and start an audit</h1><p>Only start after the owner has approved the exact office and devices in writing. No network discovery is performed.</p><form method="post" action="/start"><input type="hidden" name="csrf" value="{{.Token}}"><label>Office name<input name="office" maxlength="120" required></label><label>Auditor name<input name="auditor" maxlength="120" required></label><label>Exact audit scope<textarea name="scope" maxlength="500" required placeholder="Which office PCs are approved for the one-run Linux agent?"></textarea></label><label>Written permission reference<input name="permission" maxlength="300" required placeholder="Document name, date, or reference"></label><label>Hub network interface<select name="interface" required>{{range .Interfaces}}<option value="{{.Address}}">{{.Name}} — {{.Address}}</option>{{end}}</select></label><label><input style="display:inline;width:auto" type="checkbox" name="owner_confirm" value="yes" required> Owner permission is recorded for this exact scope.</label><label><input style="display:inline;width:auto" type="checkbox" name="keep" value="yes"> Keep encrypted results beyond 30 days; this cancels automatic deletion.</label><button type="submit">Record permission and open agent listener</button></form><p class="small">Default retention is 30 days. On Windows, scheduled cleanup waits until the owning user signs in. Run <code>chaukas cleanup</code> to delete this user's Chaukas data and cleanup tasks immediately.</p><p class="small">The TLS port is chosen automatically and opens only during this audit.</p></section>{{else}}<section class="card"><h1>{{.Details.Office}}</h1><p>Auditor: {{.Details.Auditor}} · Scope: {{.Details.Scope}} · Permission: {{.Details.PermissionRef}}</p><p>Started: {{.Details.Created.Format "2006-01-02 15:04 UTC"}}</p><p>Retention: {{if .Details.KeepForever}}owner chose to keep; automatic deletion is cancelled{{else}}delete after {{.Details.RetainUntil.Format "2006-01-02 15:04 UTC"}}{{end}}</p>{{if .Active}}<p>Agent listener: <strong>{{.Address}}</strong><br>Hub certificate fingerprint: <code>{{.Fingerprint}}</code></p><form method="post" action="/invite"><input type="hidden" name="csrf" value="{{.Token}}"><button type="submit">Create one-use invite</button></form><form method="post" action="/end"><input type="hidden" name="csrf" value="{{.Token}}"><button class="secondary" type="submit">End audit and close listener</button></form>{{else}}<p class="alert">No network listener is open. Pending encrypted results remain saved.</p>{{end}}{{if .Invite}}<h2>One-use invite</h2><p>Expires {{.InviteExpiry}}. Deliver the full code over a trusted channel and separately compare the fingerprint above.</p><div class="code">{{.Invite}}</div>{{end}}</section>
<section class="card"><h2>PC results</h2>{{if .Results}}{{range .Results}}<article class="result"><h3>Reported PC: {{.Result.Hostname}}</h3><p>{{if .Confirmed}}Confirmed by owner/auditor{{else}}Pending: confirm this exact PC name before it counts{{end}} · {{.Received.Format "2006-01-02 15:04 UTC"}}</p><p>OS: {{.Result.OS}} · privilege: {{.Result.Privilege}}</p><ul>{{range .Result.Checks}}<li><strong>{{.ID}}</strong>: {{.Status}} — {{.Detail}}<br><small>Read from: {{.Source}} · device-reported read at {{.ReadAt.Format "2006-01-02 15:04:05 UTC"}} · Administrator required: {{if .AdminRequired}}yes{{else}}no{{end}}</small></li>{{end}}</ul><form method="post" action="/confirm"><input type="hidden" name="csrf" value="{{$.Token}}"><input type="hidden" name="id" value="{{.ID}}">{{if not .Confirmed}}<button name="decision" value="confirm">Confirm this PC name</button><button class="secondary" name="decision" value="reject">Reject and delete</button>{{end}}<button class="secondary" name="decision" value="delete">Delete this PC result</button></form></article>{{end}}{{else}}<p>No PC result has arrived.</p>{{end}}</section>
<section class="card"><a class="button" href="/audit.pdf">Download encrypted PDF report</a><h2>Retention and deletion</h2><p class="small">On Windows, automatic cleanup cannot run while the owning user is signed out. If the deadline passes then, deletion waits until that user signs in. Run <code>chaukas cleanup</code> to remove this user's Chaukas data and cleanup tasks immediately.</p><form method="post" action="/keep"><input type="hidden" name="csrf" value="{{.Token}}"><button class="secondary" name="value" value="expire">Use 30-day deletion</button><button class="secondary" name="value" value="keep">Keep until owner deletes</button></form><form method="post" action="/delete"><input type="hidden" name="csrf" value="{{.Token}}"><button type="submit">Delete now</button></form></section>{{end}}</main></body></html>`))
