package web

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ashrexon/chaukas/internal/model"
	"github.com/ashrexon/chaukas/internal/securestore"
)

const testPassphrase = "quiet-office-river-2026"

func TestListenerIsIPv4LoopbackOnly(t *testing.T) {
	server, address, err := Start(Config{DataPath: filepath.Join(t.TempDir(), "checkup.enc")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	parsed, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Hostname() != "127.0.0.1" || parsed.Scheme != "http" {
		t.Fatalf("address = %s, want http://127.0.0.1", address)
	}
	conn, err := net.DialTimeout("tcp4", parsed.Host, time.Second)
	if err != nil {
		t.Fatalf("could not connect to loopback listener: %v", err)
	}
	_ = conn.Close()
}

func TestOpenBrowserUsesThePrintedLoopbackAddress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the Linux browser opener is xdg-open")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "opened-address")
	opener := filepath.Join(dir, "xdg-open")
	script := "#!/bin/sh\nprintf '%s' \"$1\" > \"$CHAUKAS_OPEN_LOG\"\n"
	if err := os.WriteFile(opener, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("CHAUKAS_OPEN_LOG", logPath)
	want := "http://127.0.0.1:45678/"
	if err := openBrowser(want); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	var got string
	observed := false
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(logPath); err == nil {
			observed = true
			got = string(data)
			if got == want {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !observed {
		t.Fatal("browser opener was not launched")
	}
	t.Fatalf("browser opener received %q, want %q", got, want)
}

func TestHostOriginAndCSRFChecksRejectCrossSiteRequests(t *testing.T) {
	server, address, err := Start(Config{DataPath: filepath.Join(t.TempDir(), "checkup.enc")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	parsed, _ := url.Parse(address)
	client := &http.Client{Timeout: 2 * time.Second}
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	response, err := client.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(response.Body)
	sessionCookies := response.Cookies()
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d", response.StatusCode)
	}

	for _, test := range []struct{ name, host, origin, token, fetchSite string }{
		{"wrong host", "attacker.example", parsed.Scheme + "://" + parsed.Host, "bad", ""},
		{"localhost host", "localhost:" + parsed.Port(), "http://" + parsed.Host, "bad", ""},
		{"missing origin", parsed.Host, "", "bad", ""},
		{"cross-site origin", parsed.Host, "http://attacker.example", "bad", ""},
		{"cross-site fetch metadata", parsed.Host, "http://" + parsed.Host, "bad", "cross-site"},
		{"opaque origin with bad token", parsed.Host, "null", "bad", ""},
		{"bad csrf token", parsed.Host, "http://" + parsed.Host, "bad", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			form := url.Values{"csrf": {test.token}, "language": {"hi"}}
			request, err := http.NewRequest(http.MethodPost, address+"language", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			request.URL.Path = "/language"
			request.Host = test.host
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if test.fetchSite != "" {
				request.Header.Set("Sec-Fetch-Site", test.fetchSite)
			}
			request.AddCookie(responseCookie(t, client, address))
			result, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			result.Body.Close()
			if result.StatusCode != http.StatusForbidden && test.name != "wrong host" && test.name != "localhost host" {
				t.Fatalf("status = %d, want 403", result.StatusCode)
			}
			if (test.name == "wrong host" || test.name == "localhost host") && result.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("status = %d, want 421", result.StatusCode)
			}
		})
	}

	for _, cookie := range sessionCookies {
		if cookie.Name == cookieName && (!cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode) {
			t.Fatal("session cookie must be HttpOnly and SameSite=Strict")
		}
	}
	form := url.Values{"csrf": {findInputValue(t, string(pageBody), "csrf")}, "language": {"hi"}}
	request, err := http.NewRequest(http.MethodPost, address+"language", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "null")
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("valid token from a null Origin returned %d", response.StatusCode)
	}
}

func responseCookie(t *testing.T, client *http.Client, address string) *http.Cookie {
	t.Helper()
	parsed, _ := url.Parse(address)
	jar, ok := client.Jar.(*cookiejar.Jar)
	if !ok {
		t.Fatal("test client has no cookie jar")
	}
	cookies := jar.Cookies(parsed)
	for _, cookie := range cookies {
		if cookie.Name == cookieName {
			return cookie
		}
	}
	t.Fatal("session cookie was not set")
	return nil
}

func TestTemplateEscapesOwnerTextAndSetsBrowserGuards(t *testing.T) {
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "checkup.enc")
	server, address, err := Start(Config{DataPath: dataPath})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	parsed, _ := url.Parse(address)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 15 * time.Second}
	response, err := client.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.Header.Get("Content-Security-Policy") == "" || !strings.Contains(response.Header.Get("Content-Security-Policy"), "script-src 'none'") {
		t.Fatal("missing restrictive Content-Security-Policy")
	}
	if response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing browser security headers")
	}
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("page must not be cached or enable cross-origin access")
	}
	cookie := responseCookie(t, client, address)
	csrf := findInputValue(t, string(body), "csrf")
	form := url.Values{"csrf": {csrf}, "language": {"en"}, "mode": {"quick"}, "office": {"<script>alert(1)</script>"}, "day": {"2026-12-29"}, "passphrase": {testPassphrase}, "passphrase_again": {testPassphrase}}
	request, err := http.NewRequest(http.MethodPost, address+"start", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.URL.Path = "/start"
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://"+parsed.Host)
	request.AddCookie(cookie)
	started, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	started.Body.Close()
	if started.StatusCode != http.StatusOK || started.Request.URL.Path != "/question" {
		startedBody, _ := io.ReadAll(started.Body)
		t.Fatalf("start result = %d %s: %s", started.StatusCode, started.Request.URL.Path, startedBody)
	}
	page, err := client.Get(address + "question")
	if err != nil {
		t.Fatal(err)
	}
	questionHTML, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if strings.Contains(string(questionHTML), "<script>alert(1)</script>") || !strings.Contains(string(questionHTML), "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("owner-supplied text was not HTML escaped")
	}
	if _, err := os.Stat(dataPath); err != nil {
		t.Fatalf("encrypted draft was not saved: %v", err)
	}
}

func TestQuickCheckBackSaveResumeAndUncoveredResult(t *testing.T) {
	dataPath := filepath.Join(t.TempDir(), "checkup.enc")
	trackedPath := ""
	server, address, err := Start(Config{DataPath: dataPath, TrackDataPath: func(path string) error { trackedPath = path; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 15 * time.Second}
	defer func() { _ = server.Close() }()
	home, err := client.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	homeHTML, _ := io.ReadAll(home.Body)
	home.Body.Close()
	token := findInputValue(t, string(homeHTML), "csrf")
	postForm(t, client, address, "/start", url.Values{"csrf": {token}, "language": {"en"}, "mode": {"quick"}, "office": {"Sample Office"}, "day": {"2026-12-29"}, "passphrase": {testPassphrase}, "passphrase_again": {testPassphrase}})
	if trackedPath != dataPath {
		t.Fatalf("new encrypted file was saved without registering its cleanup path: %q", trackedPath)
	}
	question, err := client.Get(address + "question")
	if err != nil {
		t.Fatal(err)
	}
	questionHTML, _ := io.ReadAll(question.Body)
	question.Body.Close()
	if !strings.Contains(string(questionHTML), "Question 1 of 15") || !strings.Contains(string(questionHTML), "Back") {
		t.Fatalf("first screen does not show one question, quick progress, and a back button")
	}
	token = findInputValue(t, string(questionHTML), "csrf")
	postForm(t, client, address, "/answer", url.Values{"csrf": {token}, "answer": {"yes"}})
	postForm(t, client, address, "/back", url.Values{"csrf": {token}})
	question, err = client.Get(address + "question")
	if err != nil {
		t.Fatal(err)
	}
	questionHTML, _ = io.ReadAll(question.Body)
	question.Body.Close()
	if !strings.Contains(string(questionHTML), `value="yes" required checked`) {
		t.Fatal("Back did not return to the prior answer")
	}
	token = findInputValue(t, string(questionHTML), "csrf")
	postForm(t, client, address, "/pause", url.Values{"csrf": {token}, "answer": {"no"}})
	if _, err := os.Stat(dataPath); err != nil {
		t.Fatalf("save and continue later did not save: %v", err)
	}
	plain, err := securestore.Load(dataPath, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	var draft savedDraft
	if err := json.Unmarshal(plain, &draft); err != nil {
		t.Fatal(err)
	}
	if draft.CurrentPage != 1 || len(draft.Assessment.Responses) != 1 || draft.Assessment.Responses[0].Answer != model.No {
		t.Fatal("pause did not save the edited current answer and exact page position")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}

	server, address, err = Start(Config{DataPath: dataPath})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	jar, _ = cookiejar.New(nil)
	client = &http.Client{Jar: jar, Timeout: 5 * time.Second}
	home, err = client.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	homeHTML, _ = io.ReadAll(home.Body)
	home.Body.Close()
	if !strings.Contains(string(homeHTML), "Continue a saved checkup") {
		t.Fatal("saved checkup was not offered after restart")
	}
	token = findInputValue(t, string(homeHTML), "csrf")
	postForm(t, client, address, "/resume", url.Values{"csrf": {token}, "passphrase": {testPassphrase}})
	if err := answerRemaining(t, client, address); err != nil {
		t.Fatal(err)
	}
	result, err := client.Get(address + "result")
	if err != nil {
		t.Fatal(err)
	}
	resultHTML, _ := io.ReadAll(result.Body)
	result.Body.Close()
	if !strings.Contains(string(resultHTML), "What to work on first") || !strings.Contains(string(resultHTML), "did not cover") || !strings.Contains(string(resultHTML), "30 of 45") || !strings.Contains(string(resultHTML), "You answered no.") {
		t.Fatal("quick result did not show priorities and all uncovered controls")
	}
	resultToken := findInputValue(t, string(resultHTML), "csrf")
	request, err := http.NewRequest(http.MethodPost, address+"report.pdf", strings.NewReader(url.Values{"csrf": {resultToken}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", strings.TrimSuffix(address, "/"))
	pdfResponse, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	pdfBytes, _ := io.ReadAll(pdfResponse.Body)
	pdfResponse.Body.Close()
	if pdfResponse.StatusCode != http.StatusOK || !strings.HasPrefix(string(pdfBytes), "%PDF-") {
		t.Fatal("the finished browser checkup did not download an encrypted PDF")
	}
}

func TestBrowserStoresOnlyOwnerSelectedImageEvidenceEncrypted(t *testing.T) {
	dataPath := filepath.Join(t.TempDir(), "checkup.enc")
	server, address, err := Start(Config{DataPath: dataPath})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 15 * time.Second}
	home, err := client.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	homeHTML, _ := io.ReadAll(home.Body)
	home.Body.Close()
	startToken := findInputValue(t, string(homeHTML), "csrf")
	postForm(t, client, address, "/start", url.Values{"csrf": {startToken}, "language": {"en"}, "mode": {"quick"}, "office": {"Sample Office"}, "day": {"2026-12-29"}, "passphrase": {testPassphrase}, "passphrase_again": {testPassphrase}})
	postForm(t, client, address, "/answer", url.Values{"csrf": {startToken}, "answer": {"yes"}})
	page, err := client.Get(address + "question")
	if err != nil {
		t.Fatal(err)
	}
	questionHTML, _ := io.ReadAll(page.Body)
	page.Body.Close()
	token := findInputValue(t, string(questionHTML), "csrf")
	var imageBytes bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{B: 210, A: 255})
	if err := png.Encode(&imageBytes, img); err != nil {
		t.Fatal(err)
	}
	body := &bytes.Buffer{}
	multipartForm := multipart.NewWriter(body)
	for key, value := range map[string]string{"csrf": token, "answer": "yes", "evidence_date": "2026-12-20"} {
		if err := multipartForm.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	imagePart, err := multipartForm.CreateFormFile("evidence_image", "fake-proof.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := imagePart.Write(imageBytes.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := multipartForm.Close(); err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, address+"answer", body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", multipartForm.FormDataContentType())
	request.Header.Set("Origin", strings.TrimSuffix(address, "/"))
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Request.URL.Path != "/question" {
		t.Fatalf("answer upload ended at %s with status %d", response.Request.URL.Path, response.StatusCode)
	}
	plain, err := securestore.Load(dataPath, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	var draft savedDraft
	if err := json.Unmarshal(plain, &draft); err != nil {
		t.Fatal(err)
	}
	assessment := draft.Assessment
	if len(assessment.Responses) != 2 || assessment.Responses[1].ControlID != "NES.1" || assessment.Responses[1].Evidence.Date != "2026-12-20" || assessment.Responses[1].Evidence.MediaType != "image/png" || len(assessment.Responses[1].Evidence.Image) == 0 {
		t.Fatal("owner-selected browser image and date were not encrypted in the matching answer")
	}
}

func answerRemaining(t *testing.T, client *http.Client, address string) error {
	t.Helper()
	for index := 1; index < 15; index++ {
		page, err := client.Get(address + "question")
		if err != nil {
			return err
		}
		body, err := io.ReadAll(page.Body)
		page.Body.Close()
		if err != nil {
			return err
		}
		token := findInputValue(t, string(body), "csrf")
		answer := "yes"
		if index == 1 {
			answer = "no"
		} else if index == 2 {
			answer = "dont_know"
		}
		postForm(t, client, address, "/answer", url.Values{"csrf": {token}, "answer": {answer}})
	}
	return nil
}

func postForm(t *testing.T, client *http.Client, address, route string, values url.Values) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, address+strings.TrimPrefix(route, "/"), strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", strings.TrimSuffix(address, "/"))
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSeeOther && response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("POST %s returned %d: %s", route, response.StatusCode, body)
	}
}

func findInputValue(t *testing.T, document, name string) string {
	t.Helper()
	marker := `name="` + name + `" value="`
	index := strings.Index(document, marker)
	if index < 0 {
		t.Fatalf("form token %q not found", name)
	}
	start := index + len(marker)
	end := strings.IndexByte(document[start:], '"')
	if end < 0 {
		t.Fatal("input value is not closed")
	}
	return document[start : start+end]
}
