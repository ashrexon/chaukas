package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/ashrexon/chaukas/internal/evidence"
	"github.com/ashrexon/chaukas/internal/hubui"
	"github.com/ashrexon/chaukas/internal/manageddata"
	"github.com/ashrexon/chaukas/internal/model"
	"github.com/ashrexon/chaukas/internal/questionnaire"
	"github.com/ashrexon/chaukas/internal/report"
	"github.com/ashrexon/chaukas/internal/retention"
	"github.com/ashrexon/chaukas/internal/securestore"
	"github.com/ashrexon/chaukas/internal/web"
)

type PasswordPrompt func(confirm bool) (string, error)

func Run(args []string, stdin io.Reader, stdout, stderr io.Writer, passwordPrompt PasswordPrompt) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		writeUsage(stdout)
		return nil
	}
	switch args[0] {
	case "run":
		if passwordPrompt == nil {
			return errors.New("hidden passphrase prompt is unavailable")
		}
		return runCheckup(args[1:], stdin, stdout, stderr, passwordPrompt)
	case "report":
		if passwordPrompt == nil {
			return errors.New("hidden passphrase prompt is unavailable")
		}
		return exportReport(args[1:], stdout, passwordPrompt)
	case "web":
		return runWeb(args[1:], stdout, stderr)
	case "hub":
		if passwordPrompt == nil {
			return errors.New("hidden passphrase prompt is unavailable")
		}
		return runHub(args[1:], stdout, stderr, passwordPrompt)
	case "cleanup":
		return runCleanup(args[1:], stdout)
	default:
		writeUsage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func writeUsage(w io.Writer) {
	fmt.Fprintln(w, "Chaukas: offline office security self-check")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  chaukas run [--lang en|hi] [--data PATH] [--pdf PATH]")
	fmt.Fprintln(w, "  chaukas report [--data PATH] [--out PATH]")
	fmt.Fprintln(w, "  chaukas web [--data PATH] [--no-open]")
	fmt.Fprintln(w, "  chaukas hub [--data PATH] [--no-open]")
	fmt.Fprintln(w, "  chaukas cleanup  # immediately delete Chaukas data and this user's expiry tasks")
	fmt.Fprintln(w, "  chaukas-agent  # separate one-run Linux client; never install it")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "The questionnaire asks questions only. The approved Linux agent reads fixed local metadata; Chaukas does not scan a network.")
}

func runHub(args []string, stdout, stderr io.Writer, passwordPrompt PasswordPrompt) error {
	flags := flag.NewFlagSet("hub", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dataFlag := flags.String("data", "", "encrypted audit results path")
	noOpen := flags.Bool("no-open", false, "do not open a browser automatically")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("hub does not accept positional arguments")
	}
	dataPath := *dataFlag
	if dataPath == "" {
		var err error
		dataPath, err = defaultDataPath("audit-results.enc")
		if err != nil {
			return err
		}
	}
	dataPath = filepath.Clean(dataPath)
	configDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	confirm := false
	if _, err := os.Stat(dataPath); errors.Is(err, os.ErrNotExist) {
		confirm = true
	} else if err != nil {
		return err
	}
	passphrase, err := passwordPrompt(confirm)
	if err != nil {
		return err
	}
	if err := securestore.ValidatePassphrase(passphrase); err != nil {
		return err
	}
	server, address, err := hubui.Start(hubui.Config{DataPath: dataPath, Passphrase: passphrase, Open: !*noOpen})
	if err != nil {
		return err
	}
	if err := manageddata.Register(configDir, dataPath); err != nil {
		closeErr := server.Close()
		return errors.Join(fmt.Errorf("register audit data for cleanup: %w", err), closeErr)
	}
	defer server.Close()
	fmt.Fprintf(stdout, "Chaukas audit hub is open at %s\nEncrypted audit data path: %s\n", address, dataPath)
	fmt.Fprintln(stdout, "No agent listener opens until written permission is recorded in the browser.")
	fmt.Fprintln(stdout, "Press Ctrl+C to close Chaukas.")
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	<-interrupt
	return nil
}

func runWeb(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("web", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dataFlag := flags.String("data", "", "encrypted checkup file path")
	noOpen := flags.Bool("no-open", false, "do not open a browser automatically")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("web does not accept positional arguments")
	}
	dataPath := *dataFlag
	if *dataFlag == "" {
		var err error
		dataPath, err = defaultDataPath("browser-checkup.enc")
		if err != nil {
			return err
		}
	}
	dataPath = filepath.Clean(dataPath)
	configDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	server, address, err := web.Start(web.Config{DataPath: dataPath, Open: !*noOpen, TrackDataPath: func(path string) error { return manageddata.Register(configDir, path) }})
	if err != nil {
		return err
	}
	defer server.Close()
	fmt.Fprintf(stdout, "Chaukas is open at %s\n", address)
	fmt.Fprintf(stdout, "Encrypted checkup file: %s\n", dataPath)
	fmt.Fprintln(stdout, "Press Ctrl+C to close Chaukas.")
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	<-interrupt
	return nil
}

func runCheckup(args []string, stdin io.Reader, stdout, stderr io.Writer, passwordPrompt PasswordPrompt) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(stderr)
	langFlag := flags.String("lang", "", "questionnaire language: en or hi")
	dataFlag := flags.String("data", "", "encrypted checkup file path")
	pdfFlag := flags.String("pdf", "", "encrypted report PDF path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("run does not accept positional arguments")
	}
	dataPath, pdfPath, err := paths(*dataFlag, *pdfFlag, "checkup.enc", "checkup-report.pdf")
	if err != nil {
		return err
	}
	if samePath(dataPath, pdfPath) {
		return errors.New("checkup data and PDF report must use different paths")
	}
	if _, err := os.Lstat(dataPath); err == nil {
		return fmt.Errorf("%s already exists; use `report` to export it or choose another --data path", dataPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := requireAbsentOutput(pdfPath); err != nil {
		return err
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	if err := manageddata.Register(configDir, dataPath); err != nil {
		return fmt.Errorf("register checkup data for cleanup: %w", err)
	}
	if err := manageddata.Register(configDir, pdfPath); err != nil {
		return fmt.Errorf("register PDF report for cleanup: %w", err)
	}

	reader := bufio.NewReader(stdin)
	language := model.Language(*langFlag)
	if language == "" {
		language, err = chooseLanguage(reader, stdout)
		if err != nil {
			return err
		}
	}
	if language != model.English && language != model.Hindi {
		return errors.New("language must be en or hi")
	}

	passphrase, err := passwordPrompt(true)
	if err != nil {
		return err
	}
	if err := securestore.ValidatePassphrase(passphrase); err != nil {
		return err
	}

	office, err := promptLine(reader, stdout, text(language, "Office or shop name: ", "कार्यालय या दुकान का नाम: "))
	if err != nil {
		return err
	}
	if err := validateLabel(office, 120, "office name"); err != nil {
		return err
	}
	if office == "" {
		return errors.New("office or shop name cannot be blank")
	}
	dayPrompt := text(language, "Checkup date (YYYY-MM-DD, blank for today): ", "जाँच की तारीख (YYYY-MM-DD, आज के लिए खाली छोड़ें): ")
	day, err := promptLine(reader, stdout, dayPrompt)
	if err != nil {
		return err
	}
	if day == "" {
		day = time.Now().Format("2006-01-02")
	} else if _, err := time.Parse("2006-01-02", day); err != nil {
		return errors.New("date must use YYYY-MM-DD")
	}

	if language == model.English {
		fmt.Fprintln(stdout, "\nAnswer each question. Your answers are saved encrypted on this computer.")
	} else {
		fmt.Fprintln(stdout, "\nहर सवाल का जवाब दें। आपके जवाब इस कंप्यूटर पर एन्क्रिप्ट करके रखे जाएँगे।")
	}
	assessment := model.Assessment{
		SchemaVersion: 1,
		Mode:          model.FullCheck,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
		Language:      language,
		OfficeName:    office,
		AssessmentDay: day,
		Responses:     make([]model.Response, 0, 45),
	}
	var totalImageBytes int64
	for index, question := range questionnaire.All() {
		if language == model.English {
			fmt.Fprintf(stdout, "\n[%02d/45] %s — %s\n", index+1, question.ID, question.English)
			fmt.Fprintln(stdout, "  1 Yes   2 Partly   3 No   4 Don't know   5 Not applicable")
		} else {
			fmt.Fprintf(stdout, "\n[%02d/45] %s — %s\n", index+1, question.ID, question.Hindi)
			fmt.Fprintln(stdout, "  1 हाँ   2 कुछ हद तक   3 नहीं   4 पता नहीं   5 लागू नहीं")
		}
		choice, err := askChoice(reader, stdout, language, text(language, "Choose 1–5: ", "1–5 चुनें: "))
		if err != nil {
			return fmt.Errorf("question %s: %w", question.ID, err)
		}
		response := model.Response{ControlID: question.ID, Answer: choice, UpdatedAt: time.Now().UTC()}
		if question.Important && choice != model.DontKnow && choice != model.NotApplicable {
			response.Evidence, totalImageBytes, err = askEvidence(reader, stdout, language, totalImageBytes)
			if err != nil {
				return fmt.Errorf("evidence for %s: %w", question.ID, err)
			}
		}
		assessment.Responses = append(assessment.Responses, response)
	}
	assessment.UpdatedAt = time.Now().UTC()
	plain, err := json.Marshal(assessment)
	if err != nil {
		return err
	}
	if err := securestore.Save(dataPath, passphrase, plain); err != nil {
		return fmt.Errorf("save encrypted checkup: %w", err)
	}
	if err := report.WritePDF(pdfPath, assessment, passphrase); err != nil {
		fmt.Fprintf(stderr, "Checkup was encrypted and saved to %s, but report export failed: %v\n", dataPath, err)
		return err
	}
	printResult(stdout, assessment, dataPath, pdfPath)
	return nil
}

func exportReport(args []string, stdout io.Writer, passwordPrompt PasswordPrompt) error {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dataFlag := flags.String("data", "", "encrypted checkup file path")
	outFlag := flags.String("out", "", "encrypted report PDF path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("report does not accept positional arguments")
	}
	dataPath, pdfPath, err := paths(*dataFlag, *outFlag, "checkup.enc", "checkup-report.pdf")
	if err != nil {
		return err
	}
	if samePath(dataPath, pdfPath) {
		return errors.New("checkup data and PDF report must use different paths")
	}
	if err := requireAbsentOutput(pdfPath); err != nil {
		return err
	}
	passphrase, err := passwordPrompt(false)
	if err != nil {
		return err
	}
	plain, err := securestore.Load(dataPath, passphrase)
	if err != nil {
		return err
	}
	var assessment model.Assessment
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&assessment); err != nil {
		return errors.New("decrypted checkup data is invalid")
	}
	if err := validateAssessment(assessment); err != nil {
		return err
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	if err := manageddata.Register(configDir, dataPath); err != nil {
		return fmt.Errorf("register checkup data for cleanup: %w", err)
	}
	if err := manageddata.Register(configDir, pdfPath); err != nil {
		return fmt.Errorf("register PDF report for cleanup: %w", err)
	}
	if err := report.WritePDF(pdfPath, assessment, passphrase); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Encrypted PDF report written to %s\n", pdfPath)
	return nil
}

func paths(data, pdf, defaultData, defaultPDF string) (string, string, error) {
	if data != "" && pdf != "" && samePath(data, pdf) {
		return "", "", errors.New("data and PDF report must use different paths")
	}
	if data == "" {
		var err error
		data, err = defaultDataPath(defaultData)
		if err != nil {
			return "", "", err
		}
	}
	if pdf == "" {
		var err error
		pdf, err = defaultDataPath(defaultPDF)
		if err != nil {
			return "", "", err
		}
	}
	return filepath.Clean(data), filepath.Clean(pdf), nil
}

func defaultDataPath(name string) (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find private app data directory: %w", err)
	}
	appDir := manageddata.AppDir(configDir)
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(appDir, 0o700); err != nil {
			return "", err
		}
	}
	return filepath.Join(appDir, name), nil
}

func requireAbsentOutput(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists; choose a new output path", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func runCleanup(args []string, stdout io.Writer) error {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	return runCleanupAt(args, configDir, retention.CancelAllTasks, stdout)
}

func runCleanupAt(args []string, configDir string, cancelTasks func() error, stdout io.Writer) error {
	if len(args) != 0 {
		return errors.New("cleanup does not accept arguments")
	}
	return cleanupData(configDir, cancelTasks, stdout)
}

func cleanupData(configDir string, cancelTasks func() error, stdout io.Writer) error {
	if err := manageddata.Cleanup(configDir, cancelTasks); err != nil {
		fmt.Fprintf(stdout, "Chaukas cleanup was incomplete: %v\n", err)
		return err
	}
	fmt.Fprintln(stdout, "Deleted Chaukas data and this user's scheduled cleanup tasks.")
	return nil
}

func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	left, leftErr := filepath.Abs(a)
	right, rightErr := filepath.Abs(b)
	if leftErr != nil || rightErr != nil {
		return false
	}
	left, right = filepath.Clean(left), filepath.Clean(right)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func chooseLanguage(reader *bufio.Reader, w io.Writer) (model.Language, error) {
	fmt.Fprintln(w, "Choose language / भाषा चुनें:")
	fmt.Fprintln(w, "  1 English")
	fmt.Fprintln(w, "  2 हिन्दी")
	for {
		value, err := promptLine(reader, w, "1 or 2: ")
		if err != nil {
			return "", err
		}
		switch value {
		case "1":
			return model.English, nil
		case "2":
			return model.Hindi, nil
		default:
			fmt.Fprintln(w, "Enter 1 or 2.")
		}
	}
}

func promptLine(reader *bufio.Reader, w io.Writer, prompt string) (string, error) {
	fmt.Fprint(w, prompt)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(strings.TrimSuffix(line, "\r")), nil
}

func askChoice(reader *bufio.Reader, w io.Writer, language model.Language, prompt string) (model.Answer, error) {
	for {
		value, err := promptLine(reader, w, prompt)
		if err != nil {
			return "", err
		}
		switch value {
		case "1":
			return model.Yes, nil
		case "2":
			return model.Partly, nil
		case "3":
			return model.No, nil
		case "4":
			return model.DontKnow, nil
		case "5":
			return model.NotApplicable, nil
		default:
			fmt.Fprintln(w, text(language, "Enter a number from 1 to 5.", "1 से 5 तक कोई संख्या लिखें।"))
		}
	}
}

func askEvidence(reader *bufio.Reader, w io.Writer, language model.Language, currentTotal int64) (model.Evidence, int64, error) {
	var saved model.Evidence
	if language == model.English {
		fmt.Fprintln(w, "Proof is optional. A date or a screenshot/photo you choose can be attached; it is not independently checked. Redact private details first.")
	} else {
		fmt.Fprintln(w, "सबूत देना वैकल्पिक है। आप तारीख या अपनी चुनी हुई स्क्रीनशॉट/तस्वीर जोड़ सकते हैं; इसकी अलग से जाँच नहीं होगी। पहले निजी जानकारी छिपाएँ।")
	}
	date, err := promptLine(reader, w, text(language, "Evidence date (YYYY-MM-DD, blank to skip): ", "सबूत की तारीख (YYYY-MM-DD, छोड़ने के लिए खाली): "))
	if err != nil {
		return saved, currentTotal, err
	}
	if date != "" {
		if _, err := time.Parse("2006-01-02", date); err != nil {
			return saved, currentTotal, errors.New("evidence date must use YYYY-MM-DD")
		}
		saved.Date = date
	}
	path, err := promptLine(reader, w, text(language, "Optional PNG/JPEG path (blank to skip; the path is not saved): ", "वैकल्पिक PNG/JPEG फ़ाइल का पथ (छोड़ने के लिए खाली; पथ सेव नहीं होगा): "))
	if err != nil {
		return saved, currentTotal, err
	}
	if path != "" {
		imageFile, err := evidence.LoadImage(path, currentTotal)
		if err != nil {
			return saved, currentTotal, err
		}
		saved.Image = imageFile.Bytes
		saved.MediaType = imageFile.MediaType
		saved.Label = "owner-selected image"
		currentTotal += int64(len(imageFile.Bytes))
	}
	return saved, currentTotal, nil
}

func validateLabel(value string, maxRunes int, name string) error {
	if len([]rune(value)) > maxRunes {
		return fmt.Errorf("%s is too long (maximum %d characters)", name, maxRunes)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s cannot contain control characters", name)
		}
	}
	return nil
}

func validateAssessment(assessment model.Assessment) error {
	mode := assessment.Mode
	if mode == "" {
		mode = model.FullCheck
	}
	if mode != model.QuickCheck && mode != model.FullCheck {
		return errors.New("checkup has an unsupported mode")
	}
	questions := questionnaire.ForMode(mode)
	if assessment.SchemaVersion != 1 || (assessment.Language != model.English && assessment.Language != model.Hindi) || len(assessment.Responses) != len(questions) {
		return errors.New("checkup has an unsupported version or incomplete questionnaire")
	}
	for i, response := range assessment.Responses {
		if response.ControlID != questions[i].ID {
			return errors.New("checkup control order or ID is invalid")
		}
		switch response.Answer {
		case model.Yes, model.Partly, model.No, model.DontKnow, model.NotApplicable:
		default:
			return errors.New("checkup contains an invalid answer")
		}
		if len(response.Evidence.Image) > evidence.MaxImageBytes || int64(len(response.Evidence.Image)) > evidence.MaxTotalBytes {
			return errors.New("checkup contains oversized evidence")
		}
	}
	return nil
}

func printResult(w io.Writer, assessment model.Assessment, dataPath, pdfPath string) {
	counts := map[model.Answer]int{}
	status := map[model.Outcome]int{}
	var gaps []string
	for _, response := range assessment.Responses {
		counts[response.Answer]++
		status[response.Outcome()]++
		if response.IsGap() {
			gaps = append(gaps, response.ControlID)
		}
	}
	fmt.Fprintln(w)
	if assessment.Language == model.English {
		fmt.Fprintf(w, "First result for %s (%s)\n", assessment.OfficeName, assessment.AssessmentDay)
		fmt.Fprintf(w, "Answers: yes %d, partly %d, no %d, don't know %d, not applicable %d\n", counts[model.Yes], counts[model.Partly], counts[model.No], counts[model.DontKnow], counts[model.NotApplicable])
		fmt.Fprintf(w, "Items with gaps (partly/no/don't know): %d; proof shown %d; only claimed %d; could not check %d.\n", len(gaps), status[model.ProofShown], status[model.OnlyClaimed], status[model.CouldNotCheck])
		fmt.Fprintln(w, "Owner-submitted proof was not independently checked. This is a self-check, not an audit or certificate.")
		if len(gaps) > 0 {
			fmt.Fprintf(w, "Review these control IDs: %s\n", strings.Join(gaps, ", "))
		}
	} else {
		fmt.Fprintf(w, "%s के लिए पहला नतीजा (%s)\n", assessment.OfficeName, assessment.AssessmentDay)
		fmt.Fprintf(w, "जवाब: हाँ %d, कुछ हद तक %d, नहीं %d, पता नहीं %d, लागू नहीं %d\n", counts[model.Yes], counts[model.Partly], counts[model.No], counts[model.DontKnow], counts[model.NotApplicable])
		fmt.Fprintf(w, "कमियाँ (कुछ हद तक/नहीं/पता नहीं): %d; सबूत दिया %d; केवल दावा %d; जाँच नहीं हो सकी %d।\n", len(gaps), status[model.ProofShown], status[model.OnlyClaimed], status[model.CouldNotCheck])
		fmt.Fprintln(w, "मालिक द्वारा दिया गया सबूत अलग से जाँचा नहीं गया। यह स्वयं-जाँच है, ऑडिट या प्रमाणपत्र नहीं।")
		if len(gaps) > 0 {
			fmt.Fprintf(w, "इन नियंत्रण IDs की समीक्षा करें: %s\n", strings.Join(gaps, ", "))
		}
	}
	fmt.Fprintf(w, "\nEncrypted checkup: %s\nEncrypted PDF: %s\n", dataPath, pdfPath)
}

func text(language model.Language, english, hindi string) string {
	if language == model.Hindi {
		return hindi
	}
	return english
}
