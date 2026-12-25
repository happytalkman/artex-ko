package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// Task reports: one handler, several formats. GET /api/tasks/{id}/report
// serves format=md (default), html, pdf, sarif or sigma; GET /api/tasks/{id}/sarif
// is the shortcut a CI pipeline calls.

const (
	pdfConvertTimeout = 90 * time.Second
	// A report with more findings than this is refused a PDF: the converter is
	// an external process holding the whole document.
	maxPDFReportBytes = 48 << 20
)

// 사용자에게 노출되는 오류 문구(한국어).
const (
	errReportTaskNotFound = "작업을 찾을 수 없습니다"
	errReportBadFormat    = "지원하지 않는 보고서 형식입니다 (md, html, pdf, sarif, sigma 중 하나)"
	errReportLoadFailed   = "보고서 생성에 실패했습니다"
	errReportNoPDFTool    = "시스템에 PDF 변환 도구(wkhtmltopdf 또는 Chrome)가 설치되어 있지 않습니다"
	errReportPDFFailed    = "PDF 변환에 실패했습니다"
)

// taskReport handles GET /api/tasks/{id}/report?format=…
func (s *Server) taskReport(w http.ResponseWriter, r *http.Request) {
	s.serveTaskReport(w, r, r.URL.Query().Get("format"))
}

// taskSARIF handles GET /api/tasks/{id}/sarif.
func (s *Server) taskSARIF(w http.ResponseWriter, r *http.Request) {
	s.serveTaskReport(w, r, "sarif")
}

func (s *Server) serveTaskReport(w http.ResponseWriter, r *http.Request, format string) {
	if format == "" {
		format = "md"
	}
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, errReportTaskNotFound)
		return
	}
	task, err := s.taskReportInput(t)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	stamp := task.GeneratedAt.Format("20060102-150405")
	name := "report-" + taskStampName(task.Title) + "-" + stamp
	attachment := func(contentType, filename string) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(filename)+"\"")
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}
	switch strings.ToLower(format) {
	case "md", "markdown":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte(report.TaskMarkdown(task)))
	case "html":
		html, err := report.HTML(task)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, errReportLoadFailed)
			return
		}
		attachment("text/html; charset=utf-8", name+".html")
		_, _ = w.Write([]byte(html))
	case "pdf":
		html, err := report.HTML(task)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, errReportLoadFailed)
			return
		}
		pdf, err := htmlToPDF(r.Context(), html)
		if errors.Is(err, errNoPDFTool) {
			writeErr(w, http.StatusNotImplemented, errReportNoPDFTool)
			return
		}
		if err != nil {
			log.Printf("[report] task %s pdf: %v", t.ID, err)
			writeErr(w, http.StatusBadGateway, errReportPDFFailed)
			return
		}
		attachment("application/pdf", name+".pdf")
		_, _ = w.Write(pdf)
	case "sarif":
		raw, err := report.SARIF(task, BuildVersion)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, errReportLoadFailed)
			return
		}
		attachment("application/sarif+json", name+".sarif")
		_, _ = w.Write(append(raw, '\n'))
	case "sigma":
		attachment("application/yaml", name+".sigma.yml")
		_, _ = w.Write([]byte(s.taskSigma(task)))
	default:
		writeErr(w, http.StatusBadRequest, errReportBadFormat)
	}
}

// taskReportInput gathers what every format renders from.
func (s *Server) taskReportInput(t *Task) (report.Task, error) {
	findings, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID, Sort: "severity"}, nil)
	if err != nil {
		return report.Task{}, err
	}
	title := t.Name
	if strings.TrimSpace(title) == "" {
		title = t.Description
	}
	task := report.NewTask(title, t.Goal, findings, time.Now())
	if task.Goals, err = t.Store.GoalReviews(); err != nil {
		return report.Task{}, err
	}
	return task, nil
}

// taskSigma renders every web finding of the task as a Sigma rule, in one YAML
// stream — the form a rule repository accepts.
func (s *Server) taskSigma(task report.Task) string {
	var rules []string
	for _, f := range task.Findings {
		if rule, ok := report.Sigma(f, task.GeneratedAt); ok {
			rules = append(rules, rule)
		}
	}
	return strings.Join(rules, "---\n")
}

// taskStampName reduces a task title to what fits in a file name.
func taskStampName(title string) string {
	var b strings.Builder
	for _, r := range title {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
		}
		if b.Len() >= 48 {
			break
		}
	}
	name := strings.Trim(b.String(), "-")
	if name == "" {
		return "task"
	}
	return name
}

// ---------------------------------------------------------------------------
// PDF
// ---------------------------------------------------------------------------

// errNoPDFTool reports that no installed program can print HTML to PDF.
var errNoPDFTool = errors.New("no HTML-to-PDF tool installed")

// pdfCommand describes one installed converter and how to drive it.
type pdfCommand struct {
	path string
	args func(htmlFile, pdfFile string) []string
}

// findPDFTool returns the first available converter: wkhtmltopdf, then a
// Chrome/Chromium in headless mode. Both are given file paths this function's
// caller created; no report content reaches a command line.
func findPDFTool() (pdfCommand, bool) {
	if path, err := exec.LookPath("wkhtmltopdf"); err == nil {
		return pdfCommand{path: path, args: func(htmlFile, pdfFile string) []string {
			return []string{"--quiet", htmlFile, pdfFile}
		}}, true
	}
	chrome := []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"}
	if runtimeGOOS == "darwin" {
		chrome = append(chrome, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium")
	}
	for _, candidate := range chrome {
		path, err := exec.LookPath(candidate)
		if err != nil {
			continue
		}
		return pdfCommand{path: path, args: func(htmlFile, pdfFile string) []string {
			return []string{"--headless", "--disable-gpu", "--no-pdf-header-footer",
				"--print-to-pdf=" + pdfFile, "file://" + htmlFile}
		}}, true
	}
	return pdfCommand{}, false
}

// runtimeGOOS names the platform through a variable, so a test can exercise
// the macOS application paths on any machine.
var runtimeGOOS = runtime.GOOS

// htmlToPDF prints html to PDF with an installed converter. A document that
// grew past the size a converter handles is refused before one is started.
func htmlToPDF(ctx context.Context, html string) ([]byte, error) {
	if len(html) > maxPDFReportBytes {
		return nil, fmt.Errorf("report of %d bytes is too large to print", len(html))
	}
	tool, ok := findPDFTool()
	if !ok {
		return nil, errNoPDFTool
	}
	dir, err := os.MkdirTemp("", "artex-report-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	htmlFile, pdfFile := filepath.Join(dir, "report.html"), filepath.Join(dir, "report.pdf")
	// 0o600: the report quotes evidence, and only the converter needs to read it.
	if err := os.WriteFile(htmlFile, []byte(html), 0o600); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, pdfConvertTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, tool.path, tool.args(htmlFile, pdfFile)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 300 {
			detail = detail[:300]
		}
		if runCtx.Err() != nil {
			return nil, fmt.Errorf("converter timed out after %s", pdfConvertTimeout)
		}
		return nil, fmt.Errorf("%s: %v %s", filepath.Base(tool.path), err, detail)
	}
	pdf, err := os.ReadFile(pdfFile)
	if err != nil {
		return nil, fmt.Errorf("%s wrote no PDF: %v", filepath.Base(tool.path), err)
	}
	return pdf, nil
}

// sigmaSlug is the file-name form of a vulnclass: ASCII letters and digits
// only, so a class written in any language still yields a usable name.
func sigmaSlug(vulnclass string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(vulnclass) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
		if b.Len() >= 40 {
			break
		}
	}
	if slug := strings.Trim(b.String(), "-"); slug != "" {
		return slug
	}
	return "finding"
}

// sigmaDir is where the rules generated from findings live, under the data
// directory: the workspace browser shows them, and the shipped detections/
// directory stays as released.
func (s *Server) sigmaDir() string { return filepath.Join(s.m.dir, "detections", "sigma") }

// saveSigmaRule derives a Sigma rule from one recorded web finding and writes
// it. It reports whether a rule was written: a failure is logged and swallowed,
// since the finding is already committed and the rule is a by-product of it.
func (s *Server) saveSigmaRule(f *db.DBFinding) bool {
	rule, ok := report.Sigma(f, time.Now())
	if !ok {
		return false // nothing to hunt: the finding names no HTTP URL
	}
	if err := os.MkdirAll(s.sigmaDir(), 0o750); err != nil {
		log.Printf("[sigma] finding %d: %v", f.ID, err)
		return false
	}
	name := fmt.Sprintf("%s_%d.yml", sigmaSlug(f.VulnClass), f.ID)
	if err := os.WriteFile(filepath.Join(s.sigmaDir(), name), []byte(rule), 0o640); err != nil {
		log.Printf("[sigma] finding %d: write %s: %v", f.ID, name, err)
		return false
	}
	return true
}
