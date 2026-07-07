package scan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// defaultExtensions are the file types docguard looks at by default --
// the kinds of files that commonly end up as raw context for an LLM or
// get ingested into a RAG index.
var defaultExtensions = map[string]bool{
	".txt":  true,
	".md":   true,
	".mdx":  true,
	".html": true,
	".htm":  true,
	".csv":  true,
	".json": true,
	".yaml": true,
	".yml":  true,
}

// Options controls how ScanPath walks and scans files.
type Options struct {
	// Extensions restricts scanning to these file extensions (with the
	// leading dot, e.g. ".md"). If empty, defaultExtensions is used.
	Extensions map[string]bool
	// Workers is the number of concurrent file-scanning goroutines.
	// Values below 1 are treated as 1.
	Workers int
	// MaxFileSizeBytes skips files larger than this to avoid pathological
	// memory use on huge files that are unlikely to be LLM context anyway.
	// Zero means "use the built-in default" (10 MiB).
	MaxFileSizeBytes int64
}

const defaultMaxFileSize = 10 * 1024 * 1024 // 10 MiB

func (o Options) extensions() map[string]bool {
	if len(o.Extensions) > 0 {
		return o.Extensions
	}
	return defaultExtensions
}

func (o Options) workers() int {
	if o.Workers < 1 {
		return 1
	}
	return o.Workers
}

func (o Options) maxFileSize() int64 {
	if o.MaxFileSizeBytes <= 0 {
		return defaultMaxFileSize
	}
	return o.MaxFileSizeBytes
}

// ScanPath walks root (a file or directory) and returns all findings
// across every matching file, sorted by file path and then by line
// number for stable, readable output.
func ScanPath(root string, opts Options) ([]Finding, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("docguard: cannot access %q: %w", root, err)
	}

	var files []string
	if info.IsDir() {
		exts := opts.extensions()
		walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if exts[strings.ToLower(filepath.Ext(path))] {
				files = append(files, path)
			}
			return nil
		})
		if walkErr != nil {
			return nil, fmt.Errorf("docguard: walking %q: %w", root, walkErr)
		}
	} else {
		files = []string{root}
	}

	findings, scanErrs := scanFiles(files, opts)
	sortFindings(findings)

	if len(scanErrs) > 0 {
		// Non-fatal: report what we could, but surface the first error
		// so the caller can decide whether to treat it as fatal.
		return findings, fmt.Errorf("docguard: %d file(s) could not be scanned, e.g. %v", len(scanErrs), scanErrs[0])
	}
	return findings, nil
}

// scanFiles runs scanOneFile across a worker pool and returns both the
// aggregated findings and any per-file errors encountered.
func scanFiles(files []string, opts Options) ([]Finding, []error) {
	jobs := make(chan string)
	results := make(chan []Finding)
	errs := make(chan error)

	var wg sync.WaitGroup
	numWorkers := opts.workers()
	if numWorkers > len(files) && len(files) > 0 {
		numWorkers = len(files)
	}
	if numWorkers < 1 {
		numWorkers = 1
	}

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				f, err := scanOneFile(path, opts.maxFileSize())
				if err != nil {
					errs <- err
					continue
				}
				results <- f
			}
		}()
	}

	go func() {
		for _, f := range files {
			jobs <- f
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(results)
		close(errs)
	}()

	var allFindings []Finding
	var allErrs []error
	resultsOpen, errsOpen := true, true
	for resultsOpen || errsOpen {
		select {
		case f, ok := <-results:
			if !ok {
				resultsOpen = false
				continue
			}
			allFindings = append(allFindings, f...)
		case e, ok := <-errs:
			if !ok {
				errsOpen = false
				continue
			}
			allErrs = append(allErrs, e)
		}
	}

	return allFindings, allErrs
}

// scanOneFile reads a single file and runs every detector against it.
func scanOneFile(path string, maxSize int64) ([]Finding, error) {
	stat, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if stat.Size() > maxSize {
		return nil, fmt.Errorf("skipping %q: %d bytes exceeds max file size %d", path, stat.Size(), maxSize)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}

	if !isLikelyText(raw) {
		return nil, nil // silently skip binary files, not an error
	}

	content := string(raw)
	lines := strings.Split(content, "\n")

	var findings []Finding
	findings = append(findings, scanUnicodeIssues(path, lines)...)
	findings = append(findings, scanHomoglyphs(path, lines)...)
	findings = append(findings, scanSuspiciousPhrases(path, lines)...)
	findings = append(findings, scanEncodedBlobs(path, lines)...)

	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".html" || ext == ".htm" || ext == ".md" || ext == ".mdx" {
		findings = append(findings, scanHiddenHTML(path, content)...)
	}

	return findings, nil
}

// isLikelyText is a cheap heuristic: if the first chunk of the file
// contains a NUL byte, treat it as binary and skip it.
func isLikelyText(b []byte) bool {
	n := len(b)
	if n > 512 {
		n = 512
	}
	for i := 0; i < n; i++ {
		if b[i] == 0 {
			return false
		}
	}
	return true
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].Column < findings[j].Column
	})
}
