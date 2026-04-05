// Copyright 2026 Benjamin Leimer (Luiguard)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package collector handles artifact ingestion for the Security Orchestrator.
// It supports ZIP archives, tar.gz/tgz archives, and plain directories.
//
// Security considerations:
//   - All archive extraction includes zip-slip protection
//   - Extracted files go to an isolated temporary directory
//   - A size limit prevents decompression bombs (configurable)
//   - The collector never modifies the original artifact
//   - Cleanup removes all temporary data
package collector

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go-sec-orch/pkg/logger"
)

// ──────────────────────────────────────────────────────────────────────────────
// Constants
// ──────────────────────────────────────────────────────────────────────────────

const (
	// MaxDecompressedSize is the default maximum total size of decompressed files (1 GB).
	MaxDecompressedSize int64 = 1 << 30

	// MaxSingleFileSize is the default per-file extraction limit (100 MB).
	MaxSingleFileSize int64 = 100 << 20

	// MaxFileCount is the maximum number of files allowed in an archive.
	MaxFileCount = 100_000
)

// ──────────────────────────────────────────────────────────────────────────────
// FileInfo — normalized metadata for each collected file
// ──────────────────────────────────────────────────────────────────────────────

// FileInfo holds normalized metadata about a file in the artifact.
type FileInfo struct {
	RelPath  string `json:"rel_path"`
	AbsPath  string `json:"abs_path"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	IsDir    bool   `json:"is_dir"`
	Mode     string `json:"mode"`
}

// ──────────────────────────────────────────────────────────────────────────────
// Collector
// ──────────────────────────────────────────────────────────────────────────────

// Collector manages artifact extraction and workspace lifecycle.
type Collector struct {
	ArtifactPath string
	ExtractDir   string
	Files        []FileInfo
	log          *logger.Logger
	isDir        bool // true if the artifact is a directory (no extraction needed)
}

// NewCollector creates a collector for the given artifact path.
// The artifact can be a .zip, .tar.gz/.tgz file, or a directory.
func NewCollector(artifactPath string, log *logger.Logger) (*Collector, error) {
	info, err := os.Stat(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("artifact not found: %w", err)
	}

	c := &Collector{
		ArtifactPath: artifactPath,
		log:          log,
		isDir:        info.IsDir(),
	}

	if !info.IsDir() {
		dir, err := os.MkdirTemp("", "sec-orch-*")
		if err != nil {
			return nil, fmt.Errorf("create temp dir: %w", err)
		}
		c.ExtractDir = dir
	} else {
		c.ExtractDir = artifactPath
	}

	return c, nil
}

// Extract unpacks the artifact into an isolated workspace and returns
// the path to the extracted directory.
func (c *Collector) Extract() (string, error) {
	c.log.Info("Starting artifact extraction", map[string]string{
		"artifact": c.ArtifactPath,
		"target":   c.ExtractDir,
	})

	if c.isDir {
		c.log.Info("Artifact is a directory, scanning in-place")
		if err := c.collectFileInfo(c.ArtifactPath); err != nil {
			return "", fmt.Errorf("collect file info: %w", err)
		}
		return c.ArtifactPath, nil
	}

	var err error
	switch {
	case strings.HasSuffix(c.ArtifactPath, ".zip"):
		err = c.extractZip()
	case strings.HasSuffix(c.ArtifactPath, ".tar.gz"), strings.HasSuffix(c.ArtifactPath, ".tgz"):
		err = c.extractTarGz()
	default:
		return "", fmt.Errorf("unsupported artifact format: %s (supported: .zip, .tar.gz, .tgz, directory)", c.ArtifactPath)
	}

	if err != nil {
		return "", fmt.Errorf("extraction failed: %w", err)
	}

	if err := c.collectFileInfo(c.ExtractDir); err != nil {
		return "", fmt.Errorf("collect file info: %w", err)
	}

	c.log.Info("Extraction complete", map[string]string{
		"files_collected": fmt.Sprintf("%d", len(c.Files)),
	})

	return c.ExtractDir, nil
}

// Cleanup removes the temporary extraction directory.
func (c *Collector) Cleanup() {
	if c.ExtractDir != "" && c.ExtractDir != c.ArtifactPath {
		os.RemoveAll(c.ExtractDir)
		c.log.Debug("Cleaned up extraction directory", map[string]string{
			"dir": c.ExtractDir,
		})
	}
}

// GetFiles returns the collected file metadata.
func (c *Collector) GetFiles() []FileInfo {
	return c.Files
}

// ──────────────────────────────────────────────────────────────────────────────
// ZIP Extraction
// ──────────────────────────────────────────────────────────────────────────────

func (c *Collector) extractZip() error {
	r, err := zip.OpenReader(c.ArtifactPath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer r.Close()

	if len(r.File) > MaxFileCount {
		return fmt.Errorf("archive contains %d files, exceeding limit of %d", len(r.File), MaxFileCount)
	}

	var totalSize int64

	for _, f := range r.File {
		fpath := filepath.Join(c.ExtractDir, f.Name)

		// Zip-slip protection
		if !strings.HasPrefix(filepath.Clean(fpath), filepath.Clean(c.ExtractDir)+string(os.PathSeparator)) {
			return fmt.Errorf("zip-slip detected: illegal path %q", f.Name)
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(fpath, os.ModePerm); err != nil {
				return fmt.Errorf("mkdir %q: %w", fpath, err)
			}
			continue
		}

		// Per-file size check
		if f.UncompressedSize64 > uint64(MaxSingleFileSize) {
			return fmt.Errorf("file %q exceeds single file limit (%d bytes)", f.Name, MaxSingleFileSize)
		}

		totalSize += int64(f.UncompressedSize64)
		if totalSize > MaxDecompressedSize {
			return fmt.Errorf("total decompressed size exceeds limit (%d bytes)", MaxDecompressedSize)
		}

		if err := os.MkdirAll(filepath.Dir(fpath), os.ModePerm); err != nil {
			return fmt.Errorf("mkdir parent %q: %w", filepath.Dir(fpath), err)
		}

		outFile, err := os.OpenFile(fpath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
		if err != nil {
			return fmt.Errorf("create %q: %w", fpath, err)
		}

		rc, err := f.Open()
		if err != nil {
			outFile.Close()
			return fmt.Errorf("open zip entry %q: %w", f.Name, err)
		}

		_, err = io.Copy(outFile, io.LimitReader(rc, MaxSingleFileSize+1))
		outFile.Close()
		rc.Close()
		if err != nil {
			return fmt.Errorf("extract %q: %w", f.Name, err)
		}
	}

	return nil
}

// ──────────────────────────────────────────────────────────────────────────────
// Tar.gz Extraction
// ──────────────────────────────────────────────────────────────────────────────

func (c *Collector) extractTarGz() error {
	f, err := os.Open(c.ArtifactPath)
	if err != nil {
		return fmt.Errorf("open tar.gz: %w", err)
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("gzip reader: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	var totalSize int64
	var fileCount int

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar read: %w", err)
		}

		fileCount++
		if fileCount > MaxFileCount {
			return fmt.Errorf("archive exceeds maximum file count (%d)", MaxFileCount)
		}

		target := filepath.Join(c.ExtractDir, header.Name)

		// Tar-slip protection
		if !strings.HasPrefix(filepath.Clean(target), filepath.Clean(c.ExtractDir)+string(os.PathSeparator)) {
			return fmt.Errorf("tar-slip detected: illegal path %q", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return fmt.Errorf("mkdir %q: %w", target, err)
			}

		case tar.TypeReg:
			if header.Size > MaxSingleFileSize {
				return fmt.Errorf("file %q exceeds single file limit (%d bytes)", header.Name, MaxSingleFileSize)
			}

			totalSize += header.Size
			if totalSize > MaxDecompressedSize {
				return fmt.Errorf("total decompressed size exceeds limit (%d bytes)", MaxDecompressedSize)
			}

			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return fmt.Errorf("mkdir parent %q: %w", filepath.Dir(target), err)
			}

			outFile, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(header.Mode))
			if err != nil {
				return fmt.Errorf("create %q: %w", target, err)
			}

			if _, err := io.Copy(outFile, io.LimitReader(tr, MaxSingleFileSize+1)); err != nil {
				outFile.Close()
				return fmt.Errorf("extract %q: %w", header.Name, err)
			}
			outFile.Close()

		default:
			// Skip symlinks, devices, etc. for security
			c.log.Warn("Skipping unsupported entry type", map[string]string{
				"name": header.Name,
				"type": fmt.Sprintf("%c", header.Typeflag),
			})
		}
	}

	return nil
}

// ──────────────────────────────────────────────────────────────────────────────
// File Info Collection
// ──────────────────────────────────────────────────────────────────────────────

func (c *Collector) collectFileInfo(rootDir string) error {
	c.Files = nil

	return filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // Skip unreadable files
		}

		rel, err := filepath.Rel(rootDir, path)
		if err != nil {
			return nil
		}

		fi := FileInfo{
			RelPath: rel,
			AbsPath: path,
			Size:    info.Size(),
			IsDir:   info.IsDir(),
			Mode:    info.Mode().String(),
		}

		// Compute SHA256 for files (not directories)
		if !info.IsDir() && info.Size() < MaxSingleFileSize {
			hash, err := hashFile(path)
			if err == nil {
				fi.SHA256 = hash
			}
		}

		c.Files = append(c.Files, fi)
		return nil
	})
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}


