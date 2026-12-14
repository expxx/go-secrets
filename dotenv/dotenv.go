// Package dotenv loads a .env file into the process environment. It is meant
// for bootstrap values only, such as how to reach a secrets manager; the
// secrets themselves belong there, not in the file.
package dotenv

import (
	"errors"
	"io/fs"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

// Load reads the files (".env" if none are named) into the environment.
// Variables already set are kept. Any file that cannot be read or parsed is
// an error.
func Load(files ...string) error { return godotenv.Load(files...) }

// Read parses the files (".env" if none are named) without touching the
// environment.
func Read(files ...string) (map[string]string, error) { return godotenv.Read(files...) }

// LoadIfPresent is Load, but a file that does not exist is skipped. It says
// whether anything was loaded.
func LoadIfPresent(files ...string) (bool, error) {
	if len(files) == 0 {
		files = []string{".env"}
	}
	var found []string
	for _, f := range files {
		if _, err := os.Stat(f); err == nil {
			found = append(found, f)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	if len(found) == 0 {
		return false, nil
	}
	return true, godotenv.Load(found...)
}

// Get is the variable called key, trimmed, or fallback when it is unset or blank.
func Get(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
