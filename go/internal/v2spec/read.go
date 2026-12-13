package v2spec

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ReadYAML reads a bounded snapshot of a desired-state document.
func ReadYAML(input io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxYAMLBytes+1))
	if err != nil {
		return nil, documentError("io-read", "$", err)
	}
	if len(data) > maxYAMLBytes {
		return nil, documentError("yaml-size", "$", errors.New("desired YAML exceeds 16 MiB"))
	}
	return data, nil
}

func readSpecFile(path string) (map[string]any, error) {
	file, err := os.Open(path) // #nosec G304 -- path is the explicitly selected desired document
	if err != nil {
		return nil, documentError("io-read", "$", err)
	}
	defer file.Close()
	data, err := ReadYAML(file)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func Read(path string) (map[string]any, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, documentError("io-read", "$", err)
	}
	if !info.IsDir() {
		return readSpecFile(path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, documentError("io-read", "$", err)
	}
	result := make(object)
	found := false
	for _, entry := range entries {
		extension := strings.ToLower(filepath.Ext(entry.Name()))
		if extension != ".yaml" && extension != ".yml" {
			continue
		}
		filename := filepath.Join(path, entry.Name())
		info, err := os.Stat(filename)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		document, err := readSpecFile(filename)
		if err != nil {
			return nil, err
		}
		for key, value := range document {
			previousValue, oldObject := result[key].(object)
			incoming, newObject := value.(object)
			if oldObject && newObject {
				for name, item := range incoming {
					previousValue[name] = item
				}
			} else {
				result[key] = value
			}
		}
		found = true
	}
	if !found {
		return nil, documentError("yaml-empty", "$", errors.New("desired state directory contains no YAML files"))
	}
	return result, nil
}
