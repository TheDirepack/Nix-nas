package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
)

type execDescriptor struct {
	Command          []string `json:"command"`
	WorkingDirectory *string  `json:"workingDirectory"`
}

func readDescriptor(path string, descriptor any) error {
	file, err := os.Open(path) // #nosec G304 G703 -- the caller explicitly selects its descriptor or inventory path
	if err != nil {
		return err
	}
	defer file.Close()
	return decodeDescriptor(file, descriptor)
}

func decodeDescriptor(input io.Reader, descriptor any) error {
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(descriptor); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected data after descriptor")
	}
	return nil
}
