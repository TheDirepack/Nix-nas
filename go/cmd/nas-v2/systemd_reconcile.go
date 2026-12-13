package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"syscall"
)

type reconcileLifecycle struct {
	SchemaVersion            int               `json:"schemaVersion"`
	ActivationTimeoutSeconds *int              `json:"activationTimeoutSeconds,omitempty"`
	OwnedUnits               []string          `json:"ownedUnits"`
	StartUnits               []string          `json:"startUnits"`
	StopUnits                []string          `json:"stopUnits"`
	ReadinessUnits           []string          `json:"readinessUnits"`
	ReadinessOwners          map[string]string `json:"readinessOwners"`
	Fingerprints             map[string]string `json:"fingerprints"`
}

type reconcileManifest struct {
	reconcileLifecycle
	Links        []reconcileLink `json:"links"`
	QuadletLinks []reconcileLink `json:"quadletLinks"`
}

type reconcileSet map[string]bool

func (set reconcileSet) sorted() []string {
	if len(set) == 0 {
		return []string{}
	}
	return slices.Sorted(maps.Keys(set))
}

func readReconcileFile(path string, required bool) (raw []byte, err error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- selected reconcile manifest or state
	if !required && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("reconcile file must be regular: %s", path)
	}
	raw, err = io.ReadAll(io.LimitReader(file, maxEffectiveBytes+1))
	if err == nil && len(raw) > maxEffectiveBytes {
		err = fmt.Errorf("reconcile file exceeds its size limit: %s", path)
	}
	return raw, err
}
