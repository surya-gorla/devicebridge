package runtimehost

import (
	"encoding/json"
	"path/filepath"

	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/statefile"
)

type stateMarker struct {
	Schema  int    `json:"schema"`
	Binding string `json:"binding"`
}

// InitializeState is an explicit one-time provisioning action. It creates a
// NEW private directory, two durable databases, and finally the completion
// marker. Partial initialization stays unavailable for supervised inspection;
// it is never repaired by startup or silently reset after a deletion.
func InitializeState(cfg Config) error {
	if cfg.Validate() != nil {
		return ErrConfig
	}
	guard, err := privateDirectory(cfg.StateDirectory, true)
	if err != nil {
		return ErrState
	}
	defer guard.Close()
	coordinator, err := pairing.InitializeCoordinator(filepath.Join(cfg.StateDirectory, "pairing.db"), nil, statefile.Options{RequirePrivateCustody: true})
	if err != nil {
		return ErrState
	}
	if coordinator.Close() != nil {
		return ErrState
	}
	journal, err := operationlog.Initialize(filepath.Join(cfg.StateDirectory, "operations.db"), cfg.Name, cfg.MaxOperations, statefile.Options{RequirePrivateCustody: true})
	if err != nil {
		return ErrState
	}
	if journal.Close() != nil {
		return ErrState
	}
	data, _ := json.Marshal(stateMarker{Schema: 1, Binding: cfg.binding()})
	if writePrivateFile(filepath.Join(cfg.StateDirectory, "runtime.json"), data) != nil || syncDirectory(cfg.StateDirectory) != nil {
		return ErrState
	}
	return nil
}

func checkStateMarker(cfg Config) error {
	data, err := readTrustedFile(filepath.Join(cfg.StateDirectory, "runtime.json"), 1024)
	var marker stateMarker
	if err != nil || decodeStrict(data, &marker) != nil || marker.Schema != 1 || marker.Binding != cfg.binding() {
		return ErrState
	}
	return nil
}
