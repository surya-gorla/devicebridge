// Package operationlog records dispatch and outcomes without retaining file
// content or approval credentials. Callers still authorize every request.
package operationlog

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	"github.com/surya-gorla/devicebridge/internal/opcontract"
)

type State string

const (
	Queued      State = "queued"
	Dispatching State = "dispatching"
	Completed   State = "completed"
	Failed      State = "failed"
	Unknown     State = "unknown"
)

type Reason string

const (
	CancelledBeforeDispatch   Reason = "cancelled_before_dispatch"
	DeadlineBeforeDispatch    Reason = "deadline_before_dispatch"
	DeniedBeforeDispatch      Reason = "denied_before_dispatch"
	UnavailableBeforeDispatch Reason = "unavailable_before_dispatch"
	InterruptedBeforeDispatch Reason = "interrupted_before_dispatch"
	DeviceRejected            Reason = "device_rejected"
	OutcomeUnverified         Reason = "outcome_unverified"
)

var (
	ErrInvalid     = errors.New("invalid operation record request")
	ErrConflict    = errors.New("operation ID conflicts with an existing request")
	ErrNotFound    = errors.New("operation record not found")
	ErrTransition  = errors.New("operation state does not permit this transition")
	ErrCapacity    = errors.New("operation record capacity reached")
	ErrUnavailable = errors.New("durable operation state unavailable")
)

const (
	MaxRecords     = 1024
	MaxResultBytes = 512 << 10
	maxRecordBytes = 2048
)

var (
	idPattern     = regexp.MustCompile(`^[a-f0-9]{32}$`)
	digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	namePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	devicePattern = regexp.MustCompile(`^dev_[a-f0-9]{32}$`)
)

// Scope must come from verified account/device context and configured workspace
// identity. It is a storage boundary, not an authentication credential.
type Scope struct {
	Tenant    string `json:"tenant"`
	Owner     string `json:"owner"`
	Device    string `json:"device"`
	Workspace string `json:"workspace"`
}

func (s Scope) valid() bool {
	return namePattern.MatchString(s.Tenant) && namePattern.MatchString(s.Owner) &&
		devicePattern.MatchString(s.Device) && namePattern.MatchString(s.Workspace)
}

// Validate checks bounded identifiers only. Callers must obtain them from
// verified identity and trusted configuration, never from tool arguments.
func (s Scope) Validate() error {
	if !s.valid() {
		return ErrInvalid
	}
	return nil
}

// Operation contains only identity and a canonical digest; raw approvals and
// paths are discarded by NewOperation and never written to this database.
type Operation struct {
	id          string
	scope       Scope
	fingerprint string
}

func NewOperation(id string, request opcontract.Request) (Operation, error) {
	if !idPattern.MatchString(id) {
		return Operation{}, ErrInvalid
	}
	fingerprint, err := request.Fingerprint()
	if err != nil {
		return Operation{}, ErrInvalid
	}
	return Operation{
		id: id, fingerprint: fingerprint,
		scope: Scope{Tenant: request.Tenant, Owner: request.Owner, Device: request.Device, Workspace: request.Workspace},
	}, nil
}

func (o Operation) valid() bool {
	return idPattern.MatchString(o.id) && o.scope.valid() && digestPattern.MatchString(o.fingerprint)
}

// Status deliberately contains no account identity, path, token or result body.
type Status struct {
	ID            string    `json:"id"`
	State         State     `json:"state"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Reason        Reason    `json:"reason,omitempty"`
	OutcomeSHA256 string    `json:"outcome_sha256,omitempty"`
	OutcomeBytes  int       `json:"outcome_bytes,omitempty"`
}

type record struct {
	Status
	Scope       Scope  `json:"scope"`
	Fingerprint string `json:"fingerprint"`
}

func (r record) valid() bool {
	if !idPattern.MatchString(r.ID) || !r.Scope.valid() || !digestPattern.MatchString(r.Fingerprint) ||
		r.CreatedAt.IsZero() || r.UpdatedAt.Before(r.CreatedAt) ||
		r.OutcomeBytes < 0 || r.OutcomeBytes > MaxResultBytes {
		return false
	}
	if r.State == Completed {
		return r.Reason == "" && digestPattern.MatchString(r.OutcomeSHA256)
	}
	if r.OutcomeSHA256 != "" || r.OutcomeBytes != 0 {
		return false
	}
	switch r.State {
	case Queued, Dispatching:
		return r.Reason == ""
	case Unknown:
		return r.Reason == OutcomeUnverified
	case Failed:
		return validBeforeDispatchReason(r.Reason) || r.Reason == DeviceRejected
	default:
		return false
	}
}

func validBeforeDispatchReason(reason Reason) bool {
	switch reason {
	case CancelledBeforeDispatch, DeadlineBeforeDispatch, DeniedBeforeDispatch,
		UnavailableBeforeDispatch, InterruptedBeforeDispatch:
		return true
	default:
		return false
	}
}

func (s *Store) Begin(operation Operation) (Status, bool, error) {
	if !operation.valid() {
		return Status{}, false, ErrInvalid
	}
	var status Status
	created := false
	err := s.transaction(true, func(tx transaction) error {
		data := tx.records.Get([]byte(operation.id))
		if data != nil {
			r, err := readRecord(data)
			if err != nil {
				return err
			}
			if r.ID != operation.id {
				return ErrUnavailable
			}
			if r.Scope != operation.scope || r.Fingerprint != operation.fingerprint {
				return ErrConflict
			}
			status = r.Status
			return nil
		}
		if tx.count >= uint64(s.limit) {
			return ErrCapacity
		}
		now := time.Now().UTC()
		r := record{Status: Status{ID: operation.id, State: Queued, CreatedAt: now, UpdatedAt: now}, Scope: operation.scope, Fingerprint: operation.fingerprint}
		if err := tx.write(r); err != nil {
			return err
		}
		status, created = r.Status, true
		return nil
	})
	if err != nil {
		return Status{}, false, err
	}
	return status, created, nil
}

// MarkDispatch must commit before any request bytes can leave the broker.
// Calling it twice is an error, even for the same operation: it is not a retry permit.
func (s *Store) MarkDispatch(operation Operation) (Status, error) {
	return s.change(operation, func(r *record) error {
		if r.State != Queued {
			return ErrTransition
		}
		r.State = Dispatching
		return nil
	})
}

func (s *Store) FailBeforeDispatch(operation Operation, reason Reason) (Status, error) {
	if !validBeforeDispatchReason(reason) {
		return Status{}, ErrInvalid
	}
	return s.change(operation, func(r *record) error {
		if r.State != Queued {
			return ErrTransition
		}
		r.State, r.Reason = Failed, reason
		return nil
	})
}

// Reject records a bounded failure received from the authenticated device.
func (s *Store) Reject(operation Operation) (Status, error) {
	return s.change(operation, func(r *record) error {
		if r.State != Dispatching {
			return ErrTransition
		}
		r.State, r.Reason = Failed, DeviceRejected
		return nil
	})
}

func (s *Store) MarkUnknown(operation Operation) (Status, error) {
	return s.change(operation, func(r *record) error {
		if r.State == Unknown {
			return nil
		}
		if r.State != Dispatching {
			return ErrTransition
		}
		r.State, r.Reason = Unknown, OutcomeUnverified
		return nil
	})
}

// Complete stores a bounded result digest, never the result. A later retrieval
// policy must not silently turn this journal into a reusable file capability.
func (s *Store) Complete(operation Operation, outcome []byte) (Status, error) {
	if len(outcome) > MaxResultBytes {
		return Status{}, ErrInvalid
	}
	digest := sha256.Sum256(outcome)
	encoded := hex.EncodeToString(digest[:])
	return s.change(operation, func(r *record) error {
		if r.State == Completed {
			if r.OutcomeSHA256 == encoded && r.OutcomeBytes == len(outcome) {
				return nil
			}
			return ErrConflict
		}
		if r.State != Dispatching {
			return ErrTransition
		}
		r.State, r.OutcomeSHA256, r.OutcomeBytes = Completed, encoded, len(outcome)
		return nil
	})
}

func (s *Store) Status(scope Scope, id string) (Status, error) {
	if !scope.valid() || !idPattern.MatchString(id) {
		return Status{}, ErrInvalid
	}
	var status Status
	err := s.transaction(false, func(tx transaction) error {
		data := tx.records.Get([]byte(id))
		if data == nil {
			return ErrNotFound
		}
		r, err := readRecord(data)
		if err != nil || r.ID != id {
			return ErrUnavailable
		}
		if r.Scope != scope {
			return ErrNotFound
		}
		status = r.Status
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	return status, nil
}

func (s *Store) change(operation Operation, update func(*record) error) (Status, error) {
	if !operation.valid() {
		return Status{}, ErrInvalid
	}
	var status Status
	err := s.transaction(true, func(tx transaction) error {
		data := tx.records.Get([]byte(operation.id))
		if data == nil {
			return ErrNotFound
		}
		r, err := readRecord(data)
		if err != nil || r.ID != operation.id {
			return ErrUnavailable
		}
		if r.Scope != operation.scope || r.Fingerprint != operation.fingerprint {
			return ErrConflict
		}
		before := r
		if err := update(&r); err != nil {
			return err
		}
		if r != before {
			if now := time.Now().UTC(); now.After(r.UpdatedAt) {
				r.UpdatedAt = now
			}
			if err := tx.write(r); err != nil {
				return err
			}
		}
		status = r.Status
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	return status, nil
}
