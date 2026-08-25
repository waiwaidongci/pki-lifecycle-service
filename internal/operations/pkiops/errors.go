package pkiops

import (
	"errors"
	"fmt"
)

var (
	ErrNotFound          = errors.New("pki operation not found")
	ErrConflict          = errors.New("pki operation conflict")
	ErrInvalidTransition = errors.New("invalid pki operation transition")
	ErrPolicyDenied      = errors.New("pki policy denied")
	ErrExpired           = errors.New("pki operation expired")
)

type OperationError struct {
	Operation string
	Resource  string
	Cause     error
}

func (e *OperationError) Error() string {
	if e == nil {
		return ""
	}
	if e.Resource == "" {
		return fmt.Sprintf("%s: %v", e.Operation, e.Cause)
	}
	return fmt.Sprintf("%s %s: %v", e.Operation, e.Resource, e.Cause)
}

func (e *OperationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func wrapOperation(operation, resource string, err error) error {
	if err == nil {
		return nil
	}
	return &OperationError{Operation: operation, Resource: resource, Cause: err}
}

func conflict(operation, resource, detail string) error {
	return wrapOperation(operation, resource, fmt.Errorf("%w: %s", ErrConflict, detail))
}

func denied(operation, resource, detail string) error {
	return wrapOperation(operation, resource, fmt.Errorf("%w: %s", ErrPolicyDenied, detail))
}
