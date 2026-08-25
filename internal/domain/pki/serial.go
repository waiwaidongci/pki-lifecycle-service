package pki

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
)

func NewSerial(prefix string) (string, error) {
	prefix = strings.Trim(strings.TrimSpace(prefix), "-")
	if prefix == "" {
		prefix = "pki"
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return "", fmt.Errorf("generate serial: %w", err)
	}
	return fmt.Sprintf("%s-%x", prefix, n), nil
}

func IsSerialWellFormed(serial string) bool {
	parts := strings.Split(serial, "-")
	return len(parts) == 2 && parts[0] != "" && parts[1] != ""
}

type SerialState string

const (
	SerialPending SerialState = "pending"
	SerialIssued  SerialState = "issued"
	SerialRevoked SerialState = "revoked"
)

type SerialLifecycle struct {
	State  SerialState
	Serial string
}

func (s *SerialLifecycle) Transition(next SerialState) error {
	s.State = next
	return nil
}
