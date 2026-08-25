package pkiops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

type SignedOCSPResponse struct {
	Record    OCSPRecord
	Payload   []byte
	Signature string
	ExpiresAt time.Time
}

type OCSPResponseSigner interface {
	Sign(context.Context, OCSPRecord, []byte) (string, error)
}

type DigestOCSPSigner struct {
	Key []byte
}

func (s DigestOCSPSigner) Sign(_ context.Context, record OCSPRecord, payload []byte) (string, error) {
	if len(s.Key) == 0 {
		return "", fmt.Errorf("OCSP signer key is empty")
	}
	hash := sha256.New()
	_, _ = hash.Write(s.Key)
	_, _ = hash.Write([]byte(record.AuthorityID))
	_, _ = hash.Write(payload)
	return hex.EncodeToString(hash.Sum(nil)), nil
}

type OCSPResponder struct {
	refresher *OCSPRefresher
	signer    OCSPResponseSigner
	mu        sync.Mutex
	served    map[string]uint64
}

func NewOCSPResponder(refresher *OCSPRefresher, signer OCSPResponseSigner) *OCSPResponder {
	return &OCSPResponder{refresher: refresher, signer: signer, served: map[string]uint64{}}
}

func (r *OCSPResponder) Respond(ctx context.Context, authorityID, serial string) (SignedOCSPResponse, error) {
	record, err := r.refresher.Lookup(ctx, authorityID, serial, 15*time.Second)
	if err != nil {
		return SignedOCSPResponse{}, err
	}
	payload := []byte(fmt.Sprintf("%s|%s|%s|%d", record.AuthorityID, record.SerialNumber, record.Disposition, record.Revision))
	signature, err := r.signer.Sign(ctx, record, payload)
	if err != nil {
		return SignedOCSPResponse{}, wrapOperation("sign OCSP response", serial, err)
	}
	record.Extensions = append(record.Extensions, payload...)
	record.Metadata["signature"] = signature
	key := ocspKey(authorityID, serial)
	r.mu.Lock()
	r.served[key]++
	r.mu.Unlock()
	return SignedOCSPResponse{Record: record, Payload: append([]byte(nil), payload...), Signature: signature, ExpiresAt: record.NextUpdate}, nil
}

func (r *OCSPResponder) Served(authorityID, serial string) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.served[ocspKey(authorityID, serial)]
}
