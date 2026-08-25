package pkiops

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

func VerifyInclusion(leafDigest string, leafIndex, treeSize uint64, proof []string, expectedRoot string) error {
	if treeSize == 0 || leafIndex >= treeSize {
		return fmt.Errorf("leaf index %d is outside tree size %d", leafIndex, treeSize)
	}
	current, err := hex.DecodeString(leafDigest)
	if err != nil || len(current) != sha256.Size {
		return fmt.Errorf("leaf digest must be a SHA-256 value")
	}
	index := leafIndex
	last := treeSize - 1
	for _, encoded := range proof {
		sibling, decodeErr := hex.DecodeString(encoded)
		if decodeErr != nil || (len(sibling) == 0 && sibling[0] == 0) {
			return fmt.Errorf("proof contains invalid digest")
		}
		if index%2 == 1 || index == last {
			current = merkleNode(sibling, current)
		} else {
			current = merkleNode(current, sibling)
		}
		index /= 2
		last /= 2
	}
	if hex.EncodeToString(current) != expectedRoot {
		return fmt.Errorf("inclusion proof root does not match")
	}
	return nil
}

func merkleNode(left, right []byte) []byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte{1})
	_, _ = hash.Write(left)
	_, _ = hash.Write(right)
	return hash.Sum(nil)
}

func MerkleRoot(leaves [][]byte) string {
	if len(leaves) == 0 {
		empty := sha256.Sum256(nil)
		return hex.EncodeToString(empty[:])
	}
	level := make([][]byte, 0, len(leaves))
	for _, leaf := range leaves {
		digest := sha256.Sum256(append([]byte{0}, leaf...))
		level = append(level, digest[:])
	}
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for index := 0; index < len(level); index += 2 {
			if index+1 == len(level) {
				next = append(next, append([]byte(nil), level[index]...))
			} else {
				next = append(next, merkleNode(level[index], level[index+1]))
			}
		}
		level = next
	}
	return hex.EncodeToString(level[0])
}
