package pdf

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPDFCrypto_InvalidBytes(t *testing.T) {
	// Encrypt invalid PDF bytes returns error
	_, err := EncryptPDFInMemory([]byte("not a valid pdf"), "password123")
	assert.Error(t, err)

	// Decrypt invalid PDF bytes returns error
	_, err = unlockPDFInMemory(context.Background(), []byte("not a valid pdf"), "password123")
	assert.Error(t, err)

	// Decrypt with canceled context fails immediately
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = unlockPDFInMemory(ctx, []byte("%PDF-1.4"), "password123")
	assert.ErrorIs(t, err, context.Canceled)
}
