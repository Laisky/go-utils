package crypto_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Laisky/zap"
	"github.com/Laisky/zap/zapcore"
	"github.com/Laisky/zap/zaptest/observer"
	"github.com/stretchr/testify/require"

	gcrypto "github.com/Laisky/go-utils/v7/crypto"
	glog "github.com/Laisky/go-utils/v7/log"
)

const (
	sm4NoMAC           = "sm4_cbc_unauthenticated"
	sm4UnboundIV       = "sm4_cbc_iv_unbound_mac"
	sm4NoMACAdvice     = "Use EncryptBySm4CbcEnvelope for new data; authenticate historical ciphertext separately."
	sm4UnboundIVAdvice = "Use EncryptBySm4CbcEnvelope for new data; explicitly migrate historical data with independently authenticated IVs."
)

// TestSM4LegacySecurityWarnings gives each public entry point a fresh warning
// budget so an already-tested alias cannot mask a missing warning.
func TestSM4LegacySecurityWarnings(t *testing.T) {
	const child = "GO_UTILS_SM4_WARNINGS_CHILD"
	cases := []struct{ name, algorithm, op, advice string }{
		{"legacy basic writer", sm4UnboundIV, "encryption", sm4UnboundIVAdvice},
		{"legacy combined writer", sm4UnboundIV, "encryption", sm4UnboundIVAdvice},
		{"legacy basic no tag", sm4NoMAC, "decryption", sm4NoMACAdvice},
		{"legacy basic empty tag", sm4NoMAC, "decryption", sm4NoMACAdvice},
		{"legacy basic with tag", sm4UnboundIV, "decryption", sm4UnboundIVAdvice},
		{"explicit legacy basic reader", sm4UnboundIV, "decryption", sm4UnboundIVAdvice},
		{"legacy combined reader", sm4UnboundIV, "decryption", sm4UnboundIVAdvice},
		{"explicit legacy combined reader", sm4UnboundIV, "decryption", sm4UnboundIVAdvice},
		{"basic v1 without tag", sm4NoMAC, "decryption", sm4NoMACAdvice},
		{"shared legacy readers", sm4UnboundIV, "decryption", sm4UnboundIVAdvice},
		{"shared no tag readers", sm4NoMAC, "decryption", sm4NoMACAdvice},
		{"concurrent aliases", sm4UnboundIV, "encryption", sm4UnboundIVAdvice},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if os.Getenv(child) != "1" {
				cmd := exec.Command(os.Args[0], "-test.run=^"+strings.ReplaceAll(t.Name(), "/", "$/^")+"$", "-test.timeout=45s") //nolint:gosec // current test binary
				cmd.Env = append(os.Environ(), child+"=1")
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", out)
				return
			}
			fixture := newSM4WarningFixture(t)
			ctx := t.Context()
			core, observed := observer.New(zap.WarnLevel)
			var called atomic.Int32
			glog.Shared = glog.Shared.WithOptions(
				zap.WrapCore(func(zapcore.Core) zapcore.Core { return core }),
				zap.Hooks(func(entry zapcore.Entry) error {
					if tc.name != "concurrent aliases" || entry.Level != zap.WarnLevel || called.Add(1) != 1 {
						return nil
					}
					// The warning budget must already be claimed before entering hooks.
					_, _, err := fixture.engine.EncryptBySm4CbcBaisc(ctx, fixture.key, fixture.msg, fixture.iv)
					return err
				}),
			)
			fixture.requireQuietOperations(t, observed)
			fixture.assertSuccessfulAPI(t, tc.name)
			require.Len(t, observed.All(), 1)
			entry := observed.All()[0]
			require.Equal(t, zap.WarnLevel, entry.Level)
			require.Equal(t, map[string]any{
				"algorithm": tc.algorithm, "operation": tc.op, "reason": "insecure_algorithm", "recommendation": tc.advice,
			}, entry.ContextMap())
			fixture.assertSuccessfulAPI(t, tc.name)
			require.Len(t, observed.All(), 1, "repeat calls share the bounded budget")
			if tc.name == "concurrent aliases" {
				require.EqualValues(t, 1, called.Load())
			}
		})
	}
}

type sm4WarningFixture struct {
	engine                                                             gcrypto.Tongsuo
	key, iv, msg, ciphertext, tag, combined, badPadding, badPaddingTag []byte
}

// newSM4WarningFixture uses independent legacy ciphertext and HMAC fixtures
// produced by the Tongsuo CLI, without invoking a binary during tests.
func newSM4WarningFixture(t *testing.T) *sm4WarningFixture {
	t.Helper()
	decode := func(value string) []byte {
		result, err := hex.DecodeString(value)
		require.NoError(t, err)
		return result
	}
	fixture := &sm4WarningFixture{
		key:           decode("0123456789abcdeffedcba9876543210"),
		iv:            decode("000102030405060708090a0b0c0d0e0f"),
		msg:           []byte("legacy SM4 fixture"),
		ciphertext:    decode("3eb041b1a912e270b871c33343fccb6a5b210f0a1570849eec2c8524212da66d"),
		tag:           decode("54fc11af77962fa1ead4f9f856305dc8238f85499ea0fdf3f16516b178752535"),
		badPadding:    decode("06989c613da668ad2a8df782e1a8f96a"),
		badPaddingTag: decode("5b11782222c9ae2c7e2289f6fd94d2afc01373b43dc4b26c939139d6a9b0ad7c"),
	}
	fixture.combined = append(append(bytes.Clone(fixture.iv), fixture.ciphertext...), fixture.tag...)
	return fixture
}

func (f *sm4WarningFixture) requireQuietOperations(t *testing.T, observed *observer.ObservedLogs) {
	t.Helper()
	ctx := t.Context()
	ct, tag, err := f.engine.EncryptBySm4CbcBasicV1(ctx, f.key, f.msg, f.iv)
	require.NoError(t, err)
	require.Equal(t, f.ciphertext, ct)
	require.NotEqual(t, f.tag, tag)
	plain, err := f.engine.DecryptBySm4CbcBasicV1(ctx, f.key, ct, f.iv, tag)
	require.NoError(t, err)
	require.Equal(t, f.msg, plain)
	encoded, err := f.engine.EncryptBySm4CbcEnvelope(ctx, f.key, f.msg)
	require.NoError(t, err)
	plain, err = f.engine.DecryptBySm4CbcEnvelope(ctx, f.key, encoded)
	require.NoError(t, err)
	require.Equal(t, f.msg, plain)

	_, _, err = f.engine.EncryptBySm4CbcBaisc(ctx, f.key[:15], f.msg, f.iv)
	require.Error(t, err)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = f.engine.EncryptBySm4Cbc(canceled, f.key, f.msg)
	require.ErrorIs(t, err, context.Canceled)
	_, err = f.engine.DecryptBySm4CbcBaisc(canceled, f.key, f.ciphertext, f.iv, f.tag)
	require.ErrorIs(t, err, context.Canceled)
	_, err = f.engine.DecryptBySm4CbcBaisc(ctx, f.key, f.ciphertext, f.iv, f.tag[:31])
	require.Error(t, err)
	_, err = f.engine.DecryptBySm4CbcBaiscLegacy(ctx, f.key, f.ciphertext, f.iv, bytes.Repeat([]byte{0xff}, 32))
	require.ErrorIs(t, err, gcrypto.ErrSm4CbcHMACMismatch)
	_, err = f.engine.DecryptBySm4CbcBaiscLegacy(ctx, f.key, f.badPadding, f.iv, f.badPaddingTag)
	require.ErrorIs(t, err, gcrypto.ErrSm4CbcBadDecrypt)
	_, err = f.engine.DecryptBySm4CbcBaisc(ctx, f.key, f.badPadding, f.iv, nil)
	require.ErrorIs(t, err, gcrypto.ErrSm4CbcBadDecrypt)
	_, err = f.engine.DecryptBySm4CbcBasicV1(ctx, f.key, f.badPadding, f.iv, nil)
	require.ErrorIs(t, err, gcrypto.ErrSm4CbcBadDecrypt)
	require.Empty(t, observed.All(), "valid authenticated operations and rejected inputs must stay quiet")
}

func (f *sm4WarningFixture) assertSuccessfulAPI(t *testing.T, operation string) {
	t.Helper()
	ctx := t.Context()
	var plain []byte
	var err error
	switch operation {
	case "legacy basic writer":
		ct, tag, err := f.engine.EncryptBySm4CbcBaisc(ctx, f.key, f.msg, f.iv)
		require.NoError(t, err)
		require.Equal(t, f.ciphertext, ct)
		require.Equal(t, f.tag, tag)
		return
	case "legacy combined writer":
		combined, err := f.engine.EncryptBySm4Cbc(ctx, f.key, f.msg)
		require.NoError(t, err)
		require.Len(t, combined, len(f.combined))
		iv, ct, mac := combined[:16], combined[16:len(combined)-32], combined[len(combined)-32:]
		expected, _, err := f.engine.EncryptBySm4CbcBasicV1(ctx, f.key, f.msg, iv)
		require.NoError(t, err)
		require.Equal(t, expected, ct)
		h := hmac.New(sha256.New, f.key)
		_, err = h.Write(ct)
		require.NoError(t, err)
		require.Equal(t, h.Sum(nil), mac)
		return
	case "legacy basic no tag":
		plain, err = f.engine.DecryptBySm4CbcBaisc(ctx, f.key, f.ciphertext, f.iv, nil)
	case "legacy basic empty tag":
		plain, err = f.engine.DecryptBySm4CbcBaisc(ctx, f.key, f.ciphertext, f.iv, []byte{})
	case "legacy basic with tag":
		plain, err = f.engine.DecryptBySm4CbcBaisc(ctx, f.key, f.ciphertext, f.iv, f.tag)
	case "explicit legacy basic reader":
		plain, err = f.engine.DecryptBySm4CbcBaiscLegacy(ctx, f.key, f.ciphertext, f.iv, f.tag)
	case "legacy combined reader":
		plain, err = f.engine.DecryptBySm4Cbc(ctx, f.key, f.combined)
	case "explicit legacy combined reader":
		plain, err = f.engine.DecryptBySm4CbcLegacy(ctx, f.key, f.combined)
	case "basic v1 without tag":
		plain, err = f.engine.DecryptBySm4CbcBasicV1(ctx, f.key, f.ciphertext, f.iv, nil)
	case "shared legacy readers":
		for _, name := range []string{"legacy basic with tag", "explicit legacy basic reader", "legacy combined reader", "explicit legacy combined reader"} {
			f.assertSuccessfulAPI(t, name)
		}
		return
	case "shared no tag readers":
		for _, name := range []string{"legacy basic no tag", "legacy basic empty tag", "basic v1 without tag"} {
			f.assertSuccessfulAPI(t, name)
		}
		return
	case "concurrent aliases":
		var wg sync.WaitGroup
		results := make(chan error, 20)
		for i := range cap(results) {
			wg.Go(func() {
				var err error
				if i%2 == 0 {
					_, _, err = f.engine.EncryptBySm4CbcBaisc(ctx, f.key, f.msg, f.iv)
				} else {
					_, err = f.engine.EncryptBySm4Cbc(ctx, f.key, f.msg)
				}
				results <- err
			})
		}
		wg.Wait()
		close(results)
		for err := range results {
			require.NoError(t, err)
		}
		return
	default:
		t.Fatalf("unknown case %q", operation)
	}
	require.NoError(t, err)
	require.Equal(t, f.msg, plain)
}
