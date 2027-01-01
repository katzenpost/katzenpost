// SPDX-License-Identifier: AGPL-3.0-only

package common

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"
)

func tlsConfigPin(t testing.TB, cfg *tls.Config) []byte {
	t.Helper()
	require.Len(t, cfg.Certificates, 1)
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	require.NoError(t, err)
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return sum[:]
}
