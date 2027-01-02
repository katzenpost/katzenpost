// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/sign"
	"github.com/katzenpost/katzenpost/core/epochtime"
)

func TestDeserializeValidatesDocumentStructure(t *testing.T) {
	const numAuthorities = 5
	signingKeys := make([]sign.PrivateKey, numAuthorities)
	signingPubKeys := make([]sign.PublicKey, numAuthorities)
	for i := range signingKeys {
		pub, priv, err := testSignatureScheme.GenerateKey()
		require.NoError(t, err)
		signingKeys[i] = priv
		signingPubKeys[i] = pub
	}
	c := &Client{verifiers: signingPubKeys, threshold: numAuthorities/2 + 1}

	epoch, _, _ := epochtime.Now()
	valid, err := generateDoc(epoch, signingKeys, signingPubKeys)
	require.NoError(t, err)
	doc, err := c.Deserialize(valid)
	require.NoError(t, err)
	require.Equal(t, epoch, doc.Epoch)

	malformedDoc, err := generateMixnet(len(signingKeys)-2, 2, epoch)
	require.NoError(t, err)
	malformedDoc.GenesisEpoch = 0
	malformed, err := multiSignTestDocument(signingKeys, signingPubKeys, malformedDoc)
	require.NoError(t, err)

	_, err = c.Deserialize(malformed)
	require.ErrorContains(t, err, "invalid GenesisEpoch", "a signed but structurally invalid document must be rejected")
}
