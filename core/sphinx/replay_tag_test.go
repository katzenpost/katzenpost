// SPDX-License-Identifier: AGPL-3.0-only

package sphinx

import (
	"crypto/rand"
	"testing"

	kemSchemes "github.com/katzenpost/hpqc/kem/schemes"
	nikeSchemes "github.com/katzenpost/hpqc/nike/schemes"
	"github.com/katzenpost/katzenpost/core/sphinx/geo"
	"github.com/katzenpost/katzenpost/core/sphinx/internal/crypto"
	"github.com/stretchr/testify/require"
)

func TestReplayTagHashesSharedSecretNike(t *testing.T) {
	require := require.New(t)
	scheme := nikeSchemes.ByName("x25519")
	g := geo.GeometryFromUserForwardPayloadLength(scheme, 200, false, 2)
	s := NewSphinx(g)
	nodes, path := newNikePathVector(require, scheme, 2, false)
	pkt, err := s.NewPacket(rand.Reader, path, make([]byte, 200))
	require.NoError(err)

	// Derive the expected hop-0 shared secret before Unwrap mutates pkt in-place.
	geBytes := append([]byte(nil), pkt[2:2+scheme.PublicKeySize()]...)
	ge, err := scheme.UnmarshalBinaryPublicKey(geBytes)
	require.NoError(err)
	expectedSecret := scheme.DeriveSecret(nodes[0].privateKey, ge)
	expectedTag := crypto.Hash(expectedSecret)
	oldGroupTag := crypto.Hash(geBytes)

	pktCopy := append([]byte(nil), pkt...)
	_, tag1, _, err := s.Unwrap(nodes[0].privateKey, pkt)
	require.NoError(err)
	require.Equal(expectedTag[:], tag1)
	require.NotEqual(oldGroupTag[:], tag1)

	// Unwrapping the same packet again yields the exact same replay tag.
	_, tag2, _, err := s.Unwrap(nodes[0].privateKey, pktCopy)
	require.NoError(err)
	require.Equal(tag1, tag2)
}

func TestReplayTagNilOnMACFailureNike(t *testing.T) {
	require := require.New(t)
	scheme := nikeSchemes.ByName("x25519")
	g := geo.GeometryFromUserForwardPayloadLength(scheme, 200, false, 2)
	s := NewSphinx(g)
	nodes, path := newNikePathVector(require, scheme, 2, false)
	pkt, err := s.NewPacket(rand.Reader, path, make([]byte, 200))
	require.NoError(err)

	macOff := 2 + scheme.PublicKeySize() + g.RoutingInfoLength
	pkt[macOff] ^= 0xff

	_, tag, _, err := s.Unwrap(nodes[0].privateKey, pkt)
	require.Error(err)
	require.Nil(tag)
}

func TestReplayTagHashesSharedSecretKem(t *testing.T) {
	require := require.New(t)
	scheme := kemSchemes.ByName("Xwing")
	g := geo.KEMGeometryFromUserForwardPayloadLength(scheme, 200, false, 2)
	s := NewSphinx(g)
	nodes, path := newKEMPathVector(require, scheme, 2, false)
	pkt, err := s.NewPacket(rand.Reader, path, make([]byte, 200))
	require.NoError(err)

	ctBytes := append([]byte(nil), pkt[2:2+scheme.CiphertextSize()]...)
	expectedSecret, err := scheme.Decapsulate(nodes[0].privateKey, ctBytes)
	require.NoError(err)
	expectedTag := crypto.Hash(expectedSecret)
	oldCtTag := crypto.Hash(ctBytes)

	pktCopy := append([]byte(nil), pkt...)
	_, tag1, _, err := s.Unwrap(nodes[0].privateKey, pkt)
	require.NoError(err)
	require.Equal(expectedTag[:], tag1)
	require.NotEqual(oldCtTag[:], tag1)

	// Unwrapping the same packet again yields the exact same replay tag.
	_, tag2, _, err := s.Unwrap(nodes[0].privateKey, pktCopy)
	require.NoError(err)
	require.Equal(tag1, tag2)
}

func TestReplayTagNilOnMACFailureKem(t *testing.T) {
	require := require.New(t)
	scheme := kemSchemes.ByName("Xwing")
	g := geo.KEMGeometryFromUserForwardPayloadLength(scheme, 200, false, 2)
	s := NewSphinx(g)
	nodes, path := newKEMPathVector(require, scheme, 2, false)
	pkt, err := s.NewPacket(rand.Reader, path, make([]byte, 200))
	require.NoError(err)

	macOff := 2 + scheme.CiphertextSize() + g.RoutingInfoLength
	pkt[macOff] ^= 0xff

	_, tag, _, err := s.Unwrap(nodes[0].privateKey, pkt)
	require.Error(err)
	require.Nil(tag)
}
