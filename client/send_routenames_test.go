// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package client

import (
	"testing"
	"time"

	"github.com/katzenpost/hpqc/hash"
	"github.com/katzenpost/hpqc/rand"
	"github.com/stretchr/testify/require"

	"github.com/katzenpost/katzenpost/client/thin"
	sphinxConstants "github.com/katzenpost/katzenpost/core/sphinx/constants"
)

func TestComposeSkipsRouteNamesWhenUnused(t *testing.T) {
	_, client, _, _, _ := setupFullClient(t)

	_, doc := client.CurrentDocument()
	require.NotNil(t, doc)
	require.NotEmpty(t, doc.ServiceNodes)
	serviceIDHash := hash.Sum256(doc.ServiceNodes[0].IdentityKey)

	surbID := &[sphinxConstants.SURBIDLength]byte{}
	_, err := rand.Reader.Read(surbID[:])
	require.NoError(t, err)

	req := &Request{
		SendMessage: &thin.SendMessage{
			DestinationIdHash: &serviceIDHash,
			RecipientQueueID:  []byte("courier"),
			Payload:           []byte("hello"),
			WithSURB:          true,
			SURBID:            surbID,
		},
	}

	pkt, k, rtt, route, err := client.composeSphinxPacket(req, false)
	require.NoError(t, err)
	require.NotEmpty(t, pkt)
	require.NotEmpty(t, k)
	require.Greater(t, rtt, time.Duration(0))
	require.Nil(t, route, "wantRoute=false must skip routeNames")

	pkt2, k2, rtt2, route2, err := client.ComposeSphinxPacketWithRoute(req)
	require.NoError(t, err)
	require.NotEmpty(t, pkt2)
	require.NotEmpty(t, k2)
	require.Greater(t, rtt2, time.Duration(0))
	require.NotNil(t, route2)
	require.NotEmpty(t, route2.Forward)
	require.NotEmpty(t, route2.Return)

	q := &thin.SendChannelQuery{
		DestinationIdHash: &serviceIDHash,
		RecipientQueueID:  []byte("courier"),
		Payload:           []byte("query"),
	}
	qpkt, qk, qrtt, qroute, err := client.composeSphinxPacketForQuery(q, surbID, false)
	require.NoError(t, err)
	require.NotEmpty(t, qpkt)
	require.NotEmpty(t, qk)
	require.Greater(t, qrtt, time.Duration(0))
	require.Nil(t, qroute, "wantRoute=false must skip routeNames for query")

	qpkt2, qk2, qrtt2, qroute2, err := client.ComposeSphinxPacketForQueryWithRoute(q, surbID)
	require.NoError(t, err)
	require.NotEmpty(t, qpkt2)
	require.NotEmpty(t, qk2)
	require.Greater(t, qrtt2, time.Duration(0))
	require.NotNil(t, qroute2)
	require.NotEmpty(t, qroute2.Forward)
	require.NotEmpty(t, qroute2.Return)
}
