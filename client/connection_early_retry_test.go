// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/katzenpost/client/config"
	"github.com/katzenpost/katzenpost/core/epochtime"
	"github.com/katzenpost/katzenpost/core/log"
	cpki "github.com/katzenpost/katzenpost/core/pki"
)

func TestConnectWorkerThrottlesEarlyReturn(t *testing.T) {
	savedDelay := earlyRetryDelay
	earlyRetryDelay = 40 * time.Millisecond
	t.Cleanup(func() { earlyRetryDelay = savedDelay })

	now, _, _ := epochtime.Now()
	cases := []struct {
		name string
		doc  *cpki.Document
	}{
		{
			name: "NoGateways",
			doc:  &cpki.Document{Epoch: now},
		},
		{
			name: "NoDialableAddresses",
			doc: &cpki.Document{
				Epoch: now,
				GatewayNodes: []*cpki.MixDescriptor{
					{
						Name:          "gw0",
						IdentityKey:   make([]byte, 32),
						IsGatewayNode: true,
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lb, err := log.New("", "ERROR", false)
			require.NoError(t, err)

			var events atomic.Int64
			cfg := &config.Config{
				Debug: &config.Debug{},
				Callbacks: &config.Callbacks{
					OnConnFn: func(err error) {
						events.Add(1)
					},
				},
			}
			c := &Client{
				cfg:        cfg,
				logbackend: lb,
				log:        lb.GetLogger("client-test"),
			}
			conn := newConnection(c)
			c.conn = conn
			c.pki = newPKI(c)
			c.pki.docs.Store(now, &CachedDoc{Doc: tc.doc})

			conn.Go(conn.connectWorker)

			// Without throttling, connectWorker spins thousands of times in 150ms.
			// With earlyRetryDelay=40ms, ~4 attempts should run.
			time.Sleep(150 * time.Millisecond)
			conn.Halt()
			conn.Wait()

			got := events.Load()
			require.GreaterOrEqual(t, got, int64(2), "connectWorker should retry after earlyRetryDelay")
			require.LessOrEqual(t, got, int64(8), "connectWorker spun without backoff on early return (got %d events)", got)
		})
	}
}
