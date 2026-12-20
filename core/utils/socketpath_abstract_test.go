// SPDX-License-Identifier: AGPL-3.0-only

package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAbstractUnixSocketError(t *testing.T) {
	require.NoError(t, AbstractUnixSocketError("linux", "Listen.Unix.Address", "@katzenpost"))
	require.NoError(t, AbstractUnixSocketError("android", "Listen.Unix.Address", "@katzenpost"))
	require.NoError(t, AbstractUnixSocketError("freebsd", "Listen.Unix.Address", "/run/kp.sock"))
	for _, goos := range []string{"freebsd", "openbsd", "netbsd", "darwin", "windows"} {
		err := AbstractUnixSocketError(goos, "Listen.Unix.Address", "@katzenpost")
		require.ErrorContains(t, err, "@katzenpost")
		require.ErrorContains(t, err, "Linux-only")
		require.ErrorContains(t, err, "Listen.Unix.Address")
	}
}
