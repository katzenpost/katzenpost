// SPDX-License-Identifier: AGPL-3.0-only

package outgoing

import (
	"errors"
	"syscall"
)

func isConnReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET)
}
