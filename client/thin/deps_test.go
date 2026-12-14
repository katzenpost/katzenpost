// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package thin

import (
	"os/exec"
	"strings"
	"testing"
)

// heavyDeps are packages client/thin must not reach: the client daemon's
// configuration and what it brings (QUIC, metrics, the CLI helpers).
// Applications import the thin client so that they need none of these.
var heavyDeps = []string{
	"github.com/katzenpost/katzenpost/client/config",
	"github.com/katzenpost/katzenpost/common",
	"github.com/prometheus/",
	"github.com/quic-go/",
	"github.com/charmbracelet/",
	"github.com/spf13/cobra",
	"google.golang.org/protobuf/",
}

func TestThinClientStaysLight(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not in PATH")
	}
	out, err := exec.Command(gobin, "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		for _, heavy := range heavyDeps {
			if dep == heavy || (strings.HasSuffix(heavy, "/") && strings.HasPrefix(dep, heavy)) {
				t.Errorf("client/thin imports %s", dep)
			}
		}
	}
}
