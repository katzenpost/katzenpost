// SPDX-License-Identifier: AGPL-3.0-only

package utils

import (
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
)

var envReference = regexp.MustCompile(`\$(\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)?`)

func ExpandUnixSocketPath(path string) (string, error) {
	var err error
	expanded := path
	if !strings.HasPrefix(path, "@") {
		expanded = envReference.ReplaceAllStringFunc(path, func(ref string) string {
			name := strings.Trim(ref[1:], "{}")
			value := os.Getenv(name)
			switch {
			case err != nil:
			case name == "":
				err = fmt.Errorf("unix socket path %q: invalid environment variable reference", path)
			case value == "":
				err = fmt.Errorf("unix socket path %q: environment variable %s is unset or empty", path, name)
			}
			return value
		})
	}
	if err != nil {
		return "", err
	}
	if expanded == "" || expanded == "@" {
		return "", fmt.Errorf("unix socket path %q: empty unix socket address", path)
	}
	return expanded, nil
}

// AbstractUnixSocketError returns an error when address names an
// abstract unix socket ("@" prefix) on an OS that lacks them. Only
// Linux and Android have abstract sockets; elsewhere an "@" address
// silently becomes a filesystem path. field names the config key.
func AbstractUnixSocketError(goos, field, address string) error {
	if !strings.HasPrefix(address, "@") || goos == "linux" || goos == "android" {
		return nil
	}
	return fmt.Errorf("unix socket address %q is abstract, but abstract unix sockets are Linux-only (%s); set %s to a filesystem socket path or use TCP", address, goos, field)
}

// MustNotUseAbstractUnixSocket panics if address is an abstract unix
// socket and the running OS does not support them.
func MustNotUseAbstractUnixSocket(field, address string) {
	if err := AbstractUnixSocketError(runtime.GOOS, field, address); err != nil {
		panic(err)
	}
}
