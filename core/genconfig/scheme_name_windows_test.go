// SPDX-License-Identifier: AGPL-3.0-only

//go:build windows

package genconfig

const testSchemeName = "Ed25519"

// sphincsSigns reports whether SPHINCS+ can generate keys and sign here. hpqc
// registers SPHINCS+ on Windows, but the reference C code behind its key
// generation and signing waits forever for /dev/urandom, which Windows lacks.
const sphincsSigns = false
