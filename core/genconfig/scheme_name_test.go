// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package genconfig

const testSchemeName = "Ed25519 Sphincs+"

// sphincsSigns reports whether SPHINCS+ can generate keys and sign here.
const sphincsSigns = true
