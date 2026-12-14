// SPDX-FileCopyrightText: Copyright (C) 2018-2023  Yawning Angel, David Stainton.
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !thinclient

// Package config implements the configuration for the Katzenpost client.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"

	"github.com/BurntSushi/toml"

	"github.com/katzenpost/hpqc/kem/schemes"

	kempem "github.com/katzenpost/hpqc/kem/pem"
	signpem "github.com/katzenpost/hpqc/sign/pem"
	signSchemes "github.com/katzenpost/hpqc/sign/schemes"
	vServerConfig "github.com/katzenpost/katzenpost/authority/voting/server/config"
	"github.com/katzenpost/katzenpost/client/transport"
	"github.com/katzenpost/katzenpost/core/epochtime"
	cpki "github.com/katzenpost/katzenpost/core/pki"
	"github.com/katzenpost/katzenpost/core/utils"
	pigeonholeGeo "github.com/katzenpost/katzenpost/pigeonhole/geo"
	quicCommon "github.com/katzenpost/katzenpost/quic/common"
	replicaCommon "github.com/katzenpost/katzenpost/replica/common"
)

// PigeonholeGeometry derives the Pigeonhole geometry from the Sphinx geometry,
// the same derivation the courier and the storage replicas perform, so the
// client can never carry a geometry at odds with theirs. It is not stored on
// the config and is never read from the config file; a [PigeonholeGeometry]
// table in the file is rejected at load time. FixupAndValidate proves the
// derivation succeeds, so the panic here is unreachable for a loaded config.
func (c *Config) PigeonholeGeometry() *pigeonholeGeo.Geometry {
	derived, err := pigeonholeGeo.NewGeometryFromSphinx(c.SphinxGeometry, replicaCommon.NikeScheme)
	if err != nil {
		panic(fmt.Sprintf("config: cannot derive a Pigeonhole geometry from the SphinxGeometry: %v", err))
	}
	return derived
}

// ListenConfig is the daemon's listen transport; it makes *Config a
// thin.DaemonConfig, so thin.FromConfig accepts it.
func (c *Config) ListenConfig() *transport.ListenConfig {
	return c.Listen
}

// FixupAndValidate applies defaults to config entries and validates the
// configuration sections.
func (c *Config) FixupAndValidate() error {
	if err := c.QUIC.Validate(); err != nil {
		return fmt.Errorf("config: QUIC: %w", err)
	}
	if err := epochtime.ValidateConfigured(c.EpochDuration); err != nil {
		return fmt.Errorf("config: EpochDuration: %v", err)
	}
	if c.WireKEMScheme == "" {
		return errors.New("WireKEMScheme is empty string")
	}
	kemscheme := schemes.ByName(c.WireKEMScheme)
	if kemscheme == nil {
		return errors.New("WireKEMScheme is nil")
	}
	if err := c.Listen.Validate(); err != nil {
		return err
	}
	if c.PinnedGateways == nil {
		return errors.New("config: No PinnedGateways block was present")
	}
	if c.SphinxGeometry == nil {
		return errors.New("config: No SphinxGeometry block was present")
	}
	err := c.SphinxGeometry.Validate()
	if err != nil {
		return err
	}
	// Fail fast if the Sphinx geometry cannot yield a Pigeonhole geometry;
	// the daemon derives the Pigeonhole geometry from it at runtime via the
	// PigeonholeGeometry accessor.
	if _, err = pigeonholeGeo.NewGeometryFromSphinx(c.SphinxGeometry, replicaCommon.NikeScheme); err != nil {
		return fmt.Errorf("config: cannot derive a Pigeonhole geometry from the SphinxGeometry: %w", err)
	}
	// Handle missing sections if possible.
	if c.Logging == nil {
		c.Logging = &defaultLogging
	}
	if c.Debug == nil {
		c.Debug = &Debug{
			PollingInterval:             defaultPollingInterval,
			InitialMaxPKIRetrievalDelay: defaultInitialMaxPKIRetrievalDelay,
		}
	} else {
		c.Debug.fixup()
	}

	// Validate/fixup the various sections.
	if err := validateLogging(c.Logging); err != nil {
		return err
	}
	if uCfg, err := c.UpstreamProxy.toProxyConfig(); err == nil {
		c.upstreamProxy = uCfg
	} else {
		return err
	}

	// Refuse DNS hostnames in client-side addresses unless the
	// operator explicitly opted in (docker-mixnet only). Covers
	// the Tcp listen subtable (Unix is exempt), the kpclientd
	// metrics listener, and every gateway / authority address the
	// client might dial. Onion addresses are always permitted.
	if c.Listen != nil && c.Listen.Tcp != nil {
		if err := utils.RejectDNSMetricsAddr(c.Listen.Tcp.Address, c.AllowHostnameAddresses); err != nil {
			return fmt.Errorf("config: Listen.Tcp.Address: %w", err)
		}
	}
	if err := utils.RejectDNSMetricsAddr(c.MetricsAddress, c.AllowHostnameAddresses); err != nil {
		return fmt.Errorf("config: MetricsAddress: %w", err)
	}
	if c.PinnedGateways != nil {
		for _, gw := range c.PinnedGateways.Gateways {
			if err := utils.RejectDNSAddrs(gw.Addresses, c.AllowHostnameAddresses); err != nil {
				return fmt.Errorf("config: PinnedGateway %q: %w", gw.Name, err)
			}
			if len(gw.QUICKeyHash) == 0 && slices.Contains(c.PreferedTransports, cpki.TransportQUIC) && slices.ContainsFunc(gw.Addresses, quicCommon.IsQUICAddress) {
				return fmt.Errorf("config: PinnedGateway %q has a quic:// address but no QUICKeyHash; add the QUIC key hash its gateway logs at start, or remove the quic:// address", gw.Name)
			}
		}
	}
	if c.VotingAuthority != nil {
		if c.VotingAuthority.MaxConsensusSize < 0 {
			return errors.New("config: VotingAuthority.MaxConsensusSize must not be negative")
		}
		if c.VotingAuthority.MaxConsensusSize > cpki.MaxConsensusCeiling {
			return fmt.Errorf("config: VotingAuthority.MaxConsensusSize must not exceed %d", cpki.MaxConsensusCeiling)
		}
		for _, peer := range c.VotingAuthority.Peers {
			if err := utils.RejectDNSAddrs(peer.Addresses, c.AllowHostnameAddresses); err != nil {
				return fmt.Errorf("config: VotingAuthority peer %q: %w", peer.Identifier, err)
			}
		}
	}

	return nil
}

// Load parses and validates the provided buffer b as a config file body and
// returns the Config.
func Load(b []byte) (*Config, error) {
	cfg := new(Config)

	md, err := toml.Decode(string(b), cfg)
	if err != nil {
		return nil, err
	}
	if err := rejectPigeonholeGeometry(md); err != nil {
		return nil, err
	}
	if err := cfg.FixupAndValidate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// rejectPigeonholeGeometry refuses a config that carries a
// [PigeonholeGeometry] table. The geometry is not a configuration field; it
// is derived from the Sphinx geometry. A table in the file is the stale-config
// failure mode that overflowed at send time, so it is refused outright rather
// than quietly ignored.
func rejectPigeonholeGeometry(md toml.MetaData) error {
	for _, key := range md.Undecoded() {
		if len(key) > 0 && key[0] == "PigeonholeGeometry" {
			return errors.New("config: [PigeonholeGeometry] must not be set; " +
				"it is derived from [SphinxGeometry]. Remove the [PigeonholeGeometry] table.")
		}
	}
	return nil
}

func gatewayString(data map[string]interface{}, key string) (string, error) {
	v, ok := data[key].(string)
	if !ok || v == "" {
		return "", fmt.Errorf("config: Gateway %s must be a non-empty string", key)
	}
	return v, nil
}

func (p *Gateway) UnmarshalTOML(v interface{}) error {
	data, _ := v.(map[string]interface{})
	var err error
	if p.Name, err = gatewayString(data, "Name"); err != nil {
		return err
	}

	name, err := gatewayString(data, "PKISignatureScheme")
	if err != nil {
		return err
	}
	sigScheme := signSchemes.ByName(name)
	if sigScheme == nil {
		return fmt.Errorf("config: Gateway PKISignatureScheme %q is unknown", name)
	}

	idKey, err := gatewayString(data, "IdentityKey")
	if err != nil {
		return err
	}
	p.IdentityKey, err = signpem.FromPublicPEMString(idKey, sigScheme)
	if err != nil {
		return err
	}

	name, err = gatewayString(data, "WireKEMScheme")
	if err != nil {
		return err
	}
	kemscheme := schemes.ByName(name)
	if kemscheme == nil {
		return errors.New("WireKEMScheme is nil")
	}
	link, err := gatewayString(data, "LinkKey")
	if err != nil {
		return err
	}
	linkKey, err := kempem.FromPublicPEMString(link, kemscheme)
	if err != nil {
		return err
	}
	p.LinkKey = LinkPublicKey{PublicKey: linkKey}

	// XXX toml.Decode does not return []string for this field :-(
	addrs, ok := data["Addresses"].([]interface{})
	if !ok {
		return fmt.Errorf("%v", data)
	}
	addresses, err := getAddresses(addrs)
	if err != nil {
		return err
	}
	p.Addresses = addresses
	if raw, present := data["QUICKeyHash"]; present {
		if p.QUICKeyHash, err = vServerConfig.DecodeQUICKeyHash(raw); err != nil {
			return fmt.Errorf("config: Gateway %w", err)
		}
	}
	return nil
}

// getAddresses extacts valid Address lines from toml interface soup
func getAddresses(addrs []interface{}) ([]string, error) {
	addresses := make([]string, 0)
	for _, addr := range addrs {
		addr, ok := addr.(string)
		if !ok {
			return addresses, fmt.Errorf("Address decode failure, not a string: %v", addr)
		}
		u, err := url.Parse(addr)
		if err != nil {
			return addresses, fmt.Errorf("Address URL decode failure: %v", err)
		}
		switch u.Scheme {
		case cpki.TransportTCP, cpki.TransportTCPv4, cpki.TransportTCPv6, cpki.TransportQUIC, cpki.TransportOnion:
			addresses = append(addresses, u.String())
		default:
			return addresses, fmt.Errorf("Address Invalid Scheme: %v", u.String())
		}
	}
	if len(addresses) == 0 {
		return addresses, fmt.Errorf("No valid Addresses in %v", addrs)
	}
	return addresses, nil
}

// LoadFile loads, parses, and validates the provided file and returns the
// Config.
func LoadFile(f string) (*Config, error) {
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	return Load(b)
}
