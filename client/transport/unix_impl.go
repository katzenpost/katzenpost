// SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !wasm

package transport

import (
	"errors"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/katzenpost/katzenpost/core/utils"
)

func (c *UnixListenConfig) listen(inherited []Listener) (Listener, error) {
	addresses, err := c.addresses()
	if err != nil {
		return nil, err
	}
	for _, address := range addresses {
		utils.MustNotUseAbstractUnixSocket("Listen.Unix.Address", address)
	}
	byAddress := make(map[string]Listener, len(inherited))
	for _, l := range inherited {
		if l.Addr().Network() != "unix" || !slices.Contains(addresses, l.Addr().String()) {
			return nil, refuseInherited(inherited, l.Addr())
		}
		byAddress[l.Addr().String()] = l
	}
	listeners := make([]Listener, 0, len(addresses))
	for _, address := range addresses {
		if l, ok := byAddress[address]; ok {
			delete(byAddress, address)
			listeners = append(listeners, l)
			continue
		}
		listener, err := listenUnix(address)
		if err != nil {
			closeListeners(inherited)
			closeListeners(listeners)
			return nil, err
		}
		listeners = append(listeners, listener)
	}
	if len(listeners) == 1 {
		return listeners[0], nil
	}
	return newMultiListener(listeners, c.log), nil
}

// listenUnix binds a single unix socket, clearing a stale socket file
// left by a crashed daemon before giving up. Filesystem sockets are
// restricted to the owning user so other local users cannot connect.
func listenUnix(address string) (Listener, error) {
	addr, err := net.ResolveUnixAddr("unix", address)
	if err != nil {
		return nil, err
	}
	l, err := bindUnix(addr, address)
	if err == nil {
		return l, nil
	}
	if !errors.Is(err, syscall.EADDRINUSE) || !staleUnixSocket(address) {
		return nil, err
	}
	if rmErr := os.Remove(address); rmErr != nil {
		return nil, err
	}
	return bindUnix(addr, address)
}

func bindUnix(addr *net.UnixAddr, address string) (Listener, error) {
	l, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, err
	}
	// Windows does not apply POSIX permission bits to filesystem sockets;
	// there the existing platform ACLs govern access.
	if !strings.HasPrefix(address, "@") && runtime.GOOS != "windows" {
		if chmodErr := os.Chmod(address, 0o600); chmodErr != nil {
			l.Close()
			os.Remove(address)
			return nil, chmodErr
		}
	}
	return l, nil
}

// staleUnixSocket reports whether address is a filesystem socket that no
// live daemon still answers on. An abstract socket (@ prefix) never
// outlives its owner, so EADDRINUSE there always means a live owner.
func staleUnixSocket(address string) bool {
	if strings.HasPrefix(address, "@") {
		return false
	}
	fi, err := os.Stat(address)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	conn, err := net.DialTimeout("unix", address, 100*time.Millisecond)
	if err == nil {
		conn.Close()
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

type multiListener struct {
	listeners []Listener
	log       Logger
	accepted  chan net.Conn
	done      chan struct{}
	drained   chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newMultiListener(listeners []Listener, log Logger) *multiListener {
	m := &multiListener{
		listeners: listeners,
		log:       log,
		accepted:  make(chan net.Conn),
		done:      make(chan struct{}),
		drained:   make(chan struct{}),
	}
	m.wg.Add(len(listeners))
	for _, listener := range listeners {
		go m.accept(listener)
	}
	go func() {
		m.wg.Wait()
		close(m.drained)
	}()
	return m
}

const acceptRetryDelay = 5 * time.Millisecond

func (m *multiListener) accept(listener Listener) {
	defer m.wg.Done()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				select {
				case <-time.After(acceptRetryDelay):
					continue
				case <-m.done:
					return
				}
			}
			if m.log != nil && !isClosing(m.done) {
				m.log.Errorf("unix listener %s retired: %v", listener.Addr(), err)
			}
			listener.Close()
			return
		}
		select {
		case m.accepted <- conn:
		case <-m.done:
			conn.Close()
			return
		}
	}
}

func (m *multiListener) Accept() (net.Conn, error) {
	select {
	case conn := <-m.accepted:
		return conn, nil
	case <-m.done:
		return nil, net.ErrClosed
	case <-m.drained:
		return nil, net.ErrClosed
	}
}

func (m *multiListener) Close() error {
	err := net.ErrClosed
	m.closeOnce.Do(func() {
		close(m.done)
		err = closeListeners(m.listeners)
	})
	m.wg.Wait()
	return err
}

func (m *multiListener) Addr() net.Addr {
	addrs := make(multiAddr, len(m.listeners))
	for i, l := range m.listeners {
		addrs[i] = l.Addr()
	}
	return addrs
}

type multiAddr []net.Addr

func (m multiAddr) Network() string { return m[0].Network() }

func (m multiAddr) String() string {
	s := make([]string, len(m))
	for i, a := range m {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

func isClosing(done chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}
