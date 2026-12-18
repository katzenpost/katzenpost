// SPDX-FileCopyrightText: © 2023 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"gopkg.in/op/go-logging.v1"

	"github.com/katzenpost/hpqc/hash"
	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/protocols/mkem"
	hpqcRand "github.com/katzenpost/hpqc/rand"

	"github.com/katzenpost/katzenpost/client/common"
	"github.com/katzenpost/katzenpost/client/config"
	"github.com/katzenpost/katzenpost/client/instrument"
	"github.com/katzenpost/katzenpost/client/profiling"
	"github.com/katzenpost/katzenpost/client/thin"
	kpcommon "github.com/katzenpost/katzenpost/common"
	"github.com/katzenpost/katzenpost/core/log"
	cpki "github.com/katzenpost/katzenpost/core/pki"
	"github.com/katzenpost/katzenpost/core/queue"
	sphinxConstants "github.com/katzenpost/katzenpost/core/sphinx/constants"
	"github.com/katzenpost/katzenpost/core/utils"
	"github.com/katzenpost/katzenpost/core/worker"
	"github.com/katzenpost/katzenpost/pigeonhole"
	replicaCommon "github.com/katzenpost/katzenpost/replica/common"
)

const (
	// AppIDLength is the length of the application ID in bytes.
	AppIDLength = 16
)

var (
	// errMKEMDecryptionFailed is returned when MKEM decryption fails with all replica keys
	errMKEMDecryptionFailed = errors.New("MKEM decryption failed")

	// errBACAPDecryptionFailed is returned when BACAP decryption or signature verification fails
	errBACAPDecryptionFailed = errors.New("BACAP decryption failed")
)

// replicaError wraps a replica error code from the pigeonhole protocol.
// This allows us to preserve the exact error code while using Go's error handling patterns.
type replicaError struct {
	code uint8
}

func (e *replicaError) Error() string {
	return fmt.Sprintf("%s (replica error code %d)", pigeonhole.ReplicaErrorToString(e.code), e.code)
}

type gcReply struct {
	id    *[MessageIDLength]byte
	appID *[AppIDLength]byte
}

type sphinxReply struct {
	surbID     *[sphinxConstants.SURBIDLength]byte
	ciphertext []byte
}

type replyDescriptor struct {
	ID      *[MessageIDLength]byte
	appID   *[AppIDLength]byte
	surbKey []byte
}

type Daemon struct {
	worker.Worker

	logbackend *log.Backend
	log        *logging.Logger

	cfg      *config.Config
	client   *Client
	listener *listener
	egressCh chan *Request

	replies   map[[sphinxConstants.SURBIDLength]byte]replyDescriptor
	decoys    map[[sphinxConstants.SURBIDLength]byte]replyDescriptor
	replyLock *sync.Mutex

	timerQueue *queue.TimerQueue
	ingressCh  chan *sphinxReply
	gcSurbIDCh chan *[sphinxConstants.SURBIDLength]byte

	gcTimerQueue *queue.TimerQueue
	gcReplyCh    chan *gcReply

	arqTimerQueue      *queue.TimerQueue
	arqSurbIDMap       map[[sphinxConstants.SURBIDLength]byte]*ARQMessage
	arqEnvelopeHashMap map[[32]byte]*[sphinxConstants.SURBIDLength]byte // EnvelopeHash -> SURB ID (for cancellation)

	// Cryptographically secure random number generator
	secureRand *mrand.Rand

	haltOnce sync.Once

	loggedRates    [2]float64
	loggedRatesSet bool
}

func NewDaemon(cfg *config.Config) (*Daemon, error) {
	// egressSize is the buffer between the Poisson sender and egressWorker.
	// A larger buffer smooths over short hiccups where a mixnet dispatch
	// (Sphinx compose + wire write) runs longer than one Poisson interval,
	// so the sender does not briefly stall and lose pacing under bursts
	// from many clients.
	egressSize := 64
	ingressSize := 200
	// gcBufSize is the buffer for the TimerQueue callback drops used to
	// reclaim reply descriptors and announce message-id garbage collection.
	// The callbacks push with a 15–20s timeout; an unbuffered channel
	// pressed the TimerQueue worker to block whenever the ingressWorker
	// was busy, so under parallel load gc lagged or dropped. Buffered
	// generously — these are short records and the memory cost is trivial.
	gcBufSize := 256
	d := &Daemon{
		cfg:                cfg,
		egressCh:           make(chan *Request, egressSize),
		ingressCh:          make(chan *sphinxReply, ingressSize),
		replies:            make(map[[sphinxConstants.SURBIDLength]byte]replyDescriptor),
		decoys:             make(map[[sphinxConstants.SURBIDLength]byte]replyDescriptor),
		gcSurbIDCh:         make(chan *[sphinxConstants.SURBIDLength]byte, gcBufSize),
		gcReplyCh:          make(chan *gcReply, gcBufSize),
		replyLock:          new(sync.Mutex),
		arqSurbIDMap:       make(map[[sphinxConstants.SURBIDLength]byte]*ARQMessage),
		arqEnvelopeHashMap: make(map[[32]byte]*[sphinxConstants.SURBIDLength]byte),
		// Initialize cryptographically secure random number generator
		secureRand: hpqcRand.NewMath(),
	}
	err := d.initLogging()
	if err != nil {
		return nil, err
	}
	if err := profiling.Start(d.log); err != nil {
		return nil, fmt.Errorf("failed to start profiling: %w", err)
	}
	return d, nil
}

func (d *Daemon) initLogging() error {
	f := d.cfg.Logging.File
	if !d.cfg.Logging.Disable && d.cfg.Logging.File != "" {
		if !filepath.IsAbs(f) {
			return errors.New("log file path must be absolute path")
		}
	}

	var err error
	d.logbackend, err = log.New(f, d.cfg.Logging.Level, d.cfg.Logging.Disable)
	if err == nil {
		d.log = d.logbackend.GetLogger("katzenpost/client")
		d.log.Noticef("Katzenpost client daemon version: %s", kpcommon.Version())
		d.log.Notice("Katzenpost is still pre-alpha.  DO NOT DEPEND ON IT FOR STRONG SECURITY OR ANONYMITY.")
	}
	return err
}

// Shutdown cleanly shuts down a given Server instance.
func (d *Daemon) Shutdown() {
	d.haltOnce.Do(func() { d.halt() })
}

func (d *Daemon) halt() {
	shutdownStart := time.Now()
	d.log.Info("Starting graceful daemon shutdown")

	// Step 0: Notify all connected thin clients that we're shutting down
	d.log.Debug("Broadcasting ShutdownEvent to thin clients")
	d.listener.broadcastShutdownEvent()

	// Step 1: Stop listener
	listenerStart := time.Now()
	d.log.Debug("Stopping thin client listener")
	d.listener.Shutdown()
	d.log.Infof("Listener stopped in %v", time.Since(listenerStart))

	// Step 2: Stop workers
	workersStart := time.Now()
	d.log.Debug("Stopping workers first to prevent channel deadlocks")
	d.client.haltConnection()
	d.Halt() // shutdown ingressWorker and egressWorker first
	d.log.Infof("Workers stopped in %v", time.Since(workersStart))

	// Step 3: Parallelize timer queue shutdown for faster shutdown
	timerStart := time.Now()
	d.log.Debug("Stopping timer queues in parallel")
	var timerWg sync.WaitGroup
	timerWg.Add(3)

	go func() {
		defer timerWg.Done()
		start := time.Now()
		d.log.Debug("Stopping timerQueue")
		d.timerQueue.Halt()
		d.log.Debugf("timerQueue stopped in %v", time.Since(start))
	}()

	go func() {
		defer timerWg.Done()
		start := time.Now()
		d.log.Debug("Stopping gcTimerQueue")
		d.gcTimerQueue.Halt()
		d.log.Debugf("gcTimerQueue stopped in %v", time.Since(start))
	}()

	go func() {
		defer timerWg.Done()
		start := time.Now()
		d.log.Debug("Stopping arqTimerQueue")
		d.arqTimerQueue.Halt()
		d.log.Debugf("arqTimerQueue stopped in %v", time.Since(start))
	}()

	timerWg.Wait()
	d.log.Infof("All timer queues stopped in %v", time.Since(timerStart))
	d.wipeHeldSURBKeys()

	// Step 4: Stop client
	clientStart := time.Now()
	d.log.Debug("Stopping client")
	d.client.Shutdown()
	d.log.Infof("Client stopped in %v", time.Since(clientStart))

	d.log.Infof("Daemon shutdown complete in %v", time.Since(shutdownStart))
}

func (d *Daemon) wipeHeldSURBKeys() {
	d.lockReply()
	defer d.replyLock.Unlock()
	for _, desc := range d.replies {
		utils.ExplicitBzero(desc.surbKey)
	}
	for _, desc := range d.decoys {
		utils.ExplicitBzero(desc.surbKey)
	}
	for _, message := range d.arqSurbIDMap {
		utils.ExplicitBzero(message.SURBDecryptionKeys)
		message.wipeEnvelopeDescriptor()
	}
}

func (d *Daemon) Start() error {
	var err error
	rates := &Rates{}
	if d.cfg.CachedDocument != nil {
		rates = ratesFromPKIDoc(d.cfg.CachedDocument)
	}

	d.client, err = New(d.cfg, d.logbackend)
	if err != nil {
		return err
	}

	d.listener, err = NewListener(d.client, rates, d.egressCh, d.logbackend, d.cleanupForAppID)
	if err != nil {
		return err
	}
	if d.cfg.SessionGracePeriod > 0 {
		d.listener.SetSessionGracePeriod(d.cfg.SessionGracePeriod)
	}
	d.listener.SetLocalDispatch(d.dispatchLocal)
	d.listener.SetResendOrphanHandler(d.rearmOrphanedResend)

	d.cfg.Callbacks = &config.Callbacks{}
	d.cfg.Callbacks.OnACKFn = d.proxyReplies
	d.cfg.Callbacks.OnConnFn = d.listener.updateConnectionStatus
	d.cfg.Callbacks.OnDocumentFn = d.onDocument

	d.timerQueue = queue.NewTimerQueue(func(rawSurbID interface{}) {
		surbID, ok := rawSurbID.(*[sphinxConstants.SURBIDLength]byte)
		if !ok {
			d.log.Errorf("timerQueue: unexpected %T in GC callback, dropping", rawSurbID)
			return
		}
		select {
		case d.gcSurbIDCh <- surbID:
		case <-d.HaltCh():
			return
		case <-time.After(20 * time.Second):
			d.log.Debug("Timeout sending to gcSurbIDCh")
			return
		}
	})
	d.timerQueue.Start()
	d.arqTimerQueue = queue.NewTimerQueue(func(rawSurbID interface{}) {
		surbID, ok := rawSurbID.(*[sphinxConstants.SURBIDLength]byte)
		if !ok {
			d.log.Errorf("arqTimerQueue: unexpected %T in resend callback, dropping", rawSurbID)
			return
		}
		// Route to the owning client's per-connection resend queue. The
		// scheduler drains it on a Poisson tick along with fresh sends,
		// so retransmits participate in the same round-robin fairness.
		d.enqueueResend(surbID)
	})
	d.arqTimerQueue.Start()
	d.gcTimerQueue = queue.NewTimerQueue(func(rawGCReply interface{}) {
		myGcReply, ok := rawGCReply.(*gcReply)
		if !ok {
			d.log.Errorf("gcTimerQueue: unexpected %T in GC-reply callback, dropping", rawGCReply)
			return
		}
		select {
		case d.gcReplyCh <- myGcReply:
		case <-d.HaltCh():
			return
		case <-time.After(15 * time.Second):
			d.log.Debug("Timeout sending to gcReplyCh")
			return
		}
	})
	d.gcTimerQueue.Start()

	d.Go(d.ingressWorker)
	d.Go(d.egressWorker)
	d.Go(d.metricsSampler)

	err = d.client.Start()
	if err != nil {
		d.log.Warningf("Client start failed (will keep retrying): %s", err)
	}
	return nil
}

func (d *Daemon) onDocument(doc *cpki.Document) {
	d.listener.updateFromPKIDoc(doc)
	d.logBandwidth(doc, len(d.client.RawSignedDocumentByEpoch(doc.Epoch)))
}

func (d *Daemon) proxyReplies(surbID *[sphinxConstants.SURBIDLength]byte, ciphertext []byte) error {
	select {
	case d.ingressCh <- &sphinxReply{
		surbID:     surbID,
		ciphertext: ciphertext}:
	case <-d.HaltCh():
		return nil
	}
	return nil
}

func (d *Daemon) egressWorker() {
	for {
		select {
		case <-d.HaltCh():
			return
		case request := <-d.egressCh:
			d.dispatchMixnet(request)
		}
	}
}

// isLocalRequest reports whether a Request is served entirely by local
// crypto or state mutation and issues no Sphinx send. Local requests run
// inline on the thin client's reader goroutine so they are not throttled by
// the Poisson gate, which exists only to pace mixnet egress.
func isLocalRequest(r *Request) bool {
	return r.NewKeypair != nil ||
		r.EncryptRead != nil ||
		r.EncryptWrite != nil ||
		r.CancelResendingEncryptedMessage != nil ||
		r.CancelResendingCopyCommand != nil ||
		r.NextMessageBoxIndex != nil ||
		r.GetMessageBoxIndexCounter != nil ||
		r.GetPKIDocument != nil ||
		r.GetDirectoryAuthorities != nil ||
		r.SetPreferredTransports != nil ||
		r.CreateCourierEnvelopesFromPayload != nil ||
		r.CreateCourierEnvelopesFromPayloads != nil ||
		r.CreateCourierEnvelopesFromTombstoneRange != nil ||
		r.VoucherMint != nil ||
		r.VoucherInduct != nil ||
		r.VoucherOpen != nil ||
		r.VoucherDeriveStream != nil ||
		r.BoxSeal != nil ||
		r.NIKEGenerateKeyPair != nil ||
		r.NIKEDeriveSecret != nil ||
		r.BoxOpen != nil ||
		r.CancelResendingMessage != nil
}

// recoverDispatch contains a panicking request handler. A single thin
// client must never be able to crash the daemon for every other
// connected client (security audit finding C1): a handler bug or a
// malformed request is logged and dropped here rather than unwinding
// the process.
func (d *Daemon) recoverDispatch(what string, request *Request) {
	if r := recover(); r != nil {
		d.log.Errorf("%s: recovered from panic: %v\n%s", what, r, debug.Stack())
	}
}

// dispatchLocal runs handlers that do no mixnet I/O. Invoked inline from
// the thin client's reader goroutine so key generation, envelope prep, box
// index arithmetic, and ARQ cancellation proceed without waiting on the
// Poisson gate.
func (d *Daemon) dispatchLocal(request *Request) {
	defer d.recoverDispatch("dispatchLocal", request)
	switch {
	case request.NewKeypair != nil:
		d.newKeypair(request)
	case request.EncryptRead != nil:
		d.encryptRead(request)
	case request.EncryptWrite != nil:
		d.encryptWrite(request)
	case request.CancelResendingEncryptedMessage != nil:
		d.cancelResendingEncryptedMessage(request)
	case request.CancelResendingCopyCommand != nil:
		d.cancelResendingCopyCommand(request)
	case request.NextMessageBoxIndex != nil:
		d.nextMessageBoxIndex(request)
	case request.GetMessageBoxIndexCounter != nil:
		d.getMessageBoxIndexCounter(request)
	case request.GetPKIDocument != nil:
		d.getPKIDocument(request)
	case request.GetDirectoryAuthorities != nil:
		d.getDirectoryAuthorities(request)
	case request.SetPreferredTransports != nil:
		d.setPreferredTransports(request)
	case request.CreateCourierEnvelopesFromPayload != nil:
		d.createCourierEnvelopesFromPayload(request)
	case request.CreateCourierEnvelopesFromPayloads != nil:
		d.createCourierEnvelopesFromPayloads(request)
	case request.CreateCourierEnvelopesFromTombstoneRange != nil:
		d.createCourierEnvelopesFromTombstoneRange(request)
	case request.VoucherMint != nil:
		d.voucherMint(request)
	case request.VoucherInduct != nil:
		d.voucherInduct(request)
	case request.VoucherOpen != nil:
		d.voucherOpen(request)
	case request.VoucherDeriveStream != nil:
		d.voucherDeriveStream(request)
	case request.BoxSeal != nil:
		d.boxSeal(request)
	case request.NIKEGenerateKeyPair != nil:
		d.nikeGenerateKeyPair(request)
	case request.NIKEDeriveSecret != nil:
		d.nikeDeriveSecret(request)
	case request.BoxOpen != nil:
		d.boxOpen(request)
	case request.CancelResendingMessage != nil:
		d.cancelResendingMessage(request)
	default:
		d.log.Error("dispatchLocal: dropping request with no recognised local variant")
	}
}

// dispatchMixnet runs handlers that issue a Sphinx send. Invoked by the
// egressWorker on each Poisson tick, so these remain fairly rate-limited
// across all connected clients.
func (d *Daemon) dispatchMixnet(request *Request) {
	defer d.recoverDispatch("dispatchMixnet", request)
	switch {
	case request.ResendARQ != nil:
		d.arqDoResend(request.ResendARQ)
	case request.SendLoopDecoy != nil:
		d.sendLoopDecoy(request)
	case request.SendMessage != nil:
		d.send(request)
	case request.StartResendingEncryptedMessage != nil:
		d.startResendingEncryptedMessage(request)
	case request.StartResendingCopyCommand != nil:
		d.startResendingCopyCommand(request)
	case request.StartResendingMessage != nil:
		d.startResendingMessage(request)
	default:
		d.log.Error("dispatchMixnet: dropping request with no recognised mixnet variant")
	}
}

func (d *Daemon) ingressWorker() {
	for {
		select {
		case <-d.HaltCh():
			return
		case mygcreply := <-d.gcReplyCh:
			response := &Response{
				AppID: mygcreply.appID,
				MessageIDGarbageCollected: &thin.MessageIDGarbageCollected{
					MessageID: mygcreply.id,
				},
			}
			conn := d.listener.getConnection(mygcreply.appID)
			if conn == nil {
				if d.listener.queueReplyForDisconnected(mygcreply.appID, response) {
					continue
				}
				d.log.Error("no connection associated with the reply's AppID")
				continue
			}
			err := conn.sendResponse(response)
			if err != nil {
				d.log.Errorf("failed to send Response: %s", err)
			}
		case surbID := <-d.gcSurbIDCh:
			d.lockReply()
			utils.ExplicitBzero(d.replies[*surbID].surbKey)
			utils.ExplicitBzero(d.decoys[*surbID].surbKey)
			delete(d.replies, *surbID)
			delete(d.decoys, *surbID)
			d.replyLock.Unlock()
		case reply := <-d.ingressCh:
			d.handleReply(reply)
		}
	}
}

func (d *Daemon) handleReply(reply *sphinxReply) {
	// Single lookup-and-delete under one Lock: each SURB ID is a key in
	// exactly one of the three maps, so we classify and remove the
	// entry in one critical section instead of re-acquiring.
	d.lockReply()
	var (
		desc       replyDescriptor
		arqMessage *ARQMessage
		isReply    bool
		isDecoy    bool
		isARQReply bool
	)
	if desc, isReply = d.replies[*reply.surbID]; isReply {
		delete(d.replies, *reply.surbID)
	} else if desc, isDecoy = d.decoys[*reply.surbID]; isDecoy {
		delete(d.decoys, *reply.surbID)
	} else if arqMessage, isARQReply = d.arqSurbIDMap[*reply.surbID]; isARQReply {
		// Deliberately NOT deleting arqSurbIDMap / arqEnvelopeHashMap here.
		// The downstream handler (handlePigeonholeARQReply and its callees)
		// is responsible for either rotating the entries to a fresh SURBID
		// (on ACK-before-payload and Copy InProgress) or deleting both on
		// terminal outcomes. Keeping the entries live across the reply
		// hand-off closes the cancel-during-rotation gap: a concurrent
		// CancelResendingCopyCommand / CancelResendingEncryptedMessage can
		// now always find the arqMessage by its WriteCapHash / EnvelopeHash.
	}
	d.replyLock.Unlock()

	if isARQReply {
		// The reply acks this SURB; cancel the pending retry so it
		// does not fire later, walk arqSurbIDMap to find nothing, and
		// log a warning.
		d.arqTimerQueue.Cancel(arqMessage.SURBID)
		instrument.SurbIDReplyMatched()
		instrument.ARQRoundTrip(time.Since(arqMessage.SentAt))
		d.handlePigeonholeARQReply(arqMessage, reply)
		return
	}
	if !isReply && !isDecoy {
		// A SURB reply arrived whose SURB ID does not match any
		// known entry in the legacy reply map, the decoy map, or
		// the ARQ map. This is the diagnostic for the reply-routing
		// problem investigated previously: either the originating
		// entry was garbage-collected before the reply arrived, the
		// reply was misrouted, or the SURB ID matching itself is
		// buggy.
		instrument.SurbIDReplyNoMatch()
		return
	}

	surbPayload, err := d.client.sphinx.DecryptSURBPayload(reply.ciphertext, desc.surbKey)
	if err != nil {
		d.log.Debugf("SURB reply decryption error: %s", err.Error())
		return
	}

	// XXX FIXME consume statistics on our loop decoys for n-1 detection
	if isDecoy {
		return
	}

	// Legacy API reply
	response := &Response{
		AppID: desc.appID,
		MessageReplyEvent: &thin.MessageReplyEvent{
			MessageID: desc.ID,
			SURBID:    reply.surbID,
			Payload:   surbPayload,
			ErrorCode: thin.ThinClientSuccess,
		},
	}
	conn := d.listener.getConnection(desc.appID)
	if conn == nil {
		if d.listener.queueReplyForDisconnected(desc.appID, response) {
			return
		}
		d.log.Error("no connection associated with the reply's AppID")
		return
	}
	conn.sendResponse(response)
}

// replyOrder puts the replica named by the reply's ReplyIndex first, so
// the usual reply decrypts with one DH; ReplyIndex is only a hint, and
// the other replica is still tried.
func replyOrder(nums [2]uint8, replyIndex uint8) []uint8 {
	if replyIndex == 1 {
		return []uint8{nums[1], nums[0]}
	}
	return nums[:]
}

// decryptMKEMEnvelope decrypts the MKEM envelope and returns the inner message
// tryDecryptMKEMWithReplicas attempts MKEM decryption using each replica's public key
// in order, returning the decrypted payload and the replica number that succeeded.
func tryDecryptMKEMWithReplicas(
	mkemScheme *mkem.Scheme,
	privateKey nike.PrivateKey,
	envelope []byte,
	replicaNums []uint8,
	replicaPubKeys map[uint8]nike.PublicKey,
) ([]byte, uint8, error) {
	for _, replicaNum := range replicaNums {
		pubKey, ok := replicaPubKeys[replicaNum]
		if !ok {
			continue
		}
		decrypted, err := mkemScheme.DecryptEnvelope(privateKey, pubKey, envelope)
		if err != nil {
			continue
		}
		return decrypted, replicaNum, nil
	}
	return nil, 0, errMKEMDecryptionFailed
}

func (d *Daemon) decryptMKEMEnvelope(env *pigeonhole.CourierEnvelopeReply, envelopeDesc *EnvelopeDescriptor, privateKey nike.PrivateKey) (*pigeonhole.ReplicaMessageReplyInnerMessage, error) {
	_, doc := d.client.CurrentDocument()
	if doc == nil {
		d.log.Errorf("no pki doc found")
		return nil, fmt.Errorf("no pki doc found")
	}

	// EnvelopeDescriptor.Epoch already contains the replica epoch
	replicaEpoch := envelopeDesc.Epoch

	// Resolve replica public keys from the PKI document
	replicaPubKeys := make(map[uint8]nike.PublicKey)
	for _, replicaNum := range envelopeDesc.ReplicaNums {
		desc, err := replicaCommon.ReplicaNum(replicaNum, doc)
		if err != nil {
			d.log.Errorf("MKEM DECRYPT: no replicaNum:%v in doc:%v", replicaNum, doc)
			continue
		}
		replicaPubKeyBytes, ok := desc.EnvelopeKeys[replicaEpoch]
		if !ok || len(replicaPubKeyBytes) == 0 {
			d.log.Errorf("MKEM DECRYPT: no usable replicaPubKeyBytes in replicaEpoch:%v", replicaEpoch)
			continue
		}
		replicaPubKey, err := pigeonhole.ParseReplicaEnvelopeKey(replicaPubKeyBytes)
		if err != nil {
			d.log.Errorf("MKEM DECRYPT: can't parse replicaPubKey: %v", err)
			continue
		}
		replicaPubKeys[replicaNum] = replicaPubKey
	}

	// Try decryption with each replica's key
	rawInnerMsg, replicaNum, err := tryDecryptMKEMWithReplicas(
		replicaCommon.MKEMNikeScheme, privateKey, env.Payload,
		replyOrder(envelopeDesc.ReplicaNums, env.ReplyIndex), replicaPubKeys,
	)
	if err != nil {
		d.log.Errorf("MKEM DECRYPT FAILED with all possible replicas")
		return nil, err
	}
	d.log.Debugf("MKEM DECRYPT: successfully decrypted with replicaNum:%v", replicaNum)
	innerBytes, err := pigeonhole.ExtractMessageFromPaddedPayload(rawInnerMsg)
	if err != nil {
		d.log.Errorf("failed to extract padded inner message: %s", err)
		return nil, fmt.Errorf("failed to extract padded inner message: %s", err)
	}
	innerMsg, err := pigeonhole.ParseReplicaMessageReplyInnerMessage(innerBytes)
	if err != nil {
		d.log.Errorf("failed to unmarshal inner message: %s %v", err, innerBytes)
		return nil, fmt.Errorf("failed to unmarshal inner message: %s", err)
	}

	return innerMsg, nil
}

func (d *Daemon) send(request *Request) {
	var surbKey []byte
	var rtt time.Duration
	var route *Route
	var err error
	var now time.Time

	// Check if this is a request with SURB
	var withSURB bool
	var surbID *[sphinxConstants.SURBIDLength]byte
	var messageID *[MessageIDLength]byte
	var isLoopDecoy bool

	if request.SendMessage != nil {
		withSURB = request.SendMessage.WithSURB
		surbID = request.SendMessage.SURBID
		messageID = request.SendMessage.ID
		isLoopDecoy = (request.SendLoopDecoy != nil)
	}

	if withSURB && !isLoopDecoy {
		surbKey, rtt, route, err = d.client.SendCiphertextWithRoute(request)
	} else {
		surbKey, rtt, err = d.client.SendCiphertext(request)
	}
	if err != nil {
		d.log.Debugf("SendCiphertext error: %s", err.Error())
	}

	if withSURB {
		now = time.Now()

		// SURB-ID GC timer. The map entry for this surbID is retained
		// only until this timer fires; if the SURB reply arrives any
		// later, handleReply finds no match in d.replies / d.decoys /
		// d.arqSurbIDMap and the reply is silently discarded
		// (instrument.SurbIDReplyNoMatch will increment). The
		// retention budget must therefore cover not only the
		// Sphinx-encoded round-trip in rtt but also every wall-clock
		// overhead the encoded delay does not capture: per-hop
		// scheduler dwell (up to SchedulerSlack at each mix, server
		// default ~450ms), per-hop network transmission, and Sphinx
		// unwrap CPU. With push-delivery from the gateway the
		// previous spool-to-client polling term is gone.
		//
		// Previously the slop was a hard-coded one second, which
		// covered the average case but expired before any long-tail
		// reply (Erlang sum at p99 plus accumulated scheduler slack)
		// could arrive. The diagnostic counter
		// katzenpost_client_surb_id_reply_no_match_total surfaced
		// this regression at ~1 GC-late event per second under
		// L=3, LambdaP=1/s, LambdaL=0.5/s load. Scale the slop with
		// the topology and a per-hop wall-clock budget so long-tail
		// replies (from either LambdaP-fallback or LambdaL decoys, or
		// from application traffic) are not GC'd prematurely.
		const perHopSlopMs = 500 // covers SchedulerSlack default + net + crypto per hop
		var hops uint64 = 9      // fallback for 3-layer topology
		if _, doc := d.client.CurrentDocument(); doc != nil && len(doc.Topology) > 0 {
			hops = uint64(2*len(doc.Topology) + 3)
		}
		slop := time.Duration(hops*perHopSlopMs) * time.Millisecond
		duration := rtt + slop
		replyArrivalTime := now.Add(duration)

		d.timerQueue.Push(uint64(replyArrivalTime.UnixNano()), surbID)

		if !isLoopDecoy {
			incomingConn := d.listener.getConnection(request.AppID)
			if incomingConn != nil {
				var errStr string
				if err != nil {
					errStr = err.Error()
				}
				response := &Response{
					AppID: request.AppID,
					MessageSentEvent: &thin.MessageSentEvent{
						MessageID:    messageID,
						SURBID:       surbID,
						SentAt:       now,
						ReplyETA:     rtt,
						ForwardRoute: route.forward(),
						ReturnRoute:  route.back(),
						Err:          errStr,
					},
				}
				err = incomingConn.sendResponse(response)
				if err != nil {
					d.log.Errorf("failed to send Response: %s", err)
				}
			}
		}
	}

	d.lockReply()
	if isLoopDecoy {
		d.decoys[*surbID] = replyDescriptor{
			appID:   request.AppID,
			surbKey: surbKey,
		}
		d.replyLock.Unlock()
		return
	}

	if request.SendMessage != nil && request.SendMessage.SURBID != nil {
		// Old API: store in regular replies (only when a SURB was used)
		d.replies[*request.SendMessage.SURBID] = replyDescriptor{
			ID:      request.SendMessage.ID,
			appID:   request.AppID,
			surbKey: surbKey,
		}
		d.replyLock.Unlock()
		return
	}
	d.replyLock.Unlock()
}

func (d *Daemon) sendLoopDecoy(request *Request) {
	// XXX FIXME consume statistics on our echo decoys for n-1 detection

	_, doc := d.client.CurrentDocument()
	if doc == nil {
		d.log.Warning("sendLoopDecoy: no PKI document available, skipping")
		return
	}
	echoServices := common.FindServices(EchoService, doc)
	if len(echoServices) == 0 {
		d.log.Warning("sendLoopDecoy: no echo services available, skipping")
		return
	}
	echoService := echoServices[d.secureRand.Intn(len(echoServices))]

	serviceIdHash := hash.Sum256(echoService.MixDescriptor.IdentityKey)
	payload := make([]byte, d.client.geo.UserForwardPayloadLength)
	surbID := &[sphinxConstants.SURBIDLength]byte{}
	_, err := rand.Reader.Read(surbID[:])
	if err != nil {
		panic(err)

	}

	// Convert to SendMessage for actual sending
	request.SendMessage = &thin.SendMessage{
		Payload:           payload,
		SURBID:            surbID,
		DestinationIdHash: &serviceIdHash,
		RecipientQueueID:  echoService.RecipientQueueID,
		WithSURB:          true,
	}

	d.send(request)
}

// resendQueueFullBackoff is how long enqueueResend waits before re-arming
// the ARQ timer when a client's resendCh is full. Must be short enough to
// preserve responsiveness and long enough that the scheduler has a chance
// to drain the queue on a Poisson tick before we retry.
const resendQueueFullBackoff = 100 * time.Millisecond

// arqRearmBackoff is how long enqueueResend and rearmARQRetry wait before
// re-arming the ARQ timer for an operation that cannot be handed to the
// scheduler at all: the owning thin client has no live connection, or a reply
// arrived that the handler could not act on. Both can last as long as
// defaultSessionGracePeriod, so it is measured in seconds.
const arqRearmBackoff = 5 * time.Second

// arqComposeRetryBackoff is how long an ARQ retry site waits before
// retrying after ComposeSphinxPacketForQuery fails. Compose failures are
// typically transient — a missing or stale PKI document, or a path-
// selection loop exhausted at an epoch boundary — and usually clear once
// the PKI worker fetches the next document. Short enough to keep the
// client responsive; long enough not to hammer the PKI path.
const arqComposeRetryBackoff = 1 * time.Second

// rescheduleARQAfterComposeFailure keeps an ARQMessage reachable after
// ComposeSphinxPacketForQuery has failed, so the retry does not wedge
// the thin client's request forever. It rotates the message to a fresh
// placeholder SURBID, ensures both arqSurbIDMap and (if present)
// arqEnvelopeHashMap are keyed on that placeholder, and pushes a
// timer entry arqComposeRetryBackoff out. When the timer fires,
// arqDoResend runs and tries the compose again.
//
// Called only from arqDoResend, where the prior SURBID fired and the
// entry is still under that key. An untracked SURBID means the operation
// is gone, and rescheduling it would resurrect it.
func (d *Daemon) rescheduleARQAfterComposeFailure(arqMessage *ARQMessage) {
	placeholder := &[sphinxConstants.SURBIDLength]byte{}
	if _, err := rand.Read(placeholder[:]); err != nil {
		d.log.Errorf("rescheduleARQAfterComposeFailure: rand.Read: %v", err)
		return
	}

	d.lockReply()
	hadOld := arqMessage.SURBID != nil
	if hadOld {
		if _, tracked := d.arqSurbIDMap[*arqMessage.SURBID]; !tracked {
			d.replyLock.Unlock()
			d.log.Debug("rescheduleARQAfterComposeFailure: SURB ID was removed, not resurrecting it")
			return
		}
		delete(d.arqSurbIDMap, *arqMessage.SURBID)
	}
	arqMessage.SURBID = placeholder
	d.arqSurbIDMap[*placeholder] = arqMessage
	if arqMessage.EnvelopeHash != nil {
		d.arqEnvelopeHashMap[*arqMessage.EnvelopeHash] = placeholder
	}
	d.replyLock.Unlock()
	if hadOld {
		instrument.SurbIDRotated()
	}
	instrument.SurbIDCreated()

	if d.arqTimerQueue == nil {
		return
	}
	retryAt := time.Now().Add(arqComposeRetryBackoff)
	d.arqTimerQueue.Push(uint64(retryAt.UnixNano()), placeholder)
}

// enqueueResend hands a pending ARQ retransmit off to the scheduler by
// routing it to the resend queue of the client that owns the message. The
// scheduler picks it up on a Poisson tick along with new sends, so
// retransmits now share fairly with other clients' traffic.
//
// If the client's resendCh is full, the attempt is re-armed on the ARQ timer
// after resendQueueFullBackoff, never dropped silently, because arqDoResend
// is what re-Pushes the timer on success, and a dropped fire would lose the
// retry forever. If the client has no live connection the attempt is re-armed
// after arqRearmBackoff instead; cleanupForAppID removes the map entry and
// cancels its timer when the session is really gone.
func (d *Daemon) enqueueResend(surbID *[sphinxConstants.SURBIDLength]byte) {
	d.lockReply()
	message, ok := d.arqSurbIDMap[*surbID]
	d.replyLock.Unlock()
	if !ok {
		d.log.Debug("enqueueResend: SURB ID not in arqSurbIDMap, dropping")
		return
	}
	if d.listener == nil {
		d.log.Debug("enqueueResend: listener nil, dropping")
		return
	}
	conn := d.listener.getConnection(message.AppID)
	if conn == nil {
		// No live thin-client connection for this AppID right now. Re-arm
		// rather than drop: this may be a transient reconnect gap, and
		// dropping here would orphan an in-flight ARQ entry that never
		// completes. If the app is truly gone, the per-AppID disconnect
		// cleanup deletes this entry and cancels its timer, so the next
		// fire finds it absent and stops re-arming.
		retryAt := time.Now().Add(arqRearmBackoff)
		d.log.Debugf("enqueueResend: no live connection for the AppID, re-arming at %v", retryAt)
		if d.arqTimerQueue != nil {
			d.arqTimerQueue.Push(uint64(retryAt.UnixNano()), surbID)
		}
		return
	}
	select {
	case conn.resendCh <- surbID:
	default:
		retryAt := time.Now().Add(resendQueueFullBackoff)
		d.log.Debugf("enqueueResend: resendCh full, re-arming at %v", retryAt)
		if d.arqTimerQueue != nil {
			d.arqTimerQueue.Push(uint64(retryAt.UnixNano()), surbID)
		}
	}
}

func (d *Daemon) rearmARQRetry(arqMessage *ARQMessage) {
	if arqMessage == nil || d.arqTimerQueue == nil {
		return
	}
	d.lockReply()
	surbID := arqMessage.SURBID
	d.replyLock.Unlock()
	if surbID == nil {
		return
	}
	retryAt := time.Now().Add(arqRearmBackoff)
	d.log.Debugf("rearmARQRetry: re-arming at %v", retryAt)
	d.arqTimerQueue.Push(uint64(retryAt.UnixNano()), surbID)
}

func (d *Daemon) rearmOrphanedResend(surbID *[sphinxConstants.SURBIDLength]byte) {
	if surbID == nil {
		return
	}
	d.lockReply()
	message, ok := d.arqSurbIDMap[*surbID]
	d.replyLock.Unlock()
	if !ok {
		d.log.Debug("rearmOrphanedResend: SURB ID no longer tracked, dropping")
		return
	}
	d.rearmARQRetry(message)
}

// scheduleARQFollowUp routes the next round of an in-flight ARQ exchange (the
// second-round read after a courier ACK, or a retry after BoxIDNotFound) onto
// the owning client's resend queue, so the Poisson scheduler releases it on a
// tick rather than the reply handler dispatching it inline. Sending the
// follow-up inline would couple its departure to the inbound reply that
// prompted it, letting the gateway or a passive network observer tell a
// multi-round read apart from single-round decoy traffic by that reaction. The
// caller must already have set arqMessage.State to the state the follow-up's
// reply should be answered in; enqueueResend hands the current SURB ID to the
// scheduler, and arqDoResend rotates it to a fresh one when the tick arrives.
func (d *Daemon) scheduleARQFollowUp(arqMessage *ARQMessage) {
	d.lockReply()
	surbID := arqMessage.SURBID
	d.replyLock.Unlock()
	if surbID == nil {
		d.log.Debugf("scheduleARQFollowUp: nil SURB ID, nothing to schedule")
		return
	}
	d.enqueueResend(surbID)
}

// rotateARQSurbIDLocked rewires an ARQMessage to use newSurbID for its next
// retransmission, keeping d.arqSurbIDMap and d.arqEnvelopeHashMap in sync.
// The caller MUST hold d.replyLock.
//
// Invariant: after this returns,
// arqEnvelopeHashMap[arqMessage.EnvelopeHash] == arqMessage.SURBID, and
// arqSurbIDMap[arqMessage.SURBID] == arqMessage. All ARQ SURB rotations
// must go through this helper so CancelResendingEncryptedMessage can
// always find the current ARQMessage by EnvelopeHash.
func (d *Daemon) rotateARQSurbIDLocked(
	arqMessage *ARQMessage,
	newSurbID *[sphinxConstants.SURBIDLength]byte,
	surbKey []byte,
	rtt time.Duration,
) {
	hadOld := arqMessage.SURBID != nil
	if hadOld {
		delete(d.arqSurbIDMap, *arqMessage.SURBID)
	}
	utils.ExplicitBzero(arqMessage.SURBDecryptionKeys)
	arqMessage.SURBID = newSurbID
	arqMessage.SURBDecryptionKeys = surbKey
	arqMessage.ReplyETA = rtt
	arqMessage.SentAt = time.Now()
	arqMessage.Retransmissions++
	d.arqSurbIDMap[*newSurbID] = arqMessage
	if arqMessage.EnvelopeHash != nil {
		d.arqEnvelopeHashMap[*arqMessage.EnvelopeHash] = newSurbID
	}
	// Every entry added to arqSurbIDMap must be counted so the
	// SURB lifecycle invariant remains balanced. The new SURBID
	// will later exit via one of SurbIDDelivered (terminal
	// success), SurbIDRotated (rotation to a new SURB),
	// SurbIDGarbageCollected (TTL or session cleanup), or one of
	// the still-uncounted error/cancel deletes. The OLD SURBID,
	// if any, exits via SurbIDRotated here.
	if hadOld {
		instrument.SurbIDRotated()
	}
	instrument.SurbIDCreated()
}

func (d *Daemon) arqDoResend(surbID *[sphinxConstants.SURBIDLength]byte) {
	d.lockReply()
	message, ok := d.arqSurbIDMap[*surbID]

	// NOTE(david): if the arqSurbIDMap entry is not found
	// it means that HandleAck was already called with the
	// given SURB ID.
	if !ok {
		d.log.Warning("SURB ID NOT FOUND. Aborting resend.")
		d.replyLock.Unlock()
		return
	}

	// Check if the listener exists (could be nil during shutdown or testing)
	if d.listener == nil {
		d.log.Debug("ARQ resend: listener is nil, cleaning up")
		delete(d.arqSurbIDMap, *surbID)
		utils.ExplicitBzero(message.SURBDecryptionKeys)
		if message.EnvelopeHash != nil {
			delete(d.arqEnvelopeHashMap, *message.EnvelopeHash)
		}
		message.wipeEnvelopeDescriptor()
		d.replyLock.Unlock()
		return
	}

	incomingConn := d.listener.getConnection(message.AppID)
	if incomingConn == nil {
		d.log.Debug("ARQ resend: no connection for the AppID, re-arming")
		d.replyLock.Unlock()
		d.rearmARQRetry(message)
		return
	}

	// Pigeonhole ARQ: retry forever (no MaxRetransmissions check)
	d.log.Debugf("Pigeonhole ARQ resend (attempt %d)", message.Retransmissions+1)

	// Reuse the same courier for retries so the courier's dedup cache stays consistent.
	// Switching couriers can cause a different courier to see BoxAlreadyExists (for writes)
	// or BoxIDNotFound (for reads) and get into an infinite re-dispatch loop.
	destIdHash := message.DestinationIdHash
	recipientQueueID := message.RecipientQueueID

	newsurbID := &[sphinxConstants.SURBIDLength]byte{}
	_, err := rand.Reader.Read(newsurbID[:])
	if err != nil {
		panic(err)
	}

	// Compose packet using ComposeSphinxPacketForQuery for Pigeonhole
	pkt, k, rtt, err := d.client.ComposeSphinxPacketForQuery(&thin.SendChannelQuery{
		DestinationIdHash: destIdHash,
		RecipientQueueID:  recipientQueueID,
		Payload:           message.Payload,
	}, newsurbID)
	if err != nil {
		d.log.Errorf("ARQ resend: failed to compose packet, rescheduling: %s", err.Error())
		d.replyLock.Unlock()
		d.rescheduleARQAfterComposeFailure(message)
		return
	}

	d.rotateARQSurbIDLocked(message, newsurbID, k, rtt)
	d.replyLock.Unlock()

	// Check arqTimerQueue is not nil before pushing
	if d.arqTimerQueue == nil {
		d.log.Debug("ARQ resend: arqTimerQueue is nil, skipping timer push")
		return
	}

	d.log.Debug("ARQ resend scheduled")
	priority := uint64(arqResendAt(message.SentAt, message.ReplyETA).UnixNano())
	d.arqTimerQueue.Push(priority, newsurbID)

	err = d.client.SendPacket(pkt)
	if err != nil {
		d.log.Warningf("ARQ resend failure: %s", err)
	}
}

// lockReply acquires d.replyLock and observes the time spent
// waiting. Every production caller that previously wrote
// d.lockReply() goes through here so the per-call-site
// contention surfaces on Prometheus as the
// arq_reply_lock_wait_seconds histogram.
func (d *Daemon) lockReply() {
	t0 := time.Now()
	d.replyLock.Lock()
	instrument.ReplyLockWait(time.Since(t0))
}

// metricsSampler updates the gauges that have no natural event
// site to attach to: orphaned ARQ entries and goroutine count.
// Runs on a thirty-second tick; the sampling cost itself is
// dominated by an O(n) scan under replyLock, which is cheap
// while the map is small but worth bounding if it grows.
func (d *Daemon) metricsSampler() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.HaltCh():
			return
		case <-t.C:
		}
		instrument.DaemonGoroutinesSet(runtime.NumGoroutine())
		orphaned := 0
		d.lockReply()
		for _, msg := range d.arqSurbIDMap {
			if msg.AppID == nil {
				continue
			}
			if d.listener == nil || d.listener.getConnection(msg.AppID) == nil {
				orphaned++
			}
		}
		d.replyLock.Unlock()
		instrument.ARQOrphanedEntriesSet(orphaned)
	}
}

// cleanupForAppID cleans up all daemon state associated with a given App ID.
// This is called when a thin client disconnects to ensure proper cleanup.
func (d *Daemon) cleanupForAppID(appID *[AppIDLength]byte) {
	t0 := time.Now()
	defer func() { instrument.CleanupForAppIDDuration(time.Since(t0)) }()
	d.log.Debug("cleanupForAppID: cleaning up state for a disconnected application")

	cleanedARQ := 0
	cleanedReplies := 0
	cleanedDecoys := 0

	// Collect the ARQ SURBID pointers we tear down under the map lock,
	// then cancel their timer entries afterwards. arqTimerQueue.Cancel
	// compares via Go == against the exact pointer that was pushed, so
	// we use ARQMessage.SURBID (the one the Push site used) rather
	// than the map key's address.
	var arqSurbIDsToCancel []*[sphinxConstants.SURBIDLength]byte

	d.lockReply()
	if d.arqSurbIDMap != nil {
		var envHashesToDrop [][32]byte
		for surbID, message := range d.arqSurbIDMap {
			if message.AppID != nil && *message.AppID == *appID {
				message.wipeEnvelopeDescriptor()
				if message.EnvelopeHash != nil {
					envHashesToDrop = append(envHashesToDrop, *message.EnvelopeHash)
				}
				if message.SURBID != nil {
					arqSurbIDsToCancel = append(arqSurbIDsToCancel, message.SURBID)
				}
				utils.ExplicitBzero(message.SURBDecryptionKeys)
				delete(d.arqSurbIDMap, surbID)
				cleanedARQ++
			}
		}
		if d.arqEnvelopeHashMap != nil {
			for _, h := range envHashesToDrop {
				delete(d.arqEnvelopeHashMap, h)
			}
		}
	}
	if d.replies != nil {
		for surbID, desc := range d.replies {
			if desc.appID != nil && *desc.appID == *appID {
				utils.ExplicitBzero(desc.surbKey)
				delete(d.replies, surbID)
				cleanedReplies++
			}
		}
	}
	if d.decoys != nil {
		for surbID, desc := range d.decoys {
			if desc.appID != nil && *desc.appID == *appID {
				utils.ExplicitBzero(desc.surbKey)
				delete(d.decoys, surbID)
				cleanedDecoys++
			}
		}
	}
	inflight := len(d.arqSurbIDMap)
	d.replyLock.Unlock()
	if cleanedARQ > 0 {
		instrument.ARQInflightSet(inflight)
		for i := 0; i < cleanedARQ; i++ {
			instrument.SurbIDGarbageCollected()
		}
	}

	if d.arqTimerQueue != nil {
		for _, surbID := range arqSurbIDsToCancel {
			d.arqTimerQueue.Cancel(surbID)
		}
	}

	if cleanedARQ == 0 && cleanedReplies == 0 && cleanedDecoys == 0 {
		d.log.Debug("cleanupForAppID: no state found")
		return
	}

	d.log.Debugf("cleanupForAppID: cleaned %d ARQ, %d replies, %d decoys",
		cleanedARQ, cleanedReplies, cleanedDecoys)
}
