package batch

import (
	"context"
	"errors"
	"io"
	"maps"
	"sync"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
)

// EventKind identifies the role a decision stream [Event] plays.
type EventKind int

const (
	// DecisionEvent is the terminal decision of a single authorization request
	// within the batch. Every request produces at most one DecisionEvent.
	DecisionEvent EventKind = iota + 1

	// EndEvent is the final event of a stream. It is delivered exactly once per
	// stream (including every replay). When Reason is non-nil the stream ended
	// before the whole batch was evaluated, and Evaluated is the number of
	// decisions delivered up to that point.
	EndEvent
)

// Event is a single item on a bounded decision stream.
//
// DecisionEvent values populate Result, Seq and Replayed; EndEvent values
// populate Evaluated, Reason and Replayed. Seq is assigned in evaluation
// order, starting at one with no gaps, and is stable for a batch, so the
// events of a replay interleave with no duplicates or reordering.
type Event struct {
	// Kind is DecisionEvent or EndEvent.
	Kind EventKind

	// Seq is the one-based, gap-free sequence number of a DecisionEvent. It is
	// zero for an EndEvent.
	Seq uint64

	// Result is the authorization result carried by a DecisionEvent.
	Result Result

	// Evaluated is the number of decisions produced before the stream ended.
	// For an EndEvent it equals the highest delivered Seq; a decision event
	// leaves it zero.
	Evaluated uint64

	// Reason is nil when the whole batch was evaluated. Otherwise it records
	// why the stream ended early: the batch context's cancellation, an
	// upstream evaluation error, or ErrStreamClosed when the batch was removed
	// while still running.
	Reason error

	// Replayed is true for events delivered by a stream opened with Replay
	// and false for events on the stream returned by Start. A replay never
	// redelivers acknowledged events, so every decision Seq still appears at
	// most once across all streams.
	Replayed bool
}

// Sentinel errors surfaced by the bounded decision stream.
var (
	// ErrUnknownBatch is returned when a batch ID is not known to the
	// Streamer, either because it never existed, because Remove reaped it or
	// because Start was called with an ID already in use.
	ErrUnknownBatch = errors.New("batch: unknown batch")

	// ErrStreamInUse is returned when Replay is called on a batch whose
	// previous stream is still open.
	ErrStreamInUse = errors.New("batch: stream still in use")

	// ErrInvalidSeq is returned when Ack names a sequence that was never
	// delivered or that has already been acknowledged.
	ErrInvalidSeq = errors.New("batch: invalid sequence number")

	// ErrInvalidDepth is returned when NewStreamer is given a buffer depth
	// smaller than one.
	ErrInvalidDepth = errors.New("batch: buffer depth must be at least 1")

	// ErrStreamClosed is returned by Next after the batch is removed or the
	// Streamer is closed. When the producer happens to record its terminal
	// event first, the same error is carried as that EndEvent's Reason.
	ErrStreamClosed = errors.New("batch: stream closed")
)

// Streamer runs batch authorizations as bounded decision streams.
//
// A Streamer is safe for concurrent use by multiple goroutines. Each batch is
// identified by a caller-chosen [BatchID] and owns a retained event log whose
// size is capped by the Streamer's buffer depth. A slow consumer applies
// backpressure only to its own batch's producer; producers and consumers of
// other batches are never blocked.
type Streamer struct {
	mu      sync.Mutex
	depth   int
	batches map[BatchID]*batchState
	closed  bool
}

// BatchID identifies a batch within a Streamer.
type BatchID string

// NewStreamer returns a Streamer whose per-batch retained logs hold at most
// depth unacknowledged decision events.
func NewStreamer(depth int) *Streamer {
	return &Streamer{depth: depth, batches: map[BatchID]*batchState{}}
}

// Start validates the request exactly as [Authorize] does and begins the
// batch in the background, returning a stream of its decision events.
//
// Validation failures (unbound or unused variables, missing PARC,
// zero-length variable lists, a depth below one on the Streamer) are returned
// directly. Runtime failures are not returned: the batch runs to completion
// or until ctx is canceled, and either way the stream's EndEvent carries the
// outcome. Starting an ID that is already in use returns an error wrapping
// ErrUnknownBatch.
func (s *Streamer) Start(ctx context.Context, id BatchID, policies cedar.PolicyIterator, entities types.EntityGetter, request Request) (*Stream, error) {
	if s.depth < 1 {
		return nil, ErrInvalidDepth
	}
	if err := validateRequest(request); err != nil {
		return nil, err
	}
	if entities == nil {
		var zero types.EntityMap
		entities = zero
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStreamClosed
	}
	if _, ok := s.batches[id]; ok {
		return nil, errors.Join(ErrUnknownBatch, errors.New("batch: duplicate id: "+string(id)))
	}
	st := newBatchState(s.depth)
	s.batches[id] = st
	go s.run(ctx, st, policies, entities, request)
	return st.attach(false)
}

// Replay reattaches a consumer to a finished or detached batch. Events that
// were not acknowledged on the previous stream are redelivered first, marked
// Replayed, followed by any events produced after the detach and finally the
// EndEvent. Already acknowledged events are never redelivered.
//
// It returns ErrUnknownBatch if the batch was removed or never existed, and
// ErrStreamInUse if the previous stream is still open.
func (s *Streamer) Replay(id BatchID) (*Stream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStreamClosed
	}
	st, ok := s.batches[id]
	if !ok {
		return nil, ErrUnknownBatch
	}
	return st.attach(true)
}

// Remove detaches any open stream and reaps the batch. A still-running batch
// is stopped: its next backpressure point returns ErrStreamClosed, which the
// detached consumer sees either as the error from Next or, if the terminal
// event wins the race, as its EndEvent Reason. It returns ErrUnknownBatch for
// an ID that is not in use.
func (s *Streamer) Remove(id BatchID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.batches[id]
	if !ok {
		return ErrUnknownBatch
	}
	delete(s.batches, id)
	st.remove()
	return nil
}

// Close reaps every batch and rejects further starts and replays.
func (s *Streamer) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for id, st := range s.batches {
		delete(s.batches, id)
		st.remove()
	}
}

// run executes the batch on the caller's [Authorize] machinery and records
// exactly one EndEvent, whatever the outcome.
func (s *Streamer) run(ctx context.Context, st *batchState, policies cedar.PolicyIterator, entities types.EntityGetter, request Request) {
	err := Authorize(ctx, policies, entities, request, func(r Result) error {
		// The callback reuses the Result across iterations, so the Values map
		// must be cloned before it escapes onto the retained log.
		r.Values = maps.Clone(r.Values)
		return st.publish(ctx, r)
	})
	var reason error
	switch {
	case err == nil:
		// The whole batch evaluated; a cancellation landing afterwards does
		// not retroactively make this a partial result.
	case errors.Is(err, ErrStreamClosed):
		reason = ErrStreamClosed
	case ctx.Err() != nil:
		// Authorize joins the context error onto evaluation errors; prefer the
		// cancellation reason as the documented end cause.
		reason = ctx.Err()
	default:
		reason = err
	}
	st.finish(reason)
}

// batchState is one batch's retained log and its synchronization state.
//
// The log is a bounded slice of decision events. Retained events are exactly
// those not yet acknowledged, in Seq order; a full log blocks the producer in
// publish, which is the backpressure point.
type batchState struct {
	mu    sync.Mutex
	cond  *sync.Cond
	depth int

	// retained holds unacknowledged decision events ordered by Seq.
	retained []Event
	// firstSeq is the Seq of retained[0], or one plus the highest Seq ever
	// produced once every event has been acknowledged.
	firstSeq uint64
	// nextSeq is the Seq assigned to the next decision event.
	nextSeq uint64

	// end is the terminal event, delivered after every decision event.
	end   Event
	ended bool

	// closed marks a batch reaped by Remove or Streamer.Close.
	closed bool
	// removed lets attach fail with ErrUnknownBatch after a reap.
	removed bool
	// attached marks an open Stream; Replay must wait for the previous one to
	// Close.
	attached bool
}

func newBatchState(depth int) *batchState {
	st := &batchState{depth: depth, firstSeq: 1, nextSeq: 1}
	st.cond = sync.NewCond(&st.mu)
	return st
}

// attach hands a new consumer stream to the caller, refusing while another
// stream is still open. replay marks every event the new stream delivers.
func (st *batchState) attach(replay bool) (*Stream, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.removed {
		return nil, ErrUnknownBatch
	}
	if st.attached {
		return nil, ErrStreamInUse
	}
	st.attached = true
	return &Stream{st: st, cursor: st.firstSeq, replay: replay}, nil
}

// remove detaches the open stream, stops a running producer at its next
// backpressure point and wakes any blocked consumer.
func (st *batchState) remove() {
	st.mu.Lock()
	st.removed = true
	st.closed = true
	st.attached = false
	st.cond.Broadcast()
	st.mu.Unlock()
}

// publish appends a decision event, blocking while the retained log is full
// of unacknowledged events. A canceled context or a removed batch unblocks it
// with an error that stops the batch.
func (st *batchState) publish(ctx context.Context, r Result) error {
	stop := context.AfterFunc(ctx, func() {
		st.mu.Lock()
		st.cond.Broadcast()
		st.mu.Unlock()
	})
	defer stop()

	st.mu.Lock()
	defer st.mu.Unlock()
	for len(st.retained) >= st.depth {
		if st.closed {
			return ErrStreamClosed
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		st.cond.Wait()
	}
	if st.closed {
		return ErrStreamClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	seq := st.nextSeq
	st.nextSeq++
	st.retained = append(st.retained, Event{Kind: DecisionEvent, Seq: seq, Result: r})
	st.cond.Broadcast()
	return nil
}

// finish records the single EndEvent.
func (st *batchState) finish(reason error) {
	st.mu.Lock()
	st.ended = true
	st.end = Event{Kind: EndEvent, Evaluated: st.nextSeq - 1, Reason: reason}
	st.cond.Broadcast()
	st.mu.Unlock()
}

// Stream is one consumer's view of a batch. A batch has at most one open
// Stream at a time; close it before calling Replay again.
type Stream struct {
	st *batchState

	// cursor is the Seq of the next decision event to deliver, i.e. one past
	// the highest Seq this consumer has seen.
	cursor uint64
	// replay is true for streams opened by Replay and stamps their events.
	replay bool
	// endDelivered tracks the one EndEvent this stream owes the consumer.
	endDelivered bool
}

// Next returns the next event, blocking until one is available.
//
// DecisionEvents are delivered in Seq order followed by a single EndEvent;
// after the EndEvent, every subsequent Next returns io.EOF. A canceled ctx
// unblocks a waiting Next with the context's error without consuming an
// event. Next on a removed batch returns ErrStreamClosed unless its EndEvent
// was already recorded, in which case the EndEvent is still delivered.
func (str *Stream) Next(ctx context.Context) (Event, error) {
	stop := context.AfterFunc(ctx, func() {
		str.st.mu.Lock()
		str.st.cond.Broadcast()
		str.st.mu.Unlock()
	})
	defer stop()

	str.st.mu.Lock()
	defer str.st.mu.Unlock()
	for {
		if idx := int(str.cursor - str.st.firstSeq); idx >= 0 && idx < len(str.st.retained) {
			ev := str.st.retained[idx]
			ev.Replayed = str.replay
			str.cursor = ev.Seq + 1
			return ev, nil
		}
		if str.st.ended {
			if str.endDelivered {
				return Event{}, io.EOF
			}
			str.endDelivered = true
			ev := str.st.end
			ev.Replayed = str.replay
			return ev, nil
		}
		if str.st.closed {
			return Event{}, ErrStreamClosed
		}
		if err := ctx.Err(); err != nil {
			return Event{}, err
		}
		str.st.cond.Wait()
	}
}

// Ack acknowledges that the decision event with seq has been durably handled.
// Acknowledged events are pruned from the retained log, freeing room for the
// producer. Acks must name a delivered, not-yet-acknowledged sequence.
func (str *Stream) Ack(seq uint64) error {
	if seq == 0 {
		return errors.Join(ErrInvalidSeq, errors.New("batch: sequence numbers start at 1"))
	}
	str.st.mu.Lock()
	defer str.st.mu.Unlock()
	if seq < str.st.firstSeq || seq >= str.st.nextSeq {
		return errors.Join(ErrInvalidSeq, errors.New("batch: unknown sequence"))
	}
	if seq >= str.cursor {
		return errors.Join(ErrInvalidSeq, errors.New("batch: sequence not delivered"))
	}
	drop := int(seq - str.st.firstSeq + 1)
	st := str.st
	st.retained = st.retained[drop:]
	st.firstSeq = seq + 1
	st.cond.Broadcast()
	return nil
}

// Close releases the stream so the batch can be replayed. Retained events and
// the terminal event are kept until Remove or Streamer.Close.
func (str *Stream) Close() {
	str.st.mu.Lock()
	str.st.attached = false
	str.st.cond.Broadcast()
	str.st.mu.Unlock()
}
