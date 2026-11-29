package batch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/cedar-policy/cedar-go"
	publicast "github.com/cedar-policy/cedar-go/ast"
	"github.com/cedar-policy/cedar-go/internal/testutil"
	"github.com/cedar-policy/cedar-go/types"
	"github.com/cedar-policy/cedar-go/x/exp/ast"
)

// streamTestPolicies builds a policy set with a single permit policy used by
// most stream tests.
func streamTestPolicies(t *testing.T, policy *ast.Policy) cedar.PolicyIterator {
	t.Helper()
	ps := cedar.NewPolicySet()
	if !ps.Add("0", cedar.NewPolicyFromAST((*publicast.Policy)(policy))) {
		t.Fatal("duplicate policy id")
	}
	return ps
}

func streamRequest() Request {
	p1 := types.NewEntityUID("P", "1")
	a1, a2 := types.NewEntityUID("A", "1"), types.NewEntityUID("A", "2")
	r1, r2, r3 := types.NewEntityUID("R", "1"), types.NewEntityUID("R", "2"), types.NewEntityUID("R", "3")
	return Request{
		Principal: p1,
		Action:    Variable("action"),
		Resource:  Variable("resource"),
		Context:   types.Record{},
		Variables: Variables{
			"action":   []types.Value{a1, a2},
			"resource": []types.Value{r1, r2, r3},
		},
	}
}

// drain collects every decision event from a stream plus its terminal event.
// It leaves the retained log untouched, so it only fits batches whose depth
// holds every unacked event.
func drain(t *testing.T, str *Stream) ([]Event, Event) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var decisions []Event
	for {
		ev, err := str.Next(ctx)
		testutil.OK(t, err)
		if ev.Kind == EndEvent {
			return decisions, ev
		}
		decisions = append(decisions, ev)
	}
}

// drainWithAck consumes the whole stream, acknowledging each decision as it is
// delivered so the producer never stalls on a full log.
func drainWithAck(t *testing.T, str *Stream) ([]Event, Event) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var decisions []Event
	for {
		ev, err := str.Next(ctx)
		testutil.OK(t, err)
		if ev.Kind == EndEvent {
			return decisions, ev
		}
		testutil.OK(t, str.Ack(ev.Seq))
		decisions = append(decisions, ev)
	}
}

// drainSeqs returns just the decision sequence numbers delivered by a stream.
func drainSeqs(t *testing.T, str *Stream) []uint64 {
	t.Helper()
	decisions, end := drain(t, str)
	seqs := make([]uint64, len(decisions))
	for i, ev := range decisions {
		seqs[i] = ev.Seq
	}
	testutil.Equals(t, end.Evaluated, uint64(len(decisions)))
	return seqs
}

// waitFor polls predicate until it holds or the timeout fires. It cannot lock
// the batch's mutex directly: a backpressured producer holds that mutex while
// parked on its condition variable.
func waitFor(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if predicate() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting for stream condition")
}

func TestStreamHappyPath(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(6)
	t.Cleanup(s.Close)

	str, err := s.Start(context.Background(), "b1", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)

	decisions, end := drainWithAck(t, str)
	testutil.Equals(t, len(decisions), 6)
	testutil.OK(t, end.Reason)
	testutil.Equals(t, end.Kind, EndEvent)
	testutil.Equals(t, end.Evaluated, uint64(6))
	testutil.Equals(t, end.Seq, uint64(0))

	// Seqs are gap-free and one-based; no event is marked replayed.
	for i, ev := range decisions {
		testutil.Equals(t, ev.Kind, DecisionEvent)
		testutil.Equals(t, ev.Seq, uint64(i+1))
		testutil.Equals(t, ev.Replayed, false)
	}

	// The EndEvent is delivered once, then Next returns io.EOF.
	_, err = str.Next(context.Background())
	testutil.ErrorIs(t, err, io.EOF)
	str.Close()

	// Every result must match what synchronous Authorize produces, in the
	// same (variable-cartesian) order.
	var syncResults []Result
	testutil.OK(t, Authorize(context.Background(), ps, types.EntityMap{}, streamRequest(), func(r Result) error {
		r.Values = maps.Clone(r.Values)
		syncResults = append(syncResults, r)
		return nil
	}))
	testutil.Equals(t, len(syncResults), 6)
	for i, ev := range decisions {
		testutil.Equals(t, ev.Result, syncResults[i])
		testutil.Equals(t, ev.Result.Decision, types.Allow)
	}
}

func TestStreamMatchesSynchronousDiagnostics(t *testing.T) {
	t.Parallel()
	// A policy that errors at evaluation time: comparing a string to a long
	// records a DiagnosticError, but still yields a decision.
	policy := ast.Permit().When(ast.String("test").LessThan(ast.Long(42)))
	ps := streamTestPolicies(t, policy)
	s := NewStreamer(6)
	t.Cleanup(s.Close)

	str, err := s.Start(context.Background(), "diag", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)
	decisions, end := drain(t, str)
	testutil.OK(t, end.Reason)
	testutil.Equals(t, len(decisions), 6)

	var syncResults []Result
	testutil.OK(t, Authorize(context.Background(), ps, types.EntityMap{}, streamRequest(), func(r Result) error {
		r.Values = maps.Clone(r.Values)
		syncResults = append(syncResults, r)
		return nil
	}))
	for i, ev := range decisions {
		// Decision and full diagnostic (including the evaluation error) must
		// be mutually explainable with synchronous authorization.
		testutil.Equals(t, ev.Result.Decision, syncResults[i].Decision)
		testutil.Equals(t, ev.Result.Diagnostic, syncResults[i].Diagnostic)
		testutil.Equals(t, len(ev.Result.Diagnostic.Errors), 1)
	}
}

func TestStreamReplayUnacked(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	// Depth covers every event so the unacked tail survives until replay.
	s := NewStreamer(6)
	t.Cleanup(s.Close)

	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)

	// Consume and ack the first two decisions, leave the rest unacked.
	ctx := context.Background()
	ev, err := str.Next(ctx)
	testutil.OK(t, err)
	testutil.Equals(t, ev.Seq, uint64(1))
	testutil.OK(t, str.Ack(1))
	ev, err = str.Next(ctx)
	testutil.OK(t, err)
	testutil.Equals(t, ev.Seq, uint64(2))
	testutil.OK(t, str.Ack(2))
	for range 4 {
		_, err = str.Next(ctx)
		testutil.OK(t, err)
	}
	end, err := str.Next(ctx)
	testutil.OK(t, err)
	testutil.Equals(t, end.Kind, EndEvent)
	testutil.OK(t, end.Reason)
	str.Close()

	// Replay redelivers only unacked events, with their original Seqs, all
	// marked Replayed and still in order. No acked Seq appears again.
	r2, err := s.Replay("b")
	testutil.OK(t, err)
	decisions, replayEnd := drain(t, r2)
	testutil.Equals(t, drainSeqsToInts(decisions), []uint64{3, 4, 5, 6})
	for _, ev := range decisions {
		testutil.Equals(t, ev.Replayed, true)
	}
	testutil.Equals(t, replayEnd.Replayed, true)
	testutil.OK(t, replayEnd.Reason)
	testutil.Equals(t, replayEnd.Evaluated, uint64(6))

	// Union of acks across streams covers every Seq exactly once.
	allSeqs := []uint64{1, 2}
	allSeqs = append(allSeqs, drainSeqsToInts(decisions)...)
	slices.Sort(allSeqs)
	testutil.Equals(t, allSeqs, []uint64{1, 2, 3, 4, 5, 6})
	r2.Close()
}

func drainSeqsToInts(events []Event) []uint64 {
	out := make([]uint64, len(events))
	for i, ev := range events {
		out[i] = ev.Seq
	}
	return out
}

func TestStreamReplayAfterFullAck(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(6)
	t.Cleanup(s.Close)

	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)
	decisions, end := drain(t, str)
	for _, ev := range decisions {
		testutil.OK(t, str.Ack(ev.Seq))
	}
	testutil.OK(t, end.Reason)
	str.Close()

	// Everything was acknowledged: replay owes no decisions, only the end.
	r2, err := s.Replay("b")
	testutil.OK(t, err)
	replayed, replayEnd := drain(t, r2)
	testutil.Equals(t, len(replayed), 0)
	testutil.Equals(t, replayEnd.Kind, EndEvent)
	testutil.Equals(t, replayEnd.Replayed, true)
	r2.Close()
}

func TestStreamReplayWhileInUse(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(6)
	t.Cleanup(s.Close)

	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)
	_, err = s.Replay("b")
	testutil.ErrorIs(t, err, ErrStreamInUse)

	str.Close()
	r2, err := s.Replay("b")
	testutil.OK(t, err)
	r2.Close()
}

func TestStreamReplayUnknown(t *testing.T) {
	t.Parallel()
	s := NewStreamer(2)
	t.Cleanup(s.Close)
	_, err := s.Replay("nope")
	testutil.ErrorIs(t, err, ErrUnknownBatch)
}

func TestStreamBackpressure(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(2)
	t.Cleanup(s.Close)

	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)

	st := str.st
	// Wait until the producer fills the two-slot log and blocks; nextSeq
	// cannot advance past three while it holds two unacked events.
	waitFor(t, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return len(st.retained) == 2 && st.nextSeq == 3
	})

	// Consume and acknowledge the head event to free a slot, then the
	// producer resumes and the rest drain with acks as they arrive.
	head, err := str.Next(context.Background())
	testutil.OK(t, err)
	testutil.Equals(t, head.Seq, uint64(1))
	testutil.OK(t, str.Ack(1))
	decisions, end := drainWithAck(t, str)
	testutil.OK(t, end.Reason)
	testutil.Equals(t, drainSeqsToInts(decisions), []uint64{2, 3, 4, 5, 6})
	str.Close()
}

func TestStreamBackpressureIsolation(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(1)
	t.Cleanup(s.Close)

	// A depth-1 stream whose consumer never acks stalls its own producer.
	slow, err := s.Start(context.Background(), "slow", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)
	slowST := slow.st
	waitFor(t, func() bool {
		slowST.mu.Lock()
		defer slowST.mu.Unlock()
		return len(slowST.retained) == 1 && slowST.nextSeq == 2
	})

	// Another batch must run to completion regardless.
	fast, err := s.Start(context.Background(), "fast", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)
	decisions, end := drainWithAck(t, fast)
	testutil.OK(t, end.Reason)
	testutil.Equals(t, len(decisions), 6)
	fast.Close()
	slow.Close()
}

func TestStreamCancellation(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(1)
	t.Cleanup(s.Close)

	ctx, cancel := context.WithCancel(context.Background())
	str, err := s.Start(ctx, "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)

	// With depth one and no acks, the producer blocks after the first event.
	st := str.st
	waitFor(t, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return len(st.retained) == 1
	})
	cancel()

	// The one already-produced decision is still delivered, then a partial
	// EndEvent explains the early stop with context.Canceled.
	ctx2 := context.Background()
	ev, err := str.Next(ctx2)
	testutil.OK(t, err)
	testutil.Equals(t, ev.Seq, uint64(1))
	end, err := str.Next(ctx2)
	testutil.OK(t, err)
	testutil.Equals(t, end.Kind, EndEvent)
	testutil.Equals(t, end.Evaluated, uint64(1))
	testutil.ErrorIs(t, end.Reason, context.Canceled)
	str.Close()

	// Replay keeps the partial result and its reason.
	r2, err := s.Replay("b")
	testutil.OK(t, err)
	decisions, replayEnd := drain(t, r2)
	testutil.Equals(t, drainSeqsToInts(decisions), []uint64{1})
	testutil.ErrorIs(t, replayEnd.Reason, context.Canceled)
	testutil.Equals(t, replayEnd.Evaluated, uint64(1))
	r2.Close()
}

func TestStreamRemoveRunning(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(1)
	t.Cleanup(s.Close)

	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)
	st := str.st
	waitFor(t, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return len(st.retained) == 1
	})

	testutil.OK(t, s.Remove("b"))

	// The detached stream still delivers what was retained. After that there
	// is a race between the producer recording its EndEvent and the reap
	// closing the log: either outcome must explain the stop with
	// ErrStreamClosed.
	ev, err := str.Next(context.Background())
	testutil.OK(t, err)
	testutil.Equals(t, ev.Seq, uint64(1))
	switch end, err := str.Next(context.Background()); {
	case err != nil:
		testutil.ErrorIs(t, err, ErrStreamClosed)
	default:
		testutil.Equals(t, end.Kind, EndEvent)
		testutil.ErrorIs(t, end.Reason, ErrStreamClosed)
	}

	// The batch is gone: no replay, and removing again is an error.
	_, err = s.Replay("b")
	testutil.ErrorIs(t, err, ErrUnknownBatch)
	testutil.ErrorIs(t, s.Remove("b"), ErrUnknownBatch)
}

func TestStreamRemoveFinished(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(6)
	t.Cleanup(s.Close)

	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)
	_, end := drain(t, str)
	testutil.OK(t, end.Reason)
	str.Close()

	testutil.OK(t, s.Remove("b"))
	_, err = s.Replay("b")
	testutil.ErrorIs(t, err, ErrUnknownBatch)
}

func TestStreamerClose(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(1)

	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)

	// Let the producer publish its first (and only, at depth one) event.
	st := str.st
	waitFor(t, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return len(st.retained) == 1
	})
	ev, err := str.Next(context.Background())
	testutil.OK(t, err)
	testutil.Equals(t, ev.Seq, uint64(1))

	s.Close()

	// A consumer blocked on the next event is woken with ErrStreamClosed.
	_, err = str.Next(context.Background())
	testutil.ErrorIs(t, err, ErrStreamClosed)

	// Everything is rejected after Close.
	_, err = s.Start(context.Background(), "b2", ps, types.EntityMap{}, streamRequest())
	testutil.ErrorIs(t, err, ErrStreamClosed)
	_, err = s.Replay("b")
	testutil.ErrorIs(t, err, ErrStreamClosed)
}

func TestStreamStartErrors(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())

	t.Run("invalidDepth", func(t *testing.T) {
		t.Parallel()
		s := NewStreamer(0)
		_, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
		testutil.ErrorIs(t, err, ErrInvalidDepth)
	})

	t.Run("unboundVariable", func(t *testing.T) {
		t.Parallel()
		s := NewStreamer(2)
		t.Cleanup(s.Close)
		req := streamRequest()
		req.Principal = Variable("mystery")
		_, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, req)
		testutil.ErrorIs(t, err, errUnboundVariable)
	})

	t.Run("unusedVariable", func(t *testing.T) {
		t.Parallel()
		s := NewStreamer(2)
		t.Cleanup(s.Close)
		req := streamRequest()
		req.Variables["ghost"] = []types.Value{types.String("x")}
		_, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, req)
		testutil.ErrorIs(t, err, errUnusedVariable)
	})

	t.Run("missingPart", func(t *testing.T) {
		t.Parallel()
		s := NewStreamer(2)
		t.Cleanup(s.Close)
		req := streamRequest()
		req.Context = nil
		_, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, req)
		testutil.ErrorIs(t, err, errMissingPart)
	})

	t.Run("emptyVariableList", func(t *testing.T) {
		t.Parallel()
		s := NewStreamer(2)
		t.Cleanup(s.Close)
		req := streamRequest()
		req.Variables["action"] = nil
		str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, req)
		testutil.OK(t, err)
		_, end := drain(t, str)
		testutil.OK(t, end.Reason)
		testutil.Equals(t, end.Evaluated, uint64(0))
		str.Close()
	})

	t.Run("duplicateID", func(t *testing.T) {
		t.Parallel()
		s := NewStreamer(6)
		t.Cleanup(s.Close)
		str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
		testutil.OK(t, err)
		_, err = s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
		testutil.ErrorIs(t, err, ErrUnknownBatch)
		_, end := drainWithAck(t, str)
		testutil.OK(t, end.Reason)
		str.Close()
	})
}

func TestStreamNilEntities(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(6)
	t.Cleanup(s.Close)

	// A nil EntityGetter is normalized to an empty EntityMap, exactly as
	// Authorize does.
	str, err := s.Start(context.Background(), "b", ps, nil, streamRequest())
	testutil.OK(t, err)
	decisions, end := drainWithAck(t, str)
	testutil.OK(t, end.Reason)
	testutil.Equals(t, len(decisions), 6)
	str.Close()
}

func TestStreamUpstreamError(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(2)
	t.Cleanup(s.Close)

	// A string where an EntityUID is required fails inside the batch
	// machinery on the first leaf authorization.
	req := streamRequest()
	req.Principal = types.String("not-an-entity")
	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, req)
	testutil.OK(t, err)

	end, err := str.Next(context.Background())
	testutil.OK(t, err)
	testutil.Equals(t, end.Kind, EndEvent)
	testutil.Equals(t, end.Evaluated, uint64(0))
	testutil.ErrorIs(t, end.Reason, errInvalidPart)
	str.Close()
}

func TestStreamAckErrors(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(3)
	t.Cleanup(s.Close)

	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)
	ctx := context.Background()

	err = str.Ack(0)
	testutil.ErrorIs(t, err, ErrInvalidSeq)
	err = str.Ack(1) // not delivered yet
	testutil.ErrorIs(t, err, ErrInvalidSeq)

	ev, err := str.Next(ctx)
	testutil.OK(t, err)
	testutil.Equals(t, ev.Seq, uint64(1))
	err = str.Ack(2) // undelivered
	testutil.ErrorIs(t, err, ErrInvalidSeq)
	testutil.OK(t, str.Ack(1))
	err = str.Ack(1) // already acknowledged
	testutil.ErrorIs(t, err, ErrInvalidSeq)
	str.Close()
}

func TestStreamNextContextCanceled(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	s := NewStreamer(1)
	t.Cleanup(s.Close)

	// Depth one: after the first event the producer blocks, so a second Next
	// has nothing to deliver and waits.
	str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
	testutil.OK(t, err)
	st := str.st
	waitFor(t, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return len(st.retained) == 1
	})

	ev, err := str.Next(context.Background())
	testutil.OK(t, err)
	testutil.Equals(t, ev.Seq, uint64(1))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = str.Next(ctx)
	testutil.ErrorIs(t, err, context.Canceled)

	// The canceled wait consumed nothing: a fresh context still blocks on the
	// same cursor until an ack frees the producer.
	testutil.OK(t, str.Ack(1))
	ev, err = str.Next(context.Background())
	testutil.OK(t, err)
	testutil.Equals(t, ev.Seq, uint64(2))
	str.Close()
}

func TestBatchStatePublishDirect(t *testing.T) {
	t.Parallel()
	t.Run("contextCanceledWhileFull", func(t *testing.T) {
		t.Parallel()
		st := newBatchState(1)
		ctx, cancel := context.WithCancel(context.Background())
		testutil.OK(t, st.publish(ctx, Result{Values: Values{}}))
		cancel()
		err := st.publish(ctx, Result{})
		testutil.ErrorIs(t, err, context.Canceled)
	})

	t.Run("closedWhileFull", func(t *testing.T) {
		t.Parallel()
		st := newBatchState(1)
		testutil.OK(t, st.publish(context.Background(), Result{}))
		st.remove()
		err := st.publish(context.Background(), Result{})
		testutil.ErrorIs(t, err, ErrStreamClosed)
	})

	t.Run("closedBeforePublish", func(t *testing.T) {
		t.Parallel()
		st := newBatchState(2)
		st.remove()
		err := st.publish(context.Background(), Result{})
		testutil.ErrorIs(t, err, ErrStreamClosed)
	})

	t.Run("contextCanceledBeforePublish", func(t *testing.T) {
		t.Parallel()
		st := newBatchState(2)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := st.publish(ctx, Result{})
		testutil.ErrorIs(t, err, context.Canceled)
	})

	t.Run("attachAfterRemove", func(t *testing.T) {
		t.Parallel()
		st := newBatchState(1)
		st.remove()
		_, err := st.attach(false)
		testutil.ErrorIs(t, err, ErrUnknownBatch)
	})
}

func TestStreamNoGoroutineLeak(t *testing.T) {
	t.Parallel()
	ps := streamTestPolicies(t, ast.Permit())
	before := runtime.NumGoroutine()
	for range 20 {
		s := NewStreamer(2)
		str, err := s.Start(context.Background(), "b", ps, types.EntityMap{}, streamRequest())
		testutil.OK(t, err)
		_, end := drainWithAck(t, str)
		testutil.OK(t, end.Reason)
		str.Close()
		s.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && runtime.NumGoroutine() > before {
		time.Sleep(20 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > before+1 {
		t.Fatalf("goroutine leak: before %d after %d", before, got)
	}
}

func TestStreamErrorWrapping(t *testing.T) {
	t.Parallel()
	joined := errors.Join(ErrInvalidSeq, fmt.Errorf("detail"))
	testutil.ErrorIs(t, joined, ErrInvalidSeq)
}
