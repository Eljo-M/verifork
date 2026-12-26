package api

import (
	"context"
	"sync"
)

// Each supervised Server owns one fixed tenant and credential. Only validated
// step requests reach this table. Entries never outlive the locked operation.
type stepGroup struct {
	mu     sync.Mutex
	active map[string]*stepFlight
}

type stepFlight struct {
	done    chan struct{}
	receipt *StepReceipt
	err     error
	joined  int
}

func (s *Server) namedStep(ctx context.Context, id string) (*StepReceipt, error) {
	var leader *stepFlight
	g := &s.steps
	if s.cfg.CoalesceSteps {
		g.mu.Lock()
		if current := g.active[id]; current != nil {
			current.joined++
			g.mu.Unlock()
			select {
			case <-current.done:
				return current.receipt, current.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if g.active == nil {
			g.active = make(map[string]*stepFlight)
		}
		leader = &stepFlight{done: make(chan struct{}), err: errUncertain}
		g.active[id] = leader
		g.mu.Unlock()
	}

	// Never wait for the workflow lock while holding the group lock. Complete
	// a started decision even if the original HTTP caller disappears.
	s.mu.Lock()
	defer s.mu.Unlock()
	if leader != nil {
		defer func() {
			g.mu.Lock()
			delete(g.active, id)
			close(leader.done)
			g.mu.Unlock()
		}()
	}
	receipt, changed, err := s.supervisedStepLocked(id)
	if err == nil && changed {
		s.broadcast(s.snapshotLocked())
	}
	if leader != nil {
		leader.receipt, leader.err = receipt, err
	}
	return receipt, err
}
