package api

// Read-only recognition of the v2 worker journal. The worker remains the only
// writer. A known digest pins all earlier bytes. For an in-flight named step,
// exactly zero through five *whole* expected records may follow them.
import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

const (
	maxWorkflowBytes = 32 << 20
	walMagic         = 0x5646574c
	forkRecord       = 1
	putRecord        = 2
	fileRecord       = 4
	commitRecord     = 8
)

type boundary struct {
	Size, LSN, Branches, Tick, CursorVersion, LastWinner uint64
	StateHash                                            uint64
	SHA256                                               string
}

type decision struct {
	Format  int
	Tenant  string
	Seed    uint64
	Head    boundary
	Pending string
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (d decision) receipt() StepReceipt {
	return StepReceipt{RequestID: d.Pending, Tick: d.Head.Tick + 1, BranchID: d.Head.Branches + 1}
}

// Match kernel.cpp and wal.cpp exactly, including the cursor's independent
// version number. Old v2 ticks do not increment the cursor version.
func (d decision) transition(legacy bool) [][]byte {
	h := d.Head
	branch, tick := h.Branches+1, h.Tick+1
	group := 1001 + h.LSN
	if legacy {
		group = 1000 + tick
	}
	records := make([][]byte, 0, 5)
	add := func(kind uint16, payload []byte) {
		w := wire.NewByteWriter(40 + len(payload))
		w.Uint32(walMagic)
		w.Uint16(1)
		w.Uint16(kind)
		w.Uint64(h.LSN + 1 + uint64(len(records)))
		w.Uint64(branch)
		w.Uint64(1)
		w.Bytes(payload)
		w.Uint32(wire.ComputeCRC32C(w.Out()))
		records = append(records, w.Out())
	}
	put := func(key, value string, version uint64) {
		w := wire.NewByteWriter(20 + len(key) + len(value))
		w.Uint32(0)
		w.Uint64(version)
		w.String(key)
		w.String(value)
		add(putRecord, w.Out())
	}
	w := wire.NewByteWriter(24)
	w.Uint64(1)
	w.Uint64(group)
	w.Uint64(branch)
	add(forkRecord, w.Out())
	put(tickKey(tick), tickValue(tick), 1)
	if !legacy {
		position, _ := json.Marshal(cursor{Seed: d.Seed, Tick: tick, BranchID: branch})
		put(cursorKey, string(position), h.CursorVersion+1)
		if d.Pending != "" {
			receipt, _ := json.Marshal(d.receipt())
			put(receiptPrefix+d.Pending, string(receipt), 1)
		}
	}
	c := wire.NewByteWriter(16)
	c.Uint64(group)
	c.Uint64(branch)
	add(commitRecord, c.Out())
	return records
}

func (d decision) classify(raw []byte) (boundary, bool, error) {
	old := d.Head
	if old.Size > uint64(len(raw)) || old.LSN > old.Size/40 || old.Branches == 0 ||
		old.LastWinner == 0 || old.LastWinner > old.Branches || old.Branches > old.LSN+1 || old.Tick >= old.Branches || old.CursorVersion > old.Tick ||
		digestOf(raw[:old.Size]) != old.SHA256 {
		return boundary{}, false, errUncertain
	}
	tail := raw[old.Size:]
	if len(tail) == 0 {
		return old, false, nil
	}
	if !validRequestID.MatchString(d.Pending) {
		return boundary{}, false, errUncertain
	}
	next := old
	next.Branches++
	next.StateHash = 0 // Supplied by the freshly verified worker after replay.
	next.Size = uint64(len(raw))
	next.SHA256 = digestOf(raw)
	records := d.transition(false)
	for i, record := range records {
		if !bytes.HasPrefix(tail, record) {
			return boundary{}, false, errUncertain
		}
		tail = tail[len(record):]
		next.LSN++
		if len(tail) == 0 {
			committed := i == len(records)-1
			if committed {
				next.Tick++
				next.LastWinner = next.Branches
				next.CursorVersion++
			}
			return next, committed, nil
		}
	}
	return boundary{}, false, errUncertain
}

// An explicit import is restricted to complete old daemon workflow steps
// and ordinary root KV/VFS saves. Never bless an orphaned or unknown branch
// simply because a worker can parse it. The caller must also pin the old WAL.
func importBoundary(raw []byte, seed uint64) (boundary, error) {
	h := boundary{Branches: 1, LastWinner: 1, Size: uint64(len(raw)), SHA256: digestOf(raw)}
	seen := make(map[string]bool)
	read := func() ([]byte, error) {
		if len(raw) < 40 {
			return nil, errUncertain
		}
		le := binary.LittleEndian
		n := le.Uint32(raw[32:])
		if le.Uint32(raw) != walMagic || le.Uint16(raw[4:]) != 1 ||
			le.Uint64(raw[8:]) != h.LSN+1 || le.Uint64(raw[24:]) != 1 ||
			n > wire.MaxFramePayloadBytes || int(n) > len(raw)-40 {
			return nil, errUncertain
		}
		rec := raw[:40+n]
		if le.Uint32(rec[36+n:]) != wire.ComputeCRC32C(rec[:36+n]) {
			return nil, errUncertain
		}
		raw = raw[len(rec):]
		h.LSN++
		return rec, nil
	}
	for len(raw) > 0 {
		d := decision{Seed: seed, Head: h}
		rec, err := read()
		if err != nil {
			return boundary{}, err
		}
		kind := binary.LittleEndian.Uint16(rec[6:])
		if kind == putRecord || kind == fileRecord {
			key, ok := recordKey(rec)
			if !ok || binary.LittleEndian.Uint64(rec[16:]) != 1 || (kind == putRecord && strings.HasPrefix(key, "wf/")) {
				return boundary{}, errUncertain
			}
			continue
		}
		if kind != forkRecord {
			return boundary{}, errUncertain
		}
		group := [][]byte{rec}
		for kind != commitRecord {
			if len(group) >= 5 {
				return boundary{}, errUncertain
			}
			rec, err = read()
			if err != nil {
				return boundary{}, err
			}
			kind = binary.LittleEndian.Uint16(rec[6:])
			group = append(group, rec)
		}
		legacy := len(group) == 3
		if legacy && h.CursorVersion != 0 {
			return boundary{}, errUncertain
		}
		if len(group) == 5 {
			key, ok := recordKey(group[3])
			d.Pending = strings.TrimPrefix(key, receiptPrefix)
			if !ok || key == d.Pending || !validRequestID.MatchString(d.Pending) || seen[d.Pending] {
				return boundary{}, errUncertain
			}
			seen[d.Pending] = true
		}
		want := d.transition(legacy)
		if len(want) != len(group) {
			return boundary{}, errUncertain
		}
		for i, expected := range want {
			if !bytes.Equal(group[i], expected) {
				return boundary{}, errUncertain
			}
		}
		h.Branches++
		h.LastWinner = h.Branches
		h.Tick++
		if !legacy {
			h.CursorVersion++
		}
	}
	return h, nil
}

func recordKey(record []byte) (string, bool) {
	if len(record) < 60 {
		return "", false
	}
	p := wire.NewByteReader(record[36 : len(record)-4])
	taint, e1 := p.Uint32()
	_, e2 := p.Uint64()
	key, e3 := p.String()
	_, e4 := p.String()
	return key, taint == 0 && e1 == nil && e2 == nil && e3 == nil && e4 == nil && key != "" && p.Remaining() == 0
}

// Mirror the worker's active generation choice. A pending write can legitimately
// leave either the prior seal or a seal for this exact candidate. A clean
// boundary always requires a full-state seal, including the matching hash.
type walSeal struct {
	Generation, LSN, Winner, Epoch, Hash, Size uint64
}

func activeSeal(raw []byte) (walSeal, error) {
	if len(raw) != 1024 {
		return walSeal{}, errUncertain
	}
	le := binary.LittleEndian
	var best walSeal
	for i := 0; i < 2; i++ {
		slot := raw[512*i : 512*(i+1)]
		if le.Uint32(slot) != 0x56465342 || le.Uint32(slot[4:]) != 1 ||
			le.Uint32(slot[508:]) != wire.ComputeCRC32C(slot[:508]) {
			continue
		}
		gen := le.Uint64(slot[8:])
		if gen == 0 {
			continue
		}
		if gen%2 != uint64(i) || gen == ^uint64(0) {
			return walSeal{}, errUncertain
		}
		if gen > best.Generation {
			best = walSeal{Generation: gen, LSN: le.Uint64(slot[16:]), Winner: le.Uint64(slot[24:]),
				Epoch: le.Uint64(slot[32:]), Hash: le.Uint64(slot[40:]), Size: le.Uint64(slot[48:])}
		}
	}
	if best.Generation == 0 || best.Epoch != 1 {
		return walSeal{}, errUncertain
	}
	return best, nil
}

func (seal walSeal) covers(h boundary) bool {
	return seal.LSN == h.LSN && seal.Winner == h.LastWinner && seal.Size == h.Size
}
