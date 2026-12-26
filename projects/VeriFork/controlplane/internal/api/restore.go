package api

import (
	"errors"
	"os"
)

// Include the exact supervisor decision and both worker files. One WAL alone
// cannot identify a pending decision, the selected tenant or the active seal.
// The empty lease file is required separately by the loader.
func checkpointDigest(metadata, journal, superblock []byte) string {
	return digestOf([]byte("verifork-cold-v1\n" + digestOf(metadata) + "\n" +
		digestOf(journal) + "\n" + digestOf(superblock) + "\n"))
}

// Called under the directory and supervisor leases before launching a worker.
// A pending operation needs normal supervised reconciliation on an isolated
// working copy before it can become a finalized recovery point.
func (g *guard) verifySelection(expected string) error {
	if g.d.Pending != "" {
		return errors.New("restore requires a settled supervisor decision")
	}
	if info, err := g.lease.Stat(); err != nil || info.Size() != 0 {
		return errUncertain
	}
	parts := []struct {
		file *os.File
		max  int64
	}{{g.metadata, 4096}, {g.journal, maxWorkflowBytes}, {g.superblock, 1024}}
	var data [3][]byte
	for i, part := range parts {
		raw, err := readBounded(part.file, part.max)
		if err != nil {
			return errUncertain
		}
		data[i] = raw
	}
	if checkpointDigest(data[0], data[1], data[2]) != expected {
		return errors.New("selected recovery point mismatch")
	}
	return nil
}
