package store

import (
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/officedeny"
)

// The office deny list's fetched sources (spec §1.3) are platform reference data in
// office_denylist (prefixes) and office_denylist_sources (fetched_at, digest). The runtime
// fetch is their only writer: nothing ships in the binary. A source is replaced whole,
// together with its fetched_at, in one transaction; a failed fetch never reaches here, so
// the last good copy is never replaced by nothing.

// officeDenyBatch bounds one multi-row INSERT.
const officeDenyBatch = 500

// ReplaceOfficeDenySource stores one fetched source, stamped with the database's clock
// (databaseClock) in the write: a replica whose own clock runs fast or slow can neither
// store a future fetch time, which would make every other replica fetch again, nor an old
// one. An unchanged digest only moves fetched_at; otherwise the source's prefixes are
// replaced atomically.
func (s *Store) ReplaceOfficeDenySource(f *officedeny.Fetched) error {
	return s.replaceOfficeDenySource(f, s.databaseClock)
}

// ReplaceOfficeDenySourceAtForTest stores a source as fetched at a chosen time, for tests
// that need a list of a given age.
func (s *Store) ReplaceOfficeDenySourceAtForTest(f *officedeny.Fetched, at time.Time) error {
	return s.replaceOfficeDenySource(f, fixedOfficeClock(at))
}

// DatabaseNow reads the database's clock, the one every replica shares.
func (s *Store) DatabaseNow() (time.Time, error) { return s.databaseClock(s.rdb) }

func (s *Store) replaceOfficeDenySource(f *officedeny.Fetched, clock officeClock) error {
	if f == nil || f.Source == "" || len(f.Prefixes) == 0 {
		return errors.New("store: an office deny source needs prefixes")
	}
	return s.writeOfficeDenySource(f.Source, f.Prefixes, f.Digest, clock)
}

func (s *Store) writeOfficeDenySource(name string, prefixes []netip.Prefix, digest string, clock officeClock) error {
	// A global writer of platform reference tables only: no org rows, no other table.
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	at, err := clock(tx)
	if err != nil {
		return err
	}
	var stored string
	err = tx.QueryRow(`SELECT digest FROM office_denylist_sources WHERE source=?`, name).Scan(&stored)
	switch {
	case err == nil && stored == digest:
		if _, err := tx.Exec(`UPDATE office_denylist_sources SET fetched_at=? WHERE source=?`, at.UTC().Truncate(time.Microsecond), name); err != nil {
			return err
		}
		return tx.Commit()
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if _, err := tx.Exec(`DELETE FROM office_denylist WHERE source=?`, name); err != nil {
		return err
	}
	for i := 0; i < len(prefixes); i += officeDenyBatch {
		chunk := prefixes[i:min(i+officeDenyBatch, len(prefixes))]
		args := make([]any, 0, 2*len(chunk))
		for _, p := range chunk {
			args = append(args, name, p.String())
		}
		if _, err := tx.Exec(`INSERT INTO office_denylist(source,prefix) VALUES `+strings.TrimSuffix(strings.Repeat("(?,?),", len(chunk)), ",")+` ON CONFLICT DO NOTHING`, args...); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO office_denylist_sources(source,fetched_at,digest) VALUES(?,?,?)
 ON CONFLICT(source) DO UPDATE SET fetched_at=excluded.fetched_at, digest=excluded.digest`, name, at.UTC().Truncate(time.Microsecond), digest); err != nil {
		return err
	}
	return tx.Commit()
}

// OfficeDenyState is a stored source's age and digest.
type OfficeDenyState struct {
	Source    string
	FetchedAt time.Time
	Digest    string
}

// OfficeDenyStates reads every stored source's age and digest: what replicas poll on their
// 15 s tick to know when to reload the list.
func (s *Store) OfficeDenyStates() ([]OfficeDenyState, error) {
	rows, err := s.rdb.Query(`SELECT source, fetched_at, digest FROM office_denylist_sources ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OfficeDenyState
	for rows.Next() {
		var st OfficeDenyState
		if err := rows.Scan(&st.Source, &st.FetchedAt, &st.Digest); err != nil {
			return nil, err
		}
		st.FetchedAt = st.FetchedAt.UTC()
		out = append(out, st)
	}
	return out, rows.Err()
}

// OfficeDenyList reads every stored source with its prefixes, in one snapshot.
func (s *Store) OfficeDenyList() ([]officedeny.SourceData, error) {
	tx, err := s.rdb.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT source, fetched_at, digest FROM office_denylist_sources ORDER BY source`)
	if err != nil {
		return nil, err
	}
	var out []officedeny.SourceData
	index := map[string]int{}
	for rows.Next() {
		var src officedeny.SourceData
		if err := rows.Scan(&src.Name, &src.FetchedAt, &src.Digest); err != nil {
			rows.Close()
			return nil, err
		}
		src.FetchedAt = src.FetchedAt.UTC()
		index[src.Name] = len(out)
		out = append(out, src)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	prefixes, err := tx.Query(`SELECT source, prefix FROM office_denylist`)
	if err != nil {
		return nil, err
	}
	defer prefixes.Close()
	for prefixes.Next() {
		var name, raw string
		if err := prefixes.Scan(&name, &raw); err != nil {
			return nil, err
		}
		i, ok := index[name]
		if !ok {
			continue
		}
		if p, err := netip.ParsePrefix(raw); err == nil {
			out[i].Prefixes = append(out[i].Prefixes, p)
		}
	}
	return out, prefixes.Err()
}
