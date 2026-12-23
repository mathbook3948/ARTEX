package traffic

import (
	"database/sql/driver"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"modernc.org/sqlite"
)

// ftsPendingSchema holds index text that is committed with its exchange but not
// yet in ex_fts. A crash or kill loses nothing: Open queues what is left.
const ftsPendingSchema = `CREATE TABLE IF NOT EXISTS ex_fts_pending (
  rowid   INTEGER PRIMARY KEY,
  id      TEXT NOT NULL,
  content TEXT NOT NULL
);`

// containsFoldFunc is the SQL function searching text that is not indexed yet. It
// folds case beyond ASCII, as the trigram index does and LIKE does not.
const containsFoldFunc = "artex_contains_fold"

func init() {
	sqlite.MustRegisterDeterministicScalarFunction(containsFoldFunc, 2, containsFold)
}

// containsFold reports whether args[0] contains args[1], which is already lower
// case.
func containsFold(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	text, ok := args[0].(string)
	term, ok2 := args[1].(string)
	if !ok || !ok2 {
		return nil, fmt.Errorf("%s: want two text arguments, got %T and %T", containsFoldFunc, args[0], args[1])
	}
	return strings.Contains(strings.ToLower(text), term), nil
}

type ftsJob struct {
	rowid int64
	id    string
}

// ftsQueue writes the full-text index on one background goroutine. Trigram
// indexing is almost all of the cost of recording a large text body, and the
// proxy records before it replies, so inline indexing held the client for it.
// The text waits in ex_fts_pending, so jobs are only (rowid, id), and
// ftsFilter searches it there too, so a search sees every recorded exchange.
type ftsQueue struct {
	t      *Traffic
	mu     sync.Mutex
	cond   *sync.Cond
	jobs   []ftsJob
	closed bool
	exited chan struct{}
}

func newFTSQueue(t *Traffic) *ftsQueue {
	q := &ftsQueue{t: t, exited: make(chan struct{})}
	q.cond = sync.NewCond(&q.mu)
	go q.run()
	return q
}

// resume queues the entries a previous process committed but never indexed.
func (q *ftsQueue) resume() {
	rows, err := q.t.db.Query(`SELECT rowid, id FROM ex_fts_pending ORDER BY rowid`)
	if err != nil {
		slog.Error("[traffic] failed to read pending full-text entries", "err", err)
		return
	}
	var jobs []ftsJob
	for rows.Next() {
		var j ftsJob
		if err := rows.Scan(&j.rowid, &j.id); err == nil {
			jobs = append(jobs, j)
		}
	}
	rows.Close()
	if len(jobs) > 0 {
		slog.Info("[traffic] indexing exchanges left unindexed by the last run", "count", len(jobs))
	}
	for _, j := range jobs {
		q.add(j)
	}
}

func (q *ftsQueue) add(j ftsJob) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return // still in ex_fts_pending; the next Open indexes it
	}
	q.jobs = append(q.jobs, j)
	q.cond.Broadcast()
}

// close stops the worker after the entry it is writing. Queued entries stay in
// ex_fts_pending, so shutdown time does not grow with the backlog.
func (q *ftsQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
	<-q.exited
}

func (q *ftsQueue) run() {
	defer close(q.exited)
	for {
		q.mu.Lock()
		for len(q.jobs) == 0 && !q.closed {
			q.cond.Wait()
		}
		if q.closed {
			q.mu.Unlock()
			return
		}
		j := q.jobs[0]
		q.jobs = q.jobs[1:]
		q.mu.Unlock()

		q.index(j)
	}
}

// index moves one entry from ex_fts_pending into ex_fts. The join skips an
// exchange deleted after it was queued, or whose rowid now belongs to another
// exchange.
func (q *ftsQueue) index(j ftsJob) {
	q.t.wmu.Lock()
	defer q.t.wmu.Unlock()
	tx, err := q.t.db.Begin()
	if err != nil {
		slog.Error("[traffic] failed to write full-text index", "exchange", j.id, "err", err)
		return
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content)
SELECT p.rowid, p.content FROM ex_fts_pending p JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id
WHERE p.rowid=? AND p.id=?`, j.rowid, j.id); err != nil {
		slog.Error("[traffic] failed to write full-text index", "exchange", j.id, "err", err)
		return
	}
	if _, err := tx.Exec(`DELETE FROM ex_fts_pending WHERE rowid=? AND id=?`, j.rowid, j.id); err != nil {
		slog.Error("[traffic] failed to clear pending full-text entry", "exchange", j.id, "err", err)
		return
	}
	if err := tx.Commit(); err != nil {
		slog.Error("[traffic] failed to write full-text index", "exchange", j.id, "err", err)
	}
}
