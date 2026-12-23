package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// hostStatsSchema keeps the exchange count and newest capture of every host. The
// traffic page shows the total and the host list on every refresh; counting them
// from exchanges reads whole indexes whose pages lie scattered between the
// bodies, which takes seconds to minutes on a slow disk. Triggers maintain the
// table, so every writer keeps it exact.
const hostStatsSchema = `CREATE TABLE host_stats (
  host TEXT PRIMARY KEY NOT NULL,
  n    INTEGER NOT NULL,
  last INTEGER NOT NULL
) WITHOUT ROWID;
INSERT INTO host_stats(host,n,last)
SELECT COALESCE(host,''), COUNT(*), COALESCE(MAX(ts),0) FROM exchanges GROUP BY COALESCE(host,'');
CREATE TRIGGER trg_ex_host_stats_insert AFTER INSERT ON exchanges BEGIN
  INSERT INTO host_stats(host,n,last) VALUES(COALESCE(NEW.host,''),1,COALESCE(NEW.ts,0))
  ON CONFLICT(host) DO UPDATE SET n=n+1, last=MAX(last,excluded.last);
END;
CREATE TRIGGER trg_ex_host_stats_delete AFTER DELETE ON exchanges BEGIN
  UPDATE host_stats SET n=n-1, last=CASE WHEN COALESCE(OLD.ts,0)>=last
    THEN COALESCE((SELECT MAX(ts) FROM exchanges WHERE host=OLD.host),0) ELSE last END
  WHERE host=COALESCE(OLD.host,'');
  DELETE FROM host_stats WHERE host=COALESCE(OLD.host,'') AND n<=0;
END;`

// ensureHostStats creates host_stats, filled from the exchanges already there,
// and its triggers in one transaction.
func ensureHostStats(ctx context.Context, conn *sql.Conn) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var have int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='host_stats'`).Scan(&have); err != nil {
		return err
	}
	if have > 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, hostStatsSchema); err != nil {
		return fmt.Errorf("create host counts: %w", err)
	}
	return tx.Commit()
}

// uncountReplaced takes the exchange that an INSERT OR REPLACE of id is about to
// overwrite out of host_stats: SQLite fires no delete trigger for a replaced row.
func uncountReplaced(tx *sql.Tx, id string) error {
	var host string
	var ts int64
	err := tx.QueryRow(`SELECT COALESCE(host,''), COALESCE(ts,0) FROM exchanges WHERE id=?`, id).Scan(&host, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE host_stats SET n=n-1, last=CASE WHEN ?>=last
THEN COALESCE((SELECT MAX(ts) FROM exchanges WHERE host=? AND id<>?),0) ELSE last END WHERE host=?`, ts, host, id, host); err != nil {
		return err
	}
	_, err = tx.Exec(`DELETE FROM host_stats WHERE host=? AND n<=0`, host)
	return err
}
