package traffic

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func insertRow(t testing.TB, tr *Traffic, verb, id string, ts int64, host, method string, status int) {
	t.Helper()
	if _, err := tr.db.Exec(verb+` INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,'/','http://x/',?,'text/html',0,0,'')`, id, ts, host, method, status); err != nil {
		t.Fatal(err)
	}
}

// Host counts must equal what a full count of exchanges gives after every kind
// of write.
func TestHostStatsMatchExchanges(t *testing.T) {
	tr, _ := openTraffic(t)
	check := func(step string) {
		t.Helper()
		got, err := tr.Hosts()
		if err != nil {
			t.Fatal(err)
		}
		rows, err := tr.db.Query(`SELECT host, COUNT(*) FROM exchanges GROUP BY host ORDER BY MAX(ts) DESC, host`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var want []HostCount
		total := 0
		for rows.Next() {
			var h HostCount
			if err := rows.Scan(&h.Host, &h.Count); err != nil {
				t.Fatal(err)
			}
			want = append(want, h)
			total += h.Count
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: hosts = %v, want %v", step, got, want)
		}
		if n, err := tr.Count(); err != nil || n != total {
			t.Fatalf("%s: count = %d, %v; want %d", step, n, err, total)
		}
	}
	check("empty")
	for i := range 6 {
		insertRow(t, tr, "INSERT", fmt.Sprintf("a%d", i), int64(100+i), "a.example", "GET", 200)
		insertRow(t, tr, "INSERT", fmt.Sprintf("b%d", i), int64(200+i), "b.example", "GET", 200)
	}
	check("insert")
	insertRow(t, tr, "INSERT OR IGNORE", "a0", 900, "a.example", "GET", 200)
	check("ignored insert")
	insertRow(t, tr, "INSERT", "dup", 299, "only.example", "GET", 200)
	check("single-exchange host")
	for _, host := range []string{"a.example", "c.example", "d.example"} {
		if err := tr.insertExchange("dup", 300, host, "GET", "/", "http://x/", 200, "text/html", 0, 0, "", storedBody{}, "", storedBody{}); err != nil {
			t.Fatal(err)
		}
		check("replace into " + host)
	}
	if _, err := tr.db.Exec(`DELETE FROM exchanges WHERE id='b5'`); err != nil {
		t.Fatal(err)
	}
	check("delete newest")
	if _, err := tr.DeleteOlderThan(103); err != nil {
		t.Fatal(err)
	}
	check("retention")
	if _, err := tr.DeleteHostsExact([]string{"b.example"}); err != nil {
		t.Fatal(err)
	}
	check("delete host")
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	check("delete all")
}

// An index written before host_stats existed is counted on the first open.
func TestHostStatsBackfillOnUpgrade(t *testing.T) {
	dir := t.TempDir()
	old := openLegacyIndex(t, dir)
	for i := range 3 {
		insertRow(t, &Traffic{db: old}, "INSERT", fmt.Sprintf("x%d", i), int64(i), "old.example", "GET", 200)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hosts, err := tr.Hosts()
		tr.Close()
		if err != nil || !slices.Equal(hosts, []HostCount{{Host: "old.example", Count: 3}}) {
			t.Fatalf("hosts = %v, %v; want old.example 3", hosts, err)
		}
	}
}

// A host-filtered list pages through the same rows in the same order as sorting
// every matching exchange.
func TestHostFilteredPagesAreOrdered(t *testing.T) {
	tr, _ := openTraffic(t)
	for i := range 60 {
		insertRow(t, tr, "INSERT", fmt.Sprintf("%03d", (i*37)%60), int64(i/7), fmt.Sprintf("h%d.example", i%5), "GET", 200)
	}
	for _, q := range []PageQuery{
		{Hosts: []string{"h1.example", "h3.example", "none.example"}},
		{Host: "example"},
		{Host: "h2"},
	} {
		for _, order := range []string{"desc", "asc"} {
			q.RespMin, q.RespMax, q.Order = -1, -1, order
			where, args := tr.pageWhere(q)
			rows, err := tr.db.Query(`SELECT id FROM exchanges`+where+` ORDER BY ts `+order+`, id DESC`, args...)
			if err != nil {
				t.Fatal(err)
			}
			var want, got []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				want = append(want, id)
			}
			rows.Close()
			for page := 0; ; page++ {
				ex, total, err := tr.Page(q, page, 7)
				if err != nil || total != len(want) {
					t.Fatalf("page %d: total = %d, %v; want %d", page, total, err, len(want))
				}
				if len(ex) == 0 {
					break
				}
				for _, e := range ex {
					got = append(got, e.ID)
				}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%+v: got %v, want %v", q, got, want)
			}
		}
	}
}

func TestListFiltersWalkTimeOrderedIndex(t *testing.T) {
	tr, _ := openTraffic(t)
	for name, tc := range map[string]struct {
		q     PageQuery
		index string
	}{
		"status": {PageQuery{Status: "404"}, "idx_ex_status_ts"},
		"class":  {PageQuery{Status: "4xx"}, "idx_ex_status_class_ts"},
		"method": {PageQuery{Method: "POST"}, "idx_ex_method_ts"},
	} {
		tc.q.RespMin, tc.q.RespMax = -1, -1
		where, args := tr.pageWhere(tc.q)
		plan := queryPlan(t, tr, `SELECT id FROM exchanges`+where+` ORDER BY ts DESC, id DESC LIMIT 50`, args...)
		if !strings.Contains(plan, tc.index) || strings.Contains(plan, "B-TREE FOR ORDER BY") {
			t.Errorf("%s filter should walk %s in ts order:\n%s", name, tc.index, plan)
		}
	}
}

func TestPageStopsWithContext(t *testing.T) {
	tr, _ := openTraffic(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := tr.PageContext(ctx, PageQuery{RespMin: -1, RespMax: -1}, 0, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// waitIndexed blocks until the background indexer has no work left.
func waitIndexed(t testing.TB, tr *Traffic) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var n int
		if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d exchanges still not indexed", n)
		}
		time.Sleep(time.Millisecond)
	}
}
