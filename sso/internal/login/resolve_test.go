package login

import (
	"context"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dieza.net/sso/internal/store"
)

func testStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := os.Getenv("SSO_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SSO_TEST_DATABASE_URL не задан")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(context.Background(), `TRUNCATE sso_session, sso_login_token, sso_identity, sso_user CASCADE`); err != nil {
		t.Fatal(err)
	}
	return store.New(pool, time.Minute, time.Minute, time.Hour)
}

func TestResolveByVerifiedEmail(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	a, err := Resolve(ctx, st, Identity{Provider: "email", Subject: "a@example.com", Email: "a@example.com", EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Resolve(ctx, st, Identity{Provider: "google", Subject: "g1", Email: "A@Example.com", EmailVerified: true, Name: "A"})
	if err != nil || b.ID != a.ID {
		t.Fatalf("google с той же подтверждённой почтой должен склеиться: %v %v", b, err)
	}
	// теперь вход по google-идентичности находит того же пользователя без почты
	c, err := Resolve(ctx, st, Identity{Provider: "google", Subject: "g1"})
	if err != nil || c.ID != a.ID {
		t.Fatalf("повторный вход: %v %v", c, err)
	}
}

func TestResolveNoLinkByUnverifiedEmail(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	a, _ := Resolve(ctx, st, Identity{Provider: "email", Subject: "v@example.com", Email: "v@example.com", EmailVerified: true})
	// apple relay / неподтверждённая почта той же строки — не склеивать
	b, err := Resolve(ctx, st, Identity{Provider: "apple", Subject: "ap1", Email: "v@example.com", EmailVerified: false})
	if err != nil || b.ID == a.ID {
		t.Fatalf("неподтверждённая почта не должна склеивать: %v %v", b, err)
	}
	// и наоборот: подтверждённая почта не склеивается с пользователем, чья почта не подтверждена
	tg, _ := Resolve(ctx, st, Identity{Provider: "telegram", Subject: "5", Email: "t@example.com", EmailVerified: false})
	g, err := Resolve(ctx, st, Identity{Provider: "google", Subject: "g2", Email: "t@example.com", EmailVerified: true})
	if err != nil || g.ID == tg.ID {
		t.Fatalf("пользователь с неподтверждённой почтой не должен быть присвоен: %v %v", g, err)
	}
}

func TestResolveRace(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	run := func(id Identity) []string {
		var wg sync.WaitGroup
		ids := make([]string, 8)
		for i := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				u, err := Resolve(ctx, st, id)
				if err != nil {
					t.Error(err)
					return
				}
				ids[i] = strconv.FormatInt(u.ID, 10)
			}()
		}
		wg.Wait()
		return ids
	}
	for _, id := range run(Identity{Provider: "telegram", Subject: "99", Name: "T"}) {
		if id == "" {
			t.FailNow()
		}
	}
	ids := run(Identity{Provider: "telegram", Subject: "100", Name: "T"})
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("гонка создала разных пользователей: %v", ids)
		}
	}
	// гонка двух провайдеров с одной подтверждённой почтой
	var wg sync.WaitGroup
	res := make([]int64, 2)
	for i, p := range []string{"google", "email"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, err := Resolve(ctx, st, Identity{Provider: p, Subject: p + "-x", Email: "race@example.com", EmailVerified: true})
			if err != nil {
				t.Error(err)
				return
			}
			res[i] = u.ID
		}()
	}
	wg.Wait()
	if res[0] != res[1] {
		t.Fatalf("одна подтверждённая почта — один пользователь: %v", res)
	}
}
