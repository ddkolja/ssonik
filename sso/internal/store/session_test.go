package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLoginTokenSingleUse(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	raw, err := s.CreateLoginToken(ctx, "A@Example.com")
	if err != nil {
		t.Fatal(err)
	}
	email, uid, err := s.ConsumeLoginToken(ctx, raw)
	if err != nil || email != "a@example.com" || uid != "" {
		t.Fatalf("email=%q uid=%q err=%v", email, uid, err)
	}
	if _, _, err := s.ConsumeLoginToken(ctx, raw); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("повторное использование: %v", err)
	}
	if _, _, err := s.ConsumeLoginToken(ctx, "bogus"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("левый токен: %v", err)
	}
}

func TestLoginTokenExpired(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	raw, _ := s.CreateLoginToken(ctx, "a@example.com")
	if _, err := testPool.Exec(ctx, `UPDATE sso_login_token SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeLoginToken(ctx, raw); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("просроченный токен: %v", err)
	}
}

func TestCreateUserRequiresEmail(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	tg, err := s.CreateUserWithIdentity(ctx, "telegram", "t-1", "", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if !tg.EmailRequired || tg.EmailVerified {
		t.Fatalf("telegram без почты: required=%v verified=%v", tg.EmailRequired, tg.EmailVerified)
	}
	em, err := s.CreateUserWithIdentity(ctx, "email", "e@example.com", "e@example.com", true, "")
	if err != nil {
		t.Fatal(err)
	}
	if em.EmailRequired || !em.EmailVerified {
		t.Fatalf("вход по почте: required=%v verified=%v", em.EmailRequired, em.EmailVerified)
	}
}

func TestAttachEmail(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	u, err := s.CreateUserWithIdentity(ctx, "telegram", "t-2", "", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AttachEmail(ctx, u.ID, "X@Example.com"); err != nil {
		t.Fatal(err)
	}
	got, err := s.User(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != "x@example.com" || !got.EmailVerified || got.EmailRequired {
		t.Fatalf("после привязки: %+v", got)
	}
	if v, err := s.FindUserByIdentity(ctx, "email", "x@example.com"); err != nil || v.ID != u.ID {
		t.Fatalf("identity email: %v %v", v, err)
	}
	// занятую почту не перехватываем
	u2, err := s.CreateUserWithIdentity(ctx, "telegram", "t-3", "", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AttachEmail(ctx, u2.ID, "x@example.com"); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("чужую почту привязали: %v", err)
	}
}

func TestSessionExpiry(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	u, err := s.CreateUserWithIdentity(ctx, "email", "a@example.com", "a@example.com", true, "A")
	if err != nil {
		t.Fatal(err)
	}
	tok, csrf, err := s.CreateSession(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	uid, c2, err := s.Session(ctx, tok)
	if err != nil || uid != u.ID || c2 != csrf {
		t.Fatalf("session: %v %v %v", uid, c2, err)
	}
	if _, err := testPool.Exec(ctx, `UPDATE sso_session SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Session(ctx, tok); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("просроченная сессия: %v", err)
	}
	tok2, _, _ := s.CreateSession(ctx, u.ID, time.Hour)
	if err := s.DeleteUserSessions(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Session(ctx, tok2); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("после DeleteUserSessions: %v", err)
	}
}

func TestIdentityLookupAndVerifiedEmailOnly(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	u, err := s.CreateUserWithIdentity(ctx, "google", "g1", "x@example.com", true, "X")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.FindUserByIdentity(ctx, "google", "g1")
	if err != nil || got.ID != u.ID {
		t.Fatalf("find identity: %v %v", got, err)
	}
	if _, err := s.FindUserByIdentity(ctx, "google", "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("нет идентичности: %v", err)
	}
	if v, err := s.FindUserByVerifiedEmail(ctx, "X@example.com"); err != nil || v.ID != u.ID {
		t.Fatalf("verified email: %v %v", v, err)
	}
	// неподтверждённая почта (telegram без почты не создаёт связи)
	u2, err := s.CreateUserWithIdentity(ctx, "telegram", "42", "y@example.com", false, "Y")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.FindUserByVerifiedEmail(ctx, "y@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("неподтверждённая почта не должна находиться: %v", err)
	}
	if err := s.SetUserEmailVerified(ctx, u2.ID, "y@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FindUserByVerifiedEmail(ctx, "y@example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestCreateUserWithIdentityRace(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a, err := s.CreateUserWithIdentity(ctx, "telegram", "7", "", false, "T")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateUserWithIdentity(ctx, "telegram", "7", "", false, "T")
	if err != nil || b.ID != a.ID {
		t.Fatalf("повторное создание должно вернуть того же пользователя: %v %v", b, err)
	}
}
