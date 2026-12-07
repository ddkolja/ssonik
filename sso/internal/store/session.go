package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrTokenInvalid = errors.New("токен недействителен")
	ErrNotFound     = errors.New("не найдено")
)

const loginTokenTTL = 15 * time.Minute

type User struct {
	ID            int64
	Subject       string
	Email         string
	EmailVerified bool
	EmailRequired bool
	Name          string
	LegacyWPID    *int64
}

func randToken() (string, []byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	raw := base64.RawURLEncoding.EncodeToString(b)
	return raw, hashToken(raw), nil
}

func hashToken(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}

func newSubject() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// --- сессии SSO ---

func (s *Store) CreateSession(ctx context.Context, userID int64, ttl time.Duration) (token, csrf string, err error) {
	raw, h, err := randToken()
	if err != nil {
		return "", "", err
	}
	csrf, _, err = randToken()
	if err != nil {
		return "", "", err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO sso_session (token_hash, user_id, csrf, expires_at) VALUES ($1,$2,$3,$4)`,
		h, userID, csrf, time.Now().Add(ttl))
	if err != nil {
		return "", "", err
	}
	return raw, csrf, nil
}

func (s *Store) Session(ctx context.Context, token string) (userID int64, csrf string, err error) {
	err = s.pool.QueryRow(ctx, `SELECT user_id, csrf FROM sso_session WHERE token_hash=$1 AND expires_at>now()`,
		hashToken(token)).Scan(&userID, &csrf)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", ErrTokenInvalid
	}
	return userID, csrf, err
}

func (s *Store) DeleteSession(ctx context.Context, token string) error {
	return s.exec(ctx, `DELETE FROM sso_session WHERE token_hash=$1`, hashToken(token))
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	return s.exec(ctx, `DELETE FROM sso_session WHERE user_id=$1`, userID)
}

// --- одноразовые ссылки входа по почте ---

func (s *Store) CreateLoginToken(ctx context.Context, email string) (string, error) {
	return s.createLoginToken(ctx, email, 0)
}

// CreateLoginTokenForUser — ссылка, которая не входит в аккаунт по почте, а привязывает почту к userID.
func (s *Store) CreateLoginTokenForUser(ctx context.Context, email string, userID int64) (string, error) {
	return s.createLoginToken(ctx, email, userID)
}

func (s *Store) createLoginToken(ctx context.Context, email string, userID int64) (string, error) {
	raw, h, err := randToken()
	if err != nil {
		return "", err
	}
	var uid any
	if userID != 0 {
		uid = userID
	}
	if err := s.exec(ctx, `INSERT INTO sso_login_token (token_hash, email, user_id, expires_at) VALUES ($1,$2,$3,$4)`,
		h, normEmail(email), uid, time.Now().Add(loginTokenTTL)); err != nil {
		return "", err
	}
	return raw, nil
}

// ConsumeLoginToken гасит токен и возвращает адрес; userID ненулевой, если токен привязывает почту.
func (s *Store) ConsumeLoginToken(ctx context.Context, raw string) (email string, userID int64, err error) {
	err = s.pool.QueryRow(ctx, `UPDATE sso_login_token SET used_at=now()
		WHERE token_hash=$1 AND used_at IS NULL AND expires_at>now()
		RETURNING email, coalesce(user_id,0)`, hashToken(raw)).Scan(&email, &userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, ErrTokenInvalid
	}
	return email, userID, err
}

// --- пользователи и идентичности ---

const userCols = `id, subject, coalesce(email,''), email_verified, email_required, name, legacy_wp_id`

func scanUser(row pgx.Row) (*User, error) {
	u := &User{}
	err := row.Scan(&u.ID, &u.Subject, &u.Email, &u.EmailVerified, &u.EmailRequired, &u.Name, &u.LegacyWPID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) User(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM sso_user WHERE id=$1 AND deleted_at IS NULL`, id))
}

func (s *Store) FindUserByIdentity(ctx context.Context, provider, subject string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT u.id, u.subject, coalesce(u.email,''), u.email_verified, u.email_required, u.name, u.legacy_wp_id
		FROM sso_identity i JOIN sso_user u ON u.id=i.user_id
		WHERE i.provider=$1 AND i.subject=$2 AND u.deleted_at IS NULL`, provider, subject))
}

// FindUserByVerifiedEmail — склейка аккаунтов только по подтверждённой почте.
func (s *Store) FindUserByVerifiedEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM sso_user
		WHERE email=$1 AND email_verified=true AND deleted_at IS NULL`, normEmail(email)))
}

// SetUserEmailVerified записывает подтверждённую почту пользователя.
// Если адрес уже занят другим пользователем, возвращает ErrEmailTaken.
func (s *Store) SetUserEmailVerified(ctx context.Context, userID int64, email string) error {
	err := s.exec(ctx, `UPDATE sso_user SET email=$2, email_verified=true, updated_at=now() WHERE id=$1`, userID, normEmail(email))
	if isUnique(err) {
		return ErrEmailTaken
	}
	return err
}

func (s *Store) TouchIdentityLogin(ctx context.Context, provider, subject string) error {
	return s.exec(ctx, `UPDATE sso_identity SET last_login=now() WHERE provider=$1 AND subject=$2`, provider, subject)
}

// UpsertIdentity привязывает идентичность к существующему пользователю.
func (s *Store) UpsertIdentity(ctx context.Context, userID int64, provider, subject, email string, verified bool) error {
	return s.exec(ctx, `INSERT INTO sso_identity (provider, subject, user_id, email, email_verified)
		VALUES ($1,$2,$3,nullif($4,''),$5)
		ON CONFLICT (provider, subject) DO UPDATE SET email=EXCLUDED.email, email_verified=EXCLUDED.email_verified, last_login=now()`,
		provider, subject, userID, normEmail(email), verified)
}

// CreateUserWithIdentity создаёт пользователя и идентичность в одной транзакции.
// При гонке (идентичность уже есть) возвращает существующего пользователя.
func (s *Store) CreateUserWithIdentity(ctx context.Context, provider, subject, email string, verified bool, name string) (*User, error) {
	email = normEmail(email)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	// у unique-индекса email чужой неподтверждённый адрес не должен ломать создание
	var mail any
	if email != "" && verified {
		mail = email
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO sso_user (subject, email, email_verified, email_required, name) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		newSubject(), mail, mail != nil, !verified, name).Scan(&id)
	if err != nil {
		if isUnique(err) && mail != nil {
			return nil, ErrEmailTaken
		}
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO sso_identity (provider, subject, user_id, email, email_verified)
		VALUES ($1,$2,$3,nullif($4,''),$5)`, provider, subject, id, email, verified)
	if err != nil {
		if isUnique(err) {
			tx.Rollback(ctx)
			return s.FindUserByIdentity(ctx, provider, subject)
		}
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.User(ctx, id)
}

var ErrEmailTaken = errors.New("почта уже занята другим пользователем")

// EmailTaken — адрес занят другим пользователем (кроме exceptUserID).
func (s *Store) EmailTaken(ctx context.Context, email string, exceptUserID int64) (bool, error) {
	var taken bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sso_user WHERE email=$1 AND id<>$2 AND deleted_at IS NULL)`,
		normEmail(email), exceptUserID).Scan(&taken)
	return taken, err
}

// AttachEmail привязывает подтверждённую почту к уже существующему пользователю (регистрация без почты).
// Почту, занятую другим аккаунтом, не перехватываем: ErrEmailTaken.
func (s *Store) AttachEmail(ctx context.Context, userID int64, email string) error {
	email = normEmail(email)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var other bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sso_user WHERE email=$1 AND id<>$2 AND deleted_at IS NULL)`,
		email, userID).Scan(&other); err != nil {
		return err
	}
	if other {
		return ErrEmailTaken
	}
	ct, err := tx.Exec(ctx, `UPDATE sso_user SET email=$2, email_verified=true, email_required=false, updated_at=now() WHERE id=$1`,
		userID, email)
	if err != nil {
		if isUnique(err) {
			return ErrEmailTaken
		}
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	// identity email — чтобы последующий вход по почте находил этого же пользователя
	if _, err := tx.Exec(ctx, `INSERT INTO sso_identity (provider, subject, user_id, email, email_verified)
		VALUES ('email',$1,$2,$1,true) ON CONFLICT (provider, subject) DO NOTHING`, email, userID); err != nil {
		if isUnique(err) {
			return ErrEmailTaken
		}
		return err
	}
	var owner int64
	if err := tx.QueryRow(ctx, `SELECT user_id FROM sso_identity WHERE provider='email' AND subject=$1`, email).Scan(&owner); err != nil {
		return err
	}
	if owner != userID {
		return ErrEmailTaken
	}
	return tx.Commit(ctx)
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}
