package login

import (
	"context"
	"errors"

	"dieza.net/sso/internal/store"
)

// Identity — результат входа через провайдера.
type Identity struct {
	Provider, Subject string
	Email             string
	EmailVerified     bool
	Name              string
}

// Resolve находит или создаёт пользователя SSO. Правила:
//  1. идентичность (provider, subject) уже есть — тот же пользователь;
//  2. подтверждённая почта совпала с подтверждённой почтой существующего — привязать идентичность;
//  3. иначе создать пользователя. По неподтверждённой почте не склеиваем никогда.
func Resolve(ctx context.Context, st *store.Store, id Identity) (*store.User, error) {
	if id.Provider == "" || id.Subject == "" {
		return nil, errors.New("resolve: пустой provider/subject")
	}
	for attempt := 0; attempt < 3; attempt++ {
		u, err := st.FindUserByIdentity(ctx, id.Provider, id.Subject)
		if err == nil {
			_ = st.TouchIdentityLogin(ctx, id.Provider, id.Subject)
			return u, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if id.EmailVerified && id.Email != "" {
			u, err := st.FindUserByVerifiedEmail(ctx, id.Email)
			if err == nil {
				if err := st.UpsertIdentity(ctx, u.ID, id.Provider, id.Subject, id.Email, true); err != nil {
					return nil, err
				}
				return u, nil
			}
			if !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
		}
		u, err = st.CreateUserWithIdentity(ctx, id.Provider, id.Subject, id.Email, id.EmailVerified, id.Name)
		if err == nil {
			return u, nil
		}
		if !errors.Is(err, store.ErrEmailTaken) {
			return nil, err
		}
		// гонка: другой запрос только что создал пользователя с этой почтой — повторяем разбор
	}
	return nil, errors.New("resolve: не удалось определить пользователя")
}
