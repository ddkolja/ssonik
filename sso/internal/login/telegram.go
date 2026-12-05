// Package login реализует вход в SSO: Google, Apple, Telegram, почта.
package login

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type TelegramUser struct {
	ID   int64
	Name string
}

// VerifyTelegram проверяет данные Telegram Login Widget:
// hash = hex(HMAC-SHA256(data_check_string, sha256(bot_token))), ключи — в лексикографическом порядке.
func VerifyTelegram(params url.Values, botToken string, now time.Time) (*TelegramUser, error) {
	if botToken == "" {
		return nil, errors.New("telegram: токен бота не задан")
	}
	got := params.Get("hash")
	if got == "" {
		return nil, errors.New("telegram: нет hash")
	}
	data := make(map[string]string, len(params))
	for k, v := range params {
		if k != "hash" && len(v) > 0 {
			data[k] = v[0]
		}
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, len(keys))
	for i, k := range keys {
		lines[i] = k + "=" + data[k]
	}
	secret := sha256.Sum256([]byte(botToken))
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte(strings.Join(lines, "\n")))
	if !hmac.Equal([]byte(got), []byte(hex.EncodeToString(mac.Sum(nil)))) {
		return nil, errors.New("telegram: неверная подпись")
	}
	ts, err := strconv.ParseInt(data["auth_date"], 10, 64)
	if err != nil || now.Sub(time.Unix(ts, 0)) > 24*time.Hour || now.Sub(time.Unix(ts, 0)) < -5*time.Minute {
		return nil, errors.New("telegram: устаревшая auth_date")
	}
	id, err := strconv.ParseInt(data["id"], 10, 64)
	if err != nil || id <= 0 {
		return nil, errors.New("telegram: нет id")
	}
	name := strings.TrimSpace(data["first_name"] + " " + data["last_name"])
	if name == "" {
		name = data["username"]
	}
	return &TelegramUser{ID: id, Name: name}, nil
}
