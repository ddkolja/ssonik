package login

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

const botToken = "123456:TEST-TOKEN"

func sign(params map[string]string) url.Values {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, len(keys))
	for i, k := range keys {
		lines[i] = k + "=" + params[k]
	}
	secret := sha256.Sum256([]byte(botToken))
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte(strings.Join(lines, "\n")))
	v := url.Values{}
	for k, val := range params {
		v.Set(k, val)
	}
	v.Set("hash", hex.EncodeToString(mac.Sum(nil)))
	return v
}

func TestTelegramVerify(t *testing.T) {
	now := time.Now()
	base := func() map[string]string {
		return map[string]string{"id": "42", "first_name": "Иван", "last_name": "П", "username": "ivan",
			"auth_date": strconv.FormatInt(now.Unix(), 10)}
	}
	u, err := VerifyTelegram(sign(base()), botToken, now)
	if err != nil || u.ID != 42 || u.Name != "Иван П" {
		t.Fatalf("корректная подпись: %+v %v", u, err)
	}
	// без last_name/username поля не обязательны
	m := map[string]string{"id": "7", "first_name": "Анна", "auth_date": base()["auth_date"]}
	if u, err := VerifyTelegram(sign(m), botToken, now); err != nil || u.Name != "Анна" {
		t.Fatalf("минимальный набор: %+v %v", u, err)
	}
	// только username
	m = map[string]string{"id": "8", "username": "nick", "auth_date": base()["auth_date"]}
	if u, err := VerifyTelegram(sign(m), botToken, now); err != nil || u.Name != "nick" {
		t.Fatalf("fallback на username: %+v %v", u, err)
	}

	bad := sign(base())
	bad.Set("hash", strings.Repeat("0", 64))
	if _, err := VerifyTelegram(bad, botToken, now); err == nil {
		t.Fatal("битый hash принят")
	}
	noHash := sign(base())
	noHash.Del("hash")
	if _, err := VerifyTelegram(noHash, botToken, now); err == nil {
		t.Fatal("без hash принят")
	}
	tampered := sign(base())
	tampered.Set("id", "43")
	if _, err := VerifyTelegram(tampered, botToken, now); err == nil {
		t.Fatal("подменённый id принят")
	}
	if _, err := VerifyTelegram(sign(base()), "other:token", now); err == nil {
		t.Fatal("чужой токен бота принят")
	}
	old := base()
	old["auth_date"] = strconv.FormatInt(now.Add(-25*time.Hour).Unix(), 10)
	if _, err := VerifyTelegram(sign(old), botToken, now); err == nil {
		t.Fatal("просроченная auth_date принята")
	}
	future := base()
	future["auth_date"] = strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	if _, err := VerifyTelegram(sign(future), botToken, now); err == nil {
		t.Fatal("auth_date из будущего принята")
	}
	if _, err := VerifyTelegram(sign(base()), "", now); err == nil {
		t.Fatal("пустой токен бота должен отклоняться")
	}
}
