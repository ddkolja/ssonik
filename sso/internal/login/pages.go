package login

import (
	"html/template"
	"net/http"
	"strconv"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

type loginData struct {
	CSRF, ReturnTo, TelegramBot, PublicURL string
	Google, Apple                          bool
}

type confirmData struct{ Token, ReturnTo, CSRF string }

type requiredData struct{ CSRF, ReturnTo, Email, Error string }

const baseCSS = `body{font:16px/1.5 system-ui,sans-serif;background:#f4f5f7;margin:0;display:grid;place-items:center;min-height:100vh}
main{background:#fff;padding:32px;border-radius:16px;box-shadow:0 2px 12px #0001;max-width:360px;width:100%}
h1{font-size:22px;margin:0 0 20px}a.btn,button{display:block;width:100%;box-sizing:border-box;padding:12px;margin:10px 0;border:1px solid #d0d4da;border-radius:10px;background:#fff;font:inherit;text-align:center;text-decoration:none;color:#111;cursor:pointer}
input[type=email]{width:100%;box-sizing:border-box;padding:12px;border:1px solid #d0d4da;border-radius:10px;font:inherit}hr{border:0;border-top:1px solid #e5e7eb;margin:20px 0}`

var loginTpl = template.Must(template.New("login").Parse(`<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Вход — DIEZA.NET</title><style>` + baseCSS + `</style></head><body><main>
<h1>Вход в DIEZA.NET</h1>
{{if .Google}}<a class="btn" href="/login/google">Войти через Google</a>{{end}}
{{if .Apple}}<a class="btn" href="/login/apple">Войти через Apple</a>{{end}}
{{if .TelegramBot}}<script async src="https://telegram.org/js/telegram-widget.js?22" data-telegram-login="{{.TelegramBot}}" data-size="large" data-radius="12" data-request-access="write" data-auth-url="{{.PublicURL}}/login/telegram"></script>{{end}}
<hr>
<form method="post" action="/login/email/send">
<input type="email" name="email" placeholder="Электронная почта" required autocomplete="email">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="return_to" value="{{.ReturnTo}}">
<button type="submit">Получить ссылку для входа</button></form>
</main></body></html>`))

var sentTpl = template.Must(template.New("sent").Parse(`<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Проверьте почту</title><style>` + baseCSS + `</style></head><body><main>
<h1>Проверьте почту</h1><p>Если адрес указан верно, мы отправили письмо со ссылкой для входа. Она действует 15 минут.</p></main></body></html>`))

var confirmTpl = template.Must(template.New("confirm").Parse(`<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Подтверждение входа</title><style>` + baseCSS + `</style></head><body><main>
<h1>Подтвердите вход</h1>
<form method="post" action="/login/email/verify">
<input type="hidden" name="token" value="{{.Token}}"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">Войти в DIEZA.NET</button></form></main></body></html>`))

var requiredTpl = template.Must(template.New("required").Parse(`<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Почта — DIEZA.NET</title><style>` + baseCSS + `</style></head><body><main>
<h1>Укажите почту</h1>
<p>Почта нужна, чтобы вход через Google, Apple или почту вёл в этот же аккаунт, а не создавал новый.</p>
{{if .Error}}<p style="color:#b91c1c">{{.Error}}</p>{{end}}
<form method="post" action="/login/email/required">
<input type="email" name="email" placeholder="Электронная почта" value="{{.Email}}" required autocomplete="email">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="return_to" value="{{.ReturnTo}}">
<button type="submit">Сохранить почту</button></form></main></body></html>`))

func renderPage(w http.ResponseWriter, t *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' https://telegram.org; frame-src https://oauth.telegram.org; img-src 'self' https: data:; style-src 'unsafe-inline'")
	_ = t.Execute(w, data)
}

func renderLogin(w http.ResponseWriter, d loginData)     { renderPage(w, loginTpl, d) }
func renderSent(w http.ResponseWriter)                   { renderPage(w, sentTpl, nil) }
func renderConfirm(w http.ResponseWriter, d confirmData) { renderPage(w, confirmTpl, d) }
func renderRequired(w http.ResponseWriter, d requiredData) {
	renderPage(w, requiredTpl, d)
}
