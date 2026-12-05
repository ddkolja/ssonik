package mail

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

func TestLoginMessage(t *testing.T) {
	m := LoginMessage("no-reply@dieza.net", "a@example.com", "https://sso.dieza.net/login/email/verify?token=abc")
	for _, want := range []string{"From: no-reply@dieza.net", "To: a@example.com", "https://sso.dieza.net/login/email/verify?token=abc",
		"Content-Type: text/plain; charset=UTF-8", "Subject: =?UTF-8?"} {
		if !strings.Contains(string(m), want) {
			t.Errorf("в письме нет %q:\n%s", want, m)
		}
	}
}

func TestHeaderInjectionRejected(t *testing.T) {
	s := &SMTP{Addr: "127.0.0.1:1", From: "no-reply@dieza.net"}
	if err := s.Send("a@example.com\r\nBcc: x@evil.com", []byte("x")); err == nil {
		t.Fatal("перевод строки в адресе должен отклоняться")
	}
}

// минимальный SMTP-сервер: проверяем, что письмо реально доходит.
func TestSendToFakeServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		rd := bufio.NewReader(c)
		w := func(s string) { c.Write([]byte(s + "\r\n")) }
		w("220 test")
		var data strings.Builder
		inData := false
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			switch {
			case inData && line == ".":
				inData = false
				w("250 ok")
				got <- data.String()
			case inData:
				data.WriteString(line + "\n")
			case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
				w("250 test")
			case strings.HasPrefix(line, "MAIL"), strings.HasPrefix(line, "RCPT"):
				w("250 ok")
			case line == "DATA":
				inData = true
				w("354 go")
			case line == "QUIT":
				w("221 bye")
				return
			}
		}
	}()
	s := &SMTP{Addr: ln.Addr().String(), From: "no-reply@dieza.net"}
	if err := s.Send("a@example.com", LoginMessage(s.From, "a@example.com", "https://sso.dieza.net/x")); err != nil {
		t.Fatal(err)
	}
	if body := <-got; !strings.Contains(body, "https://sso.dieza.net/x") {
		t.Fatalf("тело: %q", body)
	}
}
