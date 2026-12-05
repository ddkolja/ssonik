// Package mail отправляет письма входа через SMTP (локальный postfix или настроенный сервер).
package mail

import (
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"time"
)

type SMTP struct {
	Addr, User, Pass, From string
}

// LoginMessage — текстовое письмо со ссылкой входа.
func LoginMessage(from, to, link string) []byte {
	subject := mime.QEncoding.Encode("UTF-8", "Вход в DIEZA.NET")
	body := "Здравствуйте!\r\n\r\nЧтобы войти в DIEZA.NET, откройте ссылку (действует 15 минут, одноразовая):\r\n\r\n" +
		link + "\r\n\r\nЕсли вы не запрашивали вход, просто проигнорируйте это письмо.\r\n"
	return []byte("From: " + from + "\r\nTo: " + to + "\r\nSubject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + body)
}

func (s *SMTP) Send(to string, msg []byte) error {
	if strings.ContainsAny(to, "\r\n<>") || strings.ContainsAny(s.From, "\r\n<>") {
		return errors.New("mail: недопустимый адрес")
	}
	conn, err := net.DialTimeout("tcp", s.Addr, 10*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	host, _, _ := net.SplitHostPort(s.Addr)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	// Локальный MTA (127.0.0.1 / ::1 / localhost) без учётных данных: трафик не покидает сервер,
	// у postfix там самоподписанный сертификат — шифровать нечего. Для любого другого адреса TLS проверяется.
	ip := net.ParseIP(host)
	local := (host == "localhost" || (ip != nil && ip.IsLoopback())) && s.User == ""
	if ok, _ := c.Extension("STARTTLS"); ok && !local {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}
	if s.User != "" {
		if ok, _ := c.Extension("AUTH"); ok {
			if err := c.Auth(smtp.PlainAuth("", s.User, s.Pass, host)); err != nil {
				return err
			}
		}
	}
	if err := c.Mail(s.From); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
