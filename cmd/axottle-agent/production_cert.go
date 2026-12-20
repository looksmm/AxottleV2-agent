package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type certRequest struct {
	Path     string `json:"path,omitempty"`
	Key      string `json:"key_path,omitempty"`
	Expected string `json:"expected_server_name,omitempty"`
	DomainID string `json:"node_domain_id,omitempty"`
	Domain   string `json:"domain"`
	Email    string `json:"email"`
	Test     bool   `json:"test"`
}
type certIssueResult struct {
	Domain      string `json:"domain"`
	Certificate string `json:"cert_path"`
	Key         string `json:"key_path"`
	Expires     string `json:"expires_at,omitempty"`
	Method      string `json:"renewal_method,omitempty"`
	Auto        bool   `json:"auto_renew"`
	Test        bool   `json:"test"`
	Email       string `json:"email_used,omitempty"`
	Installed   bool   `json:"certbot_installed_now,omitempty"`
	Challenge   string `json:"challenge"`
	Output      string `json:"stdout,omitempty"`
}

func certDomainForNode(ctx context.Context, domain string, sites sitePolicy) error {
	if !siteDomain(domain) {
		return errors.New("укажите полное доменное имя ноды")
	}
	for _, site := range sites {
		if site.Domain == domain {
			return nil
		}
	}
	lookup, done := context.WithTimeout(ctx, 6*time.Second)
	defer done()
	ips, e := net.DefaultResolver.LookupNetIP(lookup, "ip", domain)
	if e != nil || len(ips) == 0 {
		return errors.New("DNS не вернул адреса домена ноды")
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || !localCascadeAddress(ip) {
			return errors.New("домен не привязан к этой ноде: проверьте DNS или привязку сайта")
		}
	}
	return nil
}
func (q certRequest) checkBinding() error {
	if !siteDomain(q.Domain) || q.DomainID != "" && !nativeTaskID.MatchString(q.DomainID) || q.Expected != "" && !strings.EqualFold(q.Expected, q.Domain) {
		return errors.New("домен, SNI или идентификатор домена не соответствуют запросу сертификата")
	}
	dir := filepath.Join("/etc/letsencrypt/live", q.Domain)
	if q.Path != "" && q.Path != filepath.Join(dir, "fullchain.pem") || q.Key != "" && q.Key != filepath.Join(dir, "privkey.pem") {
		return errors.New("пути сертификата и ключа должны соответствовать домену в каталоге Certbot")
	}
	return nil
}
func certArguments(q certRequest, nginx bool) ([]string, error) {
	if !siteDomain(q.Domain) || len(q.Email) > 254 {
		return nil, errors.New("неверный домен или адрес почты")
	}
	args := []string{"certonly", "--non-interactive", "--agree-tos", "--keep-until-expiring", "--preferred-challenges", "http-01", "--cert-name", q.Domain, "-d", q.Domain}
	if q.Email != "" {
		m, e := mail.ParseAddress(q.Email)
		if e != nil || m.Address != q.Email || strings.HasPrefix(q.Email, "-") {
			return nil, errors.New("недопустимый адрес электронной почты")
		}
		args = append(args, "--email", q.Email)
	} else {
		args = append(args, "--register-unsafely-without-email")
	}
	if q.Test {
		args = append(args, "--dry-run")
	}
	if nginx {
		args = append(args, "--nginx")
	} else {
		args = append(args, "--standalone")
	}
	return args, nil
}
func certbotFailure(detail []byte) string {
	message := strings.ToLower(string(detail))
	for _, rule := range []struct{ needle, reason string }{
		{"unrecognized arguments: reconfigure", "для безопасной смены режима продления нужен Certbot версии 2.3 или новее"},
		{"invalid choice: 'reconfigure'", "обновите Certbot до версии 2.3 или новее"},
		{"could not bind tcp port 80", "порт 80 занят. Проверьте способ продления Certbot"},
		{"ratelimited", "достигнут лимит запросов центра сертификации"},
		{"too many certificates", "достигнут лимит выпуска сертификатов"},
		{"nxdomain", "домен не найден в DNS"},
		{"no valid a records", "в DNS нет действующей записи адреса"},
		{"invalid response from", "сервер HTTP вернул неверный ответ на проверку домена"},
		{"timeout during connect", "центр сертификации не смог подключиться к домену по TCP/80"},
		{"connection refused", "в соединении отказано при проверке HTTP-01"},
		{"another instance of certbot", "на ноде уже запущен Certbot"},
		{"temporary failure in name resolution", "с ноды недоступен DNS"},
		{"network is unreachable", "у ноды нет сетевого маршрута к центру сертификации"},
	} {
		if strings.Contains(message, rule.needle) {
			return rule.reason
		}
	}
	return "проверка HTTP-01 завершилась ошибкой"
}
func issueNodeCert(ctx context.Context, p nativePolicy, raw json.RawMessage) (certIssueResult, error) {
	var q certRequest
	var r certIssueResult
	if e := strictTask(raw, &q); e != nil {
		return r, e
	}
	if e := q.checkBinding(); e != nil {
		return r, e
	}
	if !p.nodeServices || p.agentID == "" || p.ReceiptDir == "" {
		return r, errors.New("выпуск сертификата требует действующей регистрации ноды")
	}
	if e := certDomainForNode(ctx, q.Domain, p.Sites); e != nil {
		return r, e
	}
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return r, e
	}
	defer lock.Close()
	nginx := false
	listen, e := net.Listen("tcp", ":80")
	if e == nil {
		listen.Close()
	} else {
		if _, ok := nodeStatusCommand(ctx, "systemctl", "is-active", "--quiet", "nginx.service"); !ok {
			return r, errors.New("TCP/80 занят, не найден действующий Nginx для HTTP-01")
		}
		nginx = true
	}
	args, e := certArguments(q, nginx)
	if e != nil {
		return r, e
	}
	r = certIssueResult{Domain: q.Domain, Test: q.Test, Email: q.Email, Challenge: "http-01"}
	if _, e = os.Stat("/usr/bin/certbot"); e != nil {
		if !p.manageNodePackages {
			return r, errors.New("Certbot не установлен, установка пакетов отключена")
		}
		if _, r.Installed, e = systemPackages().ensure(ctx, "certbot"); e != nil {
			return r, e
		}
	}
	if nginx {
		if e = ensureCertNginx(ctx, p); e != nil {
			return r, e
		}
	}
	if e = runCertbot(ctx, args); e != nil {
		return r, e
	}
	if q.Test {
		r.Output = "Проверка HTTP-01 прошла"
		return r, nil
	}
	dir := filepath.Join("/etc/letsencrypt/live", q.Domain)
	r.Certificate = filepath.Join(dir, "fullchain.pem")
	r.Key = filepath.Join(dir, "privkey.pem")
	pair, e := tls.LoadX509KeyPair(r.Certificate, r.Key)
	if e != nil || len(pair.Certificate) == 0 {
		return r, errors.New("Certbot не создал согласованную пару сертификата и ключа")
	}
	cert, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || cert.VerifyHostname(q.Domain) != nil || time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
		return r, errors.New("сертификат не соответствует домену или сроку действия")
	}
	r.Expires = cert.NotAfter.UTC().Format(time.RFC3339)
	state, _ := renewalState(ctx, q.Domain)
	r.Auto, r.Method = state.Auto, state.Method
	return r, nil
}

func ensureCertNginx(ctx context.Context, p nativePolicy) error {
	status, e := installedPackage(ctx, "python3-certbot-nginx")
	if e != nil {
		return e
	}
	if !status.Installed {
		if !p.manageNodePackages {
			return errors.New("требуется модуль Certbot для Nginx")
		}
		if e = runNodeAPT(ctx, "-y", "--no-install-recommends", "--no-remove", "install", "python3-certbot-nginx"); e != nil {
			return e
		}
	}
	return nil
}
func runCertbot(ctx context.Context, args []string) error {
	op, done := context.WithTimeout(ctx, 3*time.Minute)
	defer done()
	c := exec.CommandContext(op, "/usr/bin/certbot", args...)
	c.Env = []string{"LC_ALL=C", "HOME=/root", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	c.WaitDelay = time.Second
	var diagnostic aptDiagnostics
	c.Stdout, c.Stderr = &diagnostic, &diagnostic
	if e := c.Run(); e != nil {
		if errors.Is(op.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("истекло время ожидания Certbot, результат не подтверждён (%w). Журнал /var/log/letsencrypt/letsencrypt.log", op.Err())
		}
		if op.Err() != nil {
			return fmt.Errorf("проверка Certbot прервана (%w)", op.Err())
		}
		return fmt.Errorf("Certbot: %s (%w). Журнал /var/log/letsencrypt/letsencrypt.log", certbotFailure(diagnostic.tail), e)
	}

	return nil
}
