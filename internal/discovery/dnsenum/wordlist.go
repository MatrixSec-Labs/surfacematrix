// SPDX-License-Identifier: Apache-2.0

package dnsenum

// defaultWords is the built-in wordlist: the names organisations actually use
// for the hosts they forget about.
//
// It is deliberately short. A hundred names is a second of DNS traffic and
// catches the staging box, the old admin panel and the developer's copy of
// production — the assets that are exposed precisely because nobody wrote
// them down. Exhaustive lists are somebody else's file: point --wordlist at
// one when a scan is meant to be thorough rather than quick.
var defaultWords = []string{
	"admin", "administrator", "api", "api-dev", "api-staging", "api-test",
	"app", "apps", "assets", "auth", "autodiscover", "backup", "beta",
	"blog", "build", "bugs", "cache", "cdn", "chat", "ci", "cloud", "cms",
	"confluence", "console", "corp", "crm", "dashboard", "data", "db",
	"demo", "dev", "dev-api", "developer", "devops", "direct", "django",
	"docker", "docs", "download", "elastic", "email", "erp", "exchange",
	"files", "firewall", "ftp", "gateway", "git", "gitlab", "grafana",
	"graphql", "helpdesk", "home", "host", "hr", "id", "images", "imap",
	"internal", "intranet", "jenkins", "jira", "k8s", "kibana", "lab",
	"ldap", "legacy", "lib", "login", "logs", "mail", "manage", "media",
	"metrics", "mobile", "monitor", "mx", "mysql", "new", "news", "ns",
	"ns1", "ns2", "old", "ops", "owa", "panel", "partner", "payments",
	"portal", "postgres", "preprod", "prod", "proxy", "public", "qa",
	"rabbitmq", "redis", "remote", "repo", "reports", "s3", "sandbox",
	"secure", "server", "service", "shop", "signin", "smtp", "sonar",
	"sql", "ssh", "sso", "stage", "staging", "static", "stats", "status",
	"storage", "support", "svn", "test", "testing", "tools", "traefik",
	"upload", "uat", "vault", "vpn", "web", "webmail", "wiki", "www",
	"www-dev", "www2",
}

// DefaultWordlist returns a copy of the built-in list.
func DefaultWordlist() []string {
	return append([]string(nil), defaultWords...)
}
