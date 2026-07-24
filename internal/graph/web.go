// SPDX-License-Identifier: Apache-2.0

package graph

// HTTPInfo is optional web-layer metadata attached to a Service by the httpx
// engine. Nil on non-HTTP services (e.g. bare ports from naabu).
type HTTPInfo struct {
	Scheme       string // "http" or "https"
	URL          string // full probed URL
	StatusCode   int
	Title        string
	Webserver    string
	Technologies []string
	TLS          *TLSInfo // nil when no TLS was observed
}

// TLSInfo holds raw certificate fields preserved for M2 exposure ranking.
type TLSInfo struct {
	Issuer    string
	Subject   string
	SubjectAN []string // subject alternative names, raw
	NotBefore string   // raw as emitted by httpx, not parsed
	NotAfter  string
}
