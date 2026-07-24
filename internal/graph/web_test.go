// SPDX-License-Identifier: Apache-2.0

package graph

import "testing"

func TestServiceOptionalWebMetadata(t *testing.T) {
	legacyService := Service{
		AssetValue: "api.example.test",
		Protocol:   "tcp",
		Port:       443,
	}
	if legacyService.HTTP != nil {
		t.Fatalf("legacy Service HTTP = %#v, want nil", legacyService.HTTP)
	}

	service := Service{
		AssetValue: "api.example.test",
		Protocol:   "tcp",
		Port:       443,
		HTTP: &HTTPInfo{
			Scheme:       "https",
			URL:          "https://api.example.test",
			StatusCode:   200,
			Title:        "API",
			Webserver:    "nginx",
			Technologies: []string{"HSTS"},
			TLS: &TLSInfo{
				Issuer:    "CN=Test Issuer",
				Subject:   "CN=api.example.test",
				SubjectAN: []string{"api.example.test"},
				NotBefore: "2026-01-01T00:00:00Z",
				NotAfter:  "2027-01-01T00:00:00Z",
			},
		},
	}

	if service.HTTP == nil || service.HTTP.TLS == nil {
		t.Fatalf("Service web metadata was not retained: %#v", service)
	}
	if service.HTTP.TLS.SubjectAN[0] != "api.example.test" {
		t.Fatalf("TLS subject alternative names = %#v", service.HTTP.TLS.SubjectAN)
	}
}
