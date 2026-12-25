package core

import "testing"

func TestValidateTrustRuleMatchExpr(t *testing.T) {
	tests := []struct {
		name    string
		expr    string
		wantErr bool
	}{
		{name: "empty", expr: "", wantErr: true},
		{name: "whitespace", expr: "   \t\n ", wantErr: true},
		{name: "bare star", expr: "*", wantErr: true},
		{name: "single char wildcard", expr: "a*", wantErr: true},
		{name: "question mark short", expr: "?a", wantErr: true},
		{name: "char class wildcard", expr: "[a-z]*", wantErr: true},
		{name: "dot star", expr: "*.*", wantErr: true},
		{name: "root slash star", expr: "/*", wantErr: true},
		{name: "ipv4 universal cidr", expr: "0.0.0.0/0", wantErr: true},
		{name: "ipv6 universal cidr", expr: "::/0", wantErr: true},
		{name: "log glob path", expr: "/var/log/*.log", wantErr: false},
		{name: "service prefix glob", expr: "vigil-*", wantErr: false},
		{name: "cve prefix glob", expr: "CVE-2025-*", wantErr: false},
		{name: "specific ipv4 cidr", expr: "10.0.0.0/8", wantErr: false},
		{name: "specific ipv6 cidr", expr: "fd00::/8", wantErr: false},
		{name: "exact literal", expr: "nginx", wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTrustRuleMatchExpr(tc.expr)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateTrustRuleMatchExpr(%q) = nil, want error", tc.expr)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateTrustRuleMatchExpr(%q) = %v, want nil", tc.expr, err)
			}
		})
	}
}
