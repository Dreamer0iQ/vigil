package main

import "testing"

func TestV052ParseAutonomyArgs(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		want    string
		wantErr bool
		helped  bool
	}{
		{args: nil, want: "status"},
		{args: []string{"status"}, want: "status"},
		{args: []string{"on"}, want: "on"},
		{args: []string{"enable"}, want: "on"},
		{args: []string{"OFF"}, want: "off"},
		{args: []string{"disable"}, want: "off"},
		{args: []string{"--help"}, helped: true},
		{args: []string{"bogus"}, wantErr: true},
		{args: []string{"on", "extra"}, wantErr: true},
	} {
		got, helped, err := parseAutonomyArgs(tc.args)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseAutonomyArgs(%v) err=%v wantErr=%v", tc.args, err, tc.wantErr)
			continue
		}
		if helped != tc.helped || got != tc.want {
			t.Errorf("parseAutonomyArgs(%v) = (%q, %v), want (%q, %v)", tc.args, got, helped, tc.want, tc.helped)
		}
	}
}

func TestV052ParseAIModeArgs(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		want    string
		wantErr bool
		helped  bool
	}{
		{args: nil, want: "status"},
		{args: []string{"status"}, want: "status"},
		{args: []string{"ECO"}, want: "eco"},
		{args: []string{"balanced"}, want: "balanced"},
		{args: []string{"Deep"}, want: "deep"},
		{args: []string{"--help"}, helped: true},
		{args: []string{"turbo"}, wantErr: true},
		{args: []string{"eco", "extra"}, wantErr: true},
	} {
		got, helped, err := parseAIModeArgs(tc.args)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseAIModeArgs(%v) err=%v wantErr=%v", tc.args, err, tc.wantErr)
			continue
		}
		if helped != tc.helped || got != tc.want {
			t.Errorf("parseAIModeArgs(%v) = (%q, %v), want (%q, %v)", tc.args, got, helped, tc.want, tc.helped)
		}
	}
}
