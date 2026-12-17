package scanner

import "testing"

func TestConfidenceString(t *testing.T) {
	tests := []struct {
		conf Confidence
		want string
	}{
		{ConfLow, "Low"},
		{ConfMedium, "Medium"},
		{ConfHigh, "High"},
		{ConfCertain, "Certain"},
		{Confidence(99), "Unknown"},
		{Confidence(0), "Unknown"},
	}

	for _, tt := range tests {
		got := tt.conf.String()
		if got != tt.want {
			t.Errorf("Confidence(%d).String() = %q, want %q", tt.conf, got, tt.want)
		}
	}
}
