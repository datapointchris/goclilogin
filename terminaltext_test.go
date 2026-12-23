package goclilogin

import (
	"strings"
	"testing"
)

// A provider or an API writes each value below, so one holding terminal
// controls or a line break has to print exactly as its plain words do.
func TestPrintedText_LosesTheControlsAServerPutInIt(t *testing.T) {
	const (
		hostile = "WX\x1b]52;c;ZWNobw==\aYZ\x1b[2J\u009b\nissuer"
		plain   = "WXYZ issuer"
	)
	tests := []struct {
		name  string
		print func(text string) string
	}{
		{"the code and URL of a device prompt", func(text string) string {
			var out strings.Builder
			WriteInstructions(&out, "myapp-cli-workstation", DevicePrompt{UserCode: text, VerificationURI: text})
			return out.String()
		}},
		{"a discovered issuer and its source", func(text string) string {
			var out strings.Builder
			WriteDeployment(&out, Deployment{Issuer: Setting{Value: text, Source: SourceDiscovered, From: text}})
			return out.String()
		}},
		{"the status of a metadata answer", func(text string) string {
			return (&MetadataStatusError{Status: text}).Error()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, want := tt.print(hostile), tt.print(plain); got != want {
				t.Errorf("printed %q, want %q", got, want)
			}
		})
	}
}
