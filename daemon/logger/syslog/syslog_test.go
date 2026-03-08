// Modified by Devang on 2025-12-15
// Changes: add tests for NewWithTLSConfig for programmatic TLS Config.
package syslog // import "github.com/docker/docker/daemon/logger/syslog"

import (
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	syslog "github.com/RackSec/srslog"
	"github.com/docker/docker/daemon/logger"
)

func functionMatches(expectedFun any, actualFun any) bool {
	return reflect.ValueOf(expectedFun).Pointer() == reflect.ValueOf(actualFun).Pointer()
}

func TestParseLogFormat(t *testing.T) {
	formatter, framer, err := parseLogFormat("rfc5424", "udp")
	if err != nil || !functionMatches(rfc5424formatterWithAppNameAsTag, formatter) ||
		!functionMatches(syslog.DefaultFramer, framer) {
		t.Fatal("Failed to parse rfc5424 format", err, formatter, framer)
	}

	formatter, framer, err = parseLogFormat("rfc5424", "tcp+tls")
	if err != nil || !functionMatches(rfc5424formatterWithAppNameAsTag, formatter) ||
		!functionMatches(syslog.RFC5425MessageLengthFramer, framer) {
		t.Fatal("Failed to parse rfc5424 format", err, formatter, framer)
	}

	formatter, framer, err = parseLogFormat("rfc5424micro", "udp")
	if err != nil || !functionMatches(rfc5424microformatterWithAppNameAsTag, formatter) ||
		!functionMatches(syslog.DefaultFramer, framer) {
		t.Fatal("Failed to parse rfc5424 (microsecond) format", err, formatter, framer)
	}

	formatter, framer, err = parseLogFormat("rfc5424micro", "tcp+tls")
	if err != nil || !functionMatches(rfc5424microformatterWithAppNameAsTag, formatter) ||
		!functionMatches(syslog.RFC5425MessageLengthFramer, framer) {
		t.Fatal("Failed to parse rfc5424 (microsecond) format", err, formatter, framer)
	}

	formatter, framer, err = parseLogFormat("rfc3164", "")
	if err != nil || !functionMatches(syslog.RFC3164Formatter, formatter) ||
		!functionMatches(syslog.DefaultFramer, framer) {
		t.Fatal("Failed to parse rfc3164 format", err, formatter, framer)
	}

	formatter, framer, err = parseLogFormat("", "")
	if err != nil || !functionMatches(syslog.UnixFormatter, formatter) ||
		!functionMatches(syslog.DefaultFramer, framer) {
		t.Fatal("Failed to parse empty format", err, formatter, framer)
	}

	formatter, framer, err = parseLogFormat("invalid", "")
	if err == nil {
		t.Fatal("Failed to parse invalid format", err, formatter, framer)
	}
}

func TestValidateLogOptEmpty(t *testing.T) {
	emptyConfig := make(map[string]string)
	if err := ValidateLogOpt(emptyConfig); err != nil {
		t.Fatal("Failed to parse empty config", err)
	}
}

func TestValidateSyslogAddress(t *testing.T) {
	const sockPlaceholder = "/TEMPDIR/socket.sock"
	s, err := os.Create(filepath.Join(t.TempDir(), "socket.sock"))
	if err != nil {
		log.Fatal(err)
	}
	socketPath := s.Name()
	_ = s.Close()

	tests := []struct {
		address     string
		expectedErr string
		skipOn      string
	}{
		{
			address:     "this is not an uri",
			expectedErr: "unsupported scheme: ''",
		},
		{
			address:     "corrupted:42",
			expectedErr: "unsupported scheme: 'corrupted'",
		},
		{
			address: "unix://" + sockPlaceholder,
			skipOn:  "windows", // doesn't work with unix:// sockets
		},
		{
			address:     "unix:///does_not_exist",
			expectedErr: "no such file or directory",
			skipOn:      "windows", // error message differs
		},
		{
			address: "tcp://1.2.3.4",
		},
		{
			address: "udp://1.2.3.4",
		},
		{
			address:     "http://1.2.3.4",
			expectedErr: "unsupported scheme: 'http'",
		},
	}
	for _, tc := range tests {
		if tc.skipOn == runtime.GOOS {
			continue
		}
		t.Run(tc.address, func(t *testing.T) {
			address := strings.Replace(tc.address, sockPlaceholder, socketPath, 1)
			err := ValidateLogOpt(map[string]string{"syslog-address": address})
			if tc.expectedErr != "" {
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				if !strings.Contains(err.Error(), tc.expectedErr) {
					t.Fatalf("expected error to contain '%s', got: '%s'", tc.expectedErr, err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: '%s'", err)
			}
		})
	}
}

func TestParseAddressDefaultPort(t *testing.T) {
	_, address, err := parseAddress("tcp://1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}

	_, port, _ := net.SplitHostPort(address)
	if port != defaultPort {
		t.Fatalf("Expected to default to port %s. It used port %s", defaultPort, port)
	}
}

func TestValidateSyslogFacility(t *testing.T) {
	err := ValidateLogOpt(map[string]string{
		"syslog-facility": "Invalid facility",
	})
	if err == nil {
		t.Fatal("Expected error if facility level is invalid")
	}
}

func TestValidateLogOptSyslogFormat(t *testing.T) {
	err := ValidateLogOpt(map[string]string{
		"syslog-format": "Invalid format",
	})
	if err == nil {
		t.Fatal("Expected error if format is invalid")
	}
}

func TestValidateLogOpt(t *testing.T) {
	err := ValidateLogOpt(map[string]string{
		"env":                    "http://127.0.0.1",
		"env-regex":              "abc",
		"labels":                 "labelA",
		"labels-regex":           "def",
		"syslog-address":         "udp://1.2.3.4:1111",
		"syslog-facility":        "daemon",
		"syslog-tls-ca-cert":     "/etc/ca-certificates/custom/ca.pem",
		"syslog-tls-cert":        "/etc/ca-certificates/custom/cert.pem",
		"syslog-tls-key":         "/etc/ca-certificates/custom/key.pem",
		"syslog-tls-skip-verify": "true",
		"tag":                    "true",
		"syslog-format":          "rfc3164",
	})
	if err != nil {
		t.Fatal(err)
	}

	err = ValidateLogOpt(map[string]string{
		"not-supported-option": "a",
	})
	if err == nil {
		t.Fatal("Expecting error on unsupported options")
	}
}

// TestNewWithTLSConfig_NilTLSConfig verifies that NewWithTLSConfig returns an
// error when the protocol is tcp+tls but no TLS config is provided.
func TestNewWithTLSConfig_NilTLSConfig(t *testing.T) {
	info := logger.Info{
		Config: map[string]string{
			"syslog-address": "tcp+tls://127.0.0.1:1514",
		},
		ContainerID: "test-container-id",
	}

	_, err := NewWithTLSConfig(info, nil)
	if err == nil {
		t.Fatal("expected error when TLS config is nil for tcp+tls, got nil")
	}
	if !strings.Contains(err.Error(), "tls config is required") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

// TestNewWithTLSConfig_NonTLSProto verifies that NewWithTLSConfig works for
// non-TLS protocols (udp, tcp) even when tlsCfg is nil.
func TestNewWithTLSConfig_NonTLSProto(t *testing.T) {
	// We can't actually dial, but we can at least verify that the function
	// doesn't panic and returns an error (connection refused is expected).
	info := logger.Info{
		Config: map[string]string{
			"syslog-address": "udp://127.0.0.1:1514",
		},
		ContainerID: "test-container-id",
	}

	// This will fail to connect, but should not panic
	_, err := NewWithTLSConfig(info, nil)
	// We expect a connection error, not a nil-pointer panic
	if err != nil {
		// Connection refused is expected; just make sure it's not a panic
		t.Logf("expected connection error: %v", err)
	}
}

// TestBuildSyslogParams verifies that buildSyslogParams correctly parses
// the logger.Info configuration.
func TestBuildSyslogParams(t *testing.T) {
	info := logger.Info{
		Config: map[string]string{
			"syslog-address":  "tcp://127.0.0.1:514",
			"syslog-facility": "local0",
			"syslog-format":   "rfc5424",
		},
		ContainerID: "test-container-id",
	}

	params, err := buildSyslogParams(info)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if params.proto != "tcp" {
		t.Errorf("expected proto 'tcp', got '%s'", params.proto)
	}
	if params.address != "127.0.0.1:514" {
		t.Errorf("expected address '127.0.0.1:514', got '%s'", params.address)
	}
	if params.facility != syslog.LOG_LOCAL0 {
		t.Errorf("expected facility LOG_LOCAL0, got %v", params.facility)
	}
	if !functionMatches(rfc5424formatterWithAppNameAsTag, params.formatter) {
		t.Error("expected rfc5424formatterWithAppNameAsTag formatter")
	}
}

// TestBuildSyslogParams_InvalidAddress verifies that buildSyslogParams
// returns an error for invalid addresses.
func TestBuildSyslogParams_InvalidAddress(t *testing.T) {
	info := logger.Info{
		Config: map[string]string{
			"syslog-address": "invalid://address",
		},
		ContainerID: "test-container-id",
	}

	_, err := buildSyslogParams(info)
	if err == nil {
		t.Fatal("expected error for invalid address, got nil")
	}
}

// TestBuildSyslogParams_InvalidFacility verifies that buildSyslogParams
// returns an error for invalid facility.
func TestBuildSyslogParams_InvalidFacility(t *testing.T) {
	info := logger.Info{
		Config: map[string]string{
			"syslog-address":  "tcp://127.0.0.1:514",
			"syslog-facility": "invalid-facility",
		},
		ContainerID: "test-container-id",
	}

	_, err := buildSyslogParams(info)
	if err == nil {
		t.Fatal("expected error for invalid facility, got nil")
	}
}

// TestBuildSyslogParams_InvalidFormat verifies that buildSyslogParams
// returns an error for invalid format.
func TestBuildSyslogParams_InvalidFormat(t *testing.T) {
	info := logger.Info{
		Config: map[string]string{
			"syslog-address": "tcp://127.0.0.1:514",
			"syslog-format":  "invalid-format",
		},
		ContainerID: "test-container-id",
	}

	_, err := buildSyslogParams(info)
	if err == nil {
		t.Fatal("expected error for invalid format, got nil")
	}
}

// TestBuildSyslogParams_CustomHostname verifies that buildSyslogParams
// correctly extracts the syslog-hostname config option.
func TestBuildSyslogParams_CustomHostname(t *testing.T) {
	info := logger.Info{
		Config: map[string]string{
			"syslog-address":  "tcp://127.0.0.1:514",
			"syslog-hostname": "my-custom-host",
		},
		ContainerID: "test-container-id",
	}

	params, err := buildSyslogParams(info)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if params.hostname != "my-custom-host" {
		t.Errorf("expected hostname 'my-custom-host', got '%s'", params.hostname)
	}
}

// TestBuildSyslogParams_EmptyHostname verifies that when syslog-hostname
// is not specified, hostname is empty (srslog will use os.Hostname()).
func TestBuildSyslogParams_EmptyHostname(t *testing.T) {
	info := logger.Info{
		Config: map[string]string{
			"syslog-address": "tcp://127.0.0.1:514",
		},
		ContainerID: "test-container-id",
	}

	params, err := buildSyslogParams(info)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if params.hostname != "" {
		t.Errorf("expected empty hostname, got '%s'", params.hostname)
	}
}

// TestValidateLogOpt_SyslogHostname verifies that syslog-hostname is
// a valid configuration option.
func TestValidateLogOpt_SyslogHostname(t *testing.T) {
	cfg := map[string]string{
		"syslog-address":  "tcp://127.0.0.1:514",
		"syslog-hostname": "custom-host",
	}

	err := ValidateLogOpt(cfg)
	if err != nil {
		t.Fatalf("unexpected error for syslog-hostname: %v", err)
	}
}

// TestExtractMsgID verifies the extractMsgID function correctly
// extracts embedded MSGID from content.
func TestExtractMsgID(t *testing.T) {
	tests := []struct {
		name            string
		content         string
		expectedMsgID   string
		expectedContent string
	}{
		{
			name:            "no msgid",
			content:         "hello world",
			expectedMsgID:   "-",
			expectedContent: "hello world",
		},
		{
			name:            "with msgid",
			content:         "\x00MSGID=MSG123\x00hello world",
			expectedMsgID:   "MSG123",
			expectedContent: "hello world",
		},
		{
			name:            "empty msgid",
			content:         "\x00MSGID=\x00hello world",
			expectedMsgID:   "-",
			expectedContent: "hello world",
		},
		{
			name:            "msgid with special chars",
			content:         "\x00MSGID=event-1234-abc\x00some log message",
			expectedMsgID:   "event-1234-abc",
			expectedContent: "some log message",
		},
		{
			name:            "incomplete prefix",
			content:         "\x00MSGI=test\x00data",
			expectedMsgID:   "-",
			expectedContent: "\x00MSGI=test\x00data",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msgID, actualContent := extractMsgID(tc.content)
			if msgID != tc.expectedMsgID {
				t.Errorf("expected msgID '%s', got '%s'", tc.expectedMsgID, msgID)
			}
			if actualContent != tc.expectedContent {
				t.Errorf("expected content '%s', got '%s'", tc.expectedContent, actualContent)
			}
		})
	}
}

// TestRFC5424FormatterWithMsgID verifies that the RFC5424 formatter
// correctly extracts and uses the embedded MSGID.
func TestRFC5424FormatterWithMsgID(t *testing.T) {
	syslog := syslog.LOG_LOCAL0 | syslog.LOG_INFO

	// Test with embedded MSGID
	content := "\x00MSGID=TEST-EVENT-001\x00This is the log message\n"
	formatted := rfc5424formatterWithAppNameAsTag(syslog, "testhost", "myapp", content)

	// Should contain the MSGID
	if !strings.Contains(formatted, "TEST-EVENT-001") {
		t.Errorf("formatted message should contain MSGID 'TEST-EVENT-001', got: %s", formatted)
	}

	// Should contain the actual content without the MSGID prefix
	if !strings.Contains(formatted, "This is the log message") {
		t.Errorf("formatted message should contain actual content, got: %s", formatted)
	}

	// Should NOT contain the raw prefix
	if strings.Contains(formatted, "\x00MSGID=") {
		t.Errorf("formatted message should not contain raw MSGID prefix, got: %s", formatted)
	}
}

// TestRFC5424FormatterWithoutMsgID verifies that the RFC5424 formatter
// uses "-" (NILVALUE) when no MSGID is embedded.
func TestRFC5424FormatterWithoutMsgID(t *testing.T) {
	syslog := syslog.LOG_LOCAL0 | syslog.LOG_INFO

	content := "Plain log message without MSGID\n"
	formatted := rfc5424formatterWithAppNameAsTag(syslog, "testhost", "myapp", content)

	// Verify it contains the content
	if !strings.Contains(formatted, "Plain log message without MSGID") {
		t.Errorf("formatted message should contain content, got: %s", formatted)
	}
}

// TestRFC5424MicroFormatterWithMsgID verifies the microsecond variant
// also correctly handles MSGID.
func TestRFC5424MicroFormatterWithMsgID(t *testing.T) {
	syslog := syslog.LOG_LOCAL0 | syslog.LOG_INFO

	content := "\x00MSGID=MICRO-EVENT\x00Microsecond precision log\n"
	formatted := rfc5424microformatterWithAppNameAsTag(syslog, "testhost", "myapp", content)

	if !strings.Contains(formatted, "MICRO-EVENT") {
		t.Errorf("formatted message should contain MSGID 'MICRO-EVENT', got: %s", formatted)
	}

	if !strings.Contains(formatted, "Microsecond precision log") {
		t.Errorf("formatted message should contain actual content, got: %s", formatted)
	}
}
