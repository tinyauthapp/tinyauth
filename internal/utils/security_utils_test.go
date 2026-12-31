package utils_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/utils"
)

func TestGetSecret(t *testing.T) {
	// Setup
	file, err := os.Create("/tmp/tinyauth_test_secret")
	require.NoError(t, err)

	_, err = file.WriteString("       secret       \n")
	require.NoError(t, err)

	err = file.Close()
	require.NoError(t, err)
	defer os.Remove("/tmp/tinyauth_test_secret")

	// Get from config
	assert.Equal(t, "mysecret", utils.GetSecret("mysecret", ""))

	// Get from file
	assert.Equal(t, "secret", utils.GetSecret("", "/tmp/tinyauth_test_secret"))

	// Get from both (config should take precedence)
	assert.Equal(t, "mysecret", utils.GetSecret("mysecret", "/tmp/tinyauth_test_secret"))

	// Get from none
	assert.Equal(t, "", utils.GetSecret("", ""))

	// Get from non-existing file
	assert.Equal(t, "", utils.GetSecret("", "/tmp/non_existing_file"))
}

func TestParseSecretFile(t *testing.T) {
	// Normal case
	content := "   mysecret   \n"
	assert.Equal(t, "mysecret", utils.ParseSecretFile(content))

	// Multiple lines (should take the first non-empty line)
	content = "\n\n   firstsecret   \nsecondsecret\n"
	assert.Equal(t, "firstsecret", utils.ParseSecretFile(content))

	// All empty lines
	content = "\n   \n  \n"
	assert.Equal(t, "", utils.ParseSecretFile(content))

	// Empty content
	content = ""
	assert.Equal(t, "", utils.ParseSecretFile(content))
}

func TestEncodeBasicAuth(t *testing.T) {
	// Normal case
	username := "user"
	password := "pass"
	expected := "dXNlcjpwYXNz" // base64 of "user:pass"
	assert.Equal(t, expected, utils.EncodeBasicAuth(username, password))

	// Empty username
	username = ""
	password = "pass"
	expected = "OnBhc3M=" // base64 of ":pass"
	assert.Equal(t, expected, utils.EncodeBasicAuth(username, password))

	// Empty password
	username = "user"
	password = ""
	expected = "dXNlcjo=" // base64 of "user:"
	assert.Equal(t, expected, utils.EncodeBasicAuth(username, password))
}

func TestCheckIPFilter(t *testing.T) {
	tests := []struct {
		name     string
		filter   string
		ip       string
		expected bool
		err      string
	}{
		{name: "exact match IPv4", filter: "10.10.0.1", ip: "10.10.0.1", expected: true},
		{name: "non-match IPv4", filter: "10.10.0.1", ip: "10.10.0.2", expected: false},
		{name: "CIDR match IPv4", filter: "10.10.0.0/24", ip: "10.10.0.2", expected: true},
		{name: "CIDR non-match IPv4", filter: "10.10.0.0/24", ip: "10.5.0.1", expected: false},
		{name: "CIDR match IPv4 with '-' instead of '/'", filter: "10.10.10.0-24", ip: "10.10.10.5", expected: true},
		{name: "range match IPv4", filter: "10.0.0.5-10.0.0.9", ip: "10.0.0.7", expected: true},
		{name: "range match on start address", filter: "10.0.0.5-10.0.0.9", ip: "10.0.0.5", expected: true},
		{name: "range match on end address", filter: "10.0.0.5-10.0.0.9", ip: "10.0.0.9", expected: true},
		{name: "range non-match below range", filter: "10.0.0.5-10.0.0.9", ip: "10.0.0.4", expected: false},
		{name: "range non-match above range", filter: "10.0.0.5-10.0.0.9", ip: "10.0.0.10", expected: false},
		{name: "range match IPv6", filter: "2001:db8::1-2001:db8::9", ip: "2001:db8::5", expected: true},
		{name: "range non-match IPv6", filter: "2001:db8::1-2001:db8::9", ip: "2001:db8::a", expected: false},
		{name: "invalid CIDR", filter: "10.10.0.0/222", ip: "10.0.0.1", expected: false, err: "invalid cidr notation: invalid CIDR address: 10.10.0.0/222"},
		{name: "invalid IP in filter", filter: "invalid_ip", ip: "10.5.5.5", expected: false, err: "invalid ip address"},
		{name: "invalid IP to check", filter: "10.10.10.10", ip: "invalid_ip", expected: false, err: "invalid ip address"},
		{name: "reversed range", filter: "10.0.0.9-10.0.0.5", ip: "10.0.0.7", expected: false, err: "invalid ip range: start address is greater than end address"},
		{name: "range with mixed address families", filter: "10.0.0.5-2001:db8::9", ip: "10.0.0.7", expected: false, err: "invalid ip range: address families do not match"},
		{name: "range with invalid end", filter: "10.0.0.5-banana", ip: "10.0.0.7", expected: false, err: "invalid ip range notation"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, err := utils.CheckIPFilter(tt.filter, tt.ip)

			if tt.err != "" {
				assert.ErrorContains(t, err, tt.err)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, tt.expected, ok)
		})
	}
}

func TestValidateIPFilter(t *testing.T) {
	tests := []struct {
		name    string
		filter  string
		wantErr bool
	}{
		{name: "single IP", filter: "10.0.0.1", wantErr: false},
		{name: "CIDR", filter: "10.0.0.0/24", wantErr: false},
		{name: "range", filter: "10.0.0.5-10.0.0.9", wantErr: false},
		{name: "legacy shorthand", filter: "10.0.0.0-24", wantErr: false},
		{name: "IPv6 range", filter: "2001:db8::1-2001:db8::9", wantErr: false},
		{name: "invalid IP", filter: "not-an-ip", wantErr: true},
		{name: "invalid CIDR", filter: "10.0.0.0/222", wantErr: true},
		{name: "reversed range", filter: "10.0.0.9-10.0.0.5", wantErr: true},
		{name: "range with invalid end", filter: "10.0.0.5-banana", wantErr: true},
		{name: "empty filter", filter: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := utils.ValidateIPFilter(tt.filter)

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestCheckFilter(t *testing.T) {
	// Empty filter
	_, err := utils.CheckFilter("", "anystring")
	assert.ErrorContains(t, err, "filter is empty")

	// Exact match
	ok, err := utils.CheckFilter("hello", "hello")
	assert.NoError(t, err)
	assert.Equal(t, true, ok)

	// Regex match
	ok, err = utils.CheckFilter("/^h.*o$/", "hello")
	assert.NoError(t, err)
	assert.Equal(t, true, ok)

	// Invalid regex
	ok, err = utils.CheckFilter("/[unclosed/", "test")
	assert.ErrorContains(t, err, "invalid regex")
	assert.Equal(t, false, ok)

	// Comma-separated values
	ok, err = utils.CheckFilter("apple, banana, cherry", "banana")
	assert.NoError(t, err)
	assert.Equal(t, true, ok)

	// No match
	ok, err = utils.CheckFilter("apple, banana, cherry", "grape")
	assert.NoError(t, err)
	assert.Equal(t, false, ok)
}

func TestGenerateUUID(t *testing.T) {
	// Consistent output for same input
	id1 := utils.GenerateUUID("teststring")
	id2 := utils.GenerateUUID("teststring")
	assert.Equal(t, id1, id2)

	// Different output for different input
	id3 := utils.GenerateUUID("differentstring")
	assert.NotEqual(t, id2, id3)
}
