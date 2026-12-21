package utils_test

import (
	"encoding/base64"
	"net/url"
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

func TestParseFormEncodedBasicAuth(t *testing.T) {
	testCases := []struct {
		description  string
		username     string
		password     string
		wantUsername string
		wantPassword string
		wantOk       bool
	}{
		{
			description:  "unencoded credentials pass through unchanged",
			username:     "some-client-id",
			password:     "some-client-secret",
			wantUsername: "some-client-id",
			wantPassword: "some-client-secret",
			wantOk:       true,
		},
		{
			description:  "form-encoded username and password are decoded",
			username:     url.QueryEscape("client@id"),
			password:     url.QueryEscape("p@:ss/w rd"),
			wantUsername: "client@id",
			wantPassword: "p@:ss/w rd",
			wantOk:       true,
		},
		{
			description:  "form-encoded reserved characters in the secret are decoded",
			username:     "client",
			password:     url.QueryEscape("a+b=c%&d"),
			wantUsername: "client",
			wantPassword: "a+b=c%&d",
			wantOk:       true,
		},
		{
			description:  "unencoded secret with a literal plus is not corrupted",
			username:     "client",
			password:     "abc+def",
			wantUsername: "client",
			wantPassword: "abc+def",
			wantOk:       true,
		},
		{
			description:  "unencoded secret with a malformed percent escape is not corrupted",
			username:     "client",
			password:     "pa%zz",
			wantUsername: "client",
			wantPassword: "pa%zz",
			wantOk:       true,
		},
		{
			description:  "unencoded username with a trailing percent is not corrupted",
			username:     "user%",
			password:     "pass",
			wantUsername: "user%",
			wantPassword: "pass",
			wantOk:       true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(tc.username+":"+tc.password))

			username, password, ok := utils.ParseFormEncodedBasicAuth(auth)

			assert.Equal(t, tc.wantOk, ok)
			assert.Equal(t, tc.wantUsername, username)
			assert.Equal(t, tc.wantPassword, password)
		})
	}

	// Headers that are not valid basic auth at all
	_, _, ok := utils.ParseFormEncodedBasicAuth("Bearer some-token")
	assert.False(t, ok)

	_, _, ok = utils.ParseFormEncodedBasicAuth("Basic !!!")
	assert.False(t, ok)
}

func TestCheckIPFilter(t *testing.T) {
	// Exact match IPv4
	ok, err := utils.CheckIPFilter("10.10.0.1", "10.10.0.1")
	assert.NoError(t, err)
	assert.Equal(t, true, ok)

	// Non-match IPv4
	ok, err = utils.CheckIPFilter("10.10.0.1", "10.10.0.2")
	assert.NoError(t, err)
	assert.Equal(t, false, ok)

	// CIDR match IPv4
	ok, err = utils.CheckIPFilter("10.10.0.0/24", "10.10.0.2")
	assert.NoError(t, err)
	assert.Equal(t, true, ok)

	// CIDR match IPv4 with '-' instead of '/'
	ok, err = utils.CheckIPFilter("10.10.10.0-24", "10.10.10.5")
	assert.NoError(t, err)
	assert.Equal(t, true, ok)

	// CIDR non-match IPv4
	ok, err = utils.CheckIPFilter("10.10.0.0/24", "10.5.0.1")
	assert.NoError(t, err)
	assert.Equal(t, false, ok)

	// Invalid CIDR
	ok, err = utils.CheckIPFilter("10.10.0.0/222", "10.0.0.1")
	assert.ErrorContains(t, err, "invalid cidr notation: invalid CIDR address: 10.10.0.0/222")
	assert.Equal(t, false, ok)

	// Invalid IP in filter
	ok, err = utils.CheckIPFilter("invalid_ip", "10.5.5.5")
	assert.ErrorContains(t, err, "invalid ip address")
	assert.Equal(t, false, ok)

	// Invalid IP to check
	ok, err = utils.CheckIPFilter("10.10.10.10", "invalid_ip")
	assert.ErrorContains(t, err, "invalid ip address")
	assert.Equal(t, false, ok)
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
