package utils

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

var (
	ErrFilterEmpty = errors.New("filter is empty")
)

func GetSecret(conf string, file string) string {
	if conf == "" && file == "" {
		return ""
	}

	if conf != "" {
		return conf
	}

	contents, err := ReadFile(file)
	if err != nil {
		return ""
	}

	return ParseSecretFile(contents)
}

func ParseSecretFile(contents string) string {
	lines := strings.Split(contents, "\n")

	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		return strings.TrimSpace(line)
	}

	return ""
}

func EncodeBasicAuth(username string, password string) string {
	auth := username + ":" + password
	return base64.StdEncoding.EncodeToString([]byte(auth))
}

func CheckIPFilter(filter string, ip string) (bool, error) {
	ipAddr := net.ParseIP(ip)

	if ipAddr == nil {
		return false, fmt.Errorf("invalid ip address")
	}

	filter = strings.ReplaceAll(filter, "-", "/")

	if strings.Contains(filter, "/") {
		_, cidr, err := net.ParseCIDR(filter)
		if err != nil {
			return false, fmt.Errorf("invalid cidr notation: %w", err)
		}
		return cidr.Contains(ipAddr), nil
	}

	ipFilter := net.ParseIP(filter)

	if ipFilter == nil {
		return false, fmt.Errorf("invalid ip address")
	}

	if ipFilter.Equal(ipAddr) {
		return true, nil
	}

	return false, nil
}

func CheckFilter(filter string, input string) (bool, error) {
	if len(strings.TrimSpace(filter)) == 0 {
		return false, ErrFilterEmpty
	}

	if strings.HasPrefix(filter, "/") && strings.HasSuffix(filter, "/") {
		re, err := regexp.Compile(filter[1 : len(filter)-1])
		if err != nil {
			return false, fmt.Errorf("invalid regex filter: %w", err)
		}

		if re.MatchString(input) {
			return true, nil
		}
	}

	for item := range strings.SplitSeq(filter, ",") {
		if strings.TrimSpace(item) == input {
			return true, nil
		}
	}

	return false, nil
}

func GenerateUUID(str string) string {
	uuid := uuid.NewSHA1(uuid.NameSpaceURL, []byte(str))
	return uuid.String()
}

func GenerateSecureString(length int) string {
	src := make([]byte, length)
	rand.Read(src)
	return base64.RawURLEncoding.EncodeToString(src)[:length]
}

func ParseBasicAuth(auth string) (username, password string, ok bool) {
	req := &http.Request{
		Header: make(http.Header),
	}
	req.Header.Set("Authorization", auth)
	return req.BasicAuth()
}

// ParseFormEncodedBasicAuth parses a basic authorization header whose
// username and password were encoded with the application/x-www-form-urlencoded
// encoding before the header was built, as required for OAuth 2.0 client
// authentication by RFC 6749 section 2.3.1.
func ParseFormEncodedBasicAuth(auth string) (username, password string, ok bool) {
	username, password, ok = ParseBasicAuth(auth)

	if !ok {
		return "", "", false
	}

	return decodeFormEncodedCredential(username), decodeFormEncodedCredential(password), true
}

func decodeFormEncodedCredential(credential string) string {
	// A credential without any escape was not form-encoded, so return it
	// as-is. Decoding it anyway would corrupt values such as a secret with
	// a literal +, which unescaping would turn into a space.
	if !strings.Contains(credential, "%") {
		return credential
	}

	decoded, err := url.QueryUnescape(credential)

	// A malformed escape means the credential was most likely sent
	// unencoded with a literal % in it, so keep the original value
	// instead of failing or mangling the authentication attempt.
	if err != nil {
		return credential
	}

	return decoded
}
