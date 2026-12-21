package utils

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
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

// parseIPFilter parses a single IP filter entry into a matcher. Supported
// forms are a single IP address (10.0.0.5), a CIDR range (10.0.0.0/24), an
// inclusive range of two IP addresses (10.0.0.5-10.0.0.9) and the legacy
// shorthand of an IP address followed by a prefix length (10.0.0.0-24).
func parseIPFilter(filter string) (func(net.IP) bool, error) {
	filter = strings.TrimSpace(filter)

	if strings.Contains(filter, "/") {
		_, cidr, err := net.ParseCIDR(filter)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr notation: %w", err)
		}
		return cidr.Contains, nil
	}

	if strings.Contains(filter, "-") {
		parts := strings.Split(filter, "-")

		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid ip range notation")
		}

		start := net.ParseIP(strings.TrimSpace(parts[0]))

		if start == nil {
			return nil, fmt.Errorf("invalid ip address")
		}

		// Full range, e.g. 10.0.0.5-10.0.0.9
		if end := net.ParseIP(strings.TrimSpace(parts[1])); end != nil {
			if (start.To4() == nil) != (end.To4() == nil) {
				return nil, fmt.Errorf("invalid ip range: address families do not match")
			}

			startBytes := start.To16()
			endBytes := end.To16()

			if bytes.Compare(startBytes, endBytes) > 0 {
				return nil, fmt.Errorf("invalid ip range: start address is greater than end address")
			}

			return func(ipAddr net.IP) bool {
				ipBytes := ipAddr.To16()
				return bytes.Compare(ipBytes, startBytes) >= 0 && bytes.Compare(ipBytes, endBytes) <= 0
			}, nil
		}

		// Legacy shorthand, e.g. 10.0.0.0-24 is the same as 10.0.0.0/24
		prefix, err := strconv.Atoi(strings.TrimSpace(parts[1]))

		if err != nil {
			return nil, fmt.Errorf("invalid ip range notation")
		}

		_, cidr, err := net.ParseCIDR(fmt.Sprintf("%s/%d", start.String(), prefix))

		if err != nil {
			return nil, fmt.Errorf("invalid cidr notation: %w", err)
		}

		return cidr.Contains, nil
	}

	ipFilter := net.ParseIP(filter)

	if ipFilter == nil {
		return nil, fmt.Errorf("invalid ip address")
	}

	return ipFilter.Equal, nil
}

// ValidateIPFilter checks that a single IP filter entry parses, without
// matching it against an address. It is used to reject invalid entries
// when configuration is loaded instead of silently ignoring them later.
func ValidateIPFilter(filter string) error {
	_, err := parseIPFilter(filter)
	return err
}

func CheckIPFilter(filter string, ip string) (bool, error) {
	ipAddr := net.ParseIP(ip)

	if ipAddr == nil {
		return false, fmt.Errorf("invalid ip address")
	}

	match, err := parseIPFilter(filter)

	if err != nil {
		return false, err
	}

	return match(ipAddr), nil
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
