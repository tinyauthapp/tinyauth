package model

import (
	"net/url"
	"reflect"
	"strings"
)

// RedactedPlaceholder is the value that replaces secrets in a redacted
// configuration, see Config.Redacted.
const RedactedPlaceholder = "[redacted]"

// Redacted returns a deep copy of the configuration where every secret is
// replaced by RedactedPlaceholder. A field counts as a secret when it carries
// the `secret:"true"` struct tag; fields that hold credential material in a
// composite value (auth.users entries, a postgres connection URL) are handled
// explicitly below. Empty secrets stay empty so the output still shows which
// values are unset.
//
// The loaded configuration is never modified, the copy is meant for display
// purposes such as the config command, where the output is routinely pasted
// into bug reports and support bundles.
func (c *Config) Redacted() *Config {
	cp := redactedConfigCopy(reflect.ValueOf(c)).Interface().(*Config)

	// auth.users entries are "username:password-hash" pairs, keep the
	// username visible for debugging and redact only the hash. An entry
	// without a separator is malformed, redact it entirely.
	for i, user := range cp.Auth.Users {
		username, hash, found := strings.Cut(user, ":")

		if found && hash != "" {
			cp.Auth.Users[i] = username + ":" + RedactedPlaceholder
		} else if user != "" {
			cp.Auth.Users[i] = RedactedPlaceholder
		}
	}

	// The database path is a postgres connection URL when the postgres
	// driver is used and the URL may embed a password in its userinfo.
	cp.Database.Path = redactedDatabasePath(cp.Database.Path)

	return cp
}

// redactedDatabasePath replaces the password of a connection URL with
// RedactedPlaceholder. The password is replaced in the raw string instead of
// round-tripping through url.URL, whose String method would percent-encode
// the placeholder. Anything that is not a URL with a password in its
// userinfo (a sqlite file path, a keyword connection string) is returned
// unchanged.
func redactedDatabasePath(path string) string {
	parsed, err := url.Parse(path)

	if err != nil || parsed.User == nil {
		return path
	}

	if _, ok := parsed.User.Password(); !ok {
		return path
	}

	schemeEnd := strings.Index(path, "://")

	if schemeEnd < 0 {
		return path
	}

	authority := path[schemeEnd+3:]

	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}

	// The userinfo ends at the last @ of the authority and the password
	// starts after its first colon.
	at := strings.LastIndex(authority, "@")
	colon := strings.Index(authority, ":")

	if at < 0 || colon < 0 || colon > at {
		return path
	}

	return path[:schemeEnd+3+colon+1] + RedactedPlaceholder + path[schemeEnd+3+at:]
}

// redactedConfigCopy deep-copies a configuration value, replacing the value
// of every struct field tagged `secret:"true"` with RedactedPlaceholder.
func redactedConfigCopy(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}

		cp := reflect.New(v.Type().Elem())
		cp.Elem().Set(redactedConfigCopy(v.Elem()))

		return cp
	case reflect.Struct:
		cp := reflect.New(v.Type()).Elem()
		cp.Set(v)

		t := v.Type()

		for i := range v.NumField() {
			field := t.Field(i)

			// Unexported fields cannot be replaced, they are kept as
			// copied above and never hold configuration values.
			if field.PkgPath != "" {
				continue
			}

			if field.Tag.Get("secret") == "true" {
				cp.Field(i).Set(redactedSecretValue(v.Field(i)))
				continue
			}

			cp.Field(i).Set(redactedConfigCopy(v.Field(i)))
		}

		return cp
	case reflect.Map:
		if v.IsNil() {
			return v
		}

		cp := reflect.MakeMapWithSize(v.Type(), v.Len())

		for _, key := range v.MapKeys() {
			cp.SetMapIndex(key, redactedConfigCopy(v.MapIndex(key)))
		}

		return cp
	case reflect.Slice:
		if v.IsNil() {
			return v
		}

		cp := reflect.MakeSlice(v.Type(), v.Len(), v.Len())

		for i := range v.Len() {
			cp.Index(i).Set(redactedConfigCopy(v.Index(i)))
		}

		return cp
	default:
		return v
	}
}

// redactedSecretValue returns the redacted form of a secret field value:
// non-empty strings and string slice entries become RedactedPlaceholder,
// empty values are kept empty.
func redactedSecretValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.String:
		cp := reflect.New(v.Type()).Elem()
		cp.Set(v)

		if v.String() != "" {
			cp.SetString(RedactedPlaceholder)
		}

		return cp
	case reflect.Slice:
		if v.IsNil() || v.Type().Elem().Kind() != reflect.String {
			return v
		}

		cp := reflect.MakeSlice(v.Type(), v.Len(), v.Len())

		for i := range v.Len() {
			entry := v.Index(i).String()

			if entry != "" {
				entry = RedactedPlaceholder
			}

			cp.Index(i).SetString(entry)
		}

		return cp
	default:
		return v
	}
}
