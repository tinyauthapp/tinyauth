package model

type UserType int

const (
	UserTypeLocal UserType = iota
	UserTypeLDAP
)

func (t UserType) String() string {
	switch t {
	case UserTypeLocal:
		return "local"
	case UserTypeLDAP:
		return "ldap"
	}
	return "unknown"
}

type LDAPUser struct {
	DN     string
	Name   string
	Email  string
	Groups []string
}

type LocalUser struct {
	Username   string
	Password   string
	TOTPSecret string
	Attributes UserAttributes
}

type User struct {
	Type  UserType
	Local *LocalUser
	LDAP  *LDAPUser
}
