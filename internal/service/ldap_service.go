package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v5"
	ldapgo "github.com/go-ldap/ldap/v3"
	"github.com/steveiliop56/ding"
	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/utils"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
	"github.com/tinyauthapp/tinyauth/pkg/cache"
	"go.uber.org/dig"
)

var (
	ErrLDAPNoUsers            = errors.New("no users found")
	ErrLDAPMultipleUsers      = errors.New("multiple users found")
	ErrLDAPInvalidCredentials = errors.New("invalid credentials")
	errLDAPConnBroken         = errors.New("ldap connection unavailable until reconnect")
)

type LDAPCacheEntry struct {
	DN     string
	CN     string
	Email  string
	Groups []string
}

type LDAPService struct {
	log    *logger.Logger
	ctx    context.Context
	config *model.Config

	conn   *ldapgo.Conn
	mutex  sync.RWMutex
	broken bool // guarded by mutex; cleared after reconnecting and binding as the service
	cert   *tls.Certificate
	bindPw string

	caches struct {
		users *cache.CacheStore[LDAPCacheEntry]
	}
}

type LDAPServiceInput struct {
	dig.In

	Log    *logger.Logger
	Config *model.Config
	Ding   *ding.Ding
	Ctx    context.Context
}

func NewLDAPService(i LDAPServiceInput) (*LDAPService, error) {
	if i.Config.LDAP.Address == "" {
		return nil, nil
	}

	ldap := &LDAPService{
		log:    i.Log,
		config: i.Config,
		ctx:    i.Ctx,
	}

	ldap.bindPw = utils.GetSecret(i.Config.LDAP.BindPassword, i.Config.LDAP.BindPasswordFile)

	// Check whether authentication with client certificate is possible
	if i.Config.LDAP.AuthCert != "" && i.Config.LDAP.AuthKey != "" {
		cert, err := tls.LoadX509KeyPair(i.Config.LDAP.AuthCert, i.Config.LDAP.AuthKey)

		if err != nil {
			return nil, fmt.Errorf("failed to initialize LDAP with mTLS authentication: %w", err)
		}

		i.Log.App.Info().Msg("LDAP mTLS authentication configured successfully")

		ldap.cert = &cert

		// TODO: Add optional extra CA certificates, instead of `InsecureSkipVerify`
		/*
			caCert, _ := ioutil.ReadFile(*caFile)
			caCertPool := x509.NewCertPool()
			caCertPool.AppendCertsFromPEM(caCert)
			tlsConfig := &tls.Config{
						...
			RootCAs:      caCertPool,
			}
		*/
	}

	_, err := ldap.connect()

	if err != nil {
		// 3s + 4.5s (3x1.5) = ~6.75-8.25s total wait time before giving up
		if err := ldap.reconnect(3 * time.Second); err != nil {
			return nil, fmt.Errorf("failed to connect to ldap server: %w", err)
		}
	}

	i.Ding.Go(func(ctx context.Context) {
		ldap.log.App.Debug().Msg("Starting LDAP connection heartbeat routine")

		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				err := ldap.heartbeat()
				if err != nil {
					ldap.log.App.Warn().Err(err).Msg("LDAP connection heartbeat failed, attempting to reconnect")
					if reconnectErr := ldap.reconnect(1 * time.Second); reconnectErr != nil {
						ldap.log.App.Error().Err(reconnectErr).Msg("Failed to reconnect to LDAP server")
						continue
					}
					ldap.log.App.Info().Msg("Successfully reconnected to LDAP server")
				}
			case <-ctx.Done():
				ldap.log.App.Debug().Msg("LDAP service context cancelled, stopping heartbeat")
				return
			}
		}
	}, ding.RingMajor)

	// Tinyauth *probably* isn't used in setups with more than 256
	// users, so this seems like a good default
	ldap.caches.users = cache.NewCacheStore[LDAPCacheEntry](256)

	i.Ding.Go(func(ctx context.Context) {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				ldap.caches.users.Sweep()
			case <-ctx.Done():
				return
			}
		}
	}, ding.RingMinor)

	return ldap, nil
}

func (l *LDAPService) LookupUser(filter string) (*LDAPCacheEntry, error) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.broken {
		return nil, errLDAPConnBroken
	}

	entry, ok := l.caches.users.Get(filter)

	if ok {
		return &entry, nil
	}

	userSearch, err := l.conn.Search(ldapgo.NewSearchRequest(
		l.config.LDAP.BaseDN,
		ldapgo.ScopeWholeSubtree, ldapgo.NeverDerefAliases, 0, 0, false,
		strings.Replace(l.config.LDAP.SearchFilter, "%s", ldapgo.EscapeFilter(filter), 1),
		[]string{"dn", "mail", "cn"},
		nil,
	))

	if err != nil {
		return nil, fmt.Errorf("failed to lookup user: %w", err)
	}

	if len(userSearch.Entries) != 1 {
		if len(userSearch.Entries) == 0 {
			return nil, ErrLDAPNoUsers
		}
		return nil, ErrLDAPMultipleUsers
	}

	name := userSearch.Entries[0].GetAttributeValue("cn")
	email := userSearch.Entries[0].GetAttributeValue("mail")
	dn := userSearch.Entries[0].DN

	groupsSearch, err := l.conn.Search(ldapgo.NewSearchRequest(
		l.config.LDAP.BaseDN,
		ldapgo.ScopeWholeSubtree, ldapgo.NeverDerefAliases, 0, 0, false,
		strings.Replace(l.config.LDAP.GroupSearchFilter, "%s", ldapgo.EscapeFilter(dn), 1),
		[]string{"dn"},
		nil,
	))
	if err != nil {
		return nil, fmt.Errorf("failed to lookup user groups: %w", err)
	}

	var groupDNs []string

	for _, entry := range groupsSearch.Entries {
		groupDNs = append(groupDNs, entry.DN)
	}

	var groups []string

	for _, groupDN := range groupDNs {
		parts, err := ldapgo.ParseDN(groupDN)

		if err != nil {
			return nil, fmt.Errorf("failed to parse group dn: %w", err)
		}

		if len(parts.RDNs) == 0 || len(parts.RDNs[0].Attributes) == 0 {
			return nil, fmt.Errorf("invalid DN format: %s", dn)
		}

		groups = append(groups, parts.RDNs[0].Attributes[0].Value)
	}

	res := &LDAPCacheEntry{
		DN:     dn,
		CN:     name,
		Email:  email,
		Groups: groups,
	}

	// The config option should just be UserTTL but since we have this old option
	// everyone already uses, why break?
	l.caches.users.Set(filter, *res, time.Duration(l.config.LDAP.GroupCacheTTL)*time.Second)

	return res, nil
}

func (l *LDAPService) GetUserCount() (int, error) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.broken {
		return 0, errLDAPConnBroken
	}

	searchResult, err := l.conn.Search(ldapgo.NewSearchRequest(
		l.config.LDAP.BaseDN,
		ldapgo.ScopeWholeSubtree, ldapgo.NeverDerefAliases, 0, 0, false,
		"(objectClass=person)",
		[]string{"dn"},
		nil,
	))
	if err != nil {
		return 0, fmt.Errorf("failed to get user count: %w", err)
	}

	return len(searchResult.Entries), nil
}

func (l *LDAPService) EnsureBind(userDN string, password string) error {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.broken {
		return errLDAPConnBroken
	}

	err := l.conn.Bind(userDN, password)
	if rebindErr := l.bindService(); rebindErr != nil {
		l.broken = true
		return fmt.Errorf("failed to bind to ldap service account: %w", rebindErr)
	}
	if err != nil {
		l.log.App.Debug().Err(err).Msg("LDAP bind failed, possibly due to wrong password")

		if ldapgo.IsErrorWithCode(err, ldapgo.LDAPResultInvalidCredentials) || ldapgo.IsErrorWithCode(err, ldapgo.ErrorEmptyPassword) {
			return ErrLDAPInvalidCredentials
		}

		return fmt.Errorf("failed to bind: %w", err)
	}
	return nil
}

func (l *LDAPService) connect() (*ldapgo.Conn, error) {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	l.broken = true
	if l.conn != nil {
		_ = l.conn.Close()
		l.conn = nil
	}

	var conn *ldapgo.Conn
	var err error

	// TODO: There's also STARTTLS (or SASL)-based mTLS authentication
	// scenario, where we first connect to plain text port (389) and
	// continue with a STARTTLS negotiation:
	// 1. conn = ldap.DialURL("ldap://ldap.example.com:389")
	// 2. conn.StartTLS(tlsConfig)
	// 3. conn.externalBind()
	if l.cert != nil {
		conn, err = ldapgo.DialURL(l.config.LDAP.Address, ldapgo.DialWithTLSConfig(&tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{*l.cert},
		}))
	} else {
		conn, err = ldapgo.DialURL(l.config.LDAP.Address, ldapgo.DialWithTLSConfig(&tls.Config{
			InsecureSkipVerify: l.config.LDAP.Insecure,
			MinVersion:         tls.VersionTLS12,
		}))
	}
	if err != nil {
		return nil, err
	}

	l.conn = conn

	err = l.bindService()
	if err != nil {
		_ = l.conn.Close()
		l.conn = nil
		return nil, err
	}
	l.broken = false
	return l.conn, nil
}

func (l *LDAPService) bindService() error {
	if l.cert != nil {
		return l.conn.ExternalBind()
	}

	// attempt unauthenticated/anonymous bind if both bind dn and password are unset
	if l.config.LDAP.BindDN == "" && l.bindPw == "" {
		return l.conn.UnauthenticatedBind("")
	}

	return l.conn.Bind(l.config.LDAP.BindDN, l.bindPw)
}

func (l *LDAPService) heartbeat() error {
	l.log.App.Debug().Msg("Performing LDAP connection heartbeat")

	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.broken {
		return errLDAPConnBroken
	}
	_, err := l.conn.Search(ldapgo.NewSearchRequest(
		"",
		ldapgo.ScopeBaseObject, ldapgo.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		[]string{},
		nil,
	))
	if err != nil {
		l.broken = true
		return err
	}

	// No error means the connection is alive
	return nil
}

func (l *LDAPService) reconnect(interval time.Duration) error {
	l.log.App.Info().Msg("Attempting to reconnect to LDAP server")

	exp := backoff.NewExponentialBackOff()
	exp.InitialInterval = interval
	exp.RandomizationFactor = 0.1
	exp.Multiplier = 1.5
	exp.Reset()

	_, err := backoff.Retry(l.ctx, l.connect, backoff.WithBackOff(exp), backoff.WithMaxTries(3))

	if err != nil {
		return err
	}

	return nil
}
